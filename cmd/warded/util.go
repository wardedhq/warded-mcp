package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/paths"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// cli carries the process's I/O so commands can be tested.
type cli struct {
	in        *bufio.Reader
	out       io.Writer // stdout: never written to by serve (MCP transport)
	errOut    io.Writer // stderr
	stdinTTY  bool
	stdoutTTY bool
	getenv    func(string) string

	// keyStore opens the credential-store item for an account (tests
	// inject an in-memory store).
	keyStore func(account string) keystore.KeyStore
	// approve asks the human out of band (native OS dialog showing a code
	// that never appears on stdout) to approve a change that widens what
	// the AI can do. It returns nil only on approval.
	approve func(ctx context.Context, title, body string) error
	// terminalFallback allows approving such changes with a code in the
	// terminal when no native dialog can be shown (headless Linux). It is
	// off unless warded was built with the warded_terminal_approval tag:
	// an agent driving the terminal could otherwise hide the display
	// (unset DISPLAY) to get the code printed where it can read it.
	terminalFallback bool

	// secretStore opens the credential-store item of a variable-length
	// secret (owner and agent keys; tests inject an in-memory store).
	secretStore func(account string) keystore.SecretStore
	// now and rand are the clock and the random source of the per-agent
	// permission commands (nil: time.Now and crypto/rand).
	now  func() time.Time
	rand io.Reader
	// loc is the time zone the per-agent permission commands show times
	// in (nil: the local one).
	loc *time.Location

	// showSecret, enterSecret and secretDialog show and read the recovery
	// codes of a did:warded owner in system dialogs (confirm.ShowSecret,
	// confirm.EnterSecret, confirm.SecretDialogAvailable; tests inject a
	// recorder). A code never goes to stdout unless terminalFallback is
	// set and no dialog can be shown; it is then typed with echo off
	// (readHidden).
	showSecret   func(ctx context.Context, title, body, secret string) error
	enterSecret  func(ctx context.Context, title, body string) (string, error)
	secretDialog func() error
	readHidden   func() (string, error)
	// fault, in tests only, fails an owner ceremony at a named step, as a
	// crash would there.
	fault func(step string) error
}

// clock returns the current time.
func (c *cli) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// random returns the random source.
func (c *cli) random() io.Reader {
	if c.rand != nil {
		return c.rand
	}
	return rand.Reader
}

func newOSCLI() *cli {
	return &cli{
		in:               bufio.NewReader(os.Stdin),
		out:              os.Stdout,
		errOut:           os.Stderr,
		stdinTTY:         term.IsTerminal(int(os.Stdin.Fd())),
		stdoutTTY:        term.IsTerminal(int(os.Stdout.Fd())),
		getenv:           os.Getenv,
		keyStore:         keystore.NewFor,
		approve:          confirm.New().ApproveWithDialog,
		terminalFallback: terminalApprovalBuild && runtime.GOOS != "darwin" && runtime.GOOS != "windows",
		secretStore:      platformSecret,
		showSecret:       confirm.ShowSecret,
		enterSecret:      confirm.EnterSecret,
		secretDialog:     confirm.SecretDialogAvailable,
		readHidden: func() (string, error) {
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stdout)
			return string(b), err
		},
	}
}

// cliSecrets shows and reads recovery codes for authcli: in system
// dialogs, or, in a build with the warded_terminal_approval tag where no
// dialog can be shown, in the terminal after a warning.
type cliSecrets struct {
	c        *cli
	terminal bool
}

func (s *cliSecrets) Available() error {
	if s.c.secretDialog == nil {
		return errors.New("no dialog is configured")
	}
	err := s.c.secretDialog()
	if err != nil && errors.Is(err, confirm.ErrNoChannel) && s.c.terminalFallback && s.c.readHidden != nil {
		fmt.Fprintf(s.c.out, "No system dialog can be shown here (%v).\n", err)
		fmt.Fprintln(s.c.out, "WARNING: showing and typing recovery codes in the terminal does not protect against "+
			"programs running as your user (including AI agents with a shell tool). Only continue if you typed this "+
			"command yourself.")
		s.terminal = true
		return nil
	}
	return err
}

func (s *cliSecrets) Show(ctx context.Context, title, body, secret string) error {
	if s.terminal {
		fmt.Fprintf(s.c.out, "\n%s\n\n    %s\n\n", body, secret)
		_, err := s.c.prompt("Press Enter once you have written it down: ")
		return err
	}
	if s.c.showSecret == nil {
		return errors.New("no dialog is configured")
	}
	return secretDialogErr(s.c.showSecret(ctx, title, body, secret))
}

func (s *cliSecrets) Enter(ctx context.Context, title, body string) (string, error) {
	if s.terminal {
		fmt.Fprintf(s.c.out, "\n%s\nCode (not shown as you type): ", body)
		return s.c.readHidden()
	}
	if s.c.enterSecret == nil {
		return "", errors.New("no dialog is configured")
	}
	text, err := s.c.enterSecret(ctx, title, body)
	return text, secretDialogErr(err)
}

func secretDialogErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, confirm.ErrExpired):
		return errors.New("the dialog expired")
	case errors.Is(err, confirm.ErrNoChannel):
		return fmt.Errorf("no system dialog can be shown: %w", err)
	}
	return errors.New("the dialog was cancelled")
}

// errNoTerminal is returned by commands that must be run in a terminal.
var errNoTerminal = errors.New("this command must be run by you in an interactive terminal " +
	"(stdin and stdout must both be a TTY), not through a script, a pipe or an AI agent's tool")

// requireTerminal refuses to continue unless stdin and stdout are terminals.
//
// This is a guard against accidents (a tool or script running the command
// non-interactively), NOT a security boundary: any process running as your
// user can allocate a pseudo-terminal (script(1), expect, a Python pty) and
// pass it. Changes that widen what the AI can do are additionally approved
// in a native OS dialog (see approveWidening); see THREAT_MODEL.md.
func (c *cli) requireTerminal() error {
	if !c.stdinTTY || !c.stdoutTTY {
		return errNoTerminal
	}
	return nil
}

// prompt prints msg and reads one line (without the trailing newline).
func (c *cli) prompt(msg string) (string, error) {
	fmt.Fprint(c.out, msg)
	line, err := c.in.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", fmt.Errorf("read answer: %w", err)
	}
	return strings.TrimSpace(line), nil
}

// expectTyped asks the human to type want exactly.
func (c *cli) expectTyped(msg, want string) error {
	got, err := c.prompt(msg)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("you did not type %q; nothing was changed", want)
	}
	return nil
}

// randomCode returns a uniformly random 4-digit code.
func randomCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return "", fmt.Errorf("generate code: %w", err)
	}
	return fmt.Sprintf("%04d", n.Int64()), nil
}

// confirmWithCode shows a random code in the terminal and requires the
// human to retype it. It catches mistakes, but a process driving the
// terminal sees the code, so it does not prove a human is present.
func (c *cli) confirmWithCode() error {
	code, err := randomCode()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\nTo apply this change, type the code %s and press Enter: ", code)
	got, err := c.prompt("")
	if err != nil {
		return err
	}
	if got != code {
		return errors.New("code did not match; nothing was changed")
	}
	return nil
}

// approvalTitle is the title of the native dialog approving policy changes.
const approvalTitle = "warded: approve this security change?"

// approveWidening asks the human to approve a change that gives the AI more
// access. The code to type is shown only in a native OS dialog: a process
// driving this terminal (for example an agent through a pseudo-terminal)
// never sees it. Where no dialog can be shown (headless Linux), it falls
// back to a terminal code, with a warning that this is not a protection
// against local programs.
func (c *cli) approveWidening(ctx context.Context, body string) error {
	return c.approveTitled(ctx, approvalTitle, body)
}

// approveTitled is approveWidening with a dialog title of the caller's.
func (c *cli) approveTitled(ctx context.Context, title, body string) error {
	if c.approve == nil {
		return errors.New("no way to ask for approval is available; nothing was changed")
	}
	fmt.Fprintln(c.out, "\nA system dialog has opened: read the change there and type the code it shows.")
	err := c.approve(ctx, title, body)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, confirm.ErrNoChannel) && c.terminalFallback:
		fmt.Fprintf(c.out, "No system dialog can be shown here (%v).\n", err)
		fmt.Fprintln(c.out, "WARNING: approving in the terminal does not protect against programs running as your user "+
			"(including AI agents with a shell tool). Only continue if you typed this command yourself.")
		return c.confirmWithCode()
	case errors.Is(err, confirm.ErrNoChannel):
		return fmt.Errorf("this change must be approved in a system dialog, which cannot be shown (%v); "+
			"run the command from your desktop session (on Linux: with a display and zenity, qarma or "+
			"matedialog installed in /usr/bin). Nothing was changed", err)
	case errors.Is(err, confirm.ErrExpired):
		return errors.New("the approval dialog expired; nothing was changed")
	default:
		return errors.New("the change was not approved in the dialog; nothing was changed")
	}
}

// env bundles what most commands need after opening the database.
type env struct {
	paths     paths.Paths
	ks        keystore.KeyStore
	master    []byte
	st        *store.Store
	audit     *audit.Log
	policyKey []byte
}

// loadPolicy reads the policy and checks its integrity.
func (e *env) loadPolicy(ctx context.Context) (policy.Policy, error) {
	return policy.LoadSigned(ctx, e.st, e.audit, e.policyKey)
}

// loadPolicyVersion is loadPolicy that also returns the policy's version,
// for savePolicyIf.
func (e *env) loadPolicyVersion(ctx context.Context) (policy.Policy, int64, error) {
	return policy.LoadSignedVersion(ctx, e.st, e.audit, e.policyKey)
}

// savePolicy stores p and its audit entry atomically, signed.
func (e *env) savePolicy(ctx context.Context, p policy.Policy, detail string) error {
	return policy.SaveSigned(ctx, e.st, e.audit, e.policyKey, p, detail)
}

// savePolicyIf is savePolicy, refused with policy.ErrChanged when another
// change was saved since version was loaded (for example while an
// approval dialog was open), so that it is never silently undone.
func (e *env) savePolicyIf(ctx context.Context, p policy.Policy, detail string, version int64) error {
	return policy.SaveSignedIf(ctx, e.st, e.audit, e.policyKey, p, detail, version)
}

func (e *env) close() {
	if e.st != nil {
		_ = e.st.Close()
	}
	clear(e.master)
	clear(e.policyKey)
}

// keyStoreFor returns the credential-store item of the install in p: each
// data directory has its own master key, so that an install elsewhere
// (WARDED_HOME) never shares, nor deletes on reset, the default one's.
func (c *cli) keyStoreFor(p paths.Paths) keystore.KeyStore {
	return c.openKeyStore(keystore.AccountFor(p.DataDir, p.IsPlatformDefault()))
}

// openKeyStore opens the credential-store item of account.
func (c *cli) openKeyStore(account string) keystore.KeyStore {
	if c.keyStore == nil {
		return keystore.NewFor(account)
	}
	return c.keyStore(account)
}

// loadMasterKey loads the install's master key. Earlier versions may have
// stored it under another account (see keystore.PreviousAccountsFor): the
// shared legacy item for installs outside the default directory, or the
// hash of a non-canonical spelling of the directory. When the install's own
// item is missing but a database exists, each of those is tried and, if it
// decrypts that database, copied to the install's own item.
func (c *cli) loadMasterKey(ctx context.Context, p paths.Paths) (keystore.KeyStore, []byte, error) {
	ks := c.keyStoreFor(p)
	master, err := ks.Load()
	if err == nil || !errors.Is(err, keystore.ErrNotFound) || !fileExists(p.DB()) {
		return ks, master, err
	}
	for _, account := range keystore.PreviousAccountsFor(p.DataDir, p.IsPlatformDefault()) {
		old, lerr := c.openKeyStore(account).Load()
		if lerr != nil {
			continue
		}
		if !keyOpensDB(ctx, p.DB(), old) {
			clear(old)
			continue
		}
		if serr := ks.Store(old); serr != nil {
			clear(old)
			return ks, nil, fmt.Errorf("copy the master key to this install's own credential item: %w", serr)
		}
		return ks, old, nil
	}
	return ks, nil, err
}

// errNotSetUp is returned when no database exists yet.
var errNotSetUp = errors.New("warded is not set up yet: run 'warded setup' first, in a terminal")

// loadInstalledKey loads the master key of an install that was set up: it
// refuses when the database does not exist, so that a command other than
// setup never creates a database (with a key that may have been planted in
// the credential store by another program).
func (c *cli) loadInstalledKey(ctx context.Context, p paths.Paths) (keystore.KeyStore, []byte, error) {
	if !fileExists(p.DB()) {
		return nil, nil, errNotSetUp
	}
	return c.loadMasterKey(ctx, p)
}

// keyOpensDB reports whether master decrypts the database at path.
func keyOpensDB(ctx context.Context, path string, master []byte) bool {
	dbKey, err := keystore.SubKey(master, "db")
	if err != nil {
		return false
	}
	defer clear(dbKey)
	st, err := store.Open(ctx, path, dbKey)
	if err != nil {
		return false
	}
	_ = st.Close()
	return true
}

func resolvePaths() (paths.Paths, error) {
	p, err := paths.Default()
	if err != nil {
		return p, err
	}
	if err := p.Ensure(); err != nil {
		return p, err
	}
	return p, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// explainKeyErr turns keystore errors into actionable messages.
func explainKeyErr(err error, dbPath string) error {
	switch {
	case errors.Is(err, errNotSetUp):
		return err
	case errors.Is(err, keystore.ErrNotFound):
		if fileExists(dbPath) {
			return fmt.Errorf("the master key for the database at %s was not found in the OS credential store. "+
				"If you use WARDED_HOME, check that it names the same directory as when you ran 'warded setup' "+
				"(an older warded stored the key under the exact spelling used then: run any warded command once "+
				"with that spelling and every spelling works afterwards). Otherwise restore the key from a backup. "+
				"Only if the key is really lost, 'warded reset' deletes the database so you can start over", dbPath)
		}
		return errNotSetUp
	case errors.Is(err, keystore.ErrUnavailable):
		return fmt.Errorf("the OS credential store is unavailable (%v). warded keeps its master key only there and "+
			"never falls back to a plaintext key; unlock or start your keychain / Secret Service and try again", err)
	default:
		return fmt.Errorf("load master key: %w", err)
	}
}

func explainStoreErr(err error, dbPath string) error {
	if errors.Is(err, store.ErrWrongKey) {
		return fmt.Errorf("the database at %s cannot be decrypted with the stored master key. "+
			"It was not modified. If the key was lost, run 'warded reset' in a terminal to start over", dbPath)
	}
	return fmt.Errorf("open database: %w", err)
}

// openEnv loads the master key, opens the store and the audit log.
func (c *cli) openEnv(ctx context.Context) (*env, error) {
	p, err := resolvePaths()
	if err != nil {
		return nil, err
	}
	ks, master, err := c.loadInstalledKey(ctx, p)
	if err != nil {
		return nil, explainKeyErr(err, p.DB())
	}
	e := &env{paths: p, ks: ks, master: master}
	if err := e.openStore(ctx); err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

func (e *env) openStore(ctx context.Context) error {
	dbKey, err := keystore.SubKey(e.master, "db")
	if err != nil {
		return fmt.Errorf("derive database key: %w", err)
	}
	st, err := store.Open(ctx, e.paths.DB(), dbKey)
	if err != nil {
		return explainStoreErr(err, e.paths.DB())
	}
	e.st = st
	auditKey, err := keystore.SubKey(e.master, "audit")
	if err != nil {
		return fmt.Errorf("derive audit key: %w", err)
	}
	lg, err := audit.New(ctx, st, auditKey)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	e.audit = lg
	logKey, err := keystore.SubKey(e.master, "log")
	if err != nil {
		return fmt.Errorf("derive log key: %w", err)
	}
	logx.SetKey(logKey)
	clear(logKey)
	if e.policyKey, err = keystore.SubKey(e.master, "policy"); err != nil {
		return fmt.Errorf("derive policy key: %w", err)
	}
	// Installs created before policies were signed: sign the stored one.
	if err := policy.EnsureSigned(ctx, st, lg, e.policyKey); err != nil {
		return fmt.Errorf("check policy integrity: %w", err)
	}
	return nil
}
