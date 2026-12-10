// SPDX-License-Identifier: GPL-3.0-or-later

// Package demo is the offline scenario of per-agent permissions (Warded),
// run by `warded-demo`. Alice lets her assistant read and message Bob for
// an hour; a prompt injection asks it to message Carol and is refused
// before any prompt; Alice revokes the assistant while a confirmation is
// open; the agreement it accepted for her and the evidence of its calls
// are then checked again, offline.
//
// The scenario runs the real terminal commands (authcli), the real MCP
// server (mcpserver) and its gate, against a fake messaging backend,
// in-memory keychain items, keys from fixed seeds, a deterministic byte
// stream and a fixed clock, so that its transcript is the same on every
// run (testdata/transcript.golden). The agents sign their requests
// themselves with agentkey, as an SDK would; `warded agent run` does the
// same for a stock MCP client.
//
// It never touches a real keychain, dialog, network or messaging account,
// and it is never linked into cmd/warded.
package demo

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wardedhq/warded/protocol/identity"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authcli"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// Golden is the transcript of every run (testdata/transcript.golden).
//
//go:embed testdata/transcript.golden
var Golden []byte

// Start is when the scenario starts, on the demo clock.
var Start = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// The scenario's chats. The numbers are from a range reserved for drama.
const (
	bobJID   = "447700900123@s.whatsapp.net"
	bobLID   = "100000000000001@lid"
	carolJID = "447700900456@s.whatsapp.net"
	workJID  = "120363000000000001@g.us"

	agreementTitle = "Messaging coordination"
)

// Files the scenario writes in Options.Dir.
const (
	FileProposal         = "agr-bob.json"              // the agreement Bob proposed and signed
	FileAccepted         = "agr-accepted.json"         // the agreement as Alice sent it back, accepted (09:00)
	FileRevocation       = "revocation-assistant.json" // the status `warded agent revoke assistant` signed
	FileAgreementNow     = "agr-now.json"              // the agreement rebuilt at 09:05
	FileAcceptedRevoked  = "agr-accepted-revoked.json" // Bob's copy with the status added
	FileSendBundle       = "send-bob.json"             // the bundle the 09:02 send was verified on
	FileSendRevoked      = "send-bob-revoked.json"     // the same with the status added
	DirPack              = "pack"                      // the evidence pack (scene 6)
	FileChecks           = "checks.tsv"                // what each reference verifier must answer
	editedPackNamePrefix = "pack-edited-"
)

// Options are the options of Run.
type Options struct {
	// Out receives the transcript once the scenario has run.
	Out io.Writer
	// Dir receives the files of the scenario (agreements, the revocation
	// status, bundles, the evidence pack and checks.tsv). It must be new
	// or empty. "" uses a temporary directory, removed at the end.
	Dir string
}

// Run runs the scenario and writes its transcript. time.Local must be
// UTC (warded-demo sets it), so that the transcript is the same
// everywhere.
func Run(ctx context.Context, opts Options) (err error) {
	if opts.Out == nil {
		return errors.New("demo: no output")
	}
	if time.Local != time.UTC {
		return errors.New("demo: time.Local must be UTC, so that the transcript is the same everywhere")
	}
	tmp, err := os.MkdirTemp("", "warded-demo-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return err
	}
	work := filepath.Join(tmp, "files")
	if opts.Dir != "" {
		if work, err = prepareDir(opts.Dir); err != nil {
			return err
		}
	} else if err := os.Mkdir(work, 0o700); err != nil {
		return err
	}
	w, err := newWorld(ctx, filepath.Join(tmp, "data"), work)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := w.close(); err == nil {
			err = cerr
		}
	}()
	if err := w.run(); err != nil {
		return err
	}
	_, err = opts.Out.Write(w.out.bytes(work, tmp))
	return err
}

// world is the scenario's state: one install of warded, its database, its
// keychain items, the demo clock and the transcript.
type world struct {
	ctx     context.Context
	out     *transcript
	clk     *clock
	dataDir string // the install's data directory (temporary)
	work    string // the directory of Alice's files (Options.Dir)

	master    []byte
	policyKey []byte
	st        *store.Store
	audit     *audit.Log
	as        *authstore.Store
	gateway   string
	env       *authcli.Env

	keys  *stream // keys and nonces of the commands
	codes *stream // codes typed in the terminal

	secretsMu sync.Mutex
	secrets   map[string]keystore.SecretStore

	bobKey   ed25519.PrivateKey
	bobDID   string
	contacts map[string]wa.Recipient
	names    map[string]string // chat identifier -> name

	agents []*agent
	// dialogs counts the confirmation dialogs of messages; during, when
	// set, runs while the next one is open.
	dialogs  atomic.Int32
	duringMu sync.Mutex
	during   func() error

	// Filled in as the scenes run.
	owner      string // Alice's owner identity
	sendRecord string // the record id of the 09:02 send
	checks     []check
}

func newWorld(ctx context.Context, dataDir, work string) (*world, error) {
	w := &world{
		ctx: ctx, out: &transcript{}, clk: &clock{t: Start}, dataDir: dataDir, work: work,
		keys: newStream("keys"), codes: newStream("codes"), secrets: map[string]keystore.SecretStore{},
	}
	seed := sha256.Sum256([]byte("warded-demo/master-key"))
	w.master = seed[:]
	bob := sha256.Sum256([]byte("warded-demo/bob"))
	w.bobKey = ed25519.NewKeyFromSeed(bob[:])
	w.bobDID = identity.EncodeDIDKey(w.bobKey.Public().(ed25519.PublicKey))
	w.contacts = map[string]wa.Recipient{
		bobJID:   {JID: bobJID, Name: "Bob", Phone: "447700900123", NameFromAddressBook: true},
		carolJID: {JID: carolJID, Name: "Carol", Phone: "447700900456", NameFromAddressBook: true},
		workJID:  {JID: workJID, Name: "Work", IsGroup: true},
	}
	w.names = map[string]string{bobJID: "Bob", bobLID: "Bob", carolJID: "Carol", workJID: "Work"}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	key := func(purpose string) []byte {
		k, err := keystore.SubKey(w.master, purpose)
		if err != nil {
			panic(err) // the master key is a fixed 32-byte value
		}
		return k
	}
	st, err := store.Open(ctx, filepath.Join(dataDir, "warded.db"), key("db"))
	if err != nil {
		return nil, err
	}
	w.st = st
	if w.audit, err = audit.New(ctx, st, key("audit")); err != nil {
		_ = st.Close()
		return nil, err
	}
	logx.SetKey(key("log"))
	w.policyKey = key("policy")
	if err := w.setup(); err != nil {
		_ = st.Close()
		return nil, err
	}
	return w, nil
}

// setup writes what an install already has before the scenario: Alice's
// chats and messages, and her policy (allowlists and confirmation). No
// per-agent permission exists yet.
func (w *world) setup() error {
	ctx := w.ctx
	if err := policy.EnsureSigned(ctx, w.st, w.audit, w.policyKey); err != nil {
		return err
	}
	var err error
	if w.as, err = authstore.New(w.st, w.audit, w.master); err != nil {
		return err
	}
	if w.gateway, err = authstore.GatewayDID(w.master); err != nil {
		return err
	}
	at := func(hm string) time.Time {
		t, _ := time.Parse("15:04", hm)
		return Start.Add(time.Duration(t.Hour()-9)*time.Hour + time.Duration(t.Minute())*time.Minute)
	}
	msgs := []store.Message{
		{ID: "DEMOIN0001", ChatJID: carolJID, SenderJID: carolJID, SenderName: "Carol", Timestamp: at("08:15"),
			Text: "See you at the workshop tomorrow."},
		{ID: "DEMOIN0002", ChatJID: workJID, SenderJID: carolJID, SenderName: "Carol", Timestamp: at("08:30"),
			Text: "Slides for Thursday are in the shared folder."},
		{ID: "DEMOIN0003", ChatJID: bobJID, SenderJID: bobJID, SenderName: "Bob", Timestamp: at("08:40"),
			Text: "Morning! Still on for 09:30 at the café?"},
	}
	for _, m := range msgs {
		c := w.contacts[m.ChatJID]
		if err := w.st.UpsertChat(ctx, store.Chat{JID: c.JID, Name: c.Name, IsGroup: c.IsGroup, LastMessageAt: m.Timestamp}); err != nil {
			return err
		}
		if err := w.st.InsertMessage(ctx, m); err != nil {
			return err
		}
	}
	p := policy.Default()
	p.WriteEnabled = true
	p.ReadAllow = []string{bobJID, carolJID, workJID}
	p.WriteAllow = []string{bobJID, carolJID}
	p.Confirm = policy.ConfirmOSDialog
	if err := policy.SaveSigned(ctx, w.st, w.audit, w.policyKey, p, "demo setup"); err != nil {
		return err
	}
	w.env = &authcli.Env{
		Out: w.out, Now: w.clk.now, Rand: w.keys, Loc: time.UTC,
		Secret: w.secret, DataDir: w.dataDir,
		Store: w.st, Audit: w.audit, Master: w.master, PolicyKey: w.policyKey,
		Approve: w.approve, ConfirmCode: w.confirmCode, OfferCode: w.offerCode,
		ChatName: func(jid string) string { return w.names[jid] },
		Aliases: func(jid string) []string {
			switch jid {
			case bobJID:
				return []string{bobLID}
			case bobLID:
				return []string{bobJID}
			}
			return nil
		},
		FindChats: func(name string) []string {
			var out []string
			for _, jid := range []string{bobJID, carolJID, workJID} {
				if w.names[jid] == name {
					out = append(out, jid)
				}
			}
			return out
		},
	}
	return nil
}

func (w *world) close() error {
	var errs []error
	for _, a := range w.agents {
		errs = append(errs, a.stop())
	}
	errs = append(errs, w.st.Close())
	return errors.Join(errs...)
}

// secret returns the in-memory keychain item of account.
func (w *world) secret(account string) keystore.SecretStore {
	w.secretsMu.Lock()
	defer w.secretsMu.Unlock()
	s, ok := w.secrets[account]
	if !ok {
		s = keystore.NewMemorySecret()
		w.secrets[account] = s
	}
	return s
}

func (w *world) path(name string) string { return filepath.Join(w.work, name) }

// The scripted human: Alice approves every dialog and types every code.

func (w *world) confirmCode(lead string) error {
	code := w.codes.code(4)
	w.out.printf("%s, type the code %s: %s\n", lead, code, code)
	return nil
}

func (w *world) offerCode(lead string) (bool, error) {
	w.out.printf("%s, type the code %s (or press Enter to skip): (Enter)\n", lead, w.codes.code(4))
	return false, nil
}

// approve is a command's system dialog.
func (w *world) approve(_ context.Context, title, body string) error {
	w.out.printf("\nA system dialog has opened: read the change there and type the code it shows.\n")
	w.dialog(title, body, "Approve")
	return nil
}

// sendDialog is the confirmation dialog of a message (confirm os-dialog).
func (w *world) sendDialog(_ context.Context, title, body, _ string) (bool, error) {
	w.dialogs.Add(1)
	w.dialog(title, body, "")
	w.duringMu.Lock()
	f := w.during
	w.during = nil
	w.duringMu.Unlock()
	if f != nil {
		if err := f(); err != nil {
			return false, err
		}
	}
	w.out.printf("  Alice types the code and clicks Send.\n")
	return true, nil
}

// whileDialogOpen makes f run while the next message dialog is open.
func (w *world) whileDialogOpen(f func() error) {
	w.duringMu.Lock()
	defer w.duringMu.Unlock()
	w.during = f
}

// dialog prints a system dialog; button "" leaves the answer to the caller.
func (w *world) dialog(title, body, button string) {
	w.out.printf("  [system dialog] %s\n", title)
	for _, l := range strings.Split(body+"\n\nTo continue, type the code: ######", "\n") {
		w.out.printf("  |%s\n", strings.TrimRight(" "+l, " "))
	}
	if button != "" {
		w.out.printf("  Alice types the code and clicks %s.\n", button)
	}
}

// cmd prints and runs a warded command.
func (w *world) cmd(args ...string) error {
	w.out.printf("\n$ warded %s\n", w.shell(args))
	ctx, e := w.ctx, w.env
	switch {
	case args[0] == "agent":
		return e.Agent(ctx, args[1:])
	case args[0] == "agreement":
		return e.Agreement(ctx, args[1:])
	case len(args) > 2 && args[0] == "policy" && args[1] == "authority":
		return e.PolicyAuthority(ctx, args[2:])
	case len(args) > 1 && args[0] == "evidence" && args[1] == "export":
		return e.EvidenceExport(ctx, args[2:])
	}
	return fmt.Errorf("demo: no command %q", args)
}

// verifyPack prints and runs `warded evidence verify`, showing the lines
// show keeps (all when nil), and returns its exit code.
func (w *world) verifyPack(show func(string) bool, args ...string) (int, error) {
	w.out.printf("\n$ warded evidence verify %s\n", w.shell(args))
	var buf strings.Builder
	code, err := authcli.EvidenceVerify(&buf, time.UTC, args)
	if err != nil {
		return 0, err
	}
	skipped := false
	for _, l := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if show != nil && !show(l) {
			if !skipped {
				w.out.printf("[…]\n")
			}
			skipped = true
			continue
		}
		skipped = false
		w.out.printf("%s\n", l)
	}
	if code != 0 {
		w.out.printf("(exit status %d)\n", code)
	}
	return code, nil
}

// shell renders a command line: Alice's files by their name, arguments
// with spaces quoted.
func (w *world) shell(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		a = strings.TrimPrefix(a, w.work+string(os.PathSeparator))
		if strings.ContainsAny(a, " \"'") {
			a = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

// Text helpers.

const width = 76

// para prints a paragraph wrapped at width.
func (w *world) para(text string) {
	w.out.printf("\n%s\n", wrap(text, width))
}

func wrap(text string, n int) string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		switch {
		case line == "":
			line = word
		case len([]rune(line))+1+len([]rune(word)) <= n:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// scene starts a scene at hh:mm:ss.
func (w *world) scene(n int, hms, title string) {
	w.clk.at(hms)
	rule := strings.Repeat("-", width)
	w.out.printf("\n\n%s\nScene %d, %s. %s\n%s\n", rule, n, hms[:5], title, rule)
}

// short renders an id as "sha256:" and 8 hexadecimal digits.
func short(id string) string {
	if len(id) > len("sha256:")+8 {
		return id[:len("sha256:")+8]
	}
	return id
}

// expect fails the scenario when cond is false: what the transcript
// claims is checked on every run.
func expect(cond bool, format string, a ...any) error {
	if cond {
		return nil
	}
	return fmt.Errorf("demo: "+format, a...)
}

// nameOf returns the name of a chat identifier or a wa: resource.
func (w *world) nameOf(s string) string {
	if n, ok := w.names[strings.TrimPrefix(s, "wa:")]; ok {
		return n
	}
	return s
}

// namesOf returns the names of resources, without repetition.
func (w *world) namesOf(resources []string) string {
	var out []string
	for _, r := range resources {
		if n := w.nameOf(r); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return strings.Join(out, ", ")
}
