package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mdp/qrterminal/v3"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/lock"
	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/paths"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

const setupWarning = `
================================ READ THIS FIRST ================================
warded connects to WhatsApp as an UNOFFICIAL linked device (using the
reverse-engineered whatsmeow library).

  * This violates WhatsApp's Terms of Service. Your WhatsApp account may be
    restricted or BANNED. Use it at your own risk.
  * warded is not affiliated with, endorsed or supported by WhatsApp or Meta.
  * Every message the AI reads through warded (contents, names, numbers) is
    sent to your AI provider. Only allow chats you are comfortable sharing,
    and remember the people you talk to have not agreed to this.
  * By default warded is read-only and exposes no chat. You choose which chats
    the AI may read or write with 'warded policy', and every outgoing message
    must be confirmed by you.
==================================================================================
`

func cmdSetup(ctx context.Context, c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("setup takes no arguments")
	}
	if err := c.requireTerminal(); err != nil {
		return err
	}
	fmt.Fprint(c.out, setupWarning)
	if err := c.expectTyped(`Type "I understand" to continue: `, "I understand"); err != nil {
		return err
	}

	p, err := resolvePaths()
	if err != nil {
		return err
	}
	cfg, err := loadConfig(p.Config())
	if err != nil {
		return err
	}

	ks, master, err := setupMasterKey(ctx, c, p)
	if err != nil {
		return err
	}
	e := &env{paths: p, ks: ks, master: master}
	defer e.close()
	if err := e.openStore(ctx); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Encrypted database: %s\n", p.DB())

	if err := setupPairing(ctx, c, e, cfg); err != nil {
		return err
	}
	if err := setupConfirmChannel(ctx, c, e); err != nil {
		return err
	}
	exe, err := executablePath()
	if err != nil {
		return err
	}
	printNextSteps(c.out, exe)
	return nil
}

// setupMasterKey returns the install's master key: the stored one when the
// database exists, otherwise a new one. An item found without a database
// is never reused: it protects no data of this install, and it may have
// been planted by another program (with an access list letting that
// program read it without a prompt), which would then know the key of the
// database about to be created. It is replaced by a fresh key in a new
// item, which gets the access list of an item warded creates.
func setupMasterKey(ctx context.Context, c *cli, p paths.Paths) (keystore.KeyStore, []byte, error) {
	if fileExists(p.DB()) {
		ks, master, err := c.loadMasterKey(ctx, p)
		if err != nil {
			return nil, nil, explainKeyErr(err, p.DB())
		}
		fmt.Fprintf(c.out, "\nMaster key found in %s.\n", ks.Backend())
		return ks, master, nil
	}
	ks := c.keyStoreFor(p)
	old, err := ks.Load()
	switch {
	case err == nil:
		// The default install's item is also the shared legacy key of
		// installs in other directories (WARDED_HOME) created by older
		// versions and not opened since: keep a copy they can migrate
		// from (only ever adopted if it decrypts their database).
		if p.IsPlatformDefault() {
			backup := c.openKeyStore(keystore.LegacyBackupAccount)
			if _, berr := backup.Load(); errors.Is(berr, keystore.ErrNotFound) {
				_ = backup.Store(old)
			}
		}
		clear(old)
		if err := ks.Delete(); err != nil {
			return nil, nil, fmt.Errorf("replace the existing master-key item in %s: %w", ks.Backend(), err)
		}
		fmt.Fprintf(c.out, "\nA master-key item already existed in %s but no database: it was replaced with a new key.\n", ks.Backend())
	case errors.Is(err, keystore.ErrNotFound):
		fmt.Fprintln(c.out)
	default:
		return nil, nil, explainKeyErr(err, p.DB())
	}
	master, err := keystore.NewMasterKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate master key: %w", err)
	}
	if err := ks.Store(master); err != nil {
		clear(master)
		return nil, nil, fmt.Errorf("save master key to %s: %w", ks.Backend(), err)
	}
	fmt.Fprintf(c.out, "Created a new master key in %s.\n", ks.Backend())
	return ks, master, nil
}

func setupPairing(ctx context.Context, c *cli, e *env, cfg config) error {
	lk, err := lock.Acquire(e.paths.Lock())
	if errors.Is(err, lock.ErrHeld) {
		return errors.New("warded is running (probably started by your AI app); quit that app and run 'warded setup' again")
	}
	if err != nil {
		return err
	}
	defer func() { _ = lk.Release() }()
	inUse, err := acquireInUseExclusive(e.paths)
	if err != nil {
		return err
	}
	defer func() { _ = inUse.Release() }()

	// whatsmeow logs go to stderr at the configured level only.
	log := logx.New(c.errOut, c.logLevel(cfg))
	client, err := wa.New(ctx, e.st, log, cfg.DeviceName)
	if err != nil {
		return fmt.Errorf("initialise WhatsApp client: %w", err)
	}
	defer client.Close()
	if client.IsPaired() {
		fmt.Fprintln(c.out, "Already paired with WhatsApp.")
		return nil
	}
	fmt.Fprintln(c.out, "\nLink warded to WhatsApp: on your phone open WhatsApp > Settings > Linked devices > Link a device,")
	fmt.Fprintln(c.out, "then scan the QR code below. A new code appears every ~20 seconds.")
	err = client.Pair(ctx, func(code string) {
		fmt.Fprintln(c.out)
		qrterminal.GenerateWithConfig(code, qrterminal.Config{
			Level:          qrterminal.L,
			Writer:         c.out,
			HalfBlocks:     true,
			BlackChar:      qrterminal.BLACK_BLACK,
			WhiteBlackChar: qrterminal.WHITE_BLACK,
			WhiteChar:      qrterminal.WHITE_WHITE,
			BlackWhiteChar: qrterminal.BLACK_WHITE,
			QuietZone:      2,
		})
	})
	if err != nil {
		return fmt.Errorf("pairing failed: %w", err)
	}
	if _, err := e.audit.Append(ctx, audit.KindPaired, "device="+cfg.DeviceName); err != nil {
		return fmt.Errorf("paired, but writing the audit entry failed: %w", err)
	}
	fmt.Fprintln(c.out, "\nPaired with WhatsApp. Recent history will sync the first time the server runs.")
	return nil
}

func setupConfirmChannel(ctx context.Context, c *cli, e *env) error {
	before, version, err := e.loadPolicyVersion(ctx)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	fmt.Fprintln(c.out, "\nHow should warded ask you to confirm each outgoing message?")
	fmt.Fprintln(c.out, "  auto        - in your AI app if it supports confirmation prompts, otherwise a system dialog")
	fmt.Fprintln(c.out, "  elicitation - only in your AI app (sending fails if it cannot ask you)")
	fmt.Fprintln(c.out, "  os-dialog   - always a system dialog where you retype a code")
	var ch policy.ConfirmChannel
	for {
		ans, err := c.prompt(fmt.Sprintf("Choice [%s]: ", before.Confirm))
		if err != nil {
			return err
		}
		if ans == "" {
			ch = before.Confirm
			break
		}
		if ch, err = parseConfirmChannel(ans); err == nil {
			break
		}
		fmt.Fprintln(c.out, "Please answer auto, elicitation or os-dialog.")
	}
	if ch == before.Confirm {
		return nil // the stored policy is already explicit and signed
	}
	after := before
	after.Confirm = ch
	if widening := wideningChanges(before, after, nil); len(widening) > 0 {
		body := "This change makes message confirmation weaker:\n\n  " + strings.Join(widening, "\n  ") +
			"\n\nOnly approve it if you chose it yourself, just now."
		if err := c.approveWidening(ctx, body); err != nil {
			return err
		}
	}
	if err := e.savePolicyIf(ctx, after, "confirm "+string(ch)+" (setup)", version); err != nil {
		return fmt.Errorf("save policy: %w", err)
	}
	return nil
}

func executablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate warded executable: %w", err)
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Abs(exe)
}

// mcpConfigJSON returns the mcpServers JSON shared by Claude Desktop and Cursor.
func mcpConfigJSON(exe string) string {
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"warded": map[string]any{"command": exe, "args": []string{"serve"}},
		},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return string(b)
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !shellSafe(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func printNextSteps(w io.Writer, exe string) {
	cfg := mcpConfigJSON(exe)
	fmt.Fprintf(w, `
Setup complete. warded is READ-ONLY and exposes NO chat until you allow some.

1. Find the chats you want the AI to see:
     warded chats [name]
2. Allow reading them (and, optionally, writing; every send still needs your confirmation):
     warded policy allow-read <chat-id>
     warded policy allow-write <chat-id>
     warded policy write on
   Review everything with: warded policy show

3. Add warded to your AI app (warded does not edit these files for you):

   Claude Desktop - add to claude_desktop_config.json:
%s

   Claude Code:
     claude mcp add warded -- %s serve

   Cursor - add to ~/.cursor/mcp.json (or .cursor/mcp.json in a project):
%s

Check health any time with: warded status
`, indent(cfg, "     "), shellQuote(exe), indent(cfg, "     "))
}

func indent(s, prefix string) string {
	return prefix + strings.ReplaceAll(s, "\n", "\n"+prefix)
}

// shellSafe reports whether r can appear unquoted in a shell word.
func shellSafe(r rune) bool {
	return r == '/' || r == '.' || r == '-' || r == '_' || r == ':' || r == '\\' ||
		(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}
