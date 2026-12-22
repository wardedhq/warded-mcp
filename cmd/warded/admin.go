package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authcli"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/lock"
	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/paths"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/untrusted"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

const timeFmt = "2006-01-02 15:04"

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format(timeFmt)
}

// sanitize makes third-party text safe to print on one terminal line: no
// control characters (escape-sequence injection), no bidirectional
// overrides (which could reorder columns), no zero-width or other
// invisible characters (look-alike names), white space collapsed.
func sanitize(s string) string {
	return strings.Join(strings.FieldsFunc(untrusted.Sanitize(s), unicode.IsSpace), " ")
}

func cmdChats(ctx context.Context, c *cli, args []string) error {
	if err := c.requireTerminal(); err != nil {
		return err
	}
	e, err := c.openEnv(ctx)
	if err != nil {
		return err
	}
	defer e.close()
	chats, err := e.st.ListChats(ctx, store.ListChatsOpts{Query: strings.Join(args, " "), Limit: 200})
	if err != nil {
		return fmt.Errorf("list chats: %w", err)
	}
	if len(chats) == 0 {
		fmt.Fprintln(c.out, "No chats found. Chats appear after the server has connected and synced at least once.")
		return nil
	}
	pol, err := e.loadPolicy(ctx)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	pairs := lidPairs(ctx, e.st.DB)
	infos := make([]chatInfo, len(chats))
	seen := map[string]int{}
	for i, ch := range chats {
		infos[i] = lookupChat(ctx, e.st, pairs, ch.JID)
		infos[i].IsGroup = ch.IsGroup
		if infos[i].Name != "" {
			seen[strings.ToLower(infos[i].Name)]++
		}
	}
	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tNAME SOURCE\tCHAT ID\tNUMBER\tLAST ACTIVITY\tACCESS")
	dup := false
	for i, ch := range chats {
		ci := infos[i]
		name, source := ci.Name, ci.Source
		if name == "" {
			name = "-"
		}
		if ch.IsGroup {
			name += " (group)"
		}
		if ci.Name != "" && seen[strings.ToLower(ci.Name)] > 1 {
			source += " [SAME NAME AS ANOTHER CHAT]"
			dup = true
		}
		number := "-"
		if ci.Phone != "" {
			number = "+" + ci.Phone
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, source, sanitize(ch.JID), number, fmtTime(ch.LastMessageAt), access(pol, ch.JID))
	}
	_ = tw.Flush()
	fmt.Fprintln(c.out, "\nNames not marked \"saved contact\" were chosen by the contact or the group and can imitate anyone.")
	if dup {
		fmt.Fprintln(c.out, "Several chats share a name: check the NUMBER and CHAT ID before allowing one.")
	}
	fmt.Fprintln(c.out, "Allow a chat with: warded policy allow-read <CHAT ID>")
	return nil
}

func access(p policy.Policy, jid string) string {
	var a []string
	if p.CanRead(jid) {
		a = append(a, "read")
	}
	for _, w := range p.WriteAllow {
		if w == jid {
			a = append(a, "write")
		}
	}
	if len(a) == 0 {
		return "-"
	}
	return strings.Join(a, "+")
}

func cmdStatus(ctx context.Context, c *cli, args []string) error {
	if len(args) > 0 && args[0] == "add" {
		return cmdStatusAdd(ctx, c, args[1:])
	}
	if len(args) != 0 {
		return usagef("status takes no arguments (or: status add FILE)")
	}
	p, err := resolvePaths()
	if err != nil {
		return err
	}
	w := c.out
	fmt.Fprintf(w, "version:        %s\n", version)
	fmt.Fprintf(w, "config dir:     %s\n", p.ConfigDir)
	fmt.Fprintf(w, "data dir:       %s\n", p.DataDir)
	fmt.Fprintf(w, "database:       %s (exists: %t)\n", p.DB(), fileExists(p.DB()))
	cfg, cfgErr := loadConfig(p.Config())
	if cfgErr != nil {
		fmt.Fprintf(w, "config.toml:    INVALID (%v)\n", cfgErr)
	}
	fmt.Fprintf(w, "keystore:       %s\n", c.keyStoreFor(p).Backend())
	if runtime.GOOS == "darwin" && c.getenv != nil && c.getenv(keystore.InsecureCLIEnv) == "1" {
		fmt.Fprintf(w, "                WARNING: %s is set: the master key is handled by the 'security' tool, "+
			"without a per-application access list\n", keystore.InsecureCLIEnv)
	}
	ks, master, err := c.loadInstalledKey(ctx, p)
	if err != nil {
		fmt.Fprintf(w, "master key:     not available\n\n%v\n", explainKeyErr(err, p.DB()))
		return nil
	}
	fmt.Fprintln(w, "master key:     present")
	e := &env{paths: p, ks: ks, master: master}
	defer e.close()
	if err := e.openStore(ctx); err != nil {
		fmt.Fprintf(w, "database opens: NO\n\n%v\n", err)
		return nil
	}
	fmt.Fprintln(w, "database opens: yes")

	if err := e.audit.Verify(ctx); err != nil {
		fmt.Fprintf(w, "audit chain:    FAILED (%v) - a running server refuses all sends\n", err)
	} else {
		if n, err := e.audit.Count(ctx); err == nil {
			fmt.Fprintf(w, "audit chain:    verified (%d entries)\n", n)
		} else {
			fmt.Fprintln(w, "audit chain:    verified")
		}
	}

	switch lk, err := lock.Acquire(p.Lock()); {
	case errors.Is(err, lock.ErrHeld):
		fmt.Fprintln(w, "server:         running (owns the WhatsApp connection)")
	case err == nil:
		_ = lk.Release()
		fmt.Fprintln(w, "server:         not running")
	}

	// Pairing state comes from the stored device session; no connection is made.
	if client, err := wa.New(ctx, e.st, zerolog.Nop(), cfg.DeviceName); err != nil {
		fmt.Fprintf(w, "paired:         unknown (%v)\n", err)
	} else {
		fmt.Fprintf(w, "paired:         %t\n", client.IsPaired())
		client.Close()
	}

	pol, err := e.loadPolicy(ctx)
	if err != nil {
		fmt.Fprintf(w, "policy:         cannot load (%v)\n", err)
		return nil
	}
	fmt.Fprintf(w, "policy:         %s\n", policySummary(pol))
	// Per-agent permissions: printed only once turned on.
	c.authEnv(e).StatusLines(ctx, w, pol)
	return nil
}

func cmdAudit(ctx context.Context, c *cli, args []string) error {
	n := 20
	switch len(args) {
	case 0:
	case 1:
		v, err := strconv.Atoi(args[0])
		if err != nil || v <= 0 {
			return usagef("n must be a positive integer, got %q", args[0])
		}
		n = v
	default:
		return usagef("usage: warded audit [n]")
	}
	if err := c.requireTerminal(); err != nil {
		return err
	}
	e, err := c.openEnv(ctx)
	if err != nil {
		return err
	}
	defer e.close()
	if err := e.audit.Verify(ctx); err != nil {
		fmt.Fprintf(c.out, "WARNING: audit chain verification FAILED: %v\n\n", err)
	} else {
		fmt.Fprintln(c.out, "Audit chain verified.")
	}
	entries, err := e.audit.Tail(ctx, n)
	if err != nil {
		return fmt.Errorf("read audit log: %w", err)
	}
	if len(entries) == 0 {
		fmt.Fprintln(c.out, "The audit log is empty.")
		return nil
	}
	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tTIME\tKIND\tDETAIL")
	for _, en := range entries {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", en.Seq, en.Time.Local().Format(time.DateTime), en.Kind, sanitize(en.Detail))
	}
	return tw.Flush()
}

func cmdLogout(ctx context.Context, c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("logout takes no arguments")
	}
	if err := c.requireTerminal(); err != nil {
		return err
	}
	e, err := c.openEnv(ctx)
	if err != nil {
		return err
	}
	defer e.close()
	lk, err := lock.Acquire(e.paths.Lock())
	if errors.Is(err, lock.ErrHeld) {
		return errors.New("warded is running (probably started by your AI app); quit that app and try again")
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

	cfg, _ := loadConfig(e.paths.Config())
	client, err := wa.New(ctx, e.st, logx.New(c.errOut, c.logLevel(cfg)), cfg.DeviceName)
	if err != nil {
		return fmt.Errorf("initialise WhatsApp client: %w", err)
	}
	defer client.Close()
	if !client.IsPaired() {
		fmt.Fprintln(c.out, "Not paired with WhatsApp; nothing to do.")
		return nil
	}
	fmt.Fprintln(c.out, "This unlinks warded from your WhatsApp account and deletes the local session.")
	fmt.Fprintln(c.out, "Stored messages and the policy are kept (use 'warded reset' to delete everything).")
	if err := c.expectTyped(`Type "log out" to confirm: `, "log out"); err != nil {
		return err
	}
	// wa.Logout connects by itself if needed, and deletes the local session
	// even when WhatsApp cannot be reached.
	logoutErr := client.Logout(ctx)
	if client.IsPaired() {
		if logoutErr == nil {
			logoutErr = errors.New("the local session is still present")
		}
		return fmt.Errorf("logout: %w", logoutErr)
	}
	detail := "logout"
	if logoutErr != nil {
		detail = "logout local-only"
	}
	if _, err := e.audit.Append(ctx, audit.KindUnpaired, detail); err != nil {
		return fmt.Errorf("logged out, but writing the audit entry failed: %w", err)
	}
	if logoutErr != nil {
		return fmt.Errorf("logout: %w", logoutErr)
	}
	fmt.Fprintln(c.out, "Logged out. Run 'warded setup' to pair again.")
	return nil
}

func cmdReset(ctx context.Context, c *cli, args []string) error {
	forgetOwner := false
	switch {
	case len(args) == 1 && args[0] == "--forget-owner":
		forgetOwner = true
	case len(args) != 0:
		return usagef("reset takes no arguments (or: reset --forget-owner)")
	}
	if err := c.requireTerminal(); err != nil {
		return err
	}
	p, err := resolvePaths()
	if err != nil {
		return err
	}
	lk, err := lock.Acquire(p.Lock())
	if errors.Is(err, lock.ErrHeld) {
		return errors.New("warded is running (probably started by your AI app); quit that app and try again")
	}
	if err != nil {
		return err
	}
	defer func() { _ = lk.Release() }()
	inUse, err := acquireInUseExclusive(p)
	if err != nil {
		return err
	}
	defer func() { _ = inUse.Release() }()

	// No owner ceremony may be under way: it would leave a key that no
	// database knows. (Taking the lock leaves a file, so not in an install
	// that never used per-agent permissions.)
	used := authcli.PermissionsUsed(p.DataDir)
	if used || forgetOwner {
		release, err := authcli.LockOwner(p.DataDir)
		if err != nil {
			return fmt.Errorf("%w; nothing was deleted", err)
		}
		defer release()
	}

	// Only this install's own key: an install in another directory
	// (WARDED_HOME) has its own credential item and is left alone. The
	// default install's item, however, is also the shared legacy key of
	// WARDED_HOME installs created by older versions that have not been
	// opened since (they copy it to their own item on first use).
	ks := c.keyStoreFor(p)
	files := dbFiles(p.DB())
	fmt.Fprintln(c.out, "This PERMANENTLY deletes, with no way to recover them:")
	for _, f := range files {
		fmt.Fprintf(c.out, "  %s\n", f)
	}
	fmt.Fprintf(c.out, "  the master key of this data directory in %s\n", ks.Backend())
	ra, err := c.resetAuthority(ctx, p, used, forgetOwner)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "It does not unlink the device on your phone: remove it in WhatsApp > Linked devices,")
	fmt.Fprintln(c.out, "or run 'warded logout' first.")
	var legacy []byte
	if p.IsPlatformDefault() {
		if k, err := ks.Load(); err == nil {
			legacy = k
			defer clear(legacy)
		}
	}
	keepLegacy := false
	if legacy != nil {
		fmt.Fprintln(c.out, "\nWARNING: older versions of warded used this same key for installs in other directories")
		fmt.Fprintln(c.out, "(WARDED_HOME). Such an install that has not been opened since you upgraded still needs it,")
		fmt.Fprintln(c.out, "and its database becomes unreadable if the key is deleted. If you have, or may have, one,")
		fmt.Fprintln(c.out, "answer yes: a copy is kept under the name "+keystore.LegacyBackupAccount+" and is only used by")
		fmt.Fprintln(c.out, "an install whose database it decrypts. You can delete that item later in your credential store.")
		ans, err := c.prompt("Keep a copy for other installs? [y/N]: ")
		if err != nil {
			return err
		}
		keepLegacy = strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")
	}
	if err := c.expectTyped(`Type "delete everything" to confirm: `, "delete everything"); err != nil {
		return err
	}
	if ra.revocation != nil {
		if err := authcli.WriteRevocation(ra.revocationPath, ra.revocation); err != nil {
			return fmt.Errorf("the revocation of the permissions of your previous owner could not be written to %s (%w), and "+
				"only this database holds it: make that folder writable, then run this command again; %w", ra.revocationPath,
				err, errNothingDeleted)
		}
		fmt.Fprintf(c.out, "Revocation status of the old owner: %s; give it to everyone who holds its permissions.\n",
			ra.revocationPath)
	}
	if keepLegacy {
		if err := c.openKeyStore(keystore.LegacyBackupAccount).Store(legacy); err != nil {
			return fmt.Errorf("could not keep a copy of the shared key (%w); nothing was deleted", err)
		}
	}
	var errs []error
	for _, f := range files {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := ks.Delete(); err != nil {
		errs = append(errs, fmt.Errorf("delete master key: %w", err))
	}
	if used || forgetOwner {
		errs = append(errs, authcli.DeleteAgentItems(c.secretFor, p.DataDir, p.IsPlatformDefault(), ra.agents, forgetOwner)...)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Deleted. Run 'warded setup' to start over.")
	switch {
	case ra.blocked:
		fmt.Fprintln(c.out, "Your owner identity stays in your keychain, BLOCKED: its key events fork, and nothing is signed with "+
			"it any more. 'warded reset --forget-owner' removes it, so that you can create a new one.")
	case ra.reuse != "":
		fmt.Fprintf(c.out, "Your owner identity stays in your keychain: the next '%s' offers to reuse it, "+
			"so that the permissions it revoked stay revoked ('warded reset --forget-owner' deletes it).\n", ra.reuse)
	case ra.unknown != "":
		fmt.Fprintf(c.out, "Your keychain could not be read. If it still holds the key of %s, your earlier owner identity, "+
			"the next 'warded owner init --warded' offers to reuse it ('warded reset --forget-owner' deletes it).\n", ra.unknown)
	}
	return nil
}

// errResetPending: the next owner key waits in the keychain for a payload
// that only the database has.
var errResetPending = errors.New("a rotation of your owner identity is prepared and not finished: finish it with " +
	"`warded owner rotate`, or abandon it with `warded owner rotate --abandon`, first; nothing was deleted")

// errResetLastCopy: the database has key events of the owner kept in the
// keychain that owner-kel.json lacks. Without them the key is no use: nobody
// could check what it signs, nor rotate or recover the identity.
var errResetLastCopy = errors.New("the database that this command deletes holds the only copy of key events of your " +
	"owner identity (" + authcli.KELFile + " lacks them): without them, neither the key kept in your keychain nor " +
	"your recovery codes can be used. Run `warded owner kel export --out FILE` first, which also updates that file " +
	"(or `warded reset --forget-owner`, which deletes the identity too); nothing was deleted")

// errResetBehind: neither the database nor owner-kel.json has the last key
// event that the keychain records with the owner's key. The next `owner init
// --warded` would refuse to reuse that key.
var errResetBehind = fmt.Errorf("neither the database that this command deletes nor %s has the last key event of your owner "+
	"identity, which your keychain records with its key (they were probably restored from a backup): without it, neither "+
	"that key nor your recovery codes can be used. Put back your latest %s with `warded owner recover --kel FILE`, or the "+
	"latest database, first (or run `warded reset --forget-owner`, which deletes the identity too); %w", authcli.KELFile,
	authcli.KELFile, errNothingDeleted)

// errResetLastCopyOf is errResetLastCopy for an owner identity x of this
// computer that an external one replaced: its key is still in the keychain,
// but `owner kel export` writes the key events of the present owner only.
func errResetLastCopyOf(x string) error {
	return fmt.Errorf("the database that this command deletes holds key events of %s, your earlier owner identity, whose "+
		"key is still in your keychain, and %s lacks them: without them, neither that key nor its recovery codes can be "+
		"used. Run `warded owner init --warded --replace` first, which makes it your owner again and writes that file, "+
		"or, to write them to another file, %s (or `warded reset --forget-owner`, which deletes that identity too); %w",
		x, authcli.KELFile, exportEarlier(x), errNothingDeleted)
}

// errResetUnknownKey is errResetLastCopyOf when the keychain cannot tell
// whether it still holds the key of x.
func errResetUnknownKey(x string, err error) error {
	return fmt.Errorf("the database that this command deletes holds key events of %s, your earlier owner identity, and %s "+
		"lacks them. Its key may still be in your keychain, which could not be read (%w), and would be of no use without "+
		"them. Unlock your keychain, then run this command again, or first write them to another file: %s (or `warded "+
		"reset --forget-owner`, which deletes that identity too); %w", x, authcli.KELFile, err, exportEarlier(x),
		errNothingDeleted)
}

// exportEarlier names the commands that write the key events of x, an
// earlier owner, to a file. They need neither its key nor the keychain.
func exportEarlier(x string) string {
	return fmt.Sprintf("`warded owner init --did %s --replace`, then `warded owner kel export --out FILE`", x)
}

var errNothingDeleted = errors.New("nothing was deleted")

// resetAuth is what reset does about the per-agent permissions.
type resetAuth struct {
	agents []string // whose keys are deleted
	// reuse is the command that offers to reuse the owner identity that stays
	// in the keychain, "" when none is known to stay there.
	reuse string
	// unknown is an earlier owner identity whose key may stay in a keychain
	// that could not be read, "" for none.
	unknown string
	// blocked: the identity that stays in the keychain forks, and is not used
	// again (reuse is then "").
	blocked bool
	// revocation is the status of a replaced owner that only the database
	// holds, written to revocationPath before anything is deleted (nil: none).
	revocation     []byte
	revocationPath string
}

// resetAuthority lists, and prints, what reset deletes of the per-agent
// permissions: the agent keys and their folder, and the owner identity
// with --forget-owner. The owner identity is kept otherwise, so that its
// revoked permissions stay revoked. Reset loads it only for a did:warded
// owner: nothing but the item tells whether its key is still there, which key
// event goes with it, and whether it is blocked. It returns an error when the database must not be deleted
// yet. An install that never used per-agent permissions (used is false):
// reset reads nothing more and prints nothing more than before.
func (c *cli) resetAuthority(ctx context.Context, p paths.Paths, used, forgetOwner bool) (ra resetAuth, err error) {
	// Opened only when used: other installs never touch it.
	ownerItem := func() keystore.SecretStore {
		return c.secretFor(keystore.OwnerAccountFor(p.DataDir, p.IsPlatformDefault()))
	}
	if used {
		lost := "" // an earlier owner without its key, whose key events are lost
		unread := false
		ra.agents = agentkey.LeavesNames(p.DataDir)
		// Best effort: an unreadable database lists no more agents (their
		// keys are then left in the credential store).
		read := func() error {
			ks, master, err := c.loadInstalledKey(ctx, p)
			if err != nil {
				return err
			}
			e := &env{paths: p, ks: ks, master: master}
			defer e.close()
			if err := e.openStore(ctx); err != nil {
				return err
			}
			names, local, err := authstore.ResetInfo(ctx, e.st.DB)
			if err != nil {
				return err
			}
			ra.agents = append(ra.agents, names...)
			if local {
				ra.reuse = "warded owner init"
			}
			file, status, err := authstore.UnwrittenRevocation(ctx, e.st.DB)
			if err != nil {
				return err
			}
			if status != nil {
				ra.revocation, ra.revocationPath = status, authcli.RevocationPath(p.DataDir, file)
			}
			pending, err := authstore.RotationPending(ctx, e.st.DB)
			if err != nil {
				return err
			}
			if pending {
				return errResetPending
			}
			x, pinned, events, err := authstore.OwnerEvents(ctx, e.st.DB)
			if err != nil || x == "" || pinned && !local { // the last: its key is held elsewhere
				return err
			}
			if forgetOwner {
				return nil
			}
			lacks := authcli.KELFileLacks(p.DataDir, x, events)
			if pinned {
				kept, kerr := authcli.CheckKept(ownerItem(), p.DataDir, x, events)
				switch {
				case kept.Behind && !kept.Forked:
					return errResetBehind
				case lacks:
					return errResetLastCopy
				}
				unread = kerr != nil
				if ra.blocked = kept.Forked; ra.blocked {
					ra.reuse = ""
				} else {
					ra.reuse = "warded owner init --warded"
				}
				return nil
			}
			usable, kerr := authcli.ReplacedOwnerUsable(ownerItem(), p.DataDir, x, events)
			switch {
			case kerr != nil && lacks:
				return errResetUnknownKey(x, kerr)
			case kerr != nil:
				ra.unknown = x
			case usable && lacks:
				return errResetLastCopyOf(x)
			case usable:
				ra.reuse = "warded owner init --warded"
			case lacks:
				lost = x
			}
			return nil
		}
		switch err := read(); {
		case errors.Is(err, errResetPending) || errors.Is(err, errResetLastCopy) || errors.Is(err, errNothingDeleted):
			return resetAuth{}, err
		case err != nil && fileExists(p.DB()):
			fmt.Fprintf(c.out, "  WARNING: the database cannot be read (%v).\n", err)
			if !forgetOwner {
				fmt.Fprintf(c.out, "  If you created your owner identity with --warded, the last key events that %s lacks,\n"+
					"  if any, are lost with it: keep your recovery codes\n", authcli.KELPath(p.DataDir))
			}
			fmt.Fprintln(c.out, "  If `warded owner migrate --revoke-old` could not write its revocation status, that is lost too")
		}
		slices.Sort(ra.agents)
		ra.agents = slices.Compact(ra.agents)
		for _, n := range ra.agents {
			a := keystore.AgentAccountFor(p.DataDir, p.IsPlatformDefault(), n)
			fmt.Fprintf(c.out, "  the key of agent %s in %s\n", n, c.secretFor(a).Backend())
		}
		if dir := agentkey.Dir(p.DataDir); fileExists(dir) {
			fmt.Fprintf(c.out, "  %s (the agents' permission lists)\n", dir)
		}
		if lost != "" {
			fmt.Fprintf(c.out, "  WARNING: the database holds key events of %s, your earlier owner identity,\n  that %s "+
				"lacks. No usable key of it is in your keychain; without these events, its recovery codes\n  cannot be used "+
				"either. To keep them, stop here and run %s\n", lost, authcli.KELFile, exportEarlier(lost))
		}
		if ra.blocked {
			fmt.Fprintln(c.out, "  WARNING: your owner identity is blocked: its key events fork, and nothing is signed with it any "+
				"more.\n  `warded owner migrate --from-warded` moves to a new identity and signs the permissions of your agents "+
				"again;\n  it needs the latest database, so after this command it cannot")
		}
		if unread {
			fmt.Fprintf(c.out, "  WARNING: your keychain could not be read, so whether %s has the last key event that goes with your\n"+
				"  owner key was not checked. Without that event, the key cannot be used again: unlock your keychain first\n",
				authcli.KELFile)
		}
		if ra.revocation != nil {
			fmt.Fprintf(c.out, "The revocation of the permissions of your previous owner was not written to a file yet: it is "+
				"written first, to\n  %s\n", ra.revocationPath)
		}
	}
	if forgetOwner {
		ra.reuse = ""
		fmt.Fprintf(c.out, "  the owner identity of this data directory in %s, if there is one "+
			"(permissions it signed can then no longer be revoked from here)\n", ownerItem().Backend())
		if kel := authcli.KELPath(p.DataDir); fileExists(kel) {
			fmt.Fprintf(c.out, "  %s (the key events of your owner identity)\n", kel)
			fmt.Fprintln(c.out, "  WARNING: only your recovery codes and a copy of that file can bring this identity "+
				"back (`warded owner recover`)")
		}
	}
	return ra, nil
}

// errInUse is returned when a running server still has the database open.
var errInUse = errors.New("warded is running (probably started by your AI app), possibly without " +
	"the WhatsApp connection; quit that app and try again")

// acquireInUseExclusive takes the in-use lock exclusively: every running
// server holds it shared, including one that serves stored messages
// read-only without owning the connection lock.
func acquireInUseExclusive(p paths.Paths) (lock.Lock, error) {
	lk, err := lock.Acquire(p.InUse())
	if errors.Is(err, lock.ErrHeld) {
		return nil, errInUse
	}
	return lk, err
}

// dbFiles lists the database file and its SQLite companions.
func dbFiles(db string) []string {
	return []string{db, db + "-wal", db + "-shm", db + "-journal"}
}
