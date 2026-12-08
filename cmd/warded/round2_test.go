package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/lock"
	"github.com/wardedhq/warded-mcp/internal/paths"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// Regression: setup reused a master-key item that existed before any
// database (possibly planted by another program with an ACL that lets it
// read the key), and other commands created a database with it.
func TestSetupReplacesPreexistingKeyWithoutDatabase(t *testing.T) {
	ctx := context.Background()
	t.Setenv("WARDED_HOME", t.TempDir())
	p, err := resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	keys := newMemKeys()
	planted := bytes.Repeat([]byte{0x41}, keystore.KeySize)
	account := keystore.AccountFor(p.DataDir, p.IsPlatformDefault())
	if err := keys.open(account).Store(planted); err != nil {
		t.Fatal(err)
	}
	c, out, _ := testCLI("", true)
	c.keyStore = keys.open

	// No command other than setup creates the database.
	if _, err := c.openEnv(ctx); !errors.Is(err, errNotSetUp) || fileExists(p.DB()) {
		t.Fatalf("openEnv without a database: err=%v, db created=%t", err, fileExists(p.DB()))
	}

	ks, master, err := setupMasterKey(ctx, c, p)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(master)
	stored, _ := keys.get(account)
	if bytes.Equal(master, planted) || !bytes.Equal(stored, master) || ks == nil {
		t.Fatal("setup kept the pre-existing key")
	}
	if !strings.Contains(out.String(), "replaced") {
		t.Fatalf("replacement not reported: %q", out.String())
	}
	// Once the database exists, the key is reused.
	e := &env{paths: p, master: bytes.Clone(master)}
	if err := e.openStore(ctx); err != nil {
		t.Fatal(err)
	}
	e.close()
	_, again, err := setupMasterKey(ctx, c, p)
	if err != nil || !bytes.Equal(again, master) {
		t.Fatalf("existing install's key not reused: %v", err)
	}
}

// Regression: a policy change waiting on its approval dialog overwrote a
// revocation saved meanwhile.
func TestPolicyChangeRefusedWhenPolicyChangedDuringApproval(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	c, _ := h.cli()
	if err := cmdPolicy(ctx, c, []string{"write", "on"}); err != nil {
		t.Fatal(err)
	}
	c, out := h.cli()
	c.approve = func(context.Context, string, string) error {
		// Another terminal revokes sending while the dialog is open.
		c2, _ := h.cli()
		e, err := c2.openEnv(ctx)
		if err != nil {
			return err
		}
		defer e.close()
		p, err := e.loadPolicy(ctx)
		if err != nil {
			return err
		}
		p.WriteEnabled = false
		return e.savePolicy(ctx, p, "write off")
	}
	err := cmdPolicy(ctx, c, []string{"allow-read", "15550000001"})
	if !errors.Is(err, policy.ErrChanged) {
		t.Fatalf("err = %v, want policy.ErrChanged (%q)", err, out.String())
	}
	got := h.policy(ctx)
	if got.WriteEnabled || len(got.ReadAllow) != 0 {
		t.Fatalf("revocation undone or change applied: %+v", got)
	}
}

// Regression: the approval dialog for allowlist changes showed only raw
// JIDs, which a human cannot match to a chat.
func TestWideningDialogDescribesChats(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	const (
		grp    = "120363000000000077@g.us"
		saved  = "15550000001@s.whatsapp.net"
		pushed = "15550000002@s.whatsapp.net"
	)
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range []store.Chat{
		{JID: grp, Name: "Family\u202e group", IsGroup: true},
		{JID: saved, Name: "M"},
		{JID: pushed, Name: "Mom"},
	} {
		if err := e.st.UpsertChat(ctx, ch); err != nil {
			t.Fatal(err)
		}
	}
	createContacts(t, e, map[string]string{saved: "Mom"})
	e.close()

	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"allow-read", grp}, []string{grp, "GROUP", `group name (chosen by its members): "Family group"`}},
		{[]string{"allow-write", saved}, []string{saved, "number +15550000001", `saved contact: "Mom"`}},
		{[]string{"allow-read", pushed}, []string{"number +15550000002", `chosen by the contact (not verified): "Mom"`}},
		{[]string{"allow-read", "15550000003"}, []string{"WARNING: warded has never seen this chat"}},
	} {
		var body string
		c, _ := h.cli()
		c.approve = func(_ context.Context, _, b string) error { body = b; return nil }
		if err := cmdPolicy(ctx, c, tc.args); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("%v: dialog lacks %q:\n%s", tc.args, w, body)
			}
		}
		if strings.ContainsRune(body, '\u202e') {
			t.Errorf("bidi control in dialog: %q", body)
		}
	}
}

// createContacts creates whatsmeow's contact table with address-book names.
func createContacts(t *testing.T, e *env, fullNames map[string]string) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.st.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS whatsmeow_contacts (our_jid TEXT, their_jid TEXT,
first_name TEXT, full_name TEXT, push_name TEXT, business_name TEXT, redacted_phone TEXT, PRIMARY KEY (our_jid, their_jid))`); err != nil {
		t.Fatal(err)
	}
	for jid, n := range fullNames {
		if _, err := e.st.DB.ExecContext(ctx, `INSERT INTO whatsmeow_contacts (our_jid, their_jid, full_name, push_name)
VALUES ('15550000000@s.whatsapp.net', ?, ?, 'x')`, jid, n); err != nil {
			t.Fatal(err)
		}
	}
}

// Regression: `warded chats` printed push names and address-book names the
// same way and kept bidi and zero-width characters.
func TestChatsShowsNameSource(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, ch := range []store.Chat{
		{JID: "15550000001@s.whatsapp.net", Name: "Mother", LastMessageAt: now},
		{JID: "15550000002@s.whatsapp.net", Name: "Mom\u200b", LastMessageAt: now},
		{JID: "15550000003@s.whatsapp.net", Name: "evil\u202e1@s.whatsapp.net", LastMessageAt: now},
	} {
		if err := e.st.UpsertChat(ctx, ch); err != nil {
			t.Fatal(err)
		}
	}
	createContacts(t, e, map[string]string{"15550000001@s.whatsapp.net": "Mom"})
	e.close()
	c, out := h.cli()
	if err := cmdChats(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.ContainsAny(s, "\u200b\u202e") {
		t.Fatalf("invisible or bidi characters printed: %q", s)
	}
	for _, w := range []string{"saved contact", "chosen by the contact", "SAME NAME AS ANOTHER CHAT", "+15550000002"} {
		if !strings.Contains(s, w) {
			t.Errorf("chats output lacks %q:\n%s", w, s)
		}
	}
}

// Regression: resetting the default install deleted the shared legacy key
// still needed by WARDED_HOME installs created by older versions.
func TestResetDefaultInstallCanKeepLegacyKey(t *testing.T) {
	for _, keep := range []bool{true, false} {
		ctx := context.Background()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
		t.Setenv("WARDED_HOME", "")
		p, err := resolvePaths()
		if err != nil {
			t.Fatal(err)
		}
		if !p.IsPlatformDefault() {
			t.Skip("cannot simulate the platform default directory here")
		}
		keys := newMemKeys()
		legacy, _ := keystore.NewMasterKey()
		_ = keys.open(keystore.Account).Store(legacy)
		for _, dir := range []string{p.DataDir, filepath.Join(home, "other", "data")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			e := &env{paths: paths.Paths{DataDir: dir}, master: bytes.Clone(legacy)}
			if err := e.openStore(ctx); err != nil {
				t.Fatal(err)
			}
			e.close()
		}
		answer := "n"
		if keep {
			answer = "y"
		}
		c, out, _ := testCLI(answer+"\ndelete everything\n", true)
		c.keyStore = keys.open
		if err := cmdReset(ctx, c, nil); err != nil {
			t.Fatalf("reset: %v (%q)", err, out.String())
		}
		if !strings.Contains(out.String(), "WARDED_HOME") {
			t.Errorf("no warning about other installs: %q", out.String())
		}
		if _, ok := keys.get(keystore.Account); ok || fileExists(p.DB()) {
			t.Fatal("default install not reset")
		}
		other := paths.Paths{DataDir: filepath.Join(home, "other", "data")}
		_, k, err := c.loadMasterKey(ctx, other)
		if keep && (err != nil || !bytes.Equal(k, legacy)) {
			t.Fatalf("unmigrated install lost its key although a copy was requested: %v", err)
		}
		if !keep && err == nil {
			t.Fatal("legacy key kept although the user declined")
		}
	}
}

// Regression: an install whose key was stored under a non-canonical
// spelling of WARDED_HOME (symlink) was told to reset.
func TestKeyFoundUnderOtherSpelling(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	t.Setenv("WARDED_HOME", link)
	h := newSecHarness(t)
	t.Setenv("WARDED_HOME", link) // newSecHarness set its own home; use the link
	p, err := resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	master, _ := keystore.NewMasterKey()
	e := &env{paths: p, master: bytes.Clone(master)}
	if err := e.openStore(ctx); err != nil {
		t.Fatal(err)
	}
	e.close()
	prev := keystore.PreviousAccountsFor(p.DataDir, false)
	if len(prev) == 0 || prev[0] == keystore.Account {
		t.Fatalf("no previous spelling account: %q", prev)
	}
	_ = h.keys.open(prev[0]).Store(master) // where an older version stored it

	c, _ := h.cli()
	env, err := c.openEnv(ctx)
	if err != nil {
		t.Fatalf("key under the old spelling not found: %v", err)
	}
	env.close()
	if got, ok := h.keys.get(keystore.AccountFor(p.DataDir, false)); !ok || !bytes.Equal(got, master) {
		t.Fatal("key not copied to the canonical account")
	}
	if msg := explainKeyErr(keystore.ErrNotFound, p.DB()).Error(); !strings.Contains(msg, "WARDED_HOME") ||
		strings.Index(msg, "reset") < strings.Index(msg, "WARDED_HOME") {
		t.Errorf("missing-key message leads with reset: %q", msg)
	}
}

// Regression: on headless Linux a widening change fell back to a terminal
// code that a process driving the terminal (with DISPLAY unset) could read.
func TestTerminalApprovalOffByDefault(t *testing.T) {
	if terminalApprovalBuild || newOSCLI().terminalFallback {
		t.Fatal("terminal approval of widening changes is enabled in a default build")
	}
}

// Regression: a failed first connection left the instance disconnected
// (and holding the connection lock) for its whole life.
func TestOwnConnectionRetriesFailedConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var attempts, releases atomic.Int32
	acquire := func(string) (lock.Lock, error) { return releaseCounter{&releases}, nil }
	fc := &fakeClient{}
	connect := func(context.Context) wa.Client {
		if attempts.Add(1) <= 2 {
			return nil // network down
		}
		return fc
	}
	lc := &lazyClient{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ownConnection(ctx, lc, filepath.Join(t.TempDir(), "x.lock"), time.Millisecond, acquire, connect, zerolog.Nop())
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !lc.Connected() {
		if time.Now().After(deadline) {
			t.Fatalf("never connected after %d attempts", attempts.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if releases.Load() != 2 {
		t.Errorf("lock released %d times between failed attempts, want 2", releases.Load())
	}
	cancel()
	<-done
	if !fc.closed.Load() || releases.Load() != 3 {
		t.Fatal("client not closed or lock not released on shutdown")
	}
}

type releaseCounter struct{ n *atomic.Int32 }

func (r releaseCounter) Release() error { r.n.Add(1); return nil }

// Regression: a shorter retention was applied only at the next daily
// purge, and ingestion ignored it.
func TestRetentionShortenedPurgesNow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := newSecHarness(t)
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	old := store.Message{ID: "0DD1", ChatJID: "15550000001@s.whatsapp.net", SenderJID: "15550000001@s.whatsapp.net",
		Text: "old", Timestamp: time.Now().Add(-72 * time.Hour)}
	if err := e.st.InsertMessage(ctx, old); err != nil {
		t.Fatal(err)
	}
	var days atomic.Int32
	load := func(context.Context) (policy.Policy, error) {
		p := policy.Default()
		p.RetentionDays = int(days.Load())
		return p, nil
	}
	ret := newRetention()
	go retentionLoop(ctx, e, load, ret, zerolog.Nop())
	time.Sleep(50 * time.Millisecond)
	if _, err := e.st.GetMessage(ctx, old.ChatJID, old.ID); err != nil {
		t.Fatal("purged while retention keeps everything")
	}
	days.Store(1)
	ret.observe(1) // a tool call loaded the new policy
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := e.st.GetMessage(ctx, old.ChatJID, old.ID); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("shorter retention not applied right away")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cut := ret.cutoffFunc(ctx, load)(); cut.IsZero() || time.Since(cut) < 23*time.Hour {
		t.Fatalf("ingestion cutoff = %v", cut)
	}
}
