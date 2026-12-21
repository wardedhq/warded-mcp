package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/lock"
	"github.com/wardedhq/warded-mcp/internal/paths"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// memKeys is an in-memory credential store shared by every account.
type memKeys struct {
	mu   sync.Mutex
	keys map[string][]byte
}

func newMemKeys() *memKeys { return &memKeys{keys: map[string][]byte{}} }

func (m *memKeys) open(account string) keystore.KeyStore { return &memItem{m: m, account: account} }

func (m *memKeys) get(account string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[account]
	return k, ok
}

type memItem struct {
	m       *memKeys
	account string
}

func (i *memItem) Load() ([]byte, error) {
	i.m.mu.Lock()
	defer i.m.mu.Unlock()
	k, ok := i.m.keys[i.account]
	if !ok {
		return nil, keystore.ErrNotFound
	}
	return bytes.Clone(k), nil
}

func (i *memItem) Store(k []byte) error {
	i.m.mu.Lock()
	defer i.m.mu.Unlock()
	i.m.keys[i.account] = bytes.Clone(k)
	return nil
}

func (i *memItem) Create(k []byte) error {
	i.m.mu.Lock()
	defer i.m.mu.Unlock()
	if _, ok := i.m.keys[i.account]; ok {
		return keystore.ErrExists
	}
	i.m.keys[i.account] = bytes.Clone(k)
	return nil
}

func (i *memItem) Delete() error {
	i.m.mu.Lock()
	defer i.m.mu.Unlock()
	delete(i.m.keys, i.account)
	return nil
}

func (i *memItem) Backend() string { return "memory" }

// secHarness is an install in a temporary WARDED_HOME with an in-memory
// key store and a recording approval dialog.
type secHarness struct {
	t         *testing.T
	p         paths.Paths
	keys      *memKeys
	approvals atomic.Int32
	approve   error // returned by the fake dialog
	fallback  bool

	// Per-agent permissions (authority_test.go): the owner and agent keys,
	// and the clock of the commands (nil: time.Now).
	secrets *recSecrets
	clock   func() time.Time
}

func newSecHarness(t *testing.T) *secHarness {
	t.Helper()
	home := t.TempDir()
	t.Setenv("WARDED_HOME", home)
	p, err := resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	h := &secHarness{t: t, p: p, keys: newMemKeys(), secrets: newRecSecrets()}
	master, err := keystore.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.keys.open(keystore.AccountFor(p.DataDir, p.IsPlatformDefault())).Store(master); err != nil {
		t.Fatal(err)
	}
	// What setup does: create the encrypted database (commands other than
	// setup refuse to create one).
	e := &env{paths: p, master: bytes.Clone(master)}
	if err := e.openStore(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.close()
	return h
}

// cli returns a terminal CLI whose human types the terminal code back and,
// after it, the extra input lines.
func (h *secHarness) cli(extra ...string) (*cli, *bytes.Buffer) {
	var out bytes.Buffer
	pr, pw := io.Pipe()
	h.t.Cleanup(func() { _ = pw.Close() })
	in := io.MultiReader(strings.NewReader(strings.Join(append(extra, ""), "\n")), pr)
	if len(extra) == 0 {
		in = pr
	}
	return &cli{
		in:        bufio.NewReader(in),
		out:       &codeEcho{w: &out, reply: pw},
		errOut:    &out,
		stdinTTY:  true,
		stdoutTTY: true,
		getenv:    func(string) string { return "" },
		keyStore:  h.keys.open,
		approve: func(context.Context, string, string) error {
			h.approvals.Add(1)
			return h.approve
		},
		terminalFallback: h.fallback,
		secretStore:      h.secrets.open,
		now:              h.clock,
		loc:              time.UTC,
	}, &out
}

func (h *secHarness) policy(ctx context.Context) policy.Policy {
	h.t.Helper()
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer e.close()
	p, err := e.loadPolicy(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

func TestPolicyWideningNeedsDialogApproval(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)

	// The dialog is refused: typing the terminal code (which a process
	// driving the terminal could read) must not be enough.
	h.approve = errors.New("cancelled")
	c, out := h.cli()
	if err := cmdPolicy(ctx, c, []string{"write", "on"}); err == nil {
		t.Fatalf("widening applied without dialog approval: %q", out.String())
	}
	if codeRe.MatchString(out.String()) {
		t.Fatalf("the approval code was printed on the terminal: %q", out.String())
	}
	if h.policy(ctx).WriteEnabled {
		t.Fatal("write was enabled although the dialog was refused")
	}

	// No dialog possible and no terminal fallback (macOS, Windows): refused.
	h.approve = confirm.ErrNoChannel
	c, _ = h.cli()
	if err := cmdPolicy(ctx, c, []string{"allow-read", "15550000001"}); err == nil {
		t.Fatal("widening applied with no dialog available")
	}
	if len(h.policy(ctx).ReadAllow) != 0 {
		t.Fatal("allowlist changed although no dialog could be shown")
	}

	// Approved in the dialog.
	h.approve = nil
	c, out = h.cli()
	if err := cmdPolicy(ctx, c, []string{"write", "on"}); err != nil {
		t.Fatalf("approved widening failed: %v (%q)", err, out.String())
	}
	if !h.policy(ctx).WriteEnabled {
		t.Fatal("approved change not saved")
	}
	if codeRe.MatchString(out.String()) {
		t.Fatalf("the approval code was printed on the terminal: %q", out.String())
	}
}

func TestPolicyWideningTerminalFallback(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	h.fallback = true
	h.approve = confirm.ErrNoChannel
	c, out := h.cli()
	if err := cmdPolicy(ctx, c, []string{"read-all", "on"}); err != nil {
		t.Fatalf("fallback failed: %v (%q)", err, out.String())
	}
	if !strings.Contains(out.String(), "WARNING") || !h.policy(ctx).ReadAll {
		t.Fatalf("fallback without warning or not saved: %q", out.String())
	}
}

func TestPolicyNarrowingUsesTerminalCode(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	c, _ := h.cli()
	if err := cmdPolicy(ctx, c, []string{"write", "on"}); err != nil {
		t.Fatal(err)
	}
	before := h.approvals.Load()
	h.approve = errors.New("no dialog for narrowing")
	c, out := h.cli()
	if err := cmdPolicy(ctx, c, []string{"write", "off"}); err != nil {
		t.Fatalf("narrowing failed: %v (%q)", err, out.String())
	}
	if h.approvals.Load() != before {
		t.Fatal("narrowing asked for dialog approval")
	}
	if h.policy(ctx).WriteEnabled {
		t.Fatal("write still enabled")
	}
}

func TestWideningChanges(t *testing.T) {
	base := policy.Default()
	base.Confirm = policy.ConfirmOSDialog
	base.RetentionDays = 30
	for _, tc := range []struct {
		name  string
		mod   func(*policy.Policy)
		widen bool
	}{
		{"write on", func(p *policy.Policy) { p.WriteEnabled = true }, true},
		{"read-all on", func(p *policy.Policy) { p.ReadAll = true }, true},
		{"allow read", func(p *policy.Policy) { p.ReadAllow = []string{"15550000001@s.whatsapp.net"} }, true},
		{"allow write", func(p *policy.Policy) { p.WriteAllow = []string{"15550000001@s.whatsapp.net"} }, true},
		{"confirm auto", func(p *policy.Policy) { p.Confirm = policy.ConfirmAuto }, true},
		{"limits up", func(p *policy.Policy) { p.MaxPerHour = 20; p.MaxPerDay = 40 }, true},
		{"limits down", func(p *policy.Policy) { p.MaxPerHour = 1; p.MaxPerDay = 2 }, false},
		{"retention forever", func(p *policy.Policy) { p.RetentionDays = 0 }, true},
		{"retention shorter", func(p *policy.Policy) { p.RetentionDays = 7 }, false},
	} {
		after := base
		tc.mod(&after)
		if got := len(wideningChanges(base, after, nil)) > 0; got != tc.widen {
			t.Errorf("%s: widening = %t, want %t", tc.name, got, tc.widen)
		}
	}
}

func TestDenyWriteRemovesOtherJIDForm(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	const lid, pn = "99990000001", "15550000001"

	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS whatsmeow_lid_map (lid TEXT PRIMARY KEY, pn TEXT UNIQUE NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB.ExecContext(ctx, `INSERT INTO whatsmeow_lid_map (lid, pn) VALUES (?, ?)`, lid, pn); err != nil {
		t.Fatal(err)
	}
	p := policy.Default()
	p.WriteAllow = []string{lid + "@lid", "15550000002@s.whatsapp.net"}
	if err := e.savePolicy(ctx, p, "test"); err != nil {
		t.Fatal(err)
	}
	e.close()

	// Denied by phone number; the allowlist holds the LID form.
	c, out := h.cli()
	if err := cmdPolicy(ctx, c, []string{"deny-write", "+" + pn}); err != nil {
		t.Fatalf("deny-write: %v (%q)", err, out.String())
	}
	if strings.Contains(out.String(), "already says that") {
		t.Fatalf("deny reported as a no-op: %q", out.String())
	}
	got := h.policy(ctx).WriteAllow
	if len(got) != 1 || got[0] != "15550000002@s.whatsapp.net" {
		t.Fatalf("WriteAllow = %v, want only the other contact", got)
	}
}

func TestDenyWarnsAboutUnmappedLID(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Default()
	p.WriteAllow = []string{"99990000009@lid"}
	if err := e.savePolicy(ctx, p, "test"); err != nil {
		t.Fatal(err)
	}
	e.close()
	c, out := h.cli()
	if err := cmdPolicy(ctx, c, []string{"deny-write", "15550000009"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "already says that") || !strings.Contains(out.String(), "99990000009@lid") {
		t.Fatalf("unmapped LID not surfaced: %q", out.String())
	}
}

func TestResetDeletesOnlyThisInstallKey(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	// The platform-default install's key (legacy account).
	if err := h.keys.open(keystore.Account).Store([]byte("other install key, untouched")); err != nil {
		t.Fatal(err)
	}
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.close()

	c, out := h.cli("delete everything")
	if err := cmdReset(ctx, c, nil); err != nil {
		t.Fatalf("reset: %v (%q)", err, out.String())
	}
	if _, ok := h.keys.get(keystore.Account); !ok {
		t.Fatal("reset with WARDED_HOME deleted the default install's master key")
	}
	if _, ok := h.keys.get(keystore.AccountFor(h.p.DataDir, false)); ok {
		t.Fatal("reset kept this install's master key")
	}
	if fileExists(h.p.DB()) {
		t.Fatal("database not deleted")
	}
}

func TestResetRefusedWhileServerHasDatabaseOpen(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.close()
	// A server serving read-only (it does not own the connection lock)
	// still holds the in-use lock shared.
	srv, err := lock.AcquireShared(h.p.InUse())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Release() }()

	c, out := h.cli("delete everything")
	if err := cmdReset(ctx, c, nil); err == nil {
		t.Fatalf("reset ran while a server had the database open: %q", out.String())
	}
	if !fileExists(h.p.DB()) {
		t.Fatal("database deleted under a running server")
	}
	if _, ok := h.keys.get(keystore.AccountFor(h.p.DataDir, false)); !ok {
		t.Fatal("master key deleted under a running server")
	}
}

func TestLegacyKeyMigratedToScopedItem(t *testing.T) {
	ctx := context.Background()
	h := newSecHarness(t)
	scoped := keystore.AccountFor(h.p.DataDir, false)
	legacy, _ := h.keys.get(scoped)
	_ = h.keys.open(scoped).Delete()
	_ = h.keys.open(keystore.Account).Store(legacy)
	// A database created by an older version with the shared legacy key.
	dbKey, err := keystore.SubKey(legacy, "db")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, h.p.DB(), dbKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatalf("open with legacy key: %v", err)
	}
	e.close()
	if got, ok := h.keys.get(scoped); !ok || !bytes.Equal(got, legacy) {
		t.Fatal("legacy key not copied to this install's own item")
	}

	// A legacy key that does not open the database is not adopted.
	h2 := newSecHarness(t)
	k2, _ := h2.keys.get(keystore.AccountFor(h2.p.DataDir, false))
	c2, _ := h2.cli()
	e2, err := c2.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e2.close()
	_ = h2.keys.open(keystore.AccountFor(h2.p.DataDir, false)).Delete()
	_ = h2.keys.open(keystore.Account).Store([]byte("0123456789abcdef0123456789abcdef"))
	c2, _ = h2.cli()
	if _, err := c2.openEnv(ctx); err == nil {
		t.Fatal("an unrelated legacy key was accepted")
	}
	_ = k2
}

type fakeLock struct{ released atomic.Bool }

func (l *fakeLock) Release() error { l.released.Store(true); return nil }

type fakeClient struct {
	wa.Client
	closed atomic.Bool
}

func (f *fakeClient) Connected() bool { return !f.closed.Load() }
func (f *fakeClient) Close()          { f.closed.Store(true) }

func (f *fakeClient) Send(context.Context, confirm.ConfirmedDraft) (string, error) {
	return "MSG1", nil
}

func TestOwnConnectionRetriesLock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var tries atomic.Int32
	lk := &fakeLock{}
	acquire := func(string) (lock.Lock, error) {
		if tries.Add(1) <= 2 {
			return nil, lock.ErrHeld
		}
		return lk, nil
	}
	fc := &fakeClient{}
	lc := &lazyClient{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ownConnection(ctx, lc, filepath.Join(t.TempDir(), "x.lock"), time.Millisecond, acquire,
			func(context.Context) wa.Client { return fc }, zerolog.Nop())
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !lc.Connected() {
		if time.Now().After(deadline) {
			t.Fatalf("never took over the connection (tries %d)", tries.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := lc.Send(ctx, confirm.ConfirmedDraft{}); errors.Is(err, errNoConnection) {
		t.Fatal("send not forwarded after takeover")
	}
	cancel()
	<-done
	if !fc.closed.Load() || !lk.released.Load() {
		t.Fatal("client not closed or lock not released on shutdown")
	}
	if lc.Connected() {
		t.Fatal("still connected after shutdown")
	}
}
