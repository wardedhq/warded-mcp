// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authcli"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Regression tests of the review of the did:warded owner (M5.1): what a
// ceremony leaves when it is interrupted, raced, or run on data restored
// from a backup.

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// runC is runW with a CLI that prep changed (after hu was attached to it).
func (h *secHarness) runC(hu *codeHuman, prep func(*cli), cmd func(context.Context, *cli, []string) error, args []string,
	input ...string) cmdResult {
	h.t.Helper()
	c, out := h.cli(input...)
	var dialogs []string
	c.approve = func(_ context.Context, title, body string) error {
		h.approvals.Add(1)
		dialogs = append(dialogs, title+"\n"+body)
		return h.approve
	}
	hu.attach(c)
	prep(c)
	err := cmd(context.Background(), c, args)
	return cmdResult{out: out.String(), err: err, dialogs: dialogs, codes: len(codeRe.FindAllString(out.String(), -1))}
}

// during runs f once, when the first new recovery code is shown: a
// ceremony is then in its dialogs.
func during(f func()) func(*cli) {
	return func(c *cli) {
		show, done := c.showSecret, false
		c.showSecret = func(ctx context.Context, title, body, secret string) error {
			if !done {
				done = true
				f()
			}
			return show(ctx, title, body, secret)
		}
	}
}

// refusing makes the credential item of account refuse writes.
func (h *secHarness) refusing(account string) func(*cli) {
	return func(c *cli) {
		c.secretStore = func(a string) keystore.SecretStore {
			if a == account {
				return unwritable{h.secrets.open(a)}
			}
			return h.secrets.open(a)
		}
	}
}

// restoreDB puts back a copy of the database, as a backup tool does.
func (h *secHarness) restoreDB(b []byte) {
	h.t.Helper()
	for _, f := range []string{h.p.DB() + "-wal", h.p.DB() + "-shm"} {
		_ = os.Remove(f)
	}
	if err := os.WriteFile(h.p.DB(), b, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *secHarness) kelPath() string { return authcli.KELPath(h.p.DataDir) }

// blockKELFile puts a folder where owner-kel.json goes, so that it cannot
// be written, and returns what removes it.
func (h *secHarness) blockKELFile() func() {
	h.t.Helper()
	if err := os.Remove(h.kelPath()); err != nil {
		h.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.kelPath(), "x"), 0o700); err != nil {
		h.t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(h.kelPath()); err != nil {
			h.t.Fatal(err)
		}
	}
}

// recorded fails unless the keychain records the owner's event of sequence
// seq, the last one, with its key.
func (h *secHarness) recorded(seq int64) {
	h.t.Helper()
	k, it := h.ownerKEL(), h.ownerItem()
	if tip := k.Tip(); tip.Sequence != seq || int64(it.Sequence) != seq || "sha256:"+hex.EncodeToString(it.Event) != tip.ID {
		h.t.Fatalf("the keychain records event %x (sequence %d); the last one is %s (sequence %d, want %d)", it.Event,
			it.Sequence, tip.ID, tip.Sequence, seq)
	}
}

// settled fails unless no ceremony is left open and the key in the keychain
// is the current one of n key events that do not fork.
func (h *secHarness) settled(n int) {
	h.t.Helper()
	k := h.ownerKEL()
	if _, pending := h.snapshot().PendingRotation(); pending || h.secrets.has(h.nextAccount()) {
		h.t.Fatalf("a ceremony is left open (prepared: %t, next key: %t)", pending, h.secrets.has(h.nextAccount()))
	}
	if len(k.Events) != n || k.Report.Fork != nil || k.Current() != ownerkey.KeyOf(h.ownerItem()) {
		h.t.Fatalf("%d key events (want %d), fork %v, current key in the keychain: %t", len(k.Events), n, k.Report.Fork,
			k.Current() == ownerkey.KeyOf(h.ownerItem()))
	}
	h.recorded(int64(n - 1))
}

// A rotation that is recorded, but whose key event is not in owner-kel.json
// yet (a crash, a keychain or a disk that refuses a write), leaves the only
// copy of that event in the database: reset must not delete it, and nothing
// may tell the human to destroy the earlier recovery codes. What reset
// advises finishes the ceremony, and the identity then survives the reset.
func TestResetKeepsTheLastKeyEvent(t *testing.T) {
	crash := func(step string) func(*secHarness, *codeHuman, []string) (cmdResult, func()) {
		return func(h *secHarness, hu *codeHuman, args []string) (cmdResult, func()) {
			hu.fault = step
			defer func() { hu.fault = "" }()
			return h.runW(hu, cmdOwner, args), func() {}
		}
	}
	stops := map[string]func(*secHarness, *codeHuman, []string) (cmdResult, func()){
		"crash after the commit":    crash("rotate:committed"),
		"crash after the promotion": crash("promoted"),
		"keychain refuses the key": func(h *secHarness, hu *codeHuman, args []string) (cmdResult, func()) {
			return h.runC(hu, h.refusing(h.ownerAccount()), cmdOwner, args), func() {}
		},
		"file not written": func(h *secHarness, hu *codeHuman, args []string) (cmdResult, func()) {
			unblock := h.blockKELFile()
			return h.runW(hu, cmdOwner, args), unblock
		},
	}
	for name, stop := range stops {
		for _, args := range [][]string{{"rotate"}, {"rotate", "--keep-key"}} {
			t.Run(name+"/"+strings.Join(args, " "), func(t *testing.T) {
				h, hu := wardedOwner(t)
				x := h.snapshot().Owner()
				h.setClock(t0.Add(time.Minute))
				r, repair := stop(h, hu.use(0, 0, 1), args)
				if r.err == nil || strings.Contains(r.out, "Destroy every recovery code") {
					t.Fatalf("the rotation: %v\n%s", r.err, r.out)
				}
				h.setClock(t0.Add(2 * time.Minute))
				r = h.run(cmdReset, nil, "delete everything")
				if r.err == nil || !strings.Contains(r.err.Error(), "warded owner kel export --out FILE") ||
					!strings.Contains(r.err.Error(), "nothing was deleted") {
					t.Fatalf("reset: %v\n%s", r.err, r.out)
				}
				if _, err := os.Stat(h.p.DB()); err != nil {
					t.Fatal(err)
				}
				repair()
				out := filepath.Join(t.TempDir(), "kel.json")
				h.must(cmdOwner, []string{"kel", "export", "--out", out})
				h.settled(2)
				k := h.ownerKEL()
				if !bytes.Equal(mustRead(t, out), k.Bytes) || !bytes.Equal(mustRead(t, h.kelPath()), k.Bytes) {
					t.Fatal("kel export left a file without the last key event")
				}
				h.must(cmdReset, nil, "delete everything")
				h.reinstall()
				r = h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
				if !strings.Contains(r.out, "Reusing your owner identity "+x) || !strings.Contains(r.out, "state 1") {
					t.Fatalf("reuse:\n%s", r.out)
				}
				h.settled(2)
				h.setClock(t0.Add(3 * time.Minute))
				h.mustW(hu.typer(1, 0, 2), cmdOwner, []string{"rotate"})
				h.settled(3)
			})
		}
	}
}

// Any owner command repairs an owner-kel.json that a crash left behind, and
// says then what the interrupted command could not: that the earlier codes
// are to be destroyed.
func TestKELFileRepaired(t *testing.T) {
	h, hu := wardedOwner(t)
	h.setClock(t0.Add(time.Minute))
	hu.fault = "promoted"
	h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	h.setClock(t0.Add(2 * time.Minute))
	if r := h.must(cmdStatus, nil); !strings.Contains(r.out, "owner-kel.json lacks key events") {
		t.Fatalf("status:\n%s", r.out)
	}
	r := h.must(cmdOwner, []string{"renew"})
	if !strings.Contains(r.out, "The recovery codes of earlier states do not count any more: destroy them") ||
		!bytes.Equal(mustRead(t, h.kelPath()), h.ownerKEL().Bytes) {
		t.Fatalf("renew:\n%s", r.out)
	}
	h.must(cmdReset, nil, "delete everything")
}

// reset sees the owner of an install that has no agent yet: a rotation
// prepared by `owner recover` on a new computer, then the identity it keeps.
func TestResetAfterRecoverOnNewComputer(t *testing.T) {
	h, hu := wardedOwner(t)
	kel := filepath.Join(t.TempDir(), "kel.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel})
	n := newAuthHarness(t)
	n.setClock(t0.Add(time.Minute))
	nh := hu.typer(0, 0, 1)
	nh.fault = "rotate:prepared"
	if r := n.runW(nh, cmdOwner, []string{"recover", "--kel", kel}); !errors.Is(r.err, errCrash) {
		t.Fatalf("recover: %v", r.err)
	}
	if r := n.run(cmdReset, nil, "delete everything"); r.err == nil || !strings.Contains(r.err.Error(), "--abandon") {
		t.Fatalf("reset while pending: %v\n%s", r.err, r.out)
	}
	n.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover"})
	n.settled(2)
	r := n.must(cmdReset, nil, "delete everything")
	if !strings.Contains(r.out, "Your owner identity stays in your keychain") || !n.secrets.has(n.ownerAccount()) {
		t.Fatalf("reset:\n%s", r.out)
	}
}

// A database that cannot be read does not stop reset, which then says what
// it could not check.
func TestResetUnreadableDatabase(t *testing.T) {
	h, _ := wardedOwner(t)
	h.restoreDB(bytes.Repeat([]byte{1}, 8192))
	r := h.must(cmdReset, nil, "delete everything")
	if !strings.Contains(r.out, "WARNING: the database cannot be read") || !strings.Contains(r.out, "keep your recovery codes") ||
		!h.secrets.has(h.ownerAccount()) {
		t.Fatalf("reset:\n%s", r.out)
	}
}

// A database restored from before a rotation must never lead to a second
// rotation of the state already left, which would fork the identity: not
// through `owner recover`, not by finishing the rotation it has prepared.
// status names the way out, which works.
func TestRestoredDatabaseNeverForks(t *testing.T) {
	kept := func(h *secHarness, file []byte, item ownerkey.Item) {
		h.t.Helper()
		if !bytes.Equal(mustRead(h.t, h.kelPath()), file) {
			h.t.Fatal("owner-kel.json changed")
		}
		if ownerkey.KeyOf(h.ownerItem()) != ownerkey.KeyOf(item) {
			h.t.Fatal("the owner item changed")
		}
	}
	startAgain := func(h *secHarness, args ...string) {
		h.t.Helper()
		h.must(cmdReset, nil, "delete everything")
		h.reinstall()
		h.mustW(newHuman(), cmdOwner, append([]string{"init", "--warded"}, args...))
		h.settled(2)
		h.must(cmdAgent, []string{"add", "carol"})
		h.must(cmdAgent, []string{"grant", "carol", "--read", alice, "--for", "1h"}, "")
	}

	t.Run("recover", func(t *testing.T) {
		h, hu := wardedOwner(t)
		db, file0 := mustRead(t, h.p.DB()), mustRead(t, h.kelPath())
		h.setClock(t0.Add(time.Minute))
		h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
		file, item := mustRead(t, h.kelPath()), h.ownerItem()

		// The database alone.
		h.restoreDB(db)
		h.setClock(t0.Add(2 * time.Minute))
		r := h.runW(hu.typer(0, 1, 2), cmdOwner, []string{"recover"})
		if r.err == nil || !strings.Contains(r.err.Error(), "there is nothing to recover") ||
			!strings.Contains(r.err.Error(), "`warded reset`, then `warded owner init --warded`") || len(r.dialogs) != 0 {
			t.Fatalf("recover: %v\n%s", r.err, r.out)
		}
		kept(h, file, item)
		r = h.must(cmdStatus, nil)
		if !strings.Contains(r.out, "older than the one recorded") || strings.Contains(r.out, "owner recover") {
			t.Fatalf("status:\n%s", r.out)
		}

		// The key event file too: nothing on the computer shows the rotation
		// but the key itself.
		if err := os.WriteFile(h.kelPath(), file0, 0o600); err != nil {
			t.Fatal(err)
		}
		r = h.runW(hu.typer(0, 1, 2), cmdOwner, []string{"recover"})
		if !errors.Is(r.err, ownerkey.ErrKeyNotCurrent) || !strings.Contains(r.err.Error(), "older than your keychain") {
			t.Fatalf("recover with both restored: %v\n%s", r.err, r.out)
		}
		kept(h, file0, item)
		latest := filepath.Join(t.TempDir(), "latest.json")
		if err := os.WriteFile(latest, file, 0o600); err != nil {
			t.Fatal(err)
		}
		r = h.runW(hu.typer(0, 1, 2), cmdOwner, []string{"recover", "--kel", latest})
		if r.err == nil || !strings.Contains(r.err.Error(), "there is nothing to recover") {
			t.Fatalf("recover --kel: %v\n%s", r.err, r.out)
		}
		startAgain(h, "--kel", latest)
	})

	t.Run("prepared rotation", func(t *testing.T) {
		h, hu := wardedOwner(t)
		h.setClock(t0.Add(time.Minute))
		hu.fault = "rotate:prepared"
		h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
		db := mustRead(t, h.p.DB())
		hu.fault = ""
		h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
		file, item := mustRead(t, h.kelPath()), h.ownerItem()
		h.settled(2)

		h.restoreDB(db)
		h.setClock(t0.Add(2 * time.Minute))
		for _, cmd := range [][]string{{"rotate"}, {"recover"}} {
			r := h.runW(hu.typer(0, 0, 1), cmdOwner, cmd)
			if r.err == nil || !strings.Contains(r.err.Error(), "must not be finished") ||
				!strings.Contains(r.err.Error(), "warded owner rotate --abandon") {
				t.Fatalf("%v: %v\n%s", cmd, r.err, r.out)
			}
		}
		r := h.must(cmdOwner, []string{"rotate", "--abandon"})
		if !strings.Contains(r.out, "Keep every recovery code") || strings.Contains(r.out, "your current codes still count") {
			t.Fatalf("abandon:\n%s", r.out)
		}
		if r := h.run(cmdOwner, []string{"renew"}); r.err == nil || !strings.Contains(r.err.Error(), "older than the one recorded") {
			t.Fatalf("renew: %v", r.err)
		}
		kept(h, file, item)
		startAgain(h)
	})

	// The identity rotated on another computer, whose owner-kel.json was
	// copied here: this computer does not sign, nor replace the file.
	t.Run("newer file", func(t *testing.T) {
		h, hu := wardedOwner(t)
		kel := mustRead(t, h.kelPath())
		n := newAuthHarness(t)
		n.setClock(t0.Add(time.Minute))
		from := filepath.Join(t.TempDir(), "kel.json")
		if err := os.WriteFile(from, kel, 0o600); err != nil {
			t.Fatal(err)
		}
		n.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", from})
		newer := mustRead(t, n.kelPath())
		h.activate()
		if err := os.WriteFile(h.kelPath(), newer, 0o600); err != nil {
			t.Fatal(err)
		}
		h.setClock(t0.Add(2 * time.Minute))
		r := h.run(cmdOwner, []string{"renew"})
		if r.err == nil || !strings.Contains(r.err.Error(), "1 key event of your identity that this database lacks") {
			t.Fatalf("renew: %v", r.err)
		}
		if !bytes.Equal(mustRead(t, h.kelPath()), newer) {
			t.Fatal("the newer owner-kel.json was replaced")
		}
	})
}

// A kept identity is reused from every key event known: an older --kel file
// does not hide a rotation that owner-kel.json has, nor replace it. An older
// file alone is refused, also when the rotation it misses kept the key: the
// keychain records the last event.
func TestReuseWithOlderKeyEvents(t *testing.T) {
	setup := func(t *testing.T) (*secHarness, string, []byte) {
		h, hu := wardedOwner(t)
		kel0 := filepath.Join(t.TempDir(), "kel0.json")
		h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
		h.setClock(t0.Add(time.Minute))
		h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--keep-key"})
		latest := mustRead(t, h.kelPath())
		h.must(cmdReset, nil, "delete everything")
		h.reinstall()
		return h, kel0, latest
	}
	t.Run("merged", func(t *testing.T) {
		h, kel0, latest := setup(t)
		r := h.mustW(newHuman(), cmdOwner, []string{"init", "--warded", "--kel", kel0})
		if !strings.Contains(r.out, "state 1") || !bytes.Equal(mustRead(t, h.kelPath()), latest) {
			t.Fatalf("reuse:\n%s", r.out)
		}
		h.settled(2)
	})
	t.Run("older file alone", func(t *testing.T) {
		h, kel0, latest := setup(t)
		if err := os.Remove(h.kelPath()); err != nil {
			t.Fatal(err)
		}
		item := h.ownerItem()
		for _, args := range [][]string{{"init", "--warded", "--kel", kel0}, {"recover", "--kel", kel0}} {
			r := h.runW(newHuman(), cmdOwner, args)
			if !errors.Is(r.err, ownerkey.ErrKeyNotCurrent) || r.codes != 0 || len(r.dialogs) != 0 ||
				!strings.Contains(r.err.Error(), "end at state 0") || !strings.Contains(r.err.Error(), "lack the event of state 1") ||
				!strings.Contains(r.err.Error(), "with --kel FILE") {
				t.Fatalf("%v: %v\n%s", args, r.err, r.out)
			}
		}
		if _, err := os.Stat(h.kelPath()); err == nil || !reflect.DeepEqual(item, h.ownerItem()) {
			t.Fatal("a refused command wrote something")
		}
		kel1 := filepath.Join(t.TempDir(), "kel1.json")
		if err := os.WriteFile(kel1, latest, 0o600); err != nil {
			t.Fatal(err)
		}
		h.mustW(newHuman(), cmdOwner, []string{"init", "--warded", "--kel", kel1})
		h.settled(2)
	})
}

// While a ceremony is in its dialogs, another command that would sign with
// the owner key, or start a ceremony, is refused: the ceremony then finishes
// on the state it read. Revoking an agent still disables it at once, and the
// rotation does not seal what was revoked meanwhile.
func TestOwnerCommandsExclude(t *testing.T) {
	h, hu := wardedOwner(t)
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", bobChat, "--for", "2h"}, "")
	carol := h.leaf("carol", profile.ActionRead, bobChat)
	h.setClock(t0.Add(time.Minute))
	commands := during(func() {
		for _, args := range [][]string{{"renew"}, {"rotate"}, {"rotate", "--abandon"}, {"recover"}, {"migrate", "--from-warded"},
			{"init", "--warded", "--replace"}} {
			if r := h.runW(hu.typer(0, 1, 2), cmdOwner, args); r.err == nil || !strings.Contains(r.err.Error(), "another warded command") {
				t.Errorf("%v during a rotation: %v", args, r.err)
			}
		}
		if r := h.run(cmdAgent, []string{"grant", "bob", "--read", work, "--for", "1h"}, ""); r.err == nil ||
			!strings.Contains(r.err.Error(), "another warded command") {
			t.Errorf("grant during a rotation: %v", r.err)
		}
		if r := h.run(cmdReset, nil, "delete everything"); r.err == nil || !strings.Contains(r.err.Error(), "nothing was deleted") {
			t.Errorf("reset during a rotation: %v", r.err)
		}
		r := h.run(cmdAgent, []string{"revoke", "carol"})
		if r.err == nil || !strings.Contains(r.err.Error(), "carol is disabled here, but its revocation is not signed yet") ||
			!strings.Contains(r.err.Error(), "run `warded agent revoke carol` again") {
			t.Errorf("revoke during a rotation: %v", r.err)
		}
		if a, _ := h.snapshot().Agent("carol"); a.Status != authstore.AgentRevoked || !h.snapshot().IsRevoked(carol.ID) {
			t.Error("carol is not disabled at once")
		}
	})
	r := h.runC(hu.use(0, 0, 1), func(c *cli) {
		commands(c)
		c.fault = func(step string) error {
			// The next key is stored and nothing names it yet: a command that
			// resolves what a crash left would delete it.
			if step == "rotate:candidate" {
				if r := h.run(cmdOwner, []string{"renew"}); r.err == nil || !h.secrets.has(h.nextAccount()) {
					t.Errorf("renew once the next key is stored: %v, next key left: %t", r.err, h.secrets.has(h.nextAccount()))
				}
			}
			return nil
		}
	}, cmdOwner, []string{"rotate"})
	if r.err != nil {
		t.Fatalf("rotate: %v\n%s", r.err, r.out)
	}
	h.settled(2)
	d, _ := h.snapshot().Delegation(carol.ID)
	s, ok := ownerkey.ParseStatement(authstore.LogDelegation, d.Bytes)
	if seals := h.ownerKEL().Tip().Seals; !ok || len(seals) != 1 || seals[0] == s.Seal() {
		t.Fatalf("seals %v (the revoked permission: %s)", seals, s.Seal())
	}
	if code := h.gateOK("bob", alice, t0.Add(2*time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate: %s", code)
	}
	h.must(cmdAgent, []string{"revoke", "carol"})
	if !h.revokedByStatus(carol.ID) || !ownerkey.Load(keystore.NewMemorySecret(), h.ownerItem()).IsRevoked(carol.ID) {
		t.Fatal("the second revoke did not sign the revocation")
	}
}

// signElsewhere signs a renewal with a copy of the owner key item, as a
// program that does not take the owner lock would.
func (h *secHarness) signElsewhere(it ownerkey.Item) {
	h.t.Helper()
	ctx := context.Background()
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer e.close()
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		h.t.Fatal(err)
	}
	snap, err := as.Snapshot(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	now := h.clock()
	o := ownerkey.Load(keystore.NewMemorySecret(), it)
	if err := o.Sync(snap, now.Unix()); err != nil {
		h.t.Fatal(err)
	}
	st, err := o.SignStatus(o.RenewStatus(snap, now))
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := o.Commit(ctx, as, "owner renew", now.Unix(), []ownerkey.Signed{st}, nil); err != nil {
		h.t.Fatal(err)
	}
}

// When the signing log changes under the dialogs of a ceremony all the same,
// the ceremony stops before it prepares anything: a payload prepared on the
// older log could never be finished. No key is left behind, the codes shown
// are void, and the same recovery codes work next time.
func TestCeremonyRaced(t *testing.T) {
	for _, cmd := range []string{"rotate", "recover"} {
		t.Run(cmd, func(t *testing.T) {
			h, hu := wardedOwner(t)
			it := h.ownerItem()
			if cmd == "recover" {
				if err := h.secrets.open(h.ownerAccount()).Delete(); err != nil {
					t.Fatal(err)
				}
			}
			h.setClock(t0.Add(time.Minute))
			r := h.runC(hu.typer(0, 0, 1), during(func() { h.signElsewhere(it) }), cmdOwner, []string{cmd})
			if r.err == nil || !strings.Contains(r.err.Error(), "are void: destroy them") ||
				!strings.Contains(r.err.Error(), "nothing was signed") {
				t.Fatalf("%s: %v\n%s", cmd, r.err, r.out)
			}
			if _, ok := h.snapshot().PendingRotation(); ok || h.secrets.has(h.nextAccount()) || len(h.ownerKEL().Events) != 1 {
				t.Fatal("something was prepared")
			}
			h.setClock(t0.Add(2 * time.Minute))
			h.mustW(hu.typer(0, 0, 1), cmdOwner, []string{cmd})
			h.settled(2)
		})
	}
	// Prepared, then the log changes: finishing is refused before any code
	// is typed, and --abandon is the way out.
	t.Run("prepared", func(t *testing.T) {
		h, hu := wardedOwner(t)
		h.setClock(t0.Add(time.Minute))
		hu.fault = "rotate:prepared"
		h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
		h.signElsewhere(h.ownerItem())
		h.setClock(t0.Add(2 * time.Minute))
		th := hu.typer(0, 0, 1)
		r := h.runW(th, cmdOwner, []string{"rotate"})
		if r.err == nil || !strings.Contains(r.err.Error(), "nothing was signed") ||
			!strings.Contains(r.err.Error(), "warded owner rotate --abandon") || len(th.answers) != 2 {
			t.Fatalf("finish: %v (%d codes left)\n%s", r.err, len(th.answers), r.out)
		}
	})
}

// The key a ceremony installs is the one its recorded event names, whatever
// is in the next-key item when it is promoted.
func TestPromoteInstallsTheCeremonyKey(t *testing.T) {
	h, hu := wardedOwner(t)
	it := h.ownerItem()
	h.setClock(t0.Add(time.Minute))
	r := h.runC(hu.use(0, 0, 1), func(c *cli) {
		c.fault = func(step string) error {
			if step == "rotate:committed" {
				raw, err := it.Encode()
				if err != nil {
					t.Fatal(err)
				}
				if err := h.secrets.open(h.nextAccount()).Store(raw); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}
	}, cmdOwner, []string{"rotate"})
	if r.err != nil {
		t.Fatalf("rotate: %v\n%s", r.err, r.out)
	}
	h.settled(2)
}
