// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/ownerkey/recovery"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/verifier"
)

// What outlives a fork or a restored backup, and the ways out of both.

// foreignRotations returns a file with n key events: the inception of the
// identity of h, and rotations that whoever has the codes 1 and 2 of state 0
// signed. None declares a key compromised.
func (h *secHarness) foreignRotations(hu *codeHuman, n int) string {
	h.t.Helper()
	var signers []ed25519.PrivateKey
	for _, code := range hu.shown[0][1:3] {
		s, err := recovery.Parse(code)
		if err != nil {
			h.t.Fatal(err)
		}
		signers = append(signers, s.PrivateKey())
	}
	kel := h.ownerKEL()
	k0 := kel.Events[0]
	all, prev := []canonical.Value{k0.Envelope}, k0.ID
	for i := 1; i < n; i++ {
		ev := keylog.Event{Kind: keylog.KindRotation, Identity: kel.X, Sequence: int64(i), Prev: prev,
			Nonce: kelNonce(i), Key: kelDID(kelOpKey(i))}
		ev.Next = keylog.Commit(ev.Nonce, 1, kelDID(kelRotKey(i)))
		all = append(all, keylog.Sign(ev.Value(), append(signers, kelOpKey(i))...))
		prev, signers = keylog.EventID(ev.Value()), []ed25519.PrivateKey{kelRotKey(i)}
	}
	return h.fileOf(canonical.Encode(keylog.Log(all...)))
}

// fileOf writes b to a new file.
func (h *secHarness) fileOf(b []byte) string {
	h.t.Helper()
	out := filepath.Join(h.t.TempDir(), "kel.json")
	if err := os.WriteFile(out, b, 0o600); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// putKEL makes b owner-kel.json, as a restored backup would.
func (h *secHarness) putKEL(b []byte) {
	h.t.Helper()
	if err := os.WriteFile(h.kelPath(), b, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// answers makes the dialogs of a command answer with errs, then approve.
func answers(errs ...error) func(*cli) {
	return func(c *cli) {
		ask, n := c.approve, 0
		c.approve = func(ctx context.Context, title, body string) error {
			if err := ask(ctx, title, body); err != nil {
				return err
			}
			if n++; n <= len(errs) {
				return errs[n-1]
			}
			return nil
		}
	}
}

var errDeclined = errors.New("declined")

// The database is older than the keychain, whose last key event only a file
// kept elsewhere has: `owner recover --kel` writes it to owner-kel.json, so
// that the reset it names keeps the identity.
func TestOlderDatabaseLatestFile(t *testing.T) {
	for _, variant := range []string{"", "--keep-key"} {
		for _, file := range []string{"missing", "older"} {
			t.Run(variant+" "+file, func(t *testing.T) {
				h, hu := wardedOwner(t)
				rotate := []string{"rotate"}
				if variant != "" {
					rotate = append(rotate, variant)
				}
				file0 := mustRead(t, h.kelPath())
				h.setClock(t0.Add(time.Minute))
				h.mustW(hu.use(0, 0, 1), cmdOwner, rotate)
				db1 := mustRead(t, h.p.DB())
				h.setClock(t0.Add(2 * time.Minute))
				h.mustW(hu.use(1, 0, 1), cmdOwner, rotate)
				latest := h.fileOf(mustRead(t, h.kelPath()))
				h.restoreDB(db1)
				h.putKEL(file0)
				if file == "missing" {
					h.loseKELFile()
				}
				h.setClock(t0.Add(3 * time.Minute))

				// No message leads to a reset, which would lose the identity.
				for _, args := range [][]string{{"renew"}, {"rotate"}, {"migrate", "--from-warded"},
					{"kel", "export", "--out", filepath.Join(t.TempDir(), "x")}} {
					r := h.runW(hu.typer(2, 0, 1), cmdOwner, args)
					if r.err == nil || !strings.Contains(r.err.Error(), "`warded owner recover --kel FILE`") ||
						!strings.Contains(r.err.Error(), "Do not run `warded reset` before") {
						t.Fatalf("%v: %v", args, r.err)
					}
				}
				if s := h.must(cmdStatus, nil).out; !strings.Contains(s, "Do not run `warded reset` before") {
					t.Fatalf("status:\n%s", s)
				}
				r := h.run(cmdReset, nil, "delete everything")
				if !errors.Is(r.err, errResetBehind) || strings.Contains(r.out, "offers to reuse it") {
					t.Fatalf("reset: %v\n%s", r.err, r.out)
				}

				r = h.runW(hu.typer(2, 0, 1), cmdOwner, []string{"recover", "--kel", latest})
				if r.err == nil || !strings.Contains(r.err.Error(), "`warded reset`, then `warded owner init --warded`") ||
					!strings.Contains(r.out, "holds the latest key events of your identity now (state 2)") {
					t.Fatalf("recover: %v\n%s", r.err, r.out)
				}
				if !bytes.Equal(mustRead(t, h.kelPath()), mustRead(t, latest)) {
					t.Fatal("owner-kel.json does not hold the latest key events")
				}
				if r := h.run(cmdOwner, []string{"renew"}); r.err == nil || !strings.Contains(r.err.Error(), "`warded reset` then") {
					t.Fatalf("renew: %v", r.err)
				}
				h.must(cmdReset, nil, "delete everything")
				h.reinstall()
				h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
				h.settled(3)
			})
		}
	}
}

// The database is older than the keychain by later statements only, and
// owner-kel.json, missing or older, lacks the last key event, which the
// database has: what the messages name leads out, without a recovery code.
func TestOlderDatabaseHasTheLastEvent(t *testing.T) {
	for _, file := range []string{"missing", "older"} {
		t.Run(file, func(t *testing.T) {
			h, hu := wardedOwner(t)
			file0 := mustRead(t, h.kelPath())
			h.setClock(t0.Add(time.Minute))
			h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
			db, latest := mustRead(t, h.p.DB()), mustRead(t, h.kelPath())
			h.setClock(t0.Add(2 * time.Minute))
			h.must(cmdOwner, []string{"renew"})
			h.restoreDB(db)
			h.putKEL(file0)
			if file == "missing" {
				h.loseKELFile()
			}
			signed := h.signedCount()
			if r := h.run(cmdOwner, []string{"renew"}); r.err == nil || !strings.Contains(r.err.Error(), "`warded reset` then") {
				t.Fatalf("renew: %v", r.err)
			}
			if r := h.run(cmdReset, nil, "delete everything"); !errors.Is(r.err, errResetLastCopy) {
				t.Fatalf("reset: %v", r.err)
			}
			out := filepath.Join(t.TempDir(), "kel.json")
			if r := h.must(cmdOwner, []string{"kel", "export", "--out", out}); r.codes != 0 || len(r.dialogs) != 0 {
				t.Fatalf("export: %d codes, %d dialogs", r.codes, len(r.dialogs))
			}
			if !bytes.Equal(mustRead(t, out), latest) || !bytes.Equal(mustRead(t, h.kelPath()), latest) || h.signedCount() != signed {
				t.Fatal("the export is not the latest key events, or something was signed")
			}
			h.must(cmdReset, nil, "delete everything")
			h.reinstall()
			h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
			h.settled(2)
		})
	}
}

// A reset that cannot read the keychain says, before the confirmation, what it
// could not check.
func TestResetLockedKeychainWarns(t *testing.T) {
	h, _ := wardedOwner(t)
	const warning = "your keychain could not be read"
	r := h.runC(newHuman(), h.lockedOwner(), cmdReset, nil, "no")
	if r.err == nil || !strings.Contains(r.out, warning) {
		t.Fatalf("reset: %v\n%s", r.err, r.out)
	}
	if r = h.run(cmdReset, nil, "no"); r.err == nil || strings.Contains(r.out, warning) {
		t.Fatalf("reset with a readable keychain: %v\n%s", r.err, r.out)
	}
}

// Two rotations that kept the first key as a past one: what it signed still
// counts, so the gate must not present the statuses of a key that does not.
func TestGateSoftFork(t *testing.T) {
	h, hu := wardedOwner(t)
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--soft"})
	h.must(cmdOwner, []string{"kel", "import", h.foreignRotations(hu, 2)})
	h.wantBlocked(3)
	if code := h.gateOK("bob", alice, h.clock()); code != profile.CodeOK {
		t.Fatalf("gate: %s", code)
	}
	if r := h.must(cmdAgent, []string{"show", "bob"}); strings.Contains(r.out, "DOES NOT COUNT") {
		t.Fatalf("show:\n%s", r.out)
	}
}

// The same for the statuses of an agreement bundle.
func TestBundleSoftFork(t *testing.T) {
	h, hu := wardedOwner(t)
	path, _, _ := h.agreementFile("Deal")
	h.must(cmdAgreement, []string{"add", path})
	h.must(cmdAgent, []string{"consent", "bob", "--agreement", "Deal"})
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--soft"})
	h.must(cmdOwner, []string{"kel", "import", h.foreignRotations(hu, 2)})
	h.wantBlocked(3)
	out := filepath.Join(t.TempDir(), "deal.json")
	h.must(cmdAgreement, []string{"bundle", "Deal", "--out", out})
	res, err := verifier.Verify(mustRead(t, out), ownerkey.Timestamp(h.clock()))
	if err != nil || res.Verdict != verifier.Valid {
		t.Fatalf("bundle: %v %s %v", err, res.Verdict, res.Error)
	}
}

// A competing branch too long for one log with what is held: what proves the
// fork is stored, and a file that holds it all is never overwritten.
func TestLongFork(t *testing.T) {
	h, hu := wardedOwner(t)
	b := mustRead(t, h.foreignRotations(hu, keylog.MaxEvents))
	long := h.fileOf(b)
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	signed := h.signedCount()
	h.setClock(t0.Add(3 * time.Minute))
	renew := func() cmdResult {
		h.putKEL(b)
		return h.run(cmdOwner, []string{"renew"})
	}
	h.approve = errDeclined
	for name, find := range map[string]func() cmdResult{
		"kel import": func() cmdResult { return h.run(cmdOwner, []string{"kel", "import", long}) },
		"recover":    func() cmdResult { return h.runW(hu.typer(1, 0, 1), cmdOwner, []string{"recover", "--kel", long}) },
		"agreement add": func() cmdResult {
			return h.run(cmdAgreement, []string{"add", h.agreementWith("Deal", bundleEvents(t, long)...)})
		},
		"owner-kel.json": renew,
	} {
		file := mustRead(t, h.kelPath())
		r := find()
		if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || len(r.dialogs) != 1 || h.signedCount() != signed || len(h.ownerKEL().Events) != 2 {
			t.Fatalf("%s, declined: %v, %d dialogs\n%s", name, r.err, len(r.dialogs), r.out)
		}
		if name == "owner-kel.json" && !bytes.Equal(mustRead(t, h.kelPath()), b) {
			t.Fatal("the evidence was overwritten")
		}
		h.putKEL(file)
	}

	h.approve = nil
	r := renew()
	if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || len(r.dialogs) != 1 || h.signedCount() != signed {
		t.Fatalf("approved: %v, %d dialogs\n%s", r.err, len(r.dialogs), r.out)
	}
	wantIn(t, r.out, "The other branch is too long to be held whole: 254 events of it are left out")
	h.wantBlocked(3)
	// The whole branch, which the database does not hold, is kept.
	kept, err := filepath.Glob(filepath.Join(h.p.DataDir, "owner-kel-other-*.json"))
	if err != nil || len(kept) != 1 || !bytes.Equal(mustRead(t, kept[0]), b) {
		t.Fatalf("kept %v, %v", kept, err)
	}
	if r := h.run(cmdOwner, []string{"kel", "import", long}); r.err != nil || len(r.dialogs) != 0 {
		t.Fatalf("again: %v, %d dialogs", r.err, len(r.dialogs))
	}
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	h.settled(1)
}

// The keychain records the fork: no older copy of the files makes this
// computer sign with the identity again.
func TestForkRecordedInKeychain(t *testing.T) {
	refused := func(t *testing.T, h *secHarness, hu *codeHuman, says string, all ...[]string) {
		t.Helper()
		for _, args := range all {
			signed := h.ownerItem().LogLen
			r := h.runW(hu, cmdOwner, args)
			if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !strings.Contains(r.err.Error(), says) || len(r.dialogs) != 0 || r.codes != 0 ||
				h.ownerItem().LogLen != signed {
				t.Fatalf("%v: %v, %d dialogs\n%s", args, r.err, len(r.dialogs), r.out)
			}
		}
	}
	forget := func(h *secHarness) {
		h.must(cmdReset, []string{"--forget-owner"}, "delete everything")
		h.reinstall()
		h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
		if h.ownerItem().Forked {
			h.t.Fatal("the new identity is blocked")
		}
		h.settled(1)
	}
	t.Run("reset, then an older file", func(t *testing.T) {
		h, hu, theirs := forkedOwner(t)
		mine := mustRead(t, h.kelPath())
		h.blockedBy(theirs)
		h.must(cmdReset, nil, "delete everything")
		h.reinstall()
		h.putKEL(mine)
		refused(t, h, hu.typer(1, 0, 1), "`warded reset --forget-owner`", []string{"init", "--warded"},
			[]string{"init", "--warded", "--kel", h.fileOf(mine)}, []string{"recover", "--kel", h.fileOf(mine)})
		h.loseKELFile()
		refused(t, h, hu.typer(1, 0, 1), "`warded reset --forget-owner`", []string{"init", "--warded", "--kel", h.fileOf(mine)})
		forget(h)
	})
	t.Run("database and file restored", func(t *testing.T) {
		h, hu, theirs := forkedOwner(t)
		db, mine := mustRead(t, h.p.DB()), mustRead(t, h.kelPath())
		h.blockedBy(theirs)
		h.restoreDB(db)
		h.putKEL(mine)
		h.setClock(t0.Add(5 * time.Minute))
		refused(t, h, hu.typer(1, 0, 1), "`warded reset --forget-owner`", []string{"renew"}, []string{"rotate"}, []string{"recover"},
			[]string{"kel", "export", "--out", filepath.Join(t.TempDir(), "x")})
		s := h.must(cmdStatus, nil).out
		wantIn(t, s, "your keychain records that the key events of your owner identity fork")
		r := h.must(cmdReset, nil, "delete everything")
		if strings.Contains(r.out, "offers to reuse it") {
			t.Fatalf("reset:\n%s", r.out)
		}
		h.reinstall()
		refused(t, h, hu.typer(1, 0, 1), "`warded reset --forget-owner`", []string{"init", "--warded"})
		forget(h)
	})
	// The same database, which the keychain's log head does not tell to be
	// older: the move still works, and signs nothing with the old identity.
	t.Run("only the record", func(t *testing.T) {
		h, hu, _ := forkedOwner(t)
		it := h.ownerItem()
		it.Forked = true
		h.putItem(it)
		x := h.snapshot().Owner()
		h.setClock(t0.Add(5 * time.Minute))
		refused(t, h, hu.typer(1, 0, 1), "`warded owner migrate --from-warded`", []string{"renew"}, []string{"rotate"}, []string{"recover"})
		if r := h.run(cmdAgent, []string{"grant", "bob", "--read", work, "--for", "1h"}, ""); !errors.Is(r.err, ownerkey.ErrOwnerKEL) {
			t.Fatalf("grant: %v", r.err)
		}
		byX := func() (n int) {
			for _, s := range h.snapshot().Statuses {
				if s.Issuer == x {
					n++
				}
			}
			return n
		}
		n := byX()
		h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded", "--revoke-old"})
		h.settled(1)
		if h.ownerItem().Forked || byX() != n {
			t.Fatal("the new identity is blocked, or the old one signed")
		}
	})
	// Replaced by an external owner: a reset does not say that it can be your
	// owner again.
	t.Run("replaced", func(t *testing.T) {
		h, _, _ := forkedOwner(t)
		it := h.ownerItem()
		it.Forked = true
		h.putItem(it)
		h.must(cmdOwner, []string{"init", "--did", newKELChain().x, "--replace"})
		if r := h.must(cmdReset, nil, "delete everything"); strings.Contains(r.out, "reuse") {
			t.Fatalf("reset:\n%s", r.out)
		}
	})
	// A crash between the database and the keychain: the next command records
	// the fork.
	t.Run("crash", func(t *testing.T) {
		h, _, theirs := forkedOwner(t)
		hu := newHuman()
		hu.fault = "fork:stored"
		h.runW(hu, cmdOwner, []string{"kel", "import", theirs})
		if h.ownerItem().Forked {
			t.Fatal("the scenario: the keychain has it already")
		}
		if r := h.run(cmdOwner, []string{"renew"}); !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !h.ownerItem().Forked {
			t.Fatalf("renew: %v, recorded %v", r.err, h.ownerItem().Forked)
		}
	})
}

// What this computer's own branch declared compromised is not moved.
func TestBlockedOwnerMovesOwnCompromised(t *testing.T) {
	for _, lost := range []bool{false, true} {
		h, hu, _ := forkedOwner(t, "--soft")
		h.must(cmdAgent, []string{"add", "carol"})
		h.must(cmdAgent, []string{"grant", "carol", "--read", work, "--for", "2h"}, "")
		h.setClock(t0.Add(4 * time.Minute))
		h.mustW(hu.use(1, 0, 1), cmdOwner, []string{"rotate", "--compromised"})
		h.must(cmdOwner, []string{"kel", "import", h.foreignRotations(hu, 2)})
		if lost {
			h.loseOwnerKey()
		}
		h.setClock(t0.Add(5 * time.Minute))
		r := h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
		_, dead, ok := strings.Cut(r.dialogs[0], "NOT moved, because they do not count any more")
		if !ok || !strings.Contains(dead, "carol") {
			t.Fatalf("lost %v:\n%s", lost, r.dialogs[0])
		}
		h.settled(1)
		for _, d := range h.snapshot().Delegations {
			if d.Issuer == h.snapshot().Owner() && d.Agent == "carol" {
				t.Fatalf("lost %v: the move signed the permission of carol again", lost)
			}
		}
	}
}

// The fork is only in owner-kel.json, which the move replaces: it stops when
// the evidence is declined, and otherwise goes on as for a blocked owner.
func TestMigrateFileFork(t *testing.T) {
	h, _, theirs := forkedOwner(t)
	h.putKEL(mustRead(t, theirs))
	x, before := h.snapshot().Owner(), len(h.snapshot().Log)
	h.setClock(t0.Add(4 * time.Minute))
	for _, args := range [][]string{{"migrate", "--from-warded"}, {"migrate", "--from-warded", "--revoke-old"}} {
		r := h.runC(newHuman(), answers(errDeclined), cmdOwner, args)
		if r.err == nil || !strings.Contains(r.err.Error(), "approve storing the other rotation") || len(r.dialogs) != 1 || h.snapshot().Owner() != x || len(h.snapshot().Log) != before ||
			!bytes.Equal(mustRead(t, h.kelPath()), mustRead(t, theirs)) {
			t.Fatalf("%v: %v, %d dialogs\n%s", args, r.err, len(r.dialogs), r.out)
		}
	}
	r := h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded", "--revoke-old"})
	if len(r.dialogs) != 2 {
		t.Fatalf("%d dialogs", len(r.dialogs))
	}
	wantIn(t, r.dialogs[0], "import key events that fork?")
	wantIn(t, r.dialogs[1], "WARNING: the key events of the old owner fork",
		"the key events of the old owner fork: no revocation can be signed with it")
	h.settled(1)
	if len(h.heldKeyEvents(x)) != 3 {
		t.Fatalf("%d events of the old owner", len(h.heldKeyEvents(x)))
	}
}

// A third branch, only in owner-kel.json, of an owner who is blocked already:
// no command overwrites it, and none loses it.
func TestBlockedOwnerThirdBranch(t *testing.T) {
	h, hu, theirs := forkedOwner(t)
	h.blockedBy(theirs)
	third := mustRead(t, h.foreignRotations(hu, 2))
	h.putKEL(third)
	h.setClock(t0.Add(4 * time.Minute))
	for _, args := range [][]string{{"renew"}, {"rotate"}, {"recover"}} {
		if r := h.runW(hu.typer(1, 0, 1), cmdOwner, args); !errors.Is(r.err, ownerkey.ErrOwnerKEL) {
			t.Fatalf("%v: %v", args, r.err)
		}
		if !bytes.Equal(mustRead(t, h.kelPath()), third) {
			t.Fatalf("%v overwrote the third branch", args)
		}
	}
	h.must(cmdOwner, []string{"kel", "import", h.fileOf(third)})
	h.wantBlocked(4)
}

// A move with --revoke-old that stopped once the permissions were revoked,
// then the fork: the move, run again, still signs them again.
func TestMigrateInterruptedThenFork(t *testing.T) {
	h, _, theirs := forkedOwner(t)
	h.setClock(t0.Add(4 * time.Minute))
	hu := newHuman()
	hu.fault = "migrate:revoked"
	if r := h.runW(hu, cmdOwner, []string{"migrate", "--from-warded", "--revoke-old"}); !errors.Is(r.err, errCrash) {
		t.Fatalf("migrate: %v\n%s", r.err, r.out)
	}
	h.must(cmdOwner, []string{"kel", "import", theirs})
	h.setClock(t0.Add(5 * time.Minute))
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded", "--revoke-old"})
	h.settled(1)
	if code := h.gateOK("bob", alice, h.clock()); code != profile.CodeOK {
		t.Fatalf("gate for bob: %s", code)
	}
}

// Revoked while blocked, then the database restored: the keychain still says
// so, and the move does not sign the permission again.
func TestBlockedRevocationOutlivesDatabase(t *testing.T) {
	h, _, theirs := forkedOwner(t, "--soft")
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", work, "--for", "2h"}, "")
	h.blockedBy(theirs)
	db := mustRead(t, h.p.DB())
	r := h.must(cmdAgent, []string{"revoke", "carol"})
	if strings.Contains(r.out, "only this computer's database") {
		t.Fatalf("revoke:\n%s", r.out)
	}
	h.restoreDB(db)
	h.setClock(t0.Add(5 * time.Minute))
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	for _, d := range h.snapshot().Delegations {
		if d.Issuer == h.snapshot().Owner() && d.Agent == "carol" {
			t.Fatal("the move signed a revoked permission again")
		}
	}

	// Only the keychain shows the fork: the same.
	h, _, _ = forkedOwner(t, "--soft")
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", work, "--for", "2h"}, "")
	it := h.ownerItem()
	it.Forked = true
	h.putItem(it)
	db = mustRead(t, h.p.DB())
	if r := h.run(cmdAgent, []string{"revoke", "carol"}); !errors.Is(r.err, ownerkey.ErrOwnerKEL) {
		t.Fatalf("revoke: %v", r.err)
	}
	h.restoreDB(db)
	h.setClock(t0.Add(5 * time.Minute))
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	for _, d := range h.snapshot().Delegations {
		if d.Issuer == h.snapshot().Owner() && d.Agent == "carol" {
			t.Fatal("the move signed a revoked permission again")
		}
	}

	// Without the key, only the database can tell.
	h, _, theirs = forkedOwner(t)
	h.blockedBy(theirs)
	h.loseOwnerKey()
	wantIn(t, h.must(cmdAgent, []string{"revoke", "bob"}).out, "only this computer's database holds the revocation")
}

// Before the code, a revocation that cannot be signed promises nothing to
// anyone else.
func TestBlockedOwnerRevokeText(t *testing.T) {
	h, _, theirs := forkedOwner(t, "--soft")
	path, _, _ := h.agreementFile("Deal")
	h.must(cmdAgreement, []string{"add", path})
	h.must(cmdAgent, []string{"consent", "bob", "--agreement", "Deal"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", work, "--for", "5m"}, "")
	h.blockedBy(theirs)
	h.setClock(t0.Add(10 * time.Minute))
	r := h.must(cmdAgent, []string{"revoke", "bob"})
	for _, promise := range []string{"no longer count as accepted", "covers the past", "including for the past"} {
		if strings.Contains(r.out, promise) {
			t.Errorf("%q in:\n%s", promise, r.out)
		}
	}
	wantIn(t, r.out, "no revocation can be signed: this disables bob on this computer only", "no signed revocation tells them")
}

// The same when only owner-kel.json, or the keychain, shows the fork.
func TestUnstoredForkRevokeText(t *testing.T) {
	for _, only := range []string{"file", "keychain"} {
		h, _, theirs := forkedOwner(t)
		if only == "file" {
			h.putKEL(mustRead(t, theirs))
		} else {
			it := h.ownerItem()
			it.Forked = true
			h.putItem(it)
		}
		h.approve = errDeclined
		r := h.run(cmdAgent, []string{"revoke", "bob"})
		if !errors.Is(r.err, ownerkey.ErrOwnerKEL) {
			t.Fatalf("%s: %v\n%s", only, r.err, r.out)
		}
		wantIn(t, r.out, "no revocation can be signed: this disables bob on this computer only")
	}
}

// The commands that find the fork of owner-kel.json, and sign nothing or
// replace the owner, offer to store it too; then the ways out work.
func TestFileForkOffered(t *testing.T) {
	pending := func(t *testing.T) (*secHarness, *codeHuman) {
		h, hu, theirs := forkedOwner(t)
		hu.fault = "rotate:prepared"
		h.runW(hu.use(1, 0, 1), cmdOwner, []string{"rotate"})
		hu.fault = ""
		if _, ok := h.snapshot().PendingRotation(); !ok {
			t.Fatal("no rotation is prepared")
		}
		h.putKEL(mustRead(t, theirs))
		return h, hu
	}
	for _, args := range [][]string{{"rotate"}, {"migrate", "--from-warded"}} {
		t.Run("pending "+args[0], func(t *testing.T) {
			h, hu := pending(t)
			h.approve = errDeclined
			r := h.runW(hu.typer(1, 0, 1), cmdOwner, args)
			if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || len(r.dialogs) != 1 || !strings.Contains(r.err.Error(), "rotate --abandon") ||
				len(h.ownerKEL().Events) != 2 {
				t.Fatalf("declined: %v, %d dialogs\n%s", r.err, len(r.dialogs), r.out)
			}
			h.approve = nil
			r = h.runW(hu.typer(1, 0, 1), cmdOwner, args)
			if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || len(r.dialogs) != 1 || !strings.Contains(r.err.Error(), "rotate --abandon") {
				t.Fatalf("approved: %v, %d dialogs\n%s", r.err, len(r.dialogs), r.out)
			}
			h.wantBlocked(3)
			h.must(cmdOwner, []string{"rotate", "--abandon"})
			h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
			h.settled(1)
		})
	}
	t.Run("kel export", func(t *testing.T) {
		h, _, theirs := forkedOwner(t)
		h.putKEL(mustRead(t, theirs))
		out := filepath.Join(t.TempDir(), "x.json")
		h.approve = errDeclined
		r := h.run(cmdOwner, []string{"kel", "export", "--out", out})
		if _, err := os.Stat(out); !errors.Is(r.err, ownerkey.ErrOwnerKEL) || len(r.dialogs) != 1 || err == nil {
			t.Fatalf("declined: %v, %d dialogs", r.err, len(r.dialogs))
		}
		h.approve = nil
		h.must(cmdOwner, []string{"kel", "export", "--out", out})
		h.wantBlocked(3)
		if !bytes.Equal(mustRead(t, out), h.ownerKEL().Bytes) {
			t.Fatal("the export lacks the fork")
		}
	})
	t.Run("init --did", func(t *testing.T) {
		h, _, theirs := forkedOwner(t)
		h.putKEL(mustRead(t, theirs))
		x := h.snapshot().Owner()
		other := newKELChain().x
		h.approve = errDeclined
		r := h.run(cmdOwner, []string{"init", "--did", other, "--replace"})
		if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || strings.Contains(r.err.Error(), "could not be written") || h.snapshot().Owner() != x {
			t.Fatalf("declined: %v\n%s", r.err, r.out)
		}
		h.approve = nil
		h.must(cmdOwner, []string{"init", "--did", other, "--replace"})
		if h.snapshot().Owner() != other || len(h.heldKeyEvents(x)) != 3 {
			t.Fatalf("owner %s, %d events of the old one", h.snapshot().Owner(), len(h.heldKeyEvents(x)))
		}
	})
}

// A reset of a blocked owner says what it leaves, and the way out before it.
func TestResetBlockedOwnerText(t *testing.T) {
	h, _, theirs := forkedOwner(t)
	h.blockedBy(theirs)
	r := h.run(cmdReset, nil, "no")
	wantIn(t, r.out, "`warded owner migrate --from-warded` moves to a new identity", "after this command it cannot")
	r = h.must(cmdReset, nil, "delete everything")
	wantIn(t, r.out, "stays in your keychain, BLOCKED", "'warded reset --forget-owner' removes it")
	if strings.Contains(r.out, "offers to reuse it") {
		t.Fatalf("reset:\n%s", r.out)
	}
}

// The hints of status and show name nothing that a blocked owner is refused.
func TestBlockedOwnerHints(t *testing.T) {
	h, _, theirs := forkedOwner(t)
	h.blockedBy(theirs)
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.audit.Append(context.Background(), audit.KindAuthorityDenied,
		"code=E_REVOCATION_STALE tool=get_messages agent=bob phase=first request=r1 record=-"); err != nil {
		t.Fatal(err)
	}
	e.close()
	s := h.must(cmdStatus, nil).out
	wantIn(t, s, "1 refused call in the last hour (latest: E_REVOCATION_STALE from bob)")
	show := h.must(cmdAgent, []string{"show", "bob"}).out
	wantIn(t, show, "DOES NOT COUNT ANY MORE")
	for _, hint := range []string{"--refresh", "owner renew", "sign it again with"} {
		if strings.Contains(s, hint) || strings.Contains(show, hint) {
			t.Errorf("%q, which is refused, in:\n%s\n%s", hint, s, show)
		}
	}
}

// The same for a permission that still counts, but lacks an identifier.
func TestBlockedOwnerAliasHint(t *testing.T) {
	h, hu := wardedOwner(t)
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--soft"})
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB.Exec(`CREATE TABLE IF NOT EXISTS whatsmeow_lid_map (lid TEXT PRIMARY KEY, pn TEXT UNIQUE NOT NULL);
		INSERT INTO whatsmeow_lid_map (lid, pn) VALUES ('123456789012345', '` + strings.TrimSuffix(alice, "@s.whatsapp.net") + `')`); err != nil {
		t.Fatal(err)
	}
	e.close()
	wantIn(t, h.must(cmdStatus, nil).out, "run `warded agent grant bob --refresh`")
	h.must(cmdOwner, []string{"kel", "import", h.foreignRotations(hu, 2)})
	if s := h.must(cmdStatus, nil).out; strings.Contains(s, "--refresh") || !strings.Contains(s, "BLOCKED") {
		t.Fatalf("status:\n%s", s)
	}
}

// A blocked owner whose database is older than the keychain has one way out.
func TestBlockedMigrateOlderDatabase(t *testing.T) {
	h, hu, theirs := forkedOwner(t)
	h.blockedBy(theirs)
	db := mustRead(t, h.p.DB())
	h.must(cmdOwner, []string{"kel", "import", h.foreignRotations(hu, 2)})
	h.restoreDB(db)
	h.setClock(t0.Add(5 * time.Minute))
	r := h.runW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	if r.err == nil || !strings.Contains(r.err.Error(), "start over with a new identity: `warded reset --forget-owner`") {
		t.Fatalf("migrate: %v\n%s", r.err, r.out)
	}
}
