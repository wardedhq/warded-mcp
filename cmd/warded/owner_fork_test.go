// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// Forks of the owner's own identity: what a command that finds one does
// (evidence stored on approval), what a blocked owner can still do, and the
// way out.

// forkedOwner is wardedOwner, rotated once with args, and a file with the
// rotation that someone else signed from state 0.
func forkedOwner(t *testing.T, args ...string) (h *secHarness, hu *codeHuman, theirs string) {
	t.Helper()
	h, hu = wardedOwner(t)
	kel0 := filepath.Join(t.TempDir(), "kel0.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, append([]string{"rotate"}, args...))
	theirs = h.rotatedElsewhere(hu.typer(0, 1, 2), kel0)
	h.setClock(t0.Add(3 * time.Minute))
	return h, hu, theirs
}

// rotatedElsewhere takes control of the identity of the file kel on another
// computer, with the codes of hu, and returns a file with its key events.
func (h *secHarness) rotatedElsewhere(hu *codeHuman, kel string) string {
	h.t.Helper()
	n := newAuthHarness(h.t)
	defer h.activate()
	n.setClock(t0.Add(2 * time.Minute))
	n.mustW(hu, cmdOwner, []string{"recover", "--kel", kel})
	out := filepath.Join(h.t.TempDir(), "theirs.json")
	n.must(cmdOwner, []string{"kel", "export", "--out", out})
	return out
}

// blockedBy imports the fork of the file, approved.
func (h *secHarness) blockedBy(theirs string) {
	h.t.Helper()
	h.must(cmdOwner, []string{"kel", "import", theirs})
	h.wantBlocked(3)
}

// wantBlocked fails unless n key events that fork are held, in the database,
// in owner-kel.json and in the signing log, whose head the keychain has.
func (h *secHarness) wantBlocked(n int) {
	h.t.Helper()
	k, snap := h.ownerKEL(), h.snapshot()
	if len(k.Events) != n || k.Report.Fork == nil {
		h.t.Fatalf("%d key events, fork %v", len(k.Events), k.Report.Fork)
	}
	if !bytes.Equal(mustRead(h.t, h.kelPath()), k.Bytes) {
		h.t.Fatal("owner-kel.json does not hold the fork")
	}
	for _, ev := range k.Events {
		if !slices.ContainsFunc(snap.Log, func(l authstore.LogEntry) bool { return l.ObjectID == ev.ID }) {
			h.t.Fatalf("event %s is not in the signing log", ev.ID)
		}
	}
	if head, _ := snap.LogHead(); h.secrets.has(h.ownerAccount()) && !bytes.Equal(h.ownerItem().LogHead, head) {
		h.t.Fatal("the keychain does not have the head of the signing log")
	}
}

// signedCount is how much the owner signed here.
func (h *secHarness) signedCount() int {
	h.t.Helper()
	n := 0
	for _, l := range h.snapshot().Log {
		if l.Kind != authstore.LogKeyEvent {
			n++
		}
	}
	return n
}

// bundleEvents returns the key events of a file, for an agreement bundle.
func bundleEvents(t *testing.T, path string) []canonical.Value {
	t.Helper()
	envs, err := ownerkey.ParseKELFile(mustRead(t, path))
	if err != nil {
		t.Fatal(err)
	}
	var out []canonical.Value
	for _, b := range envs {
		out = append(out, mustPayload(t, b))
	}
	return out
}

// Each command that finds a fork shows both branches and asks. Declined:
// nothing is stored, and this computer goes on as before. Approved: the
// fork is held, and the identity signs nothing any more.
func TestForkFound(t *testing.T) {
	type run func(h *secHarness, hu *codeHuman, theirs string) cmdResult
	owner := func(args ...string) run {
		return func(h *secHarness, hu *codeHuman, theirs string) cmdResult {
			return h.runW(hu.typer(1, 0, 1), cmdOwner, append(args, theirs))
		}
	}
	inFile := func(cmd func(context.Context, *cli, []string) error, args ...string) run {
		return func(h *secHarness, hu *codeHuman, theirs string) cmdResult {
			if err := os.WriteFile(h.kelPath(), mustRead(h.t, theirs), 0o600); err != nil {
				h.t.Fatal(err)
			}
			return h.runW(hu.typer(1, 0, 1), cmd, args, "")
		}
	}
	for name, tc := range map[string]struct {
		run    run
		inFile bool   // owner-kel.json was replaced by the other branch
		done   bool   // the command does what was asked once approved
		says   string // the error when declined
	}{
		"kel import": {run: owner("kel", "import"), done: true, says: "still signs with them"},
		"recover":    {run: owner("recover", "--kel"), says: "still signs with them"},
		"agreement add": {run: func(h *secHarness, _ *codeHuman, theirs string) cmdResult {
			return h.run(cmdAgreement, []string{"add", h.agreementWith("Deal", bundleEvents(h.t, theirs)...)})
		}, says: "the agreement was not added"},
		"renew":  {run: inFile(cmdOwner, "renew"), inFile: true, says: "Nothing was signed: the owner-kel.json"},
		"rotate": {run: inFile(cmdOwner, "rotate"), inFile: true, says: "Nothing was signed: the owner-kel.json"},
		"grant": {run: inFile(cmdAgent, "grant", "bob", "--read", work, "--for", "1h"), inFile: true,
			says: "Nothing was signed: the owner-kel.json"},
	} {
		t.Run(name, func(t *testing.T) {
			h, hu, theirs := forkedOwner(t)
			mine, item, signed, file := h.ownerKEL(), h.ownerItem(), h.signedCount(), mustRead(t, h.kelPath())

			h.approve = errors.New("declined")
			r := tc.run(h, hu, theirs)
			if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !strings.Contains(r.err.Error(), tc.says) || len(r.dialogs) != 1 {
				t.Fatalf("declined: %v, %d dialogs\n%s", r.err, len(r.dialogs), r.out)
			}
			wantIn(t, r.dialogs[0], "warded: import key events that fork?", "Fork at sequence 1", "signs nothing with this identity",
				"owner migrate --from-warded", mine.Tip().Key)
			wantIn(t, r.out, "They fork at sequence 1", "were not stored as evidence", mine.Tip().Key)
			if k := h.ownerKEL(); !bytes.Equal(k.Bytes, mine.Bytes) || h.signedCount() != signed ||
				ownerkey.KeyOf(h.ownerItem()) != ownerkey.KeyOf(item) || len(h.snapshot().Agreements) != 0 {
				t.Fatal("something was stored or signed")
			}
			if tc.inFile {
				if err := os.WriteFile(h.kelPath(), file, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			h.approve = nil
			h.must(cmdOwner, []string{"renew"}) // as before
			signed = h.signedCount()

			h.setClock(t0.Add(4 * time.Minute))
			r = tc.run(h, hu, theirs)
			if tc.done != (r.err == nil) || len(r.dialogs) != 1 || r.err != nil && !strings.Contains(r.err.Error(),
				"nothing can be signed with it any more: move to a new identity") {
				t.Fatalf("approved: %v, %d dialogs\n%s", r.err, len(r.dialogs), r.out)
			}
			wantIn(t, r.out, "Imported 1 key event", "signs nothing with this identity any more", "warded agent revoke NAME")
			h.wantBlocked(3)
			if h.signedCount() != signed || len(h.snapshot().Agreements) != 0 {
				t.Fatal("something was signed or added")
			}
		})
	}
}

// A blocked owner signs nothing, whatever the command; none asks for a code
// or an approval first. What is about the past still works, and status and
// show explain the state.
func TestBlockedOwner(t *testing.T) {
	h, hu, theirs := forkedOwner(t)
	if code := h.gateOK("bob", alice, h.clock()); code != profile.CodeOK {
		t.Fatalf("gate before: %s", code)
	}
	path, _, _ := h.agreementFile("Deal")
	h.must(cmdAgreement, []string{"add", path})
	h.blockedBy(theirs)
	if code := h.gateOK("bob", alice, h.clock()); code == profile.CodeOK {
		t.Fatal("the gate accepts a permission of a forked owner")
	}
	log := len(h.snapshot().Log)
	h.setClock(t0.Add(5 * time.Minute))
	type c struct {
		cmd  func(context.Context, *cli, []string) error
		args []string
	}
	for _, c := range []c{
		{cmdAgent, []string{"grant", "bob", "--read", work, "--for", "1h"}},
		{cmdAgent, []string{"grant", "bob", "--refresh"}},
		{cmdAgent, []string{"consent", "bob", "--agreement", "Deal"}},
		{cmdOwner, []string{"renew"}},
		{cmdOwner, []string{"rotate"}},
		{cmdOwner, []string{"rotate", "--soft"}},
		{cmdOwner, []string{"rotate", "--keep-key"}},
		{cmdOwner, []string{"rotate", "--compromised"}},
		{cmdOwner, []string{"recover"}},
		{cmdOwner, []string{"recover", "--kel", theirs}},
		{cmdOwner, []string{"init", "--warded", "--replace"}},
	} {
		th := hu.typer(1, 0, 1)
		r := h.runW(th, c.cmd, c.args, "")
		if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !strings.Contains(r.err.Error(), "`warded owner migrate --from-warded`") ||
			len(r.dialogs) != 0 || r.codes != 0 || len(th.answers) != 2 {
			t.Errorf("%v: %v, %d dialogs, %d codes\n%s", c.args, r.err, len(r.dialogs), r.codes, r.out)
		}
	}
	if len(h.snapshot().Log) != log {
		t.Fatal("something was signed")
	}

	// Again: nothing new to store.
	if r := h.must(cmdOwner, []string{"kel", "import", theirs}); len(r.dialogs) != 0 || !strings.Contains(r.out, "already held") {
		t.Fatalf("import again: %d dialogs\n%s", len(r.dialogs), r.out)
	}
	r := h.must(cmdStatus, nil)
	wantIn(t, r.out, "your owner identity is BLOCKED: your identity has two rotations at sequence 1", "warded owner migrate --from-warded",
		"warded agent revoke NAME")
	for _, refused := range []string{"owner renew", "--refresh", "owner recover", "owner rotate"} {
		if strings.Contains(r.out, refused) {
			t.Errorf("status names %q, which is refused:\n%s", refused, r.out)
		}
	}
	r = h.must(cmdOwner, []string{"show"})
	wantIn(t, r.out, "State:                 BLOCKED", "Current key:           none", "Fork at sequence 1", "Branch 2:",
		"What still works:", "of 88")

	// The evidence, for others.
	out := filepath.Join(t.TempDir(), "fork.json")
	r = h.must(cmdOwner, []string{"kel", "export", "--out", out})
	if res := keylog.VerifyKeyEvents(mustRead(t, out)); res.Verdict != keylog.Indeterminate || res.Error == nil ||
		*res.Error != keylog.EKELDuplicity || !strings.Contains(r.out, "They fork at sequence 1") {
		t.Fatalf("export: %s\n%s", res.Verdict, r.out)
	}
	h.must(cmdAgreement, []string{"bundle", "Deal", "--out", filepath.Join(t.TempDir(), "bundle.json")})
	h.must(cmdOwner, []string{"log", "export", "--out", filepath.Join(t.TempDir(), "log.jsonl")})
	h.must(cmdAgent, []string{"add", "dave"}) // a key, no signature of the owner
	if len(h.snapshot().Log) != log {
		t.Fatal("something was signed")
	}
}

// Revoking an agent of a blocked owner disables it here and deletes its key,
// signs nothing, and says so; the move does not bring it back.
func TestBlockedOwnerRevokes(t *testing.T) {
	h, _, theirs := forkedOwner(t)
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", bobChat, "--for", "2h"}, "")
	leaf := h.leaf("carol", profile.ActionRead, bobChat)
	call := h.signCall("carol", leaf, bobChat, t0.Add(5*time.Minute))
	h.blockedBy(theirs)
	log := len(h.snapshot().Log)
	h.setClock(t0.Add(4 * time.Minute))
	file := filepath.Join(t.TempDir(), "status.json")
	r := h.must(cmdAgent, []string{"revoke", "carol", "--status-out", file})
	wantIn(t, r.out, "carol is disabled here", "Its revocation is not signed", leaf.ID, "was not written", "kel export")
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a status was written")
	}
	snap := h.snapshot()
	if a, _ := snap.Agent("carol"); a.Status != authstore.AgentRevoked || !snap.IsRevoked(leaf.ID) || len(snap.Log) != log ||
		h.secrets.has(h.agentAccount("carol")) {
		t.Fatal("carol is not disabled, or something was signed")
	}
	if d := h.gateCheck(call, bobChat, t0.Add(5*time.Minute)); d.Code == profile.CodeOK {
		t.Fatal("the gate accepts carol")
	}
	r = h.must(cmdAgent, []string{"revoke", "carol"})
	if !strings.Contains(r.out, "already disabled here.") || strings.Contains(r.out, "signs its revocation again") {
		t.Fatalf("again:\n%s", r.out)
	}
	h.setClock(t0.Add(6 * time.Minute))
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	for _, d := range h.snapshot().Delegations {
		if d.Issuer == h.snapshot().Owner() && d.Agent == "carol" {
			t.Fatal("the move signed a permission of carol again")
		}
	}

	// The fork found while revoking: carol is disabled whatever the answer.
	for _, approve := range []error{nil, errors.New("declined")} {
		h, _, theirs := forkedOwner(t)
		if err := os.WriteFile(h.kelPath(), mustRead(t, theirs), 0o600); err != nil {
			t.Fatal(err)
		}
		h.approve = approve
		r := h.run(cmdAgent, []string{"revoke", "bob"})
		if a, _ := h.snapshot().Agent("bob"); a.Status != authstore.AgentRevoked || len(r.dialogs) != 1 ||
			(approve == nil) != (r.err == nil) || (approve == nil) != (h.ownerKEL().Report.Fork != nil) {
			t.Fatalf("approve %v: %v, %s, %d dialogs\n%s", approve, r.err, a.Status, len(r.dialogs), r.out)
		}
	}
}

// The way out: the move lists what whoever caused the fork may have signed,
// signs it again with a new identity, and the agents work again. It needs
// neither the old key nor a finished rotation.
func TestBlockedOwnerMoves(t *testing.T) {
	for name, prep := range map[string]func(h *secHarness){
		"key held": func(*secHarness) {},
		"key lost": func(h *secHarness) {
			if err := h.secrets.open(h.ownerAccount()).Delete(); err != nil {
				h.t.Fatal(err)
			}
		},
	} {
		for _, revokeOld := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				var rotation []string // a hard rotation, which sealed what bob had
				if revokeOld {
					rotation = []string{"--soft"}
				}
				h, _, theirs := forkedOwner(t, rotation...)
				h.must(cmdAgent, []string{"add", "carol"})
				h.must(cmdAgent, []string{"grant", "carol", "--read", work, "--for", "2h"}, "") // signed after the fork
				x := h.snapshot().Owner()
				h.blockedBy(theirs)
				prep(h)
				h.setClock(t0.Add(4 * time.Minute))
				args := []string{"migrate", "--from-warded"}
				if revokeOld {
					args = append(args, "--revoke-old")
				}
				hu := newHuman()
				r := h.mustW(hu, cmdOwner, args)
				wantIn(t, r.dialogs[0], "WARNING: the key events of the old owner fork")
				if revokeOld {
					wantIn(t, r.dialogs[0], "no revocation can be signed with it")
				}
				h.settled(1)
				if y := h.snapshot().Owner(); y == x || len(h.heldKeyEvents(x)) != 3 {
					t.Fatalf("owner %s, %d events of the old one", y, len(h.heldKeyEvents(x)))
				}
				if code := h.gateOK("carol", work, h.clock()); code != profile.CodeOK {
					t.Fatalf("gate after the move: %s", code)
				}
				// The other branch declares the first key compromised. Only the
				// keychain tells which branch is this computer's.
				if name == "key held" {
					if code := h.gateOK("bob", alice, h.clock()); code != profile.CodeOK {
						t.Fatalf("gate after the move, first permission: %s", code)
					}
				} else {
					wantIn(t, r.dialogs[0], "NOT moved, because they do not count any more")
				}
				h.setClock(t0.Add(5 * time.Minute))
				h.must(cmdOwner, []string{"renew"})
				h.setClock(t0.Add(6 * time.Minute))
				if s := h.must(cmdStatus, nil); strings.Contains(s.out, "BLOCKED") {
					t.Fatalf("status:\n%s", s.out)
				}
				h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
			})
		}
	}
}

// With a rotation prepared, the messages lead through its --abandon.
func TestBlockedOwnerPendingRotation(t *testing.T) {
	h, hu, theirs := forkedOwner(t)
	hu.fault = "rotate:prepared"
	h.runW(hu.use(1, 0, 1), cmdOwner, []string{"rotate"})
	hu.fault = ""
	h.blockedBy(theirs)
	h.setClock(t0.Add(4 * time.Minute))
	for _, args := range [][]string{{"rotate"}, {"renew"}, {"recover"}, {"migrate", "--from-warded"}} {
		r := h.runW(hu.typer(1, 0, 1), cmdOwner, args)
		if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !strings.Contains(r.err.Error(), "warded owner rotate --abandon") {
			t.Fatalf("%v: %v", args, r.err)
		}
	}
	if r := h.must(cmdStatus, nil); !strings.Contains(r.out, "rotate --abandon") {
		t.Fatalf("status:\n%s", r.out)
	}
	r := h.must(cmdOwner, []string{"rotate", "--abandon"})
	if strings.Contains(r.out, "still count") || !strings.Contains(r.out, "owner migrate --from-warded") {
		t.Fatalf("abandon:\n%s", r.out)
	}
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	h.settled(1)
}

// The evidence outlives an interruption, a reset and a restored database: the
// identity is never used again without it.
func TestForkEvidenceStays(t *testing.T) {
	h, _, theirs := forkedOwner(t)
	before := mustRead(t, h.p.DB())
	hu := newHuman()
	hu.fault = "fork:stored"
	if r := h.runW(hu, cmdOwner, []string{"kel", "import", theirs}); !errors.Is(r.err, errCrash) {
		t.Fatal(r.err)
	}
	// Only the database has it: reset would lose it.
	if r := h.run(cmdReset, nil, "delete everything"); r.err == nil || !strings.Contains(r.err.Error(), "kel export --out FILE") {
		t.Fatalf("reset: %v", r.err)
	}
	if r := h.must(cmdStatus, nil); !strings.Contains(r.out, "lacks key events that show the fork") {
		t.Fatalf("status:\n%s", r.out)
	}
	if r := h.run(cmdOwner, []string{"renew"}); !errors.Is(r.err, ownerkey.ErrOwnerKEL) {
		t.Fatalf("renew: %v", r.err)
	}
	if !bytes.Equal(mustRead(t, h.kelPath()), h.ownerKEL().Bytes) {
		t.Fatal("owner-kel.json was not completed")
	}

	// The database restored from before it: the file still shows the fork.
	after := mustRead(t, h.p.DB())
	h.restoreDB(before)
	h.approve = errors.New("declined")
	if r := h.run(cmdOwner, []string{"renew"}); !errors.Is(r.err, ownerkey.ErrOwnerKEL) || len(r.dialogs) != 1 {
		t.Fatalf("renew on the older database: %v, %d dialogs", r.err, len(r.dialogs))
	}
	h.approve = nil
	h.restoreDB(after)

	h.must(cmdReset, nil, "delete everything")
	h.reinstall()
	for _, args := range [][]string{{"init", "--warded"}, {"recover", "--kel", theirs}} {
		r := h.runW(newHuman(), cmdOwner, args)
		if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !strings.Contains(r.err.Error(), "`warded reset --forget-owner`") {
			t.Fatalf("%v: %v\n%s", args, r.err, r.out)
		}
	}
	h.must(cmdReset, []string{"--forget-owner"}, "delete everything")
	h.reinstall()
	h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
	h.settled(1)
}

// The other way out: an identity whose key is held elsewhere.
func TestBlockedOwnerPinsAnother(t *testing.T) {
	h, _, theirs := forkedOwner(t)
	h.blockedBy(theirs)
	h.must(cmdOwner, []string{"init", "--did", newKELChain().x, "--replace"})
	if snap := h.snapshot(); snap.OwnerMode() != authstore.OwnerModeDID || len(h.heldKeyEvents(h.ownerItem().IdentityDID())) != 3 {
		t.Fatalf("owner mode %s", snap.OwnerMode())
	}
}

// An owner whose key is held elsewhere: `owner recover` that finds a fork
// offers the import of `owner kel import`, and takes control of nothing.
func TestRecoverExternalFork(t *testing.T) {
	h, hu := wardedOwner(t)
	x := h.snapshot().Owner()
	kel0 := filepath.Join(t.TempDir(), "kel0.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
	a, b := h.rotatedElsewhere(hu.typer(0, 0, 1), kel0), h.rotatedElsewhere(hu.typer(0, 1, 2), kel0)

	n := newAuthHarness(t)
	n.setClock(t0.Add(5 * time.Minute))
	n.must(cmdOwner, []string{"init", "--did", x})
	n.must(cmdOwner, []string{"kel", "import", a})
	for _, approve := range []error{errors.New("declined"), nil} {
		n.approve = approve
		r := n.runW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", b})
		if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !strings.Contains(r.err.Error(), "`warded owner init --warded --replace`") ||
			len(r.dialogs) != 1 || strings.Contains(r.dialogs[0], "this computer signs nothing") {
			t.Fatalf("approve %v: %v\n%s", approve, r.err, r.out)
		}
		if snap := n.snapshot(); (approve == nil) != (len(n.heldKeyEvents(x)) == 3) || snap.OwnerMode() != authstore.OwnerModeDID ||
			len(snap.Log) != 0 || n.secrets.has(n.ownerAccount()) {
			t.Fatalf("approve %v: %d events, mode %s", approve, len(n.heldKeyEvents(x)), snap.OwnerMode())
		}
	}
	n.mustW(newHuman(), cmdOwner, []string{"init", "--warded", "--replace"})
	n.settled(1)
}
