// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/ownerkey/recovery"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

// Regression tests of the review of the did:warded owner (M5.1): what
// becomes of the permissions, and what the commands say about them, when an
// owner key is declared compromised or the owner moves.

// wardedCarol is wardedOwner with a second agent, carol, who reads bobChat.
func wardedCarol(t *testing.T) (*secHarness, *codeHuman, agentkey.Leaf, agentkey.Leaf) {
	t.Helper()
	h, hu := wardedOwner(t)
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", bobChat, "--for", "2h"}, "")
	return h, hu, h.leaf("bob", profile.ActionRead, alice), h.leaf("carol", profile.ActionRead, bobChat)
}

func (h *secHarness) sealOf(id string) string {
	h.t.Helper()
	d, ok := h.snapshot().Delegation(id)
	if !ok {
		h.t.Fatalf("delegation %s is not held", id)
	}
	s, ok := ownerkey.ParseStatement(authstore.LogDelegation, d.Bytes)
	if !ok {
		h.t.Fatalf("delegation %s cannot be read", id)
	}
	return s.Seal()
}

func short(id string) string { return id[:len("sha256:")+8] }

// The marks shown before `rotate --compromised` is confirmed are what the
// rotation then does: only a permission in force that the copy of the log
// confirms is sealed; a revoked one and the statuses are not.
func TestCompromisedMarks(t *testing.T) {
	h, hu, bob, carol := wardedCarol(t)
	h.setClock(t0.Add(time.Minute))
	h.must(cmdAgent, []string{"revoke", "carol"})
	log := filepath.Join(t.TempDir(), "log.jsonl")
	h.must(cmdOwner, []string{"log", "export", "--out", log})
	h.setClock(t0.Add(2 * time.Minute))
	r := h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--compromised", "--log", log})
	tip := h.ownerKEL().Tip()
	if !slices.Equal(tip.Seals, []string{h.sealOf(bob.ID)}) {
		t.Fatalf("seals %v", tip.Seals)
	}
	if n := strings.Count(r.out, "it keeps counting"); n != len(tip.Seals) {
		t.Errorf("%d statements marked as kept, %d sealed:\n%s", n, len(tip.Seals), r.out)
	}
	wantIn(t, r.out, "permission "+short(bob.ID)+" (ends 2026-12-10T11:00:00Z): confirmed: it keeps counting (sealed)",
		"permission "+short(carol.ID)+" (ends 2026-12-10T11:00:00Z): confirmed: not sealed, it is revoked",
		"confirmed: not sealed, the new status replaces it")
}

// Nothing stops counting after a plain rotation, which seals what is in
// force: the output must not send the human to sign permissions again.
func TestPlainRotationSaysNothingStops(t *testing.T) {
	h, hu, _, _ := wardedCarol(t)
	h.setClock(t0.Add(time.Minute))
	r := h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	if !strings.Contains(r.out, "Sealed: 2 statements") || strings.Contains(r.out, "stop counting") ||
		strings.Contains(r.out, "--refresh") {
		t.Fatalf("rotate:\n%s", r.out)
	}
}

// Permissions whose key was declared compromised count for nothing: every
// command says so, with a command that signs them again and works.
func TestPermissionsOfACompromisedKey(t *testing.T) {
	h, hu, _, _ := wardedCarol(t)
	path, v, _ := h.agreementFile("Deal")
	h.must(cmdAgreement, []string{"add", path})
	h.must(cmdAgent, []string{"consent", "carol", "--agreement", "Deal"})
	accepted := func(at time.Time) bool {
		t.Helper()
		out := filepath.Join(t.TempDir(), "deal.json")
		h.must(cmdAgreement, []string{"bundle", "Deal", "--out", out})
		res, err := verifier.Verify(mustRead(t, out), ownerkey.Timestamp(at))
		return err == nil && res.Verdict == verifier.Valid
	}
	if !accepted(t0) {
		t.Fatal("the agreement is not valid before the rotation")
	}
	h.setClock(t0.Add(time.Minute))
	r := h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--compromised"})
	commands := []string{"warded agent grant bob --refresh", "warded agent grant carol --refresh",
		"warded agent consent carol --agreement " + short(v)}
	var printed []string
	for _, l := range strings.Split(r.out, "\n") {
		if c, ok := strings.CutPrefix(l, "  warded "); ok {
			printed = append(printed, "warded "+c)
		}
	}
	slices.Sort(printed)
	slices.Sort(commands)
	if !slices.Equal(printed, commands) {
		t.Errorf("commands printed: %q\n%s", printed, r.out)
	}
	at := t0.Add(2 * time.Minute)
	h.setClock(at)
	if code := h.gateOK("bob", alice, at); code != "E_KEY_COMPROMISED" {
		t.Fatalf("gate after the rotation: %s", code)
	}
	status, list, show := h.must(cmdStatus, nil).out, h.must(cmdAgent, []string{"list"}).out,
		h.must(cmdAgent, []string{"show", "bob"}).out
	for _, c := range []struct{ out, want string }{
		{status, "bob (enabled, no permission that counts)"},
		{status, "1 permission of bob does not count any more (its key was declared compromised)"},
		{status, "`warded agent grant bob --refresh`"},
		{status, "2 permissions of carol do not count any more (their key was declared compromised)"},
		{status, "`warded agent consent carol --agreement " + short(v) + "`"},
		{list, "(1 more, not counting: its key was declared compromised)"},
		{show, "DOES NOT COUNT ANY MORE: its key was declared compromised"},
	} {
		if !strings.Contains(c.out, c.want) {
			t.Errorf("no %q in:\n%s", c.want, c.out)
		}
	}
	if regexp.MustCompile(`(?m)^bob .*read Alice`).MatchString(list) {
		t.Errorf("agent list shows a permission that does not count:\n%s", list)
	}

	for _, c := range commands {
		r := h.must(cmdAgent, strings.Fields(c)[2:])
		if strings.Contains(c, "bob") {
			wantIn(t, r.out, "Re-signed 1 permission(s) of bob")
			if len(r.dialogs) != 1 || !strings.Contains(r.dialogs[0], "only if bob should still have them") {
				t.Errorf("refresh: %d dialogs %q", len(r.dialogs), r.dialogs)
			}
		}
	}
	at = t0.Add(3 * time.Minute)
	h.setClock(at)
	for name, chat := range map[string]string{"bob": alice, "carol": bobChat} {
		if code := h.gateOK(name, chat, at); code != profile.CodeOK {
			t.Errorf("gate for %s after the refresh: %s", name, code)
		}
	}
	if !accepted(at) {
		t.Error("the agreement is not valid after carol accepted it again")
	}
	if out := h.must(cmdStatus, nil).out; strings.Contains(out, "count any more") {
		t.Errorf("status after the refresh:\n%s", out)
	}
	if out := h.must(cmdAgent, []string{"list"}).out; strings.Contains(out, "not counting") {
		t.Errorf("agent list after the refresh:\n%s", out)
	}
}

// `owner recover` on an install that pinned the owner's DID only: the
// permissions enrolled there were signed with keys it declares compromised.
// It lists them, and the refresh signs them with the new key.
func TestRecoverListsEnrolledPermissions(t *testing.T) {
	h, hu := wardedOwner(t)
	x := h.snapshot().Owner()
	kel := filepath.Join(t.TempDir(), "kel.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel})
	priv := ed25519.NewKeyFromSeed(h.ownerItem().Seed)

	n := newAuthHarness(t)
	n.must(cmdOwner, []string{"init", "--did", x})
	n.must(cmdOwner, []string{"kel", "import", kel})
	n.must(cmdAgent, []string{"add", "bob"})
	bob, _ := n.snapshot().Agent("bob")
	ts := ownerkey.Timestamp
	d := authority.Delegation{Issuer: x, Audience: bob.DID, Nonce: bytes.Repeat([]byte{4}, 16),
		Actions: []string{profile.ActionRead}, Servers: []string{n.gatewayDID()}, Resources: []string{"wa:" + alice},
		NotBefore: ts(t0), NotAfter: ts(t0.Add(2 * time.Hour)), Check: authority.CheckStatus, MaxAge: 3600}
	id := authority.DelegationID(d.Value())
	st := authority.Status{Issuer: x, IssuedAt: ts(t0), Active: []string{id}, Revoked: []string{}}
	dir := t.TempDir()
	write := func(name string, v canonical.Value) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, canonical.Encode(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	n.must(cmdAgent, []string{"enroll", "bob", write("d.json", authority.SignDelegation(d.Value(), priv))})
	n.must(cmdStatus, []string{"add", write("s.json", authority.SignStatus(st.Value(), priv))})
	if code := n.gateOK("bob", alice, t0.Add(time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate before: %s", code)
	}

	n.setClock(t0.Add(2 * time.Minute))
	r := n.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover"})
	for _, want := range []string{"permission " + short(id) + " of bob (ends 2026-12-10T11:00:00Z)",
		"warded agent grant bob --refresh"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("recover does not print %q:\n%s", want, r.out)
		}
	}
	at := t0.Add(3 * time.Minute)
	n.setClock(at)
	if code := n.gateOK("bob", alice, at); code != "E_KEY_COMPROMISED" {
		t.Fatalf("gate after the recovery: %s", code)
	}
	n.must(cmdAgent, []string{"grant", "bob", "--refresh"})
	at = t0.Add(4 * time.Minute)
	if code := n.gateOK("bob", alice, at); code != profile.CodeOK {
		t.Fatalf("gate after the refresh: %s", code)
	}
}

// verifyWith is verifySigned with the statuses and key events that another
// install holds.
func (h *secHarness) verifyWith(env canonical.Value, leaf agentkey.Leaf, from *secHarness, at time.Time) (string, string) {
	h.t.Helper()
	d, ok := h.snapshot().Delegation(leaf.ID)
	if !ok {
		h.t.Fatalf("delegation %s is not held", leaf.ID)
	}
	from.activate()
	snap := from.snapshot()
	h.activate()
	b := request.Bundle{Request: env, Delegations: []canonical.Value{mustPayload(h.t, d.Bytes)}}
	for _, s := range snap.Statuses {
		b.Revocations = append(b.Revocations, mustPayload(h.t, s.Bytes))
	}
	for _, k := range snap.KeyEvents {
		b.KeyEvents = append(b.KeyEvents, mustPayload(h.t, k.Bytes))
	}
	r, err := verifier.VerifyRequest(canonical.Encode(b.Value()), ownerkey.Timestamp(at.Add(time.Second)))
	if err != nil {
		h.t.Fatal(err)
	}
	code := ""
	if r.Error != nil {
		code = *r.Error
	}
	return r.Verdict, code
}

// `owner recover --log` on a new computer seals the permissions that the
// copy of the signing log confirms, but not those it shows as revoked: the
// status that revoked them was signed with a key the recovery declares
// compromised, so a seal would bring them back.
func TestRecoverKeepsRevokedPermissionsRevoked(t *testing.T) {
	h, hu, bob, carol := wardedCarol(t)
	at := t0.Add(3 * time.Minute)
	signed := map[string]canonical.Value{ // carol's key is deleted below
		"bob": h.signCall("bob", bob, alice, at), "carol": h.signCall("carol", carol, bobChat, at)}
	h.setClock(t0.Add(time.Minute))
	h.must(cmdAgent, []string{"revoke", "carol"})
	dir := t.TempDir()
	kel, log := filepath.Join(dir, "kel.json"), filepath.Join(dir, "log.jsonl")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel})
	h.must(cmdOwner, []string{"log", "export", "--out", log})

	n := newAuthHarness(t)
	n.setClock(t0.Add(2 * time.Minute))
	r := n.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", kel, "--log", log})
	tip := n.ownerKEL().Tip()
	h.activate()
	for _, c := range []struct {
		name    string
		leaf    agentkey.Leaf
		chat    string
		verdict string
		code    string
	}{
		// Its key counts; the new computer does not hold it, so no status
		// keeps it fresh.
		{"bob", bob, alice, verifier.Indeterminate, "E_REVOCATION_STALE"},
		{"carol", carol, bobChat, verifier.Indeterminate, "E_KEY_COMPROMISED"}, // not sealed
	} {
		if v, code := h.verifyWith(signed[c.name], c.leaf, n, at); v != c.verdict || code != c.code {
			t.Errorf("the permission of %s after the recovery: %s %s, want %s %s", c.name, v, code, c.verdict, c.code)
		}
	}
	if !slices.Equal(tip.Seals, []string{h.sealOf(bob.ID)}) {
		t.Errorf("seals %v\n%s", tip.Seals, r.out)
	}
	n.activate()
	if !n.revokedByStatus(carol.ID) || !n.snapshot().IsRevoked(carol.ID) {
		t.Error("the new computer does not record the revocation")
	}
}

// Moving to a new identity never brings back a permission whose key was
// declared compromised: whoever had that key may have signed it.
func TestMigrateLeavesDeadPermissions(t *testing.T) {
	h, hu, _, _ := wardedCarol(t)
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--compromised"})
	h.setClock(t0.Add(2 * time.Minute))
	h.must(cmdAgent, []string{"grant", "carol", "--read", work, "--for", "1h"}, "") // replaces her earlier one
	h.setClock(t0.Add(3 * time.Minute))
	r := h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	at := t0.Add(4 * time.Minute)
	h.setClock(at)
	if code := h.gateOK("bob", alice, at); code == profile.CodeOK {
		t.Error("the permission of the compromised key counts again under the new owner")
	}
	if code := h.gateOK("carol", work, at); code != profile.CodeOK {
		t.Errorf("the permission signed since: %s", code)
	}
	for _, want := range []string{"Signed again: 1 permission", "Not moved: 1 permission ", "bob: read Alice Example"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("migrate does not print %q:\n%s", want, r.out)
		}
	}
	if len(r.dialogs) != 1 || !strings.Contains(r.dialogs[0], "NOT moved, because they do not count any more") ||
		!strings.Contains(r.dialogs[0], "bob: read Alice Example") {
		t.Errorf("dialogs: %q", r.dialogs)
	}
}

// `owner migrate --revoke-old` records the old permissions as revoked
// before anything else. When it stops there, it says what became of them,
// and running it again signs them under the new owner.
func TestMigrateRevokeOldInterrupted(t *testing.T) {
	setup := func(t *testing.T) (*secHarness, agentkey.Leaf, agentkey.Leaf) {
		h := newAuthHarness(t)
		for name, chat := range map[string]string{"bob": alice, "carol": bobChat} {
			h.must(cmdAgent, []string{"add", name})
			h.must(cmdAgent, []string{"grant", name, "--read", chat, "--for", "2h"}, "")
		}
		h.setClock(t0.Add(time.Minute))
		return h, h.leaf("bob", profile.ActionRead, alice), h.leaf("carol", profile.ActionRead, bobChat)
	}
	stop := func(t *testing.T, h *secHarness) {
		t.Helper()
		// The keychain refuses to record what is revoked.
		r := h.runC(newHuman(), h.refusing(h.ownerAccount()), cmdOwner, []string{"migrate", "--revoke-old"})
		if r.err == nil || h.gateOK("bob", alice, t0.Add(time.Minute)) == profile.CodeOK {
			t.Fatalf("migrate: %v\n%s", r.err, r.out)
		}
		if !strings.Contains(r.err.Error(), "permissions are revoked here already") ||
			!strings.Contains(r.err.Error(), "run `warded owner migrate --revoke-old` again") ||
			!strings.Contains(r.err.Error(), "are void") {
			t.Errorf("migrate: %v", r.err)
		}
	}
	moved := func(t *testing.T, h *secHarness, r cmdResult, old string, was ...agentkey.Leaf) {
		t.Helper()
		snap := h.snapshot()
		if snap.OwnerMode() != authstore.OwnerModeWarded || h.ownerItem().IdentityDID() != snap.Owner() || h.secrets.has(h.nextAccount()) {
			t.Fatalf("not moved: %s", snap.Owner())
		}
		at := t0.Add(3 * time.Minute)
		for name, chat := range map[string]string{"bob": alice, "carol": bobChat} {
			if code := h.gateOK(name, chat, at); code != profile.CodeOK {
				t.Errorf("gate for %s: %s", name, code)
			}
		}
		for _, l := range was {
			if !h.revokedByStatus(l.ID) {
				t.Errorf("no status of %s revokes %s", old, l.ID)
			}
		}
		if !strings.Contains(r.out, "Signed again: 2 permissions; the agents keep working") {
			t.Errorf("migrate again:\n%s", r.out)
		}
		if out := h.must(cmdStatus, nil).out; strings.Contains(out, "was interrupted") {
			t.Errorf("status after the move:\n%s", out)
		}
	}

	for _, args := range [][]string{{"migrate", "--revoke-old"}, {"migrate"}} {
		t.Run("refused by the keychain, then "+strings.Join(args, " "), func(t *testing.T) {
			h, bob, carol := setup(t)
			old := h.snapshot().Owner()
			stop(t, h)
			if out := h.must(cmdStatus, nil).out; !strings.Contains(out, "`warded owner migrate --revoke-old` was interrupted") {
				t.Errorf("status:\n%s", out)
			}
			h.setClock(t0.Add(2 * time.Minute))
			moved(t, h, h.mustW(newHuman(), cmdOwner, args), old, bob, carol)
		})
	}
	t.Run("crash", func(t *testing.T) {
		h, bob, carol := setup(t)
		old := h.snapshot().Owner()
		hu := newHuman()
		hu.fault = "migrate:revoked"
		if r := h.runW(hu, cmdOwner, []string{"migrate", "--revoke-old"}); !errors.Is(r.err, errCrash) {
			t.Fatalf("migrate: %v\n%s", r.err, r.out)
		}
		h.setClock(t0.Add(2 * time.Minute))
		moved(t, h, h.mustW(newHuman(), cmdOwner, []string{"migrate", "--revoke-old"}), old, bob, carol)
	})
	// The old owner signs something else first: the human went on without
	// the move, and what was revoked stays revoked.
	t.Run("gone on", func(t *testing.T) {
		h, bob, carol := setup(t)
		stop(t, h)
		h.setClock(t0.Add(2 * time.Minute))
		r := h.must(cmdAgent, []string{"grant", "bob", "--read", work, "--for", "1h"}, "")
		if !strings.Contains(r.out, "they stay revoked") {
			t.Errorf("grant:\n%s", r.out)
		}
		h.setClock(t0.Add(3 * time.Minute))
		r = h.mustW(newHuman(), cmdOwner, []string{"migrate"})
		if !strings.Contains(r.out, "Signed again: 1 permission") {
			t.Fatalf("migrate:\n%s", r.out)
		}
		at := t0.Add(4 * time.Minute)
		if code := h.gateOK("bob", work, at); code != profile.CodeOK {
			t.Errorf("gate for the new permission: %s", code)
		}
		for name, l := range map[string]agentkey.Leaf{"bob": bob, "carol": carol} {
			chat := map[string]string{"bob": alice, "carol": bobChat}[name]
			if d := h.gateCheck(h.signCall(name, l, chat, at), chat, at); d.OK() {
				t.Errorf("a permission revoked before counts again for %s", name)
			}
		}
	})
	// Nothing to move: the output does not say that the agents keep working.
	t.Run("no permission", func(t *testing.T) {
		h, _, _ := setup(t)
		for _, name := range []string{"bob", "carol"} {
			h.must(cmdAgent, []string{"revoke", name})
		}
		h.setClock(t0.Add(2 * time.Minute))
		r := h.mustW(newHuman(), cmdOwner, []string{"migrate", "--revoke-old"})
		if strings.Contains(r.out, "keep working") || !strings.Contains(r.out, "Signed again: no permission") {
			t.Fatalf("migrate:\n%s", r.out)
		}
	})
}

// agreementWith is agreementFile with key events in the bundle.
func (h *secHarness) agreementWith(title string, evs ...canonical.Value) string {
	h.t.Helper()
	path, _, _ := h.agreementFile(title)
	b := agreement.WithKeyEvents(mustPayload(h.t, mustRead(h.t, path)), evs)
	if err := os.WriteFile(path, canonical.Encode(b), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return path
}

// The key events of the owner itself that an agreement bundle carries decide
// which keys count for the owner: they are imported as `owner kel import`
// does, or refused, never stored in silence.
func TestAgreementAddOwnerKeyEvents(t *testing.T) {
	t.Run("pinned owner", func(t *testing.T) {
		h := newAuthHarness(t)
		k := newKELChain()
		r1 := k.rotate(k.inc, 0, 1)
		r2 := k.rotate(r1, 1, 2)
		f1 := k.rotate(k.inc, 0, 101, 0)
		h.must(cmdOwner, []string{"init", "--did", k.x})
		inc := filepath.Join(t.TempDir(), "kel.json")
		if err := os.WriteFile(inc, canonical.Encode(keylog.Log(k.inc)), 0o600); err != nil {
			t.Fatal(err)
		}
		h.must(cmdOwner, []string{"kel", "import", inc})
		agreements := func() int { return len(h.snapshot().Agreements) }

		// A gap: refused, before any dialog.
		r := h.run(cmdAgreement, []string{"add", h.agreementWith("Gap", r2)})
		if r.err == nil || len(r.dialogs) != 0 || agreements() != 0 || !slices.Equal(h.heldKeyEvents(k.x), sortedIDs(k.inc)) {
			t.Errorf("gap: %v, %d dialogs, held %v", r.err, len(r.dialogs), h.heldKeyEvents(k.x))
		}
		// Declined: nothing is added.
		h.approve = errors.New("declined")
		r = h.run(cmdAgreement, []string{"add", h.agreementWith("Next", r1)})
		if r.err == nil || len(r.dialogs) != 1 || agreements() != 0 || !slices.Equal(h.heldKeyEvents(k.x), sortedIDs(k.inc)) {
			t.Errorf("declined: %v, %d dialogs, held %v", r.err, len(r.dialogs), h.heldKeyEvents(k.x))
		}
		// Approved in the system dialog.
		h.approve = nil
		r = h.must(cmdAgreement, []string{"add", h.agreementWith("Next", k.inc, r1)})
		if len(r.dialogs) != 1 || agreements() != 1 || !slices.Equal(h.heldKeyEvents(k.x), sortedIDs(k.inc, r1)) {
			t.Errorf("approved: %d dialogs, held %v\n%s", len(r.dialogs), h.heldKeyEvents(k.x), r.out)
		}
		// A fork, shown in full and declined.
		h.approve = errors.New("declined")
		r = h.run(cmdAgreement, []string{"add", h.agreementWith("Fork", k.inc, f1)})
		if r.err == nil || len(r.dialogs) != 1 || agreements() != 1 || !slices.Equal(h.heldKeyEvents(k.x), sortedIDs(k.inc, r1)) {
			t.Errorf("fork: %v, %d dialogs, held %v", r.err, len(r.dialogs), h.heldKeyEvents(k.x))
		} else {
			wantIn(t, r.dialogs[0], "The agreement carries key events of your owner that are not held here",
				"  sequence 1, event "+kelShort(f1), "  sequence 1, event "+kelShort(r1))
		}
		// Only events held already: no dialog.
		h.approve = nil
		r = h.must(cmdAgreement, []string{"add", h.agreementWith("Held", k.inc, r1)})
		if len(r.dialogs) != 0 || agreements() != 2 {
			t.Errorf("held events: %d dialogs, %d agreements", len(r.dialogs), agreements())
		}
	})

	t.Run("owner held here", func(t *testing.T) {
		h, hu := wardedOwner(t)
		x := h.snapshot().Owner()
		kel := filepath.Join(t.TempDir(), "kel.json")
		h.must(cmdOwner, []string{"kel", "export", "--out", kel})
		n := newAuthHarness(t)
		n.setClock(t0.Add(time.Minute))
		n.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", kel})
		var evs []canonical.Value
		for _, ev := range n.ownerKEL().Events {
			evs = append(evs, ev.Envelope)
		}
		h.activate()
		h.setClock(t0.Add(2 * time.Minute))
		r := h.run(cmdAgreement, []string{"add", h.agreementWith("Deal", evs...)})
		if len(h.heldKeyEvents(x)) != 1 {
			t.Errorf("the bundle added key events of the owner held here: %d", len(h.heldKeyEvents(x)))
		}
		if r.err == nil || !strings.Contains(r.err.Error(), "does not hold") || !strings.Contains(r.err.Error(), "warded owner recover --kel FILE") ||
			!strings.Contains(r.out, kelEventID(evs[1])) {
			t.Errorf("agreement add: %v\n%s", r.err, r.out)
		}
		h.must(cmdOwner, []string{"renew"}) // this computer still signs on what it holds
	})
}

// A fork found in a file and not stored (declined) leaves this computer
// signing on its own branch. The message says that, and both branches are shown in
// full: they are the evidence that someone else holds recovery codes.
func TestForkOfAFileIsExplained(t *testing.T) {
	h, hu := wardedOwner(t)
	kel0 := filepath.Join(t.TempDir(), "kel0.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	mine := h.ownerKEL().Tip()

	n := newAuthHarness(t)
	n.setClock(t0.Add(2 * time.Minute))
	n.mustW(hu.typer(0, 1, 2), cmdOwner, []string{"recover", "--kel", kel0})
	kelN := filepath.Join(t.TempDir(), "kelN.json")
	n.must(cmdOwner, []string{"kel", "export", "--out", kelN})
	theirs := n.ownerKEL().Tip()

	h.activate()
	h.setClock(t0.Add(3 * time.Minute))
	h.approve = errors.New("declined")
	r := h.runW(hu.typer(1, 0, 1), cmdOwner, []string{"recover", "--kel", kelN})
	h.approve = nil
	if !errors.Is(r.err, ownerkey.ErrOwnerKEL) {
		t.Fatalf("recover: %v", r.err)
	}
	h.must(cmdOwner, []string{"renew"})
	if strings.Contains(r.err.Error(), "nothing can be signed with it any more") || !strings.Contains(r.err.Error(), "still signs with them") {
		t.Errorf("the message says that this computer cannot sign, and it does: %v", r.err)
	}
	for _, ev := range []ownerkey.Event{mine, theirs} {
		if !strings.Contains(r.out, "event "+short(ev.ID)) || !strings.Contains(r.out, ev.Key) {
			t.Errorf("the branch of %s (key %s) is not shown:\n%s", ev.ID, ev.Key, r.out)
		}
	}
}

// aclItem is a credential item with the access list of the program that
// created it: storing into an existing item keeps its list, as the macOS
// keychain does.
type aclItem struct {
	keystore.SecretStore
	account, who string
	owners       map[string]string
}

func (i aclItem) Store(b []byte) error {
	if _, err := i.Load(); errors.Is(err, keystore.ErrNotFound) {
		i.owners[i.account] = i.who
	}
	return i.SecretStore.Store(b)
}

func (i aclItem) Create(b []byte) error {
	if err := i.SecretStore.(interface{ Create([]byte) error }).Create(b); err != nil {
		return err
	}
	i.owners[i.account] = i.who
	return nil
}

func (i aclItem) Delete() error {
	delete(i.owners, i.account)
	return i.SecretStore.Delete()
}

// A program can store a credential item under the name of the owner key, or
// of the next one, while a ceremony shows its dialogs. The item that ends up
// with a new key must not keep the access list which that program chose.
func TestPlantedKeyItems(t *testing.T) {
	h := newAuthHarness(t)
	owners := map[string]string{}
	open := func(account, who string) keystore.SecretStore {
		return aclItem{SecretStore: h.secrets.open(account), account: account, who: who, owners: owners}
	}
	ceremony := func(hu *codeHuman, accounts []string, args ...string) {
		t.Helper()
		r := h.runC(hu, func(c *cli) {
			c.secretStore = func(a string) keystore.SecretStore { return open(a, "warded") }
			during(func() {
				for _, a := range accounts {
					if err := open(a, "another program").Store([]byte("planted")); err != nil {
						t.Fatal(err)
					}
				}
			})(c)
			c.fault = func(step string) error {
				for _, a := range []string{h.ownerAccount(), h.nextAccount()} {
					if b, err := h.secrets.open(a).Load(); err == nil && !bytes.Equal(b, []byte("planted")) && owners[a] != "warded" {
						t.Errorf("%v, %s: the key in %s is readable by %s", args, step, a, owners[a])
					}
				}
				return nil
			}
		}, cmdOwner, args)
		if r.err != nil {
			t.Fatalf("%v: %v\n%s", args, r.err, r.out)
		}
		if owners[h.ownerAccount()] != "warded" {
			t.Errorf("%v: the owner key is readable by %s", args, owners[h.ownerAccount()])
		}
	}
	hu := newHuman()
	ceremony(hu, []string{h.nextAccount(), h.ownerAccount()}, "init", "--warded")
	h.setClock(t0.Add(time.Minute))
	ceremony(hu.use(0, 0, 1), []string{h.nextAccount()}, "rotate")
	h.settled(2)
}

// secretForms is a recovery code, or a key seed, in the forms a program
// could write it: the code with and without its dashes, the 32 bytes as they
// are, in hexadecimal and in base64, alone or inside something longer. Of a
// code, formsOfCode adds the 16 bytes it encodes.
type secretForms struct {
	raw  []byte
	more []byte   // of a code: its own bytes
	text []string // compared without case
}

func formsOf(seed []byte, code string) secretForms {
	f := secretForms{raw: bytes.Clone(seed), text: []string{hex.EncodeToString(seed)}}
	if code != "" {
		f.text = append(f.text, code, strings.ReplaceAll(code, "-", ""),
			strings.ReplaceAll(strings.TrimPrefix(code, "WR1-"), "-", ""))
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for k := range 3 { // the seed starts at offset k of a 3-byte group
			s := enc.EncodeToString(append(make([]byte, k), seed...))
			f.text = append(f.text, s[(k*8+5)/6:(k+len(seed))*8/6])
		}
	}
	for i, s := range f.text {
		f.text[i] = strings.ToUpper(s)
	}
	return f
}

// formsOfCode is formsOf of a recovery code: its text, the seed derived from
// it, and its own 16 bytes, from which anyone derives that seed.
func formsOfCode(t *testing.T, code string) secretForms {
	t.Helper()
	s, err := recovery.Parse(code)
	if err != nil {
		t.Fatal(err)
	}
	f, own := formsOf(s.Seed(), code), formsOf(s[:], "")
	f.more, f.text = own.raw, append(f.text, own.text...)
	return f
}

func (f secretForms) in(data []byte) bool {
	up := strings.ToUpper(string(data))
	return bytes.Contains(data, f.raw) || len(f.more) > 0 && bytes.Contains(data, f.more) ||
		slices.ContainsFunc(f.text, func(s string) bool { return strings.Contains(up, s) })
}

// everything returns all that this install wrote: its files, and every
// value of every table of its database, decrypted.
func (h *secHarness) everything() map[string][]byte {
	h.t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(h.p.ConfigDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		out[path], err = os.ReadFile(path)
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	ctx := context.Background()
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer e.close()
	names, err := e.st.DB.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		h.t.Fatal(err)
	}
	var tables []string
	for names.Next() {
		var n string
		if err := names.Scan(&n); err != nil {
			h.t.Fatal(err)
		}
		tables = append(tables, n)
	}
	if err := errors.Join(names.Err(), names.Close()); err != nil {
		h.t.Fatal(err)
	}
	for _, name := range tables {
		rows, err := e.st.DB.QueryContext(ctx, `SELECT * FROM "`+name+`"`)
		if err != nil {
			h.t.Fatalf("table %s: %v", name, err)
		}
		cols, err := rows.Columns()
		if err != nil {
			h.t.Fatal(err)
		}
		vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		var dump []byte
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				h.t.Fatal(err)
			}
			for _, v := range vals {
				switch v := v.(type) {
				case []byte:
					dump = append(dump, v...)
				default:
					dump = fmt.Append(dump, v)
				}
				dump = append(dump, '\n')
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			h.t.Fatal(err)
		}
		out["table "+name] = dump
	}
	return out
}

// No recovery code and no key seed leaves the dialogs and the credential
// items of the owner key: not in a file, a row of the database (decrypted),
// an entry of the audit log, an exported file, a line of output or the text
// of a dialog, through every ceremony, finished, interrupted or refused.
func TestNoSecretLeavesTheDialogs(t *testing.T) {
	secrets := map[string]secretForms{}
	texts := map[string][]byte{} // what the commands printed and the dialogs said
	n := 0
	note := func(h *secHarness, hu *codeHuman, r cmdResult) {
		t.Helper()
		n++
		out := r.out + strings.Join(r.dialogs, "\n") + strings.Join(hu.texts, "\n")
		if r.err != nil {
			out += r.err.Error()
		}
		texts[fmt.Sprintf("the output of command %d", n)] = []byte(out)
		for state, codes := range hu.shown {
			for i, c := range codes {
				secrets[fmt.Sprintf("code %d of state %d (%s)", i+1, state, c)] = formsOfCode(t, c)
			}
		}
		for _, a := range []string{h.ownerAccount(), h.nextAccount()} {
			if it, err := ownerkey.OpenItem(h.secrets.open(a)); err == nil {
				secrets["key seed "+hex.EncodeToString(it.Seed)] = formsOf(it.Seed, "")
			}
		}
	}
	scan := func(h *secHarness, when string) {
		t.Helper()
		all := h.everything()
		for k, v := range texts {
			all[k] = v
		}
		for what, s := range secrets {
			for where, data := range all {
				if s.in(data) {
					t.Errorf("%s: %s is in %s", when, what, where)
				}
			}
			// The owner items hold the seed of a key, never a code.
			for account, b := range h.secrets.keys.keys {
				if strings.HasPrefix(what, "code") && s.in(b) {
					t.Errorf("%s: %s is in the credential item %s", when, what, account)
				}
			}
		}
	}

	h := newAuthHarness(t)
	run := func(h *secHarness, hu *codeHuman, cmd func(context.Context, *cli, []string) error, args []string, input ...string) cmdResult {
		t.Helper()
		r := h.runW(hu, cmd, args, input...)
		note(h, hu, r)
		return r
	}
	must := func(r cmdResult) {
		t.Helper()
		if r.err != nil {
			t.Fatalf("%v\n%s", r.err, r.out)
		}
	}
	reads := func(h *secHarness, hu *codeHuman) {
		t.Helper()
		dir := h.p.ConfigDir // so that the exported files are scanned
		must(run(h, hu, cmdStatus, nil))
		must(run(h, hu, cmdOwner, []string{"show"}))
		must(run(h, hu, cmdOwner, []string{"kel", "export", "--out", filepath.Join(dir, fmt.Sprintf("kel-%d.json", n))}))
		must(run(h, hu, cmdOwner, []string{"log", "export", "--out", filepath.Join(dir, fmt.Sprintf("log-%d.jsonl", n))}))
	}

	hu := newHuman()
	must(run(h, hu, cmdOwner, []string{"init", "--warded"}))
	must(run(h, hu, cmdAgent, []string{"add", "bob"}))
	must(run(h, hu, cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, ""))
	h.setClock(t0.Add(time.Minute))
	must(run(h, hu.use(0, 0, 1), cmdOwner, []string{"rotate"}))
	reads(h, hu)
	scan(h, "after a rotation")

	// A refused rotation (codes of an earlier state), then an interrupted
	// one: the prepared payload and the next key are stored.
	h.setClock(t0.Add(2 * time.Minute))
	if r := run(h, hu.use(0, 0, 1, 2), cmdOwner, []string{"rotate"}); r.err == nil {
		t.Fatal("rotated with earlier codes")
	}
	hu.answers, hu.fault = nil, "rotate:prepared"
	if r := run(h, hu.use(1, 0, 1), cmdOwner, []string{"rotate", "--compromised"}); !errors.Is(r.err, errCrash) {
		t.Fatalf("rotate: %v", r.err)
	}
	scan(h, "while a rotation is prepared")
	hu.fault = ""
	must(run(h, hu.use(1, 0, 1), cmdOwner, []string{"rotate"}))
	scan(h, "after the rotation was finished")

	// The key is lost.
	if err := h.secrets.open(h.ownerAccount()).Delete(); err != nil {
		t.Fatal(err)
	}
	h.setClock(t0.Add(3 * time.Minute))
	must(run(h, hu.use(2, 0, 2), cmdOwner, []string{"recover"}))
	reads(h, hu)
	scan(h, "after a recovery")

	// The scan finds what it looks for, wherever it is: a code and a seed,
	// in each of their forms, in each kind of place.
	code := hu.shown[3][0]
	s, err := recovery.Parse(code)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append(formsOfCode(t, code).text, code, string(s.Seed()), strings.ToLower(code),
		base64.StdEncoding.EncodeToString(append([]byte("k="), s.Seed()...)), string(s[:]), hex.EncodeToString(s[:]),
		base64.StdEncoding.EncodeToString(append([]byte("k="), s[:]...))) {
		if !formsOfCode(t, code).in([]byte("x" + f + "y")) {
			t.Fatalf("the scan does not see %q", f)
		}
	}
	ctx := context.Background()
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Update(ctx, "planted "+code, func(tx *authstore.Tx) error { return tx.PutSetting("planted", s[:]) }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.PutSetting(ctx, "planted", []byte(strings.ReplaceAll(code, "-", ""))); err != nil {
		t.Fatal(err)
	}
	e.close()
	if err := os.WriteFile(filepath.Join(h.p.DataDir, "planted"), []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	var found []string
	for where, data := range h.everything() {
		if formsOfCode(t, code).in(data) {
			found = append(found, where)
		}
	}
	slices.Sort(found)
	if want := []string{filepath.Join(h.p.DataDir, "planted"), "table warded_audit", "table warded_auth_settings",
		"table warded_settings"}; !slices.Equal(found, want) {
		t.Fatalf("the scan found the planted code in %v, want %v", found, want)
	}

	// Moving a did:key owner to a did:warded one.
	secrets, texts = map[string]secretForms{}, map[string][]byte{}
	m, mu := newAuthHarness(t), newHuman()
	must(run(m, mu, cmdAgent, []string{"add", "bob"}))
	must(run(m, mu, cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, ""))
	m.setClock(t0.Add(time.Minute))
	must(run(m, mu, cmdOwner, []string{"migrate", "--revoke-old"}))
	reads(m, mu)
	scan(m, "after a move")
}
