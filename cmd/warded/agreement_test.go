// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/verifier"
)

// agreementFile writes a Warded agreement between the owner ("client") and
// a counterparty ("contact"), who consented, and returns its path, its
// version id and the counterparty's key.
func (h *secHarness) agreementFile(title string) (string, string, ed25519.PrivateKey) {
	h.t.Helper()
	path, v, keys := h.agreementFileN(title, 1)
	return path, v, keys[0]
}

// agreementFileN is agreementFile with n counterparties, each consenting.
func (h *secHarness) agreementFileN(title string, n int) (string, string, []ed25519.PrivateKey) {
	h.t.Helper()
	parts := []agreement.Participant{{Actor: h.snapshot().Owner(), Role: "client"}}
	var keys []ed25519.PrivateKey
	for i := range n {
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(0x41 + i)}, 32))
		keys = append(keys, k)
		parts = append(parts, agreement.Participant{Actor: identity.EncodeDIDKey(k.Public().(ed25519.PublicKey)),
			Role: map[bool]string{true: "contact", false: fmt.Sprintf("contact%d", i+1)}[i == 0]})
	}
	agr := agreement.Agreement{Version: 1, Nonce: bytes.Repeat([]byte{9}, 16), CreatedAt: ownerkey.Timestamp(t0), Title: title,
		Participants: parts,
		Commitments:  []agreement.Commitment{{ID: "c1", By: parts[1].Actor, Text: "Answer messages about the project"}},
		ConsentRule:  agreement.RuleUnanimous}
	v := agr.Value()
	var consents []canonical.Value
	for i, k := range keys {
		c := agreement.NewConsent(v, parts[i+1].Actor, parts[i+1].Role, ownerkey.Timestamp(t0))
		consents = append(consents, agreement.Sign(c.Value(), k))
	}
	b := agreement.Bundle(v, consents...)
	path := filepath.Join(h.t.TempDir(), "agreement.json")
	if err := os.WriteFile(path, canonical.Encode(b), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return path, agreement.VersionID(v), keys
}

// TestAgreementCommands: add (terminal code), list, consent through an
// agent (OS dialog), bundle, and remove, refused while a permission is
// bound to the agreement.
func TestAgreementCommands(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"add", "carol"})
	path, v, cpKey := h.agreementFile("Messaging coordination")
	cp := identity.EncodeDIDKey(cpKey.Public().(ed25519.PublicKey))
	short := cp[:12] + "…" + cp[len(cp)-2:]

	r := h.must(cmdAgreement, []string{"add", path})
	if len(r.dialogs) != 0 || r.codes != 1 {
		t.Fatalf("add: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, `Agreement "Messaging coordination", version 1 (`+v[:15]+`)`, "  client: you",
		"  contact: contact ("+short+")", "State now: INDETERMINATE", `Added the agreement "Messaging coordination" with contact (`+short+`).`)
	r = h.must(cmdAgreement, []string{"add", path})
	wantIn(t, r.out, `The agreement "Messaging coordination" is already held.`)
	if r.codes != 0 {
		t.Fatal("adding a held agreement asked for a code")
	}
	// Refused: not a bundle; the owner is not a participant.
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"type":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.run(cmdAgreement, []string{"add", bad}); r.err == nil || r.codes != 0 {
		t.Fatalf("add a non-bundle: %v", r.err)
	}

	r = h.must(cmdAgreement, []string{"list"})
	wantIn(t, r.out, `"Messaging coordination"  version 1  `+v, "no consent held", "consented")
	if r.codes != 0 || len(r.dialogs) != 0 {
		t.Fatal("list asked for an approval")
	}

	// consent: refused for an unknown agreement or a revoked agent; then
	// one OS dialog.
	if r := h.run(cmdAgent, []string{"consent", "bob", "--agreement", "Other"}); r.err == nil || len(r.dialogs) != 0 {
		t.Fatalf("consent to an unknown agreement: %v", r.err)
	}
	r = h.must(cmdAgent, []string{"consent", "carol", "--agreement", v[:15]})
	if len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("consent: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.dialogs[0], `Let carol accept "Messaging coordination" for you?`, "until 2026-12-17 09:00, as client",
		"The agreement is with contact ("+short+")")
	wantIn(t, r.out, `carol accepted "Messaging coordination" for you. The agreement is now VALID, ACCEPTED.`)
	r = h.must(cmdAgent, []string{"show", "carol"})
	wantIn(t, r.out, `accept "Messaging coordination" for you`)

	// bundle: the exported file verifies VALID for anyone.
	out := filepath.Join(t.TempDir(), "held.json")
	if r := h.must(cmdAgreement, []string{"bundle", "Messaging coordination", "--out", out}); r.codes != 0 || len(r.dialogs) != 0 {
		t.Fatalf("bundle asked for an approval: %d codes, %d dialogs", r.codes, len(r.dialogs))
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := verifier.Verify(raw, ownerkey.Timestamp(t0.Add(time.Minute))); err != nil || res.Verdict != verifier.Valid {
		t.Fatalf("exported bundle: %+v %v", res, err)
	}
	if r := h.run(cmdAgreement, []string{"bundle", "Messaging coordination", "--out", out}); r.err == nil {
		t.Fatal("bundle overwrote a file")
	}

	// A permission bound to it keeps it from being removed.
	h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h", "--agreement", "Messaging coordination"}, "")
	if r := h.run(cmdAgreement, []string{"remove", "Messaging coordination"}); r.err == nil ||
		!strings.Contains(r.err.Error(), "bound") || r.codes != 0 {
		t.Fatalf("remove while bound: %v", r.err)
	}
	h.must(cmdAgent, []string{"revoke", "bob", "--status-out", filepath.Join(t.TempDir(), "r.json")})
	r = h.must(cmdAgreement, []string{"remove", "Messaging coordination"})
	if r.codes != 1 {
		t.Fatalf("remove: %d codes", r.codes)
	}
	snap := h.snapshot()
	if len(snap.Agreements) != 0 {
		t.Fatalf("agreements left: %+v", snap.Agreements)
	}
	for _, c := range snap.Consents {
		if c.VersionID == v {
			t.Fatal("a consent to the removed agreement is left")
		}
	}
}

// TestAgentGrantAgreement: a permission to send bound to an agreement
// between the owner and one counterparty; its dialog says what ends it.
func TestAgentGrantAgreement(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	if r := h.run(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h", "--agreement", "Messaging coordination"}); r.err == nil ||
		!strings.Contains(r.err.Error(), "no agreement") || len(r.dialogs) != 0 {
		t.Fatalf("not held: %v", r.err)
	}
	three, _, _ := h.agreementFileN("Three of us", 2)
	h.must(cmdAgreement, []string{"add", three})
	if r := h.run(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h", "--agreement", "Three of us"}); r.err == nil ||
		!strings.Contains(r.err.Error(), "between you and one other participant") || len(r.dialogs) != 0 {
		t.Fatalf("three participants: %v", r.err)
	}
	path, v, cpKey := h.agreementFile("Messaging coordination")
	cp := identity.EncodeDIDKey(cpKey.Public().(ed25519.PublicKey))
	h.must(cmdAgreement, []string{"add", path})
	r := h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h", "--agreement", "Messaging coordination"}, "")
	if len(r.dialogs) != 1 {
		t.Fatalf("%d dialogs", len(r.dialogs))
	}
	wantIn(t, r.dialogs[0], `bob may send messages to Alice Example (`+alice+`) until 10:00 today, while your agreement `+
		`"Messaging coordination" with contact (`+cp[:12]+"…"+cp[len(cp)-2:]+`) is valid. `+
		"Ending or amending that agreement does not end this permission; revoking it does. Every message still needs your approval.")
	wantIn(t, r.out, `The permission to send is bound to the agreement "Messaging coordination" with contact (`)
	r = h.must(cmdAgent, []string{"show", "bob"})
	wantIn(t, r.out, `send Alice Example (`+alice+`), under your agreement "Messaging coordination"`)
	leaf := h.leaf("bob", profile.ActionSend, alice)
	if leaf.Agreement != v {
		t.Fatalf("leaf %+v", leaf)
	}
	row, _ := h.snapshot().Delegation(leaf.ID)
	if row.Agreement != v {
		t.Fatalf("row %+v", row)
	}
	if !strings.Contains(string(row.Bytes), `"counterparties":["`+cp+`"]`) {
		t.Fatalf("delegation %s", row.Bytes)
	}
}

// boundRelayAgent is grantRelayAgent with bob's permission to send bound
// to an agreement that carol accepted for the owner.
func boundRelayAgent(t *testing.T) *secHarness {
	t.Helper()
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"add", "carol"})
	path, _, _ := h.agreementFile("Messaging coordination")
	h.must(cmdAgreement, []string{"add", path})
	h.must(cmdAgent, []string{"consent", "carol", "--agreement", "Messaging coordination"})
	h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h", "--agreement", "Messaging coordination"}, "")
	h.must(cmdPolicy, []string{"write", "on"})
	h.must(cmdPolicy, []string{"allow-write", alice})
	h.must(cmdPolicy, []string{"authority", "send", "require"})
	h.setClock(t0.Add(time.Minute))
	return h
}

// TestAgentRunBoundAgreement: a send under a bound permission names the
// agreement in the confirmation and is sent while the agreement holds;
// when the owner's acceptance is revoked during the prompt (carol, who
// accepted for the owner, is revoked), nothing is sent and the code is the
// verifier's (matrix case g): E_AGREEMENT, because the embedded agreement
// carries carol's revoked consent and the status that revokes it
// (RFC-0007 §11.1), not merely a missing consent.
func TestAgentRunBoundAgreement(t *testing.T) {
	h := boundRelayAgent(t)
	r := startRelay(t, h, "bob", true)
	res := r.send(alice, "Running 10 min late")
	if res.IsError || decisionCode(res) != profile.CodeOK || len(r.wa.messages()) != 1 {
		t.Fatalf("bound send: %s %v", resultText(res), res.Meta)
	}
	msg := <-r.elicited
	wantIn(t, msg, `Requested by bob · allowed by you until `, ` · under your agreement "Messaging coordination" with contact (did:key:`)
	r.stop()

	for _, tc := range []struct{ name, protocol, want string }{
		{"multi round-trip", "", ""},
		{"single call", "2025-11-25", "NOT SENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := boundRelayAgent(t)
			var revoked cmdResult
			r := startRelay(t, h, "bob", true, relayOpts{protocol: tc.protocol, onElicit: func() {
				revoked = h.run(cmdAgent, []string{"revoke", "carol", "--status-out", filepath.Join(t.TempDir(), "r.json")})
			}})
			res := r.send(alice, "Running 10 min late")
			if revoked.err != nil {
				t.Fatalf("revoke: %v", revoked.err)
			}
			if !res.IsError || decisionCode(res) != verifier.EAgreement || len(r.wa.messages()) != 0 ||
				!strings.Contains(resultText(res), tc.want) {
				t.Fatalf("after carol's revocation: %s %v, sent %q", resultText(res), res.Meta, r.wa.messages())
			}
		})
	}
}

// TestEnrollBound: in DID-only mode, a permission to send bound to an
// agreement is enrolled only when the agreement is held here and its
// counterparty is the agreement's other participant.
func TestEnrollBound(t *testing.T) {
	h := newAuthHarness(t)
	ownerPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, 32))
	owner := identity.EncodeDIDKey(ownerPriv.Public().(ed25519.PublicKey))
	h.must(cmdOwner, []string{"init", "--did", owner})
	h.must(cmdAgent, []string{"add", "bob"})
	bob, _ := h.snapshot().Agent("bob")
	path, v, cpKey := h.agreementFile("Messaging coordination")
	cp := identity.EncodeDIDKey(cpKey.Public().(ed25519.PublicKey))
	dir := t.TempDir()
	mk := func(name string, mut func(*authority.Delegation)) string {
		d := authority.Delegation{Issuer: owner, Audience: bob.DID, Nonce: bytes.Repeat([]byte{3}, 16),
			Actions: []string{profile.ActionSend}, Servers: []string{h.gatewayDID()}, Resources: []string{"wa:" + alice},
			NotBefore: ownerkey.Timestamp(t0), NotAfter: ownerkey.Timestamp(t0.Add(time.Hour)), Check: authority.CheckStatus,
			MaxAge: 3600, Agreements: []string{v}, Counterparties: []string{cp}}
		if mut != nil {
			mut(&d)
		}
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, canonical.Encode(authority.SignDelegation(d.Value(), ownerPriv)), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	bound := mk("bound", nil)
	if r := h.run(cmdAgent, []string{"enroll", "bob", bound}); r.err == nil || !strings.Contains(r.err.Error(), "not held here") ||
		len(r.dialogs) != 0 {
		t.Fatalf("agreement not held: %v", r.err)
	}
	h.must(cmdAgreement, []string{"add", path})
	for _, tc := range []struct {
		name string
		mut  func(*authority.Delegation)
		want string
	}{
		{"other counterparty", func(d *authority.Delegation) { d.Counterparties = []string{owner} }, "not the other participant"},
		{"bound read", func(d *authority.Delegation) { d.Actions = []string{profile.ActionRead} }, "must be a permission to send"},
		{"no counterparty", func(d *authority.Delegation) { d.Counterparties = nil }, "one counterparty"},
	} {
		if r := h.run(cmdAgent, []string{"enroll", "bob", mk(tc.name, tc.mut)}); r.err == nil ||
			!strings.Contains(r.err.Error(), tc.want) || len(r.dialogs) != 0 {
			t.Errorf("%s: %v", tc.name, r.err)
		}
	}
	r := h.must(cmdAgent, []string{"enroll", "bob", bound})
	if len(r.dialogs) != 1 {
		t.Fatalf("%d dialogs", len(r.dialogs))
	}
	wantIn(t, r.dialogs[0], `It is bound to your agreement "Messaging coordination" with contact (`)
	if leaf := h.leaf("bob", profile.ActionSend, alice); leaf.Agreement != v {
		t.Fatalf("leaf %+v", leaf)
	}
}
