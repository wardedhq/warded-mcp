// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/verifier"
)

// statusLists reads the lists of a status file.
func (h *secHarness) statusLists(path string) (active, revoked []string) {
	h.t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		h.t.Fatal(err)
	}
	active, revoked, ok := authstore.StatusLists(raw)
	if !ok {
		h.t.Fatalf("%s is not a status", path)
	}
	return active, revoked
}

// TestAgentRevoke: one command disables the agent here at once, signs one
// status revoking all it holds, writes it out, renews the others' and
// deletes its key; requests it signed before no longer verify.
func TestAgentRevoke(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--send", alice, "--for", "1h"}, "")
	h.must(cmdAgent, []string{"grant", "carol", "--read", bobChat, "--for", "1h"}, "")
	readLeaf, sendLeaf := h.leaf("bob", profile.ActionRead, alice), h.leaf("bob", profile.ActionSend, alice)
	carolLeaf := h.leaf("carol", profile.ActionRead, bobChat)
	at := t0.Add(5 * time.Minute)
	h.setClock(at)
	if v, code := h.verifyCall("bob", sendLeaf, alice, at); v != verifier.Valid {
		t.Fatalf("before: %s %s", v, code)
	}
	// bob's relay signs a request now, presented after the revocation.
	early := h.signCall("bob", sendLeaf, alice, at)

	// Argument errors need no terminal.
	for _, args := range [][]string{{"revoke"}, {"revoke", "bob", "--status-out"}, {"revoke", "bob", "--x"}, {"revoke", "Bob"}} {
		c, _ := h.cli()
		c.stdinTTY = false
		if err := cmdAgent(t.Context(), c, args); !IsUsageErr(err) {
			t.Errorf("%v: %v", args, err)
		}
	}

	r := h.must(cmdAgent, []string{"revoke", "bob"})
	if len(r.dialogs) != 0 || r.codes != 1 {
		t.Fatalf("revoke: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	home := filepath.Dir(h.p.DataDir)
	statusPath := filepath.Join(home, "statuses", "revocation-bob-20261210T090500Z.json")
	wantIn(t, r.out, "This revokes everything bob holds, now:",
		"  2 permissions: read Alice Example, send Alice Example (until 10:00 today)",
		"bob will be disabled here at once and its key deleted: its relay will not start again.",
		"To revoke, type the code",
		"Revoked bob: 2 permissions. Its key is deleted; its relay cannot start again.",
		"Revocation status: "+statusPath,
		"Give that file to everyone who holds these permissions or the agreements above.")
	// The status file: revokes exactly bob's ids, names nothing else.
	active, revoked := h.statusLists(statusPath)
	if len(active) != 0 || !slices.Equal(sorted(revoked), sorted([]string{readLeaf.ID, sendLeaf.ID})) {
		t.Fatalf("status: active %v revoked %v", active, revoked)
	}
	if fi, err := os.Stat(statusPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("status file: %v %v", fi, err)
	}
	// Local state.
	snap := h.snapshot()
	if a, _ := snap.Agent("bob"); a.Status != authstore.AgentRevoked || a.RevokedAt != at.Unix() {
		t.Fatalf("agent row %+v", a)
	}
	if !snap.IsRevoked(readLeaf.ID) || !snap.IsRevoked(sendLeaf.ID) || snap.IsRevoked(carolLeaf.ID) {
		t.Fatal("revoked ids")
	}
	if h.secrets.has(h.agentAccount("bob")) {
		t.Fatal("bob's key is still in the keychain")
	}
	if _, err := os.Stat(agentkey.LeavesPath(h.p.DataDir, "bob")); !os.IsNotExist(err) {
		t.Fatalf("bob's leaves file: %v", err)
	}
	o, err := ownerkey.Open(h.secrets.open(h.ownerAccount()))
	if err != nil {
		t.Fatal(err)
	}
	if !o.IsRevoked(readLeaf.ID) || !o.IsRevoked(sendLeaf.ID) {
		t.Fatal("the keychain item does not list the revoked ids")
	}
	// The renewal lists carol's permission only.
	var newest authstore.Status
	for _, s := range snap.Statuses {
		if act, rev, _ := authstore.StatusLists(s.Bytes); s.IssuedAt == at.Unix() && len(rev) == 0 {
			newest = s
			if !slices.Equal(act, []string{carolLeaf.ID}) {
				t.Fatalf("renewal lists %v", act)
			}
		}
	}
	if newest.ID == "" {
		t.Fatal("no renewal")
	}
	// A request bob signed: refused, the revocation first.
	if v, code := h.verifySigned(early, sendLeaf, at); v != verifier.Invalid || code != "E_REVOKED" {
		t.Fatalf("after: %s %s", v, code)
	}
	if v, code := h.verifyCall("carol", carolLeaf, bobChat, at.Add(time.Minute)); v != verifier.Valid {
		t.Fatalf("carol after: %s %s", v, code)
	}
	r = h.must(cmdAgent, []string{"list"})
	wantIn(t, r.out, "bob", "revoked 2026-12-10 09:05")
	// Its relay cannot start again.
	c, out := h.cli()
	c.stdinTTY, c.stdoutTTY = false, false
	if code := run(context.Background(), c, []string{"agent", "run", "bob"}); code != exitError ||
		!strings.Contains(out.String(), "agent bob does not exist or was revoked") {
		t.Fatalf("agent run after revoke: %d\n%s", code, out)
	}

	// Revoked again: allowed (it signs again), the name stays taken.
	h.setClock(at.Add(time.Minute))
	r = h.must(cmdAgent, []string{"revoke", "bob", "--status-out", filepath.Join(t.TempDir(), "again.json")})
	wantIn(t, r.out, "Agent bob is already disabled here; this signs its revocation again.", "  no permission in force")
	if r := h.run(cmdAgent, []string{"add", "bob"}); r.err == nil || !strings.Contains(r.err.Error(), "was revoked") {
		t.Fatalf("add after revoke: %v", r.err)
	}
	if r := h.run(cmdAgent, []string{"revoke", "nobody"}); r.err == nil || !strings.Contains(r.err.Error(), "no agent named nobody") {
		t.Fatalf("unknown agent: %v", r.err)
	}
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

// TestAgentRevokeEnded: the status revokes every delegation the signing
// log shows was issued to the agent (MD3), including one whose window is
// over: a revocation covers the past, so a request made under it no longer
// verifies at its own time. An ended id takes no room in the keychain.
func TestAgentRevokeEnded(t *testing.T) {
	for _, grantsOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "all", true: "grants-only"}[grantsOnly], func(t *testing.T) {
			h := newAuthHarness(t)
			h.must(cmdAgent, []string{"add", "bob"})
			h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
			first := h.leaf("bob", profile.ActionSend, alice)
			early := t0.Add(5 * time.Minute)
			req := h.signCall("bob", first, alice, early)
			if v, code := h.verifySigned(req, first, early); v != verifier.Valid {
				t.Fatalf("before: %s %s", v, code)
			}
			// Two hours later the first grant has ended; a new one is made.
			later := t0.Add(2 * time.Hour)
			h.setClock(later)
			h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}, "")
			read := h.leaf("bob", profile.ActionRead, alice)
			out := filepath.Join(t.TempDir(), "r.json")
			args := []string{"revoke", "bob", "--status-out", out}
			if grantsOnly {
				args = append(args, "--grants-only")
			}
			r := h.must(cmdAgent, args)
			wantIn(t, r.out, "  1 permission: read Alice Example",
				"  and 1 delegation that already ended: the revocation also covers the past, so what was signed under it "+
					"no longer verifies",
				"Revoked bob: 1 permission, 1 delegation that had already ended.")
			if _, revoked := h.statusLists(out); !slices.Equal(revoked, []string{read.ID, first.ID}) {
				t.Fatalf("revoked %v, want %v", revoked, []string{read.ID, first.ID})
			}
			if v, code := h.verifySigned(req, first, early); v != verifier.Invalid || code != "E_REVOKED" {
				t.Fatalf("a request made under the ended grant, at its own time: %s %s", v, code)
			}
			// Only the id in force is recorded here and in the keychain.
			o, err := ownerkey.Open(h.secrets.open(h.ownerAccount()))
			if err != nil {
				t.Fatal(err)
			}
			snap := h.snapshot()
			if o.IsRevoked(first.ID) || !o.IsRevoked(read.ID) || snap.IsRevoked(first.ID) || !snap.IsRevoked(read.ID) {
				t.Fatal("revoked ids recorded")
			}
		})
	}
}

// TestRevokeStatusLimit: the status lists the delegations in force first,
// then those that ended, the most recent first, and at most 256 ids; the
// command says how many it left out.
func TestRevokeStatusLimit(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
	bob, _ := h.snapshot().Agent("bob")
	// 300 earlier grants in the signing log, ended at t0 - i minutes.
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		e.close()
		t.Fatal(err)
	}
	ended := make([]string, 300)
	err = as.Update(context.Background(), "test: ended grants", func(tx *authstore.Tx) error {
		for i := range ended {
			ended[i] = authority.DelegationID(canonical.String(fmt.Sprintf("ended-%d", i)))
			if _, err := tx.AppendLog(authstore.LogEntry{Kind: authstore.LogDelegation, ObjectID: ended[i], Audience: bob.DID,
				Agent: "bob", NotAfter: t0.Add(-time.Duration(i+1) * time.Minute).Unix(), ObjectSHA256: make([]byte, 32),
				At: t0.Unix()}); err != nil {
				return err
			}
		}
		return nil
	})
	e.close()
	if err != nil {
		t.Fatal(err)
	}
	send := h.leaf("bob", profile.ActionSend, alice)
	out := filepath.Join(t.TempDir(), "r.json")
	r := h.must(cmdAgent, []string{"revoke", "bob", "--status-out", out})
	wantIn(t, r.out, "  and 255 delegations that already ended",
		"  Not revoked: 45 delegations that ended earlier (a status lists at most 256 ids).",
		"Revoked bob: 1 permission, 255 delegations that had already ended.")
	_, revoked := h.statusLists(out)
	if len(revoked) != 256 || revoked[0] != send.ID || !slices.Equal(revoked[1:], ended[:255]) {
		t.Fatalf("revoked %d ids, first %v", len(revoked), revoked[:2])
	}
}

// TestRevokeStatusLimitInForce: with an external owner, more delegations
// in force than one status lists (only enrolled ones can be that many):
// the ids printed are the most one status lists, and the note says that
// the others are in force, not that they ended.
func TestRevokeStatusLimitInForce(t *testing.T) {
	h := newAuthHarness(t)
	ownerPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, 32))
	owner := identity.EncodeDIDKey(ownerPriv.Public().(ed25519.PublicKey))
	h.must(cmdOwner, []string{"init", "--did", owner})
	h.must(cmdAgent, []string{"add", "bob"})
	bob, _ := h.snapshot().Agent("bob")
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		e.close()
		t.Fatal(err)
	}
	const n = 257
	err = as.Update(context.Background(), "test: enrolled", func(tx *authstore.Tx) error {
		for i := range n {
			d := authority.Delegation{Issuer: owner, Audience: bob.DID, Nonce: []byte(fmt.Sprintf("nonce-%010d", i)),
				Actions: []string{profile.ActionSend}, Servers: []string{h.gatewayDID()}, Resources: []string{"wa:" + alice},
				NotBefore: ownerkey.Timestamp(t0), NotAfter: ownerkey.Timestamp(t0.Add(time.Hour)), Check: authority.CheckStatus,
				MaxAge: 3600}
			row := authstore.Delegation{ID: authority.DelegationID(d.Value()), Kind: authstore.KindResource,
				Origin: authstore.OriginEnrolled, Issuer: owner, Audience: bob.DID, Agent: "bob", Action: profile.ActionSend,
				NotBefore: t0.Unix(), NotAfter: t0.Add(time.Hour).Unix(), IssuedAt: t0.Unix(),
				Bytes: canonical.Encode(authority.SignDelegation(d.Value(), ownerPriv))}
			if err := tx.PutDelegation(row); err != nil {
				return err
			}
		}
		return nil
	})
	e.close()
	if err != nil {
		t.Fatal(err)
	}
	r := h.must(cmdAgent, []string{"revoke", "bob"})
	wantIn(t, r.out, "  Not revoked: 1 delegation in force (a status lists at most 256 ids). bob is disabled here; "+
		"elsewhere they stay valid until they end.")
	if strings.Contains(r.out, "ended earlier") {
		t.Fatalf("the delegations in force are described as ended:\n%s", r.out)
	}
	var ids []string
	for line := range strings.Lines(r.out) {
		if strings.HasPrefix(line, "  sha256:") {
			ids = strings.Fields(line)
		}
	}
	if len(ids) != 256 {
		t.Fatalf("%d ids printed, want 256:\n%s", len(ids), r.out)
	}
	if a, _ := h.snapshot().Agent("bob"); a.Status != authstore.AgentRevoked {
		t.Fatalf("bob not disabled: %+v", a)
	}
}

// TestAgentRevokeDIDOnly: with an external owner, the tombstone and the
// key deletion run; the ids to revoke elsewhere are printed.
func TestAgentRevokeDIDOnly(t *testing.T) {
	h := newAuthHarness(t)
	ownerPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, 32))
	owner := identity.EncodeDIDKey(ownerPriv.Public().(ed25519.PublicKey))
	h.must(cmdOwner, []string{"init", "--did", owner})
	h.must(cmdAgent, []string{"add", "bob"})
	bob, _ := h.snapshot().Agent("bob")
	d := authority.Delegation{Issuer: owner, Audience: bob.DID, Nonce: bytes.Repeat([]byte{3}, 16),
		Actions: []string{profile.ActionSend}, Servers: []string{h.gatewayDID()}, Resources: []string{"wa:" + alice},
		NotBefore: ownerkey.Timestamp(t0), NotAfter: ownerkey.Timestamp(t0.Add(time.Hour)), Check: authority.CheckStatus, MaxAge: 3600}
	f := filepath.Join(t.TempDir(), "send.json")
	if err := os.WriteFile(f, canonical.Encode(authority.SignDelegation(d.Value(), ownerPriv)), 0o600); err != nil {
		t.Fatal(err)
	}
	h.must(cmdAgent, []string{"enroll", "bob", f})
	id := authority.DelegationID(d.Value())

	r := h.must(cmdAgent, []string{"revoke", "bob"})
	wantIn(t, r.out, "  1 permission: send Alice Example", "Your owner identity is external ("+owner+")",
		"`warded status add FILE`:", "  "+id)
	snap := h.snapshot()
	if a, _ := snap.Agent("bob"); a.Status != authstore.AgentRevoked || !snap.IsRevoked(id) {
		t.Fatalf("agent %+v revoked %v", a, snap.IsRevoked(id))
	}
	if h.secrets.has(h.agentAccount("bob")) || h.secrets.loaded(h.ownerAccount()) != 0 {
		t.Fatal("bob's key kept, or an owner key loaded")
	}
	// An agent that held nothing: nothing to revoke elsewhere.
	h.must(cmdAgent, []string{"add", "carol"})
	r = h.must(cmdAgent, []string{"revoke", "carol"})
	wantIn(t, r.out, "carol is disabled here and its key is deleted. It held no permission in force")
}

// TestAgentRevokeLogBehind: on a database restored from a backup, the
// tombstone still runs (the gate refuses the agent) and the key is
// deleted, but nothing is signed.
func TestAgentRevokeLogBehind(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}, "")
	backup := map[string][]byte{}
	for _, f := range dbFiles(h.p.DB()) {
		if b, err := os.ReadFile(f); err == nil {
			backup[f] = b
		}
	}
	h.must(cmdAgent, []string{"grant", "bob", "--read", bobChat, "--for", "1h"}, "")
	for _, f := range dbFiles(h.p.DB()) {
		_ = os.Remove(f)
		if b, ok := backup[f]; ok {
			if err := os.WriteFile(f, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	before := len(h.snapshot().Statuses)
	r := h.run(cmdAgent, []string{"revoke", "bob"})
	if r.err == nil || !strings.Contains(r.err.Error(), "Refusing to sign") && !strings.Contains(r.err.Error(), "refusing to sign") ||
		!strings.Contains(r.err.Error(), "bob is disabled here") {
		t.Fatalf("revoke: %v\n%s", r.err, r.out)
	}
	snap := h.snapshot()
	if a, _ := snap.Agent("bob"); a.Status != authstore.AgentRevoked || len(snap.Statuses) != before {
		t.Fatalf("agent %+v, %d statuses (was %d)", a, len(snap.Statuses), before)
	}
	if h.secrets.has(h.agentAccount("bob")) {
		t.Fatal("bob's key kept")
	}
}

// TestAgentRevokeConsent: the listing names the agreements the agent
// accepted for the owner; the status revokes its consent delegation too
// (not with --grants-only, which still stops renewing it).
func TestAgentRevokeConsent(t *testing.T) {
	for _, grantsOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "all", true: "grants-only"}[grantsOnly], func(t *testing.T) {
			h := newAuthHarness(t)
			h.must(cmdAgent, []string{"add", "bob"})
			path, v, _ := h.agreementFile("Messaging coordination")
			h.must(cmdAgreement, []string{"add", path})
			h.must(cmdAgent, []string{"consent", "bob", "--agreement", "Messaging coordination"})
			h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
			at := t0.Add(10 * time.Minute)
			h.setClock(at)
			snap := h.snapshot()
			var consentID string
			for _, d := range snap.Delegations {
				if d.Kind == authstore.KindConsent && d.Agent == "bob" {
					consentID = d.ID
				}
			}
			if consentID == "" {
				t.Fatal("no consent delegation")
			}
			args := []string{"revoke", "bob", "--status-out", filepath.Join(t.TempDir(), "r.json")}
			if grantsOnly {
				args = append(args, "--grants-only")
			}
			r := h.must(cmdAgent, args)
			_, revoked := h.statusLists(args[3])
			if grantsOnly {
				wantIn(t, r.out, "This revokes the permissions bob holds, now:",
					"Not revoked (--grants-only): 1 consent delegation.", `    "Messaging coordination" with contact (did:key:`,
					"Consent delegations were not revoked (--grants-only)")
				if slices.Contains(revoked, consentID) {
					t.Fatal("--grants-only revoked the consent delegation")
				}
			} else {
				wantIn(t, r.out, "  1 consent delegation, which accepted for you:",
					`    "Messaging coordination" with contact (did:key:`, "it will no longer count as accepted by you",
					"Revoked bob: 1 permission, 1 consent delegation.",
					"Give that file to everyone who holds these permissions or the agreements above (contact (did:key:",
					"at most 7 d for the consent delegations")
				if !slices.Contains(revoked, consentID) {
					t.Fatal("the consent delegation was not revoked")
				}
			}
			// Never renewed again, whichever way.
			for _, s := range h.snapshot().Statuses {
				if act, _, _ := authstore.StatusLists(s.Bytes); s.IssuedAt == at.Unix() && slices.Contains(act, consentID) {
					t.Fatal("a renewal lists the revoked agent's consent delegation")
				}
			}
			// The agreement as held: revoked, the consent makes it INVALID
			// (the status that revokes it is in the bundle, RFC-0007 §11.1).
			r = h.must(cmdAgreement, []string{"list"})
			if grantsOnly {
				wantIn(t, r.out, "consent by agent bob")
			} else {
				wantIn(t, r.out, "consent by agent bob: revoked", "state now: INVALID (E_REVOKED)")
			}
			_ = v
		})
	}
}
