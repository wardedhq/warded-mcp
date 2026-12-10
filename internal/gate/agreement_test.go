// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/verifier"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/gate/gatetest"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// boundEnv is a tenv with an agreement between the owner ("client") and
// a counterparty ("contact"), signed by the counterparty, not yet held.
type boundEnv struct {
	*tenv
	cpKey ed25519.PrivateKey
	cp    string
	agr   canonical.Value
	v     string
}

func newBoundEnv(t *testing.T) *boundEnv {
	t.Helper()
	e := &boundEnv{tenv: newTEnv(t)}
	e.cpKey = e.NewKey()
	e.cp = gatetest.DIDOf(e.cpKey)
	e.setAgreement([]agreement.Participant{{Actor: e.Owner, Role: "client"}, {Actor: e.cp, Role: "contact"}})
	return e
}

// setAgreement makes the agreement of e one between participants.
func (e *boundEnv) setAgreement(participants []agreement.Participant) {
	a := agreement.Agreement{Version: 1, Nonce: bytes.Repeat([]byte{9}, 16), CreatedAt: gatetest.Timestamp(t0.Add(-2 * time.Hour)),
		Title: "Messaging coordination", Participants: participants,
		Commitments: []agreement.Commitment{{ID: "c1", By: participants[1].Actor, Text: "Answer messages about the project"}},
		ConsentRule: agreement.RuleUnanimous}
	e.agr = a.Value()
	e.v = agreement.VersionID(e.agr)
}

// consent returns the consent of actor as role, signed with k.
func (e *boundEnv) consent(actor, role string, k ed25519.PrivateKey) canonical.Value {
	return agreement.Sign(agreement.NewConsent(e.agr, actor, role, gatetest.Timestamp(t0.Add(-2*time.Hour))).Value(), k)
}

// boundLeaf grants the agent a send permission to chatA bound to the
// agreement with counterparty cp.
func (e *boundEnv) boundLeaf(cp string) agentkey.Leaf {
	return e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionSend, Chats: []string{chatA},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour), Agreement: e.v, Counterparty: cp})
}

func (e *boundEnv) sendBound(leaf agentkey.Leaf) *Decision {
	e.T.Helper()
	c, _ := e.call(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "See you at 6", Leaf: leaf, Agreement: e.v})
	return e.check(c, t0.Add(10*time.Second))
}

// TestBoundLeaf: a send permission bound to an agreement is VALID only
// while the held agreement is confirmed: both consents held and counting,
// the owner and the counterparty among its participants (step QA).
func TestBoundLeaf(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		e := newBoundEnv(t)
		e.HoldAgreement(e.agr, e.consent(e.cp, "contact", e.cpKey), e.consent(e.Owner, "client", e.OwnerKey))
		leaf := e.boundLeaf(e.cp)
		e.Renew(t0.Add(-30 * time.Second))
		d := e.sendBound(leaf)
		if !d.OK() || d.Result.Agreement == nil || d.Result.Agreement.Verdict == nil || *d.Result.Agreement.Verdict != verifier.Valid {
			t.Fatalf("code %s, result %+v", d.Code, d.Result)
		}
		if d.Agreement != "Messaging coordination" || d.Counterparty != "contact ("+e.cp[:12]+"…"+e.cp[len(e.cp)-2:]+")" {
			t.Fatalf("agreement %q with %q", d.Agreement, d.Counterparty)
		}
	})
	t.Run("not held", func(t *testing.T) {
		e := newBoundEnv(t)
		leaf := e.boundLeaf(e.cp)
		e.Renew(t0.Add(-30 * time.Second))
		if d := e.sendBound(leaf); d.Code != verifier.EAgreementUnconfirmed || d.Agreement != "" {
			t.Fatalf("code %s, agreement %q", d.Code, d.Agreement)
		}
	})
	t.Run("consent missing", func(t *testing.T) {
		e := newBoundEnv(t)
		e.HoldAgreement(e.agr, e.consent(e.cp, "contact", e.cpKey))
		leaf := e.boundLeaf(e.cp)
		e.Renew(t0.Add(-30 * time.Second))
		if d := e.sendBound(leaf); d.Code != verifier.EAgreementUnconfirmed {
			t.Fatalf("code %s", d.Code)
		}
	})
	// The owner's consent made by agent "carol" through a consent
	// delegation: VALID while it counts. Revoked, it stays in the embedded
	// bundle with the status that revokes it, and the agreement is INVALID
	// (RFC-0007 §11.1, §13), not merely unconfirmed; stale, it no longer
	// counts; revoked here only (no status signed yet), the gateway refuses
	// it itself. A newer consent of the owner that counts is preferred to
	// a revoked one (a bundle holds one consent per participant).
	for _, tc := range []struct {
		name string
		how  string
		want string
	}{
		{"delegated consent", "", profile.CodeOK},
		{"revoked consent", "revoke", verifier.EAgreement},
		{"stale consent", "stale", verifier.EAgreementUnconfirmed},
		{"consent delegation revoked here only", "revoke-here", profile.ErrReqRevoked},
		{"revoked consent, then consented again", "reconsent", profile.CodeOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newBoundEnv(t)
			e.AddAgent("carol")
			maxAge := time.Duration(0)
			if tc.how == "stale" {
				maxAge = time.Minute
			}
			cl := e.Delegate(gatetest.Grant{Agent: "carol", Consent: true, Role: "client", Agreement: e.v, Counterparty: e.cp,
				From: t0.Add(-2 * time.Hour), To: t0.Add(2 * time.Hour), MaxAge: maxAge})
			c := agreement.NewConsent(e.agr, e.Owner, "client", gatetest.Timestamp(t0.Add(-90*time.Minute)))
			c.Authority = cl.ID
			consents := []canonical.Value{e.consent(e.cp, "contact", e.cpKey), e.SignConsent("carol", c)}
			if tc.how == "reconsent" {
				again := agreement.NewConsent(e.agr, e.Owner, "client", gatetest.Timestamp(t0.Add(-time.Minute)))
				consents = append(consents, agreement.Sign(again.Value(), e.OwnerKey))
			}
			e.HoldAgreement(e.agr, consents...)
			leaf := e.boundLeaf(e.cp)
			var revoking string
			switch tc.how {
			case "revoke", "reconsent":
				revoking = e.Renew(t0.Add(-30*time.Second), cl.ID)
			case "stale":
				// The bound leaf is renewed; the consent delegation's
				// newest status is older than its max_age.
				e.Status(t0.Add(-10*time.Minute), []string{cl.ID}, nil)
				e.Status(t0.Add(-30*time.Second), []string{e.read.ID, e.send.ID, leaf.ID}, nil)
			case "revoke-here":
				e.Renew(t0.Add(-30 * time.Second))
				e.revokeHere(cl.ID)
			default:
				e.Renew(t0.Add(-30 * time.Second))
			}
			d := e.sendBound(leaf)
			if d.Code != tc.want {
				t.Fatalf("code %s, want %s (agreement %+v)", d.Code, tc.want, d.Result.Agreement)
			}
			if tc.how != "revoke" {
				return
			}
			// The embedded agreement bundle holds the revoked consent, its
			// delegation and the revoking status: on its own it verifies
			// INVALID E_REVOKED.
			b := embeddedAgreement(t, d.Bundle)
			if !holdsStatus(b, revoking) {
				t.Fatal("the embedded agreement bundle leaves out the status that revokes its consent delegation")
			}
			res, err := verifier.Verify(canonical.Encode(b), gatetest.Timestamp(d.At))
			if err != nil || res.Verdict != verifier.Invalid || res.Error == nil || *res.Error != verifier.ERevoked {
				t.Fatalf("embedded agreement bundle: %v %+v", err, res)
			}
		})
	}
	t.Run("counterparty not a participant", func(t *testing.T) {
		e := newBoundEnv(t)
		e.HoldAgreement(e.agr, e.consent(e.cp, "contact", e.cpKey), e.consent(e.Owner, "client", e.OwnerKey))
		leaf := e.boundLeaf(gatetest.DIDOf(e.NewKey()))
		e.Renew(t0.Add(-30 * time.Second))
		if d := e.sendBound(leaf); d.Code != verifier.EAgreement {
			t.Fatalf("code %s", d.Code)
		}
	})
	t.Run("owner not a participant", func(t *testing.T) {
		e := newBoundEnv(t)
		otherKey := e.NewKey()
		other := gatetest.DIDOf(otherKey)
		e.setAgreement([]agreement.Participant{{Actor: other, Role: "client"}, {Actor: e.cp, Role: "contact"}})
		e.HoldAgreement(e.agr, e.consent(e.cp, "contact", e.cpKey), e.consent(other, "client", otherKey))
		leaf := e.boundLeaf(e.cp)
		e.Renew(t0.Add(-30 * time.Second))
		if d := e.sendBound(leaf); d.Code != verifier.EAgreement {
			t.Fatalf("code %s", d.Code)
		}
	})
}

// embeddedAgreement returns the agreement bundle embedded in a request
// bundle.
func embeddedAgreement(t *testing.T, bundle []byte) canonical.Value {
	t.Helper()
	whole, err := canonical.Parse(bundle)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := whole.Get("agreement")
	if !ok {
		t.Fatal("no agreement bundle embedded")
	}
	return b
}

// holdsStatus reports whether an RFC-0004 bundle carries the status id.
func holdsStatus(b canonical.Value, id string) bool {
	rs, _ := b.Get("revocations")
	for _, r := range rs.Elems {
		p, _ := r.Get("payload")
		if authority.StatusID(p) == id {
			return true
		}
	}
	return false
}
