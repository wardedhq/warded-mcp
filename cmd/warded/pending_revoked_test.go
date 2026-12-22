// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/verifier"
)

// unwritable is a credential-store item that can be read but not written
// (a keychain that refuses the write, a locked keychain).
type unwritable struct{ keystore.SecretStore }

func (unwritable) Store([]byte) error { return errors.New("keychain: user canceled") }

func (unwritable) Create([]byte) error { return errors.New("keychain: user canceled") }

// gateCheck runs the gate of this install on a get_messages call carrying
// the request env, at `at`.
func (h *secHarness) gateCheck(env canonical.Value, chat string, at time.Time) *gate.Decision {
	h.t.Helper()
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	defer e.close()
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		h.t.Fatal(err)
	}
	g, err := gate.New(as, e.audit, h.gatewayDID())
	if err != nil {
		h.t.Fatal(err)
	}
	var m any
	if err := json.Unmarshal(canonical.Encode(env), &m); err != nil {
		h.t.Fatal(err)
	}
	return g.Check(context.Background(), gate.Call{Tool: profile.ToolGetMessages, Chat: chat,
		Meta: map[string]any{profile.MetaRequest: m}, Phase: gate.PhaseFirst}, at)
}

// revokedByStatus reports whether a held status revokes id.
func (h *secHarness) revokedByStatus(id string) bool {
	for _, s := range h.snapshot().Statuses {
		if _, revoked, _ := authstore.StatusLists(s.Bytes); slices.Contains(revoked, id) {
			return true
		}
	}
	return false
}

// TestNarrowedReadKeychainFailure: narrowing a read set records the old
// permission as revoked in the database, then in the keychain, then signs
// the status that revokes it. When the keychain write fails, the gate
// refuses the old permission at once (E_REQ_REVOKED, never VALID), and
// the next owner command (the grant run again, or a renewal) signs a
// status that revokes it, which no later status repeats.
func TestNarrowedReadKeychainFailure(t *testing.T) {
	for _, next := range []string{"grant again", "owner renew"} {
		t.Run(next, func(t *testing.T) {
			h := newAuthHarness(t)
			h.must(cmdAgent, []string{"add", "bob"})
			h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--read", bobChat, "--for", "1h"}, "")
			old := h.leaf("bob", profile.ActionRead, bobChat)
			at := t0.Add(2 * time.Minute)
			h.setClock(at)

			c, out := h.cli("")
			c.approve = func(context.Context, string, string) error { return nil }
			c.secretStore = func(acc string) keystore.SecretStore {
				s := h.secrets.open(acc)
				if acc == h.ownerAccount() {
					return unwritable{s}
				}
				return s
			}
			if err := cmdAgent(context.Background(), c, []string{"grant", "bob", "--read", alice, "--for", "1h"}); err == nil {
				t.Fatalf("the narrowing succeeded with an unwritable keychain:\n%s", out.String())
			}
			if !h.snapshot().IsRevoked(old.ID) || h.revokedByStatus(old.ID) {
				t.Fatal("expected the old permission revoked in the database only")
			}
			// The gate refuses it at once, though the verifier alone would
			// still find it VALID.
			when := at.Add(30 * time.Second)
			if v, code := h.verifyCall("bob", old, bobChat, when); v != verifier.Valid {
				t.Fatalf("setup: the old permission is %s %s for the verifier", v, code)
			}
			if d := h.gateCheck(h.signCall("bob", old, bobChat, when), bobChat, when); d.Code != profile.ErrReqRevoked {
				t.Fatalf("gate: %s, want %s", d.Code, profile.ErrReqRevoked)
			}

			h.setClock(at.Add(time.Minute))
			var r cmdResult
			if next == "grant again" {
				r = h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}, "")
				wantIn(t, r.out, "The status signed also revokes 1 permission that you revoked here before")
			} else {
				r = h.must(cmdOwner, []string{"renew"})
				wantIn(t, r.dialogs[0], "It also revokes 1 permission that you revoked here")
				wantIn(t, r.out, "active permissions and 1 revoked.")
			}
			if !h.revokedByStatus(old.ID) {
				t.Fatalf("no signed status revokes the old permission:\n%s", r.out)
			}
			later := at.Add(5 * time.Minute)
			h.setClock(later)
			if v, code := h.verifyCall("bob", old, bobChat, later); v != verifier.Invalid || code != verifier.ERevoked {
				t.Fatalf("verifier with the held statuses: %s %s", v, code)
			}
			if d := h.gateCheck(h.signCall("bob", old, bobChat, later), bobChat, later); d.Code != verifier.ERevoked {
				t.Fatalf("gate: %s", d.Code)
			}
			// Signed once: the next renewal lists nothing revoked.
			r = h.must(cmdOwner, []string{"renew"})
			if strings.Contains(r.out, "revoked.") || strings.Contains(r.dialogs[0], "also revokes") {
				t.Fatalf("the revocation was signed again:\n%s", r.out)
			}
		})
	}
}
