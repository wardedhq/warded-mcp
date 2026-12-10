// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/gate/gatetest"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// bundleStatuses returns the issued_at of the statuses of a bundle.
func bundleStatuses(t *testing.T, bundle []byte) []string {
	t.Helper()
	b, err := canonical.Parse(bundle)
	if err != nil {
		t.Fatal(err)
	}
	revs, _ := b.Get("revocations")
	var out []string
	for _, s := range revs.Elems {
		p, _ := s.Get("payload")
		at, _ := p.Get("issued_at")
		out = append(out, at.Str)
	}
	return out
}

func TestStatusSelection(t *testing.T) {
	ts := gatetest.Timestamp
	t.Run("a held revocation always applies", func(t *testing.T) {
		e := newTEnv(t)
		e.Status(t0.Add(-50*time.Minute), nil, []string{e.read.ID})
		e.Renew(t0.Add(-10 * time.Second)) // newer, lists it active
		c, _ := e.call(readCall(profile.ToolListChats, ""))
		d := e.check(c, t0)
		if d.Code != verifier.ERevoked {
			t.Fatalf("code %s", d.Code)
		}
		if got := bundleStatuses(t, d.Bundle); !slices.Equal(got, []string{ts(t0.Add(-50 * time.Minute)), ts(t0.Add(-10 * time.Second))}) {
			t.Fatalf("statuses %v", got)
		}
	})
	t.Run("the newest active status not after the clock", func(t *testing.T) {
		e := newTEnv(t)
		e.Renew(t0.Add(-30 * time.Minute))
		e.Renew(t0.Add(10 * time.Minute)) // dated after the gateway clock
		c, _ := e.call(readCall(profile.ToolListChats, ""))
		d := e.check(c, t0)
		if !d.OK() {
			t.Fatalf("code %s", d.Code)
		}
		if got := bundleStatuses(t, d.Bundle); !slices.Equal(got, []string{ts(t0.Add(-time.Minute))}) {
			t.Fatalf("statuses %v", got)
		}
		if st := d.Result.Authority.StatusTimes; len(st) != 1 || *st[0] != ts(t0.Add(-time.Minute)) {
			t.Fatalf("status times %v", st)
		}
	})
	t.Run("a status dated after the clock gives no freshness", func(t *testing.T) {
		e := newTEnv(t)
		leaf := e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA},
			From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
		e.Status(t0.Add(10*time.Minute), []string{leaf.ID}, nil)
		c, _ := e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf})
		if d := e.check(c, t0); d.Code != verifier.ERevocationStale {
			t.Fatalf("code %s", d.Code)
		}
		// Ten minutes later it is the newest one, and fresh.
		c, _ = e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf, At: t0.Add(10 * time.Minute)})
		if d := e.check(c, t0.Add(10*time.Minute)); !d.OK() {
			t.Fatalf("later: %s", d.Code)
		}
	})
	t.Run("a revocation dated after the clock still applies", func(t *testing.T) {
		e := newTEnv(t)
		e.Status(t0.Add(time.Hour), nil, []string{e.read.ID})
		c, _ := e.call(readCall(profile.ToolListChats, ""))
		if d := e.check(c, t0); d.Code != verifier.ERevoked {
			t.Fatalf("code %s", d.Code)
		}
	})
	t.Run("statuses of other issuers are left out", func(t *testing.T) {
		e := newTEnv(t)
		k := e.NewKey()
		e.Status(t0.Add(-20*time.Second), []string{e.read.ID}, []string{e.send.ID}, k)
		c, _ := e.call(readCall(profile.ToolListChats, ""))
		d := e.check(c, t0)
		if !d.OK() || len(bundleStatuses(t, d.Bundle)) != 1 {
			t.Fatalf("code %s, statuses %v", d.Code, bundleStatuses(t, d.Bundle))
		}
	})
	t.Run("32 revocations fit, 33 do not", func(t *testing.T) {
		e := newTEnv(t)
		e.holdRevoking(e.read.ID, profile.MaxRequiredStatuses)
		c, _ := e.call(readCall(profile.ToolListChats, ""))
		d := e.check(c, t0)
		// The status that lists it active is left out to make room.
		if d.Code != verifier.ERevoked || len(bundleStatuses(t, d.Bundle)) != profile.MaxRequiredStatuses {
			t.Fatalf("code %s, %d statuses", d.Code, len(bundleStatuses(t, d.Bundle)))
		}
		e.Status(t0.Add(-2*time.Hour), nil, []string{e.read.ID})
		if d := e.check(c, t0); d.Code != profile.ErrReqStatusLimit || d.Bundle != nil {
			t.Fatalf("33: code %s", d.Code)
		}
		// The other leaf is unaffected.
		s, _ := e.call(sendCall(chatA, "x"))
		if d := e.check(s, t0); !d.OK() {
			t.Fatalf("other leaf: %s", d.Code)
		}
	})
}

// world is an in-memory chain for selection properties: no database.
type world struct {
	owner   ed25519.PrivateKey
	leaf    canonical.Value
	leafID  string
	maxAge  int64
	request canonical.Value
	rng     *rand.Rand
}

func newWorld(t *testing.T, seed uint64) *world {
	f := &gatetest.Fixture{T: t}
	w := &world{owner: f.NewKey(), rng: rand.New(rand.NewPCG(seed, 7))}
	agent, server := f.NewKey(), gatetest.DIDOf(f.NewKey())
	w.maxAge = []int64{600, 3600, 3 * 3600}[w.rng.IntN(3)]
	d := authority.Delegation{
		Issuer: gatetest.DIDOf(w.owner), Audience: gatetest.DIDOf(agent), Nonce: make([]byte, 16), Actions: []string{profile.ActionRead},
		Servers: []string{server}, Resources: []string{chatid.Resource(chatA)},
		NotBefore: gatetest.Timestamp(t0.Add(-6 * time.Hour)), NotAfter: gatetest.Timestamp(t0.Add(6 * time.Hour)),
		Check: authority.CheckStatus, MaxAge: w.maxAge,
	}
	p := d.Value()
	w.leaf, w.leafID = authority.SignDelegation(p, w.owner), authority.DelegationID(p)
	q := request.Request{Issuer: gatetest.DIDOf(agent), Server: d.Servers[0], Action: profile.ActionRead,
		Args: profile.ArgsDigest(profile.ListChatsArgs()), Authority: w.leafID, Nonce: make([]byte, 16),
		IssuedAt: gatetest.Timestamp(t0), ExpiresAt: gatetest.Timestamp(t0.Add(5 * time.Minute))}
	w.request = request.SignRequest(q.Value(), agent)
	return w
}

// statuses returns n distinct statuses of the owner at random times
// around t0, each listing the leaf active, revoked, or neither.
func (w *world) statuses(n int) []authstore.Status {
	out := make([]authstore.Status, 0, n)
	for i := range n {
		at := t0.Add(time.Duration(w.rng.IntN(4*3600)-3*3600) * time.Second)
		other := fmt.Sprintf("sha256:%064x", i+1) // makes every payload distinct
		active, revoked := []string{other}, []string{}
		switch r := w.rng.IntN(10); {
		case r < 6:
			active = append(active, w.leafID)
		case r < 8:
			revoked = append(revoked, w.leafID)
		}
		s := authority.Status{Issuer: gatetest.DIDOf(w.owner), IssuedAt: gatetest.Timestamp(at), Active: active, Revoked: revoked}
		p := s.Value()
		out = append(out, authstore.Status{ID: authority.StatusID(p), Issuer: s.Issuer, IssuedAt: at.Unix(),
			Bytes: canonical.Encode(authority.SignStatus(p, w.owner))})
	}
	return out
}

func (w *world) verify(t *testing.T, statuses []authstore.Status, at time.Time) verifier.RequestResult {
	t.Helper()
	b := request.Bundle{Request: w.request, Delegations: []canonical.Value{w.leaf}, Revocations: []canonical.Value{}}
	for _, s := range statuses {
		v, err := canonical.Parse(s.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		b.Revocations = append(b.Revocations, v)
	}
	res, err := verifier.VerifyRequest(canonical.Encode(b.Value()), gatetest.Timestamp(at))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func summary(r verifier.RequestResult) string {
	s := r.Verdict
	if r.Error != nil {
		s += " " + *r.Error
	}
	if r.Authority != nil {
		for _, st := range r.Authority.StatusTimes {
			if st != nil {
				s += " @" + *st
			}
		}
	}
	return s
}

type selector func(held []authstore.Status, links []link, at int64) ([]authstore.Status, []authstore.Status, error)

// mismatches runs sel on random sets of statuses that fit in a bundle and
// counts the sets where the selection does not give the same result as
// every status held.
func mismatches(t *testing.T, sel selector, trials int) (int, string) {
	n, first := 0, ""
	for i := range trials {
		w := newWorld(t, uint64(i))
		held := w.statuses(1 + w.rng.IntN(12))
		at := t0.Add(time.Duration(w.rng.IntN(240)) * time.Second)
		req, rec, err := sel(held, []link{{id: w.leafID, issuer: gatetest.DIDOf(w.owner), checkStatus: true}}, at.Unix())
		if err != nil {
			t.Fatal(err)
		}
		got, want := summary(w.verify(t, append(req, rec...), at)), summary(w.verify(t, held, at))
		if got != want {
			n++
			if first == "" {
				first = fmt.Sprintf("trial %d: selected %s, all %s", i, got, want)
			}
		}
	}
	return n, first
}

// TestSelectionProperty: whenever every held status fits in a bundle, the
// selected ones give the same result as all of them. The same check run
// on a selector that drops old revocations fails, so the property does
// test what it claims.
func TestSelectionProperty(t *testing.T) {
	if n, first := mismatches(t, selectStatuses, 300); n != 0 {
		t.Fatalf("%d mismatches; %s", n, first)
	}
	dropsOldRevocations := func(held []authstore.Status, links []link, at int64) ([]authstore.Status, []authstore.Status, error) {
		req, rec, err := selectStatuses(held, links, at)
		if len(rec) == 0 {
			return req, rec, err
		}
		var kept []authstore.Status
		for _, s := range req {
			if s.IssuedAt >= rec[0].IssuedAt {
				kept = append(kept, s)
			}
		}
		return kept, rec, err
	}
	if n, _ := mismatches(t, dropsOldRevocations, 300); n == 0 {
		t.Fatal("the property does not detect a selector that drops old revocations")
	}
	newestOnly := func(held []authstore.Status, _ []link, at int64) ([]authstore.Status, []authstore.Status, error) {
		var best []authstore.Status
		for _, s := range held {
			if s.IssuedAt <= at && (best == nil || s.IssuedAt > best[0].IssuedAt) {
				best = []authstore.Status{s}
			}
		}
		return nil, best, nil
	}
	if n, _ := mismatches(t, newestOnly, 300); n == 0 {
		t.Fatal("the property does not detect a selector that keeps the newest status only")
	}
}

func TestSelectionUnits(t *testing.T) {
	w := newWorld(t, 99)
	owner := gatetest.DIDOf(w.owner)
	sign := func(at time.Time, active, revoked []string) authstore.Status {
		s := authority.Status{Issuer: owner, IssuedAt: gatetest.Timestamp(at), Active: active, Revoked: revoked}
		p := s.Value()
		return authstore.Status{ID: authority.StatusID(p), Issuer: owner, IssuedAt: at.Unix(),
			Bytes: canonical.Encode(authority.SignStatus(p, w.owner))}
	}
	l1, l2 := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	links := []link{{id: l1, issuer: owner, checkStatus: true}, {id: l2, issuer: owner, checkStatus: true}}
	ids := func(ss []authstore.Status) []string {
		var out []string
		for _, s := range ss {
			out = append(out, s.ID)
		}
		return out
	}

	// Deduplication: one status revoking both links is required once; one
	// status active for both is chosen once.
	both := sign(t0.Add(-time.Minute), []string{l1, l2}, nil)
	rev := sign(t0.Add(-time.Hour), nil, []string{l1, l2})
	req, rec, err := selectStatuses([]authstore.Status{rev, both}, links, t0.Unix())
	if err != nil || !slices.Equal(ids(req), []string{rev.ID}) || !slices.Equal(ids(rec), []string{both.ID}) {
		t.Fatalf("dedup: %v %v %v", ids(req), ids(rec), err)
	}
	// Each link gets its own newest active status.
	only1 := sign(t0.Add(-10*time.Second), []string{l1}, nil)
	_, rec, _ = selectStatuses([]authstore.Status{both, only1}, links, t0.Unix())
	if !slices.Equal(ids(rec), []string{only1.ID, both.ID}) {
		t.Fatalf("per link: %v", ids(rec))
	}
	// A link not checked against statuses needs no recommended one.
	_, rec, _ = selectStatuses([]authstore.Status{both}, []link{{id: l1, issuer: owner}}, t0.Unix())
	if len(rec) != 0 {
		t.Fatal("recommended status for an unchecked link")
	}
	// Required ones are ordered by time, then id.
	var many []authstore.Status
	for i := range profile.MaxRequiredStatuses {
		many = append(many, sign(t0.Add(-time.Duration(i)*time.Minute), nil, []string{l1}))
	}
	req, rec, err = selectStatuses(append([]authstore.Status{both}, many...), links, t0.Unix())
	if err != nil || len(req) != profile.MaxRequiredStatuses || len(rec) != 0 {
		t.Fatalf("full: %d %d %v", len(req), len(rec), err)
	}
	if !slices.IsSortedFunc(req, func(a, b authstore.Status) int { return int(a.IssuedAt - b.IssuedAt) }) {
		t.Fatal("required statuses not sorted")
	}
	req, rec, _ = selectStatuses(append([]authstore.Status{both}, many[1:]...), links, t0.Unix())
	if len(req) != profile.MaxRequiredStatuses-1 || len(rec) != 1 {
		t.Fatalf("one room left: %d %d", len(req), len(rec))
	}
	if _, _, err := selectStatuses(append(many, sign(t0.Add(time.Hour), nil, []string{l2})), links, t0.Unix()); !errors.Is(err, errStatusLimit) {
		t.Fatalf("33 required: %v", err)
	}
	// An unreadable held status refuses.
	if _, _, err := selectStatuses([]authstore.Status{{ID: "x", Issuer: owner, Bytes: []byte("{")}}, links, t0.Unix()); !errors.Is(err, errStore) {
		t.Fatalf("unreadable: %v", err)
	}
	if req, rec, err := selectStatuses([]authstore.Status{both}, nil, t0.Unix()); req != nil || rec != nil || err != nil {
		t.Fatal("statuses without a chain")
	}
}

func TestKeyEventsOf(t *testing.T) {
	f := &gatetest.Fixture{T: t}
	a, b := f.NewIdentity(), f.NewIdentity()
	f.Rotate(a)
	var held []authstore.KeyEvent
	for _, id := range []*gatetest.Identity{b, a} {
		for _, e := range id.Events {
			held = append(held, authstore.KeyEvent{Identity: id.DID, Bytes: canonical.Encode(e)})
		}
	}
	got, err := keyEventsOf(held, []link{{issuer: a.DID}})
	if err != nil || len(got) != 2 {
		t.Fatalf("events of a: %d %v", len(got), err)
	}
	for i, e := range got {
		if string(canonical.Encode(e)) != string(canonical.Encode(a.Events[i])) {
			t.Fatalf("event %d is not a's", i)
		}
	}
	if got, err := keyEventsOf(held, []link{{issuer: gatetest.DIDOf(f.NewKey())}}); got != nil || err != nil {
		t.Fatal("events for a did:key issuer")
	}
	over := make([]authstore.KeyEvent, 257)
	for i := range over {
		over[i] = authstore.KeyEvent{Identity: a.DID, Bytes: []byte(`{}`)}
	}
	if _, err := keyEventsOf(over, []link{{issuer: a.DID}}); !errors.Is(err, errStore) {
		t.Fatalf("257 events: %v", err)
	}
	if _, err := keyEventsOf([]authstore.KeyEvent{{Identity: a.DID, Bytes: []byte("{")}}, []link{{issuer: a.DID}}); !errors.Is(err, errStore) {
		t.Fatalf("unreadable: %v", err)
	}
}

// TestAssembleRefusesUnreadableObjects: a held object that does not parse
// is an internal error, never a smaller bundle.
func TestAssembleRefusesUnreadableObjects(t *testing.T) {
	e := newTEnv(t)
	snap, err := e.AS.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c, _ := e.call(readCall(profile.ToolListChats, ""))
	env := must(decodeRequest(c.Meta[profile.MetaRequest]))
	for i := range snap.Delegations {
		if snap.Delegations[i].ID == e.read.ID {
			snap.Delegations[i].Bytes = []byte("{")
		}
	}
	if _, err := assemble(snap, env, e.read.ID, t0.Unix()); !errors.Is(err, errStore) {
		t.Fatalf("unreadable delegation: %v", err)
	}
}
