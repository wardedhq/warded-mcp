// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"cmp"
	"errors"
	"slices"

	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Assembly errors.
var (
	// errStatusLimit: the statuses that must be included exceed the limit
	// of a bundle (E_REQ_STATUS_LIMIT).
	errStatusLimit = errors.New("gate: too many revoking statuses")
	// errStore: a held object cannot be read back (E_REQ_INTERNAL).
	errStore = errors.New("gate: unreadable authority object")
)

// link is one delegation of the chain, as the assembly needs it.
type link struct {
	id          string
	issuer      string
	checkStatus bool
}

// assembled is a request bundle and what it was built from.
type assembled struct {
	bytes []byte
	leaf  *authstore.Delegation // nil when the request names no held delegation
	// agreementLinks are the delegations of the embedded agreement bundle.
	agreementLinks []string
}

// revokedHere reports whether this install recorded as revoked a
// delegation the bundle relies on: the leaf, or a link of the embedded
// agreement bundle. A revocation recorded by the CLI applies at once,
// whether or not a signed status carries it yet.
func (a assembled) revokedHere(snap *authstore.Snapshot) bool {
	if a.leaf != nil && snap.IsRevoked(a.leaf.ID) {
		return true
	}
	return slices.ContainsFunc(a.agreementLinks, snap.IsRevoked)
}

// assemble builds the request bundle of the request envelope env from the
// objects held in snap, for verification at at (Unix seconds): RFC-0007
// §11.1. Only the request comes from the caller; the chain, statuses and
// key events come from what the user enrolled, never from the call.
func assemble(snap *authstore.Snapshot, env canonical.Value, authorityID string, at int64) (assembled, error) {
	var out assembled
	// The chain: the delegation the request names, among the delegations
	// signed here or enrolled (never one carried by an agreement). Chains
	// are one link long (OD13); an unknown id gives an empty chain, which
	// VerifyRequest reports as E_AUTHORITY_MISSING.
	var chain []authstore.Delegation
	if d, ok := snap.Delegation(authorityID); ok && (d.Origin == authstore.OriginSigned || d.Origin == authstore.OriginEnrolled) {
		chain = append(chain, d)
		out.leaf = &d
	}
	delegations := make([]canonical.Value, 0, len(chain))
	links := make([]link, 0, len(chain))
	for _, d := range chain {
		v, err := canonical.Parse(d.Bytes)
		if err != nil {
			return assembled{}, errStore
		}
		delegations = append(delegations, v)
		links = append(links, link{id: d.ID, issuer: d.Issuer, checkStatus: checkOf(v) == authority.CheckStatus})
	}
	required, recommended, err := selectCounting(snap.Statuses, links, at, countingStatus(snap.KeyEvents))
	if err != nil {
		return assembled{}, err
	}
	events, err := keyEventsOf(snap.KeyEvents, links)
	if err != nil {
		return assembled{}, err
	}
	// A request that names an agreement carries the bundle of that
	// agreement version as held here, never one from the call (G7). When
	// the version is not held, none is embedded: VerifyRequest then notes
	// E_AGREEMENT_UNCONFIRMED and the call is refused.
	var embedded *canonical.Value
	if v := requestAgreement(env); v != "" {
		b, ids, err := agreementBundle(snap, v, at)
		switch {
		case errors.Is(err, ErrNoAgreement):
		case err != nil:
			return assembled{}, err
		default:
			embedded = &b
			out.agreementLinks = ids
		}
	}
	encode := func(statuses []authstore.Status) ([]byte, error) {
		b := request.Bundle{Request: env, Delegations: delegations, KeyEvents: events, Agreement: embedded}
		if len(statuses) > 0 {
			b.Revocations = make([]canonical.Value, 0, len(statuses))
			for _, s := range statuses {
				v, err := canonical.Parse(s.Bytes)
				if err != nil {
					return nil, errStore
				}
				b.Revocations = append(b.Revocations, v)
			}
		}
		return canonical.Encode(b.Value()), nil
	}
	all := append(slices.Clone(required), recommended...)
	out.bytes, err = encode(all)
	if err != nil {
		return assembled{}, err
	}
	// Too large: leave out the statuses that only prove freshness, which
	// fails closed (E_REVOCATION_STALE); never one that revokes.
	if len(out.bytes) > canonical.MaxSize && len(recommended) > 0 {
		if out.bytes, err = encode(required); err != nil {
			return assembled{}, err
		}
	}
	return out, nil
}

// requestAgreement returns the agreement version a request envelope names
// ("" for none).
func requestAgreement(envelope canonical.Value) string {
	p, _ := envelope.Get("payload")
	a, ok := p.Get("agreement")
	if !ok || a.Kind != canonical.KindString {
		return ""
	}
	return a.Str
}

// checkOf returns the revocation check of a delegation envelope.
func checkOf(envelope canonical.Value) string {
	p, _ := envelope.Get("payload")
	rev, _ := p.Get("revocation")
	c, ok := rev.Get("check")
	if !ok || c.Kind != canonical.KindString {
		return ""
	}
	return c.Str
}

// selectStatuses picks the statuses of a bundle (RFC-0007 §11.1):
//   - required: every held status of a link's issuer that lists the link
//     in revoked, so that a revocation held always applies;
//   - recommended: for each link checked against statuses, the held status
//     of its issuer with the greatest issued_at not later than at that
//     lists it in active, so that it can be fresh. A status dated after
//     at is never chosen: it cannot make the link fresh at at and would
//     displace one that does. Nor is one whose key does not count while
//     another one does (selectCounting).
//
// Both are deduplicated by status id. More required statuses than a
// bundle holds is errStatusLimit; recommended ones are dropped first when
// the total exceeds it.
func selectStatuses(held []authstore.Status, links []link, at int64) (required, recommended []authstore.Status, err error) {
	return selectCounting(held, links, at, func(authstore.Status) bool { return true })
}

// countingStatus returns the judge of the keys that signed held statuses,
// under the key events held: a verifier ignores a status whose key does not
// count (RFC-0002 §7), as one signed after a fork, so it proves no freshness.
// When the key events of an issuer cannot be judged, every status of it is
// taken as counting: the verifier says what is wrong.
func countingStatus(held []authstore.KeyEvent) func(authstore.Status) bool {
	states := map[string]*keylog.State{}
	stateOf := func(x string) *keylog.State {
		if st, ok := states[x]; ok {
			return st
		}
		states[x] = nil
		events, err := keyEventsOf(held, []link{{issuer: x}})
		if err != nil {
			return nil
		}
		if st := keylog.Check(events); st.Code == "" {
			states[x] = st
		}
		return states[x]
	}
	return func(s authstore.Status) bool {
		if !identity.IsDIDWarded(s.Issuer) {
			return true
		}
		st := stateOf(s.Issuer)
		v, err := canonical.Parse(s.Bytes)
		if st == nil || err != nil {
			return true
		}
		payload, _ := v.Get("payload")
		sig, _ := v.Get("signature")
		key, _ := sig.Get("key")
		seal := func() string { return keylog.Seal(authority.TagRevocationStatus, payload) }
		return st.KeyState(s.Issuer, key.Str, seal).Code == ""
	}
}

// selectCounting is selectStatuses with counts, which tells whether the key
// of a status counts: the newest status that lists a link in active is taken
// among those that count, and among the others only when there is none. The
// required ones are not concerned: a verifier decides what they revoke.
func selectCounting(held []authstore.Status, links []link, at int64, counts func(authstore.Status) bool) (required,
	recommended []authstore.Status, err error) {
	if len(links) == 0 {
		return nil, nil, nil
	}
	type lists struct{ active, revoked []string }
	parsed := map[string]lists{}
	listsOf := func(s authstore.Status) (lists, error) {
		if l, ok := parsed[s.ID]; ok {
			return l, nil
		}
		active, revoked, ok := authstore.StatusLists(s.Bytes)
		if !ok {
			return lists{}, errStore
		}
		parsed[s.ID] = lists{active, revoked}
		return parsed[s.ID], nil
	}
	issuers := map[string]bool{}
	for _, l := range links {
		issuers[l.issuer] = true
	}
	chosen := map[string]bool{}
	for _, s := range held {
		if !issuers[s.Issuer] {
			continue
		}
		ls, err := listsOf(s)
		if err != nil {
			return nil, nil, err
		}
		for _, l := range links {
			if s.Issuer == l.issuer && slices.Contains(ls.revoked, l.id) && !chosen[s.ID] {
				chosen[s.ID] = true
				required = append(required, s)
			}
		}
	}
	if len(required) > profile.MaxRequiredStatuses {
		return nil, nil, errStatusLimit
	}
	for _, l := range links {
		if !l.checkStatus {
			continue
		}
		var best *authstore.Status
		bestCounts := false
		for i := range held {
			s := &held[i]
			if s.Issuer != l.issuer || s.IssuedAt > at {
				continue
			}
			ls, err := listsOf(*s)
			if err != nil {
				return nil, nil, err
			}
			if !slices.Contains(ls.active, l.id) {
				continue
			}
			c := counts(*s)
			if best == nil || c && !bestCounts || c == bestCounts && (s.IssuedAt > best.IssuedAt ||
				s.IssuedAt == best.IssuedAt && s.ID > best.ID) {
				best, bestCounts = s, c
			}
		}
		if best != nil && !chosen[best.ID] {
			chosen[best.ID] = true
			recommended = append(recommended, *best)
		}
	}
	byTime := func(a, b authstore.Status) int {
		return cmp.Or(cmp.Compare(a.IssuedAt, b.IssuedAt), cmp.Compare(a.ID, b.ID))
	}
	slices.SortFunc(required, byTime)
	if room := request.MaxRevocations - len(required); len(recommended) > room {
		recommended = recommended[:room]
	}
	return required, recommended, nil
}

// keyEventsOf returns, for every did:warded issuer of the chain, every key
// event held for that identity: from its inception to the latest held,
// which is closed under prev, never only the newest (RFC-0007 §11.1).
func keyEventsOf(held []authstore.KeyEvent, links []link) ([]canonical.Value, error) {
	ids := map[string]bool{}
	for _, l := range links {
		if identity.IsDIDWarded(l.issuer) {
			ids[l.issuer] = true
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	var out []canonical.Value
	for _, k := range held {
		if !ids[k.Identity] {
			continue
		}
		v, err := canonical.Parse(k.Bytes)
		if err != nil {
			return nil, errStore
		}
		out = append(out, v)
	}
	if len(out) > keylog.MaxEvents {
		return nil, errStore
	}
	return out, nil
}
