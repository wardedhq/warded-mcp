// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"errors"
	"slices"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"

	"github.com/wardedhq/warded-mcp/internal/authstore"
)

// Limits of an RFC-0004 bundle.
const (
	maxBundleConsents    = 32
	maxBundleDelegations = 32
	maxChainHops         = 16
)

// ErrNoAgreement means the agreement version is not held.
var ErrNoAgreement = errors.New("gate: agreement not held")

// AgreementBundle builds the RFC-0004 bundle of the held agreement version
// versionID, for verification at at (Unix seconds), from held objects
// only (RFC-0007 §11.1, last rule):
//   - the agreement and its held consents. A revoked consent (a held
//     status revokes a link of its chain, or this install recorded one as
//     revoked) is kept, with the statuses that revoke it, so that the
//     agreement verifies INVALID rather than merely unconfirmed; it is
//     left out only for a participant that has another held consent not
//     revoked, and of several revoked consents of a participant only the
//     newest is kept (a bundle holds one consent per participant,
//     RFC-0004 C5);
//   - the delegation chain of each consent kept, from its authority up
//     through parent links, among the held delegations;
//   - the statuses those links need: every held status of a link's issuer
//     that revokes the link (more than a bundle holds fails closed,
//     errStatusLimit), and the freshest one that lists it active;
//   - every held key event of the did:warded participants and link
//     issuers.
//
// It returns ErrNoAgreement when the version is not held.
func AgreementBundle(snap *authstore.Snapshot, versionID string, at int64) (canonical.Value, error) {
	b, _, err := agreementBundle(snap, versionID, at)
	return b, err
}

// heldConsent is a held consent with the chain it would bring into a
// bundle.
type heldConsent struct {
	value       canonical.Value
	id          string
	participant string
	signedAt    int64
	links       []link
	delegations []canonical.Value
	// revoked: a held status revokes a link of the chain, or this install
	// recorded one as revoked.
	revoked bool
}

// newerThan orders the consents of one participant: the latest signed_at,
// then the greatest id (a stable choice).
func (c heldConsent) newerThan(o heldConsent) bool {
	if c.signedAt != o.signedAt {
		return c.signedAt > o.signedAt
	}
	return c.id > o.id
}

// agreementBundle is AgreementBundle; it also returns the ids of the
// delegations the bundle holds.
func agreementBundle(snap *authstore.Snapshot, versionID string, at int64) (canonical.Value, []string, error) {
	var row *authstore.Agreement
	for i := range snap.Agreements {
		if snap.Agreements[i].VersionID == versionID {
			row = &snap.Agreements[i]
		}
	}
	if row == nil {
		return canonical.Value{}, nil, ErrNoAgreement
	}
	agr, err := canonical.Parse(row.Agreement)
	if err != nil {
		return canonical.Value{}, nil, errStore
	}
	var held []heldConsent
	live := map[string]bool{}          // participants with a consent not revoked
	newest := map[string]heldConsent{} // the newest revoked consent of each participant
	for _, c := range snap.Consents {
		if c.VersionID != versionID {
			continue
		}
		v, err := canonical.Parse(c.Bytes)
		if err != nil {
			return canonical.Value{}, nil, errStore
		}
		payload, _ := v.Get("payload")
		participant, _ := payload.Get("participant")
		signedAt, _ := payload.Get("signed_at")
		hc := heldConsent{value: v, id: c.ID, participant: participant.Str}
		hc.signedAt, _ = authstore.UnixTime(signedAt.Str)
		chain, err := ConsentChain(snap, c)
		if err != nil {
			return canonical.Value{}, nil, err
		}
		for _, d := range chain {
			dv, err := canonical.Parse(d.Bytes)
			if err != nil {
				return canonical.Value{}, nil, errStore
			}
			hc.delegations = append(hc.delegations, dv)
			hc.links = append(hc.links, link{id: d.ID, issuer: d.Issuer, checkStatus: checkOf(dv) == authority.CheckStatus})
			hc.revoked = hc.revoked || snap.IsRevoked(d.ID)
		}
		required, _, err := selectStatuses(snap.Statuses, hc.links, at)
		if err != nil {
			return canonical.Value{}, nil, err
		}
		hc.revoked = hc.revoked || len(required) > 0
		if !hc.revoked {
			live[hc.participant] = true
		} else if cur, ok := newest[hc.participant]; !ok || hc.newerThan(cur) {
			newest[hc.participant] = hc
		}
		held = append(held, hc)
	}
	var (
		consents    []canonical.Value
		delegations []canonical.Value
		links       []link
	)
	for _, hc := range held {
		if hc.revoked && (live[hc.participant] || newest[hc.participant].id != hc.id) {
			continue
		}
		consents = append(consents, hc.value)
		for i, l := range hc.links {
			if !slices.ContainsFunc(links, func(o link) bool { return o.id == l.id }) {
				links = append(links, l)
				delegations = append(delegations, hc.delegations[i])
			}
		}
	}
	if len(consents) > maxBundleConsents || len(delegations) > maxBundleDelegations {
		return canonical.Value{}, nil, errStatusLimit
	}
	// Every status that revokes a link of the bundle, then the freshest
	// ones (RFC-0007 §11.1, applied to the agreement bundle).
	required, recommended, err := selectCounting(snap.Statuses, links, at, countingStatus(snap.KeyEvents))
	if err != nil {
		return canonical.Value{}, nil, err
	}
	revocations := make([]canonical.Value, 0, len(required)+len(recommended))
	for _, s := range append(slices.Clone(required), recommended...) {
		v, err := canonical.Parse(s.Bytes)
		if err != nil {
			return canonical.Value{}, nil, errStore
		}
		revocations = append(revocations, v)
	}
	ids := map[string]bool{}
	for _, p := range participantsOf(agr) {
		if identity.IsDIDWarded(p) {
			ids[p] = true
		}
	}
	for _, l := range links {
		if identity.IsDIDWarded(l.issuer) {
			ids[l.issuer] = true
		}
	}
	var events []canonical.Value
	for _, k := range snap.KeyEvents {
		if !ids[k.Identity] {
			continue
		}
		v, err := canonical.Parse(k.Bytes)
		if err != nil {
			return canonical.Value{}, nil, errStore
		}
		events = append(events, v)
	}
	if len(events) > keylog.MaxEvents {
		return canonical.Value{}, nil, errStore
	}
	b := agreement.BundleWith(agr, consents, delegations, revocations)
	if len(events) > 0 {
		b = agreement.WithKeyEvents(b, events)
	}
	linkIDs := make([]string, 0, len(links))
	for _, l := range links {
		linkIDs = append(linkIDs, l.id)
	}
	return b, linkIDs, nil
}

// ConsentChain returns the delegation chain of a held consent, leaf first
// (nil for a self-signed consent): its authority, then each parent, among
// the held delegations. A link that is not held ends the chain there (the
// verifier then reports the chain incomplete).
func ConsentChain(snap *authstore.Snapshot, c authstore.Consent) ([]authstore.Delegation, error) {
	v, err := canonical.Parse(c.Bytes)
	if err != nil {
		return nil, errStore
	}
	p, _ := v.Get("payload")
	a, ok := p.Get("authority")
	if !ok || a.Kind != canonical.KindString {
		return nil, nil
	}
	var chain []authstore.Delegation
	for id, hops := a.Str, 0; id != "" && hops < maxChainHops; hops++ {
		if slices.ContainsFunc(chain, func(d authstore.Delegation) bool { return d.ID == id }) {
			break
		}
		d, ok := snap.Delegation(id)
		if !ok {
			break
		}
		chain = append(chain, d)
		dv, err := canonical.Parse(d.Bytes)
		if err != nil {
			return nil, errStore
		}
		dp, _ := dv.Get("payload")
		parent, ok := dp.Get("parent")
		if !ok || parent.Kind != canonical.KindString {
			break
		}
		id = parent.Str
	}
	return chain, nil
}

// participantsOf returns the actors of an agreement object.
func participantsOf(agr canonical.Value) []string {
	ps, ok := agr.Get("participants")
	if !ok || ps.Kind != canonical.KindArray {
		return nil
	}
	var out []string
	for _, p := range ps.Elems {
		if a, ok := p.Get("actor"); ok && a.Kind == canonical.KindString {
			out = append(out, a.Str)
		}
	}
	return out
}

// boundTo returns the title of the held agreement a bound delegation names
// and its counterparty as "role (short DID)"; "" for what is not held.
func boundTo(snap *authstore.Snapshot, leaf authstore.Delegation) (title, counterparty string) {
	var agr canonical.Value
	for _, a := range snap.Agreements {
		if a.VersionID == leaf.Agreement {
			title = a.Title
			agr, _ = canonical.Parse(a.Agreement)
		}
	}
	env, err := canonical.Parse(leaf.Bytes)
	if err != nil {
		return title, ""
	}
	payload, _ := env.Get("payload")
	cps, _ := payload.Get("counterparties")
	if len(cps.Elems) != 1 || cps.Elems[0].Kind != canonical.KindString {
		return title, ""
	}
	cp := cps.Elems[0].Str
	var roles []string
	if ps, ok := agr.Get("participants"); ok {
		for _, p := range ps.Elems {
			if actor, _ := p.Get("actor"); actor.Str == cp {
				role, _ := p.Get("role")
				roles = append(roles, role.Str)
			}
		}
	}
	if len(roles) == 0 {
		return title, shortDID(cp)
	}
	return title, strings.Join(roles, ", ") + " (" + shortDID(cp) + ")"
}

// shortDID abbreviates a DID for people: did:key:z6Mk…wS.
func shortDID(did string) string {
	for _, p := range []string{"did:key:", "did:warded:"} {
		if rest, ok := strings.CutPrefix(did, p); ok && len(rest) > 8 {
			return p + rest[:4] + "…" + rest[len(rest)-2:]
		}
	}
	return did
}
