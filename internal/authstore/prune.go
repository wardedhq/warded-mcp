// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"github.com/wardedhq/warded/protocol/canonical"
)

// PruneAfter is how long expired authority objects are kept: a day, so
// that a request signed just before an expiry can still be checked
// against what was held, whatever the clocks.
const PruneAfter = 24 * 60 * 60

// StatusLists returns the active and revoked ids of a stored status
// envelope.
func StatusLists(envelope []byte) (active, revoked []string, ok bool) {
	v, err := canonical.Parse(envelope)
	if err != nil {
		return nil, nil, false
	}
	p, ok := v.Get("payload")
	if !ok {
		return nil, nil, false
	}
	list := func(name string) ([]string, bool) {
		a, ok := p.Get(name)
		if !ok || a.Kind != canonical.KindArray {
			return nil, false
		}
		out := make([]string, 0, len(a.Elems))
		for _, e := range a.Elems {
			if e.Kind != canonical.KindString {
				return nil, false
			}
			out = append(out, e.Str)
		}
		return out, true
	}
	active, ok1 := list("active")
	revoked, ok2 := list("revoked")
	return active, revoked, ok1 && ok2
}

// PruneExpired deletes what has been expired for more than PruneAfter at
// now: the signed and enrolled delegations, the revoked ids, and the
// statuses that list only such ids. Delegations carried by a stored
// agreement stay with it, and the signing log is never pruned. Decision
// records keep their bundle bytes, so evidence is unaffected.
func (t *Tx) PruneExpired(now int64) error {
	b := t.Before
	cutoff := now - PruneAfter
	// The end of validity of every id this install knows of.
	ends := map[string]int64{}
	for _, d := range b.Delegations {
		ends[d.ID] = d.NotAfter
	}
	for _, e := range b.Log {
		if e.Kind == LogDelegation && e.NotAfter != 0 {
			ends[e.ObjectID] = e.NotAfter
		}
	}
	for _, r := range b.Revoked {
		if _, ok := ends[r.ID]; !ok {
			ends[r.ID] = r.NotAfter
		}
	}
	expired := func(id string) bool {
		end, ok := ends[id]
		return ok && end < cutoff
	}
	for _, d := range b.Delegations {
		if d.Origin != OriginAgreement && d.NotAfter < cutoff {
			if err := t.DeleteDelegation(d.ID); err != nil {
				return err
			}
		}
	}
	for _, r := range b.Revoked {
		if r.NotAfter < cutoff {
			if err := t.DeleteRevoked(r.ID); err != nil {
				return err
			}
		}
	}
	for _, s := range b.Statuses {
		active, revoked, ok := StatusLists(s.Bytes)
		if !ok {
			continue
		}
		all := true
		for _, id := range append(active, revoked...) {
			if !expired(id) {
				all = false
				break
			}
		}
		if all {
			if err := t.DeleteStatus(s.ID); err != nil {
				return err
			}
		}
	}
	return nil
}
