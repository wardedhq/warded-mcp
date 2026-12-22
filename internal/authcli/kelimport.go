// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// kelImport is what `warded owner kel import` stores: the key events of a
// file merged with those held for the owner (RFC-0002 §5.9), and the
// verification of the merged log (§8). planKELImport returns one only when
// the merged log is VALID, or INDETERMINATE for a fork alone. A log that
// is not valid, a gap and an element this version cannot read are
// refused: stored, they would only make every check of the owner's keys
// INDETERMINATE. A fork is shown in full and stored only on approval, as
// evidence that every check then sees.
type kelImport struct {
	owner  string
	inFile int                  // key events in the file
	held   []authstore.KeyEvent // held for the owner before the import, by id
	add    []authstore.KeyEvent // merged events not held with these bytes
	res    keylog.Result        // VerifyKeyEvents of the merged log
	report keylog.IdentityReport
	events map[string]kelEvent // the merged events, by event_id
	here   bool                // the owner's key is held here: the fork blocks it
}

// kelEvent is the part of a key event payload the import shows.
type kelEvent struct {
	id, prev    string
	sequence    int64
	key         string // "" for a terminal rotation
	compromised []string
}

// readKELEvent reads a key event envelope that passed K1.
func readKELEvent(e canonical.Value) kelEvent {
	p, _ := e.Get("payload")
	return kelEvent{id: keylog.EventID(p), prev: strMember(p, "prev"), sequence: intMember(p, "sequence"),
		key: strMember(p, "key"), compromised: strList(p, "compromised")}
}

// errKELChanged is returned when the owner's key events change between
// the check and the write (another command ran meanwhile).
var errKELChanged = errors.New("the key events held for your owner changed while this command ran; " +
	"nothing was imported. Run it again")

// errKELTooMany: the merged log has more events than a log holds.
var errKELTooMany = errors.New("too many key events")

// tooManyError is errKELTooMany with their number.
type tooManyError int

func (e tooManyError) Error() string {
	return fmt.Sprintf("your owner identity would have %d key events, more than %d: this version cannot check "+
		"permissions against them; nothing was imported", int(e), keylog.MaxEvents)
}

func (e tooManyError) Is(target error) bool { return target == errKELTooMany }

// planBundleKEL applies the policy of `owner kel import` to the key events
// of the owner that an agreement bundle carries, evs: anyone who holds the
// agreement can send a bundle, and these events decide which keys count for
// the owner. It returns what there is to import, nil for nothing new.
//
// Events that an owner held here does not have are refused: this computer
// makes them, so the identity was rotated elsewhere, or this database is an
// older one.
//
// A fork of such an owner is offered as evidence (foundFork). The agreement
// is not added, whatever the human answers.
func (e *Env) planBundleKEL(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot,
	evs []authstore.KeyEvent) (*kelImport, error) {
	owner := snap.Owner()
	if len(evs) == 0 {
		return nil, nil
	}
	vals := make([]canonical.Value, len(evs))
	for i, ev := range evs {
		v, err := canonical.Parse(ev.Bytes)
		if err != nil {
			return nil, err
		}
		vals[i] = v
	}
	imp, err := planKELImport(owner, heldEvents(snap, owner), canonical.Encode(keylog.Log(vals...)))
	if errors.Is(err, errKELTooMany) && snap.OwnerMode() == authstore.OwnerModeWarded {
		// A long branch of a fork: what proves it is enough.
		var bundle [][]byte
		for _, ev := range evs {
			bundle = append(bundle, ev.Bytes)
		}
		k, merr := mergeKEL(owner, heldEnvelopes(snap, owner), bundle)
		if merr == nil && k.Report.Fork != nil {
			if len(k.Events) == len(snap.KeyEventsOf(owner)) {
				return nil, nil // held already
			}
			return nil, e.bundleFork(ctx, as, snap, evs)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the bundle carries key events of your owner that cannot be imported: %w, and the "+
			"agreement was not added", err)
	}
	if len(imp.add) == 0 {
		return nil, nil
	}
	if snap.OwnerMode() != authstore.OwnerModeWarded {
		e.printFork(imp)
		return imp, nil
	}
	if imp.report.Fork != nil {
		return nil, e.bundleFork(ctx, as, snap, evs)
	}
	for _, ev := range imp.add {
		k := imp.events[ev.ID]
		e.printf("Unknown here: event %s (sequence %d, %s).\n", ev.ID, k.sequence, keyText(k.key))
	}
	return nil, fmt.Errorf("the bundle carries %s of your owner identity that this computer, which signs for it, does not "+
		"hold: someone rotated it elsewhere with your recovery codes, or this database was restored from a backup. The "+
		"agreement was not added. If it was you, take control again here with your latest key events: `warded owner "+
		"recover --kel FILE`", plural(len(imp.add), "key event", "key events"))
}

// bundleFork is foundFork for the key events evs of the owner held here, from
// an agreement bundle.
func (e *Env) bundleFork(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, evs []authstore.KeyEvent) error {
	snap, release, err := e.releasable(ctx, as, snap)
	if err != nil {
		return err
	}
	defer release()
	x := snap.Owner()
	var file [][]byte
	for _, ev := range evs {
		file = append(file, ev.Bytes)
	}
	k, err := mergeKEL(x, heldEnvelopes(snap, x), envelopes(readKELFile(e.DataDir, x)), file)
	if err != nil {
		return err
	}
	if snap.OwnerMode() != authstore.OwnerModeWarded || k.Report.Fork == nil {
		return errKELChanged // another command ran meanwhile
	}
	e.println("The agreement carries key events of your owner identity that are not held here.")
	_, err = e.foundFork(ctx, as, snap, k)
	return fmt.Errorf("the agreement was not added: %w", err)
}

// unreadable reports whether code is a note of K1 or K4: an element this
// version cannot read (RFC-0002 §6.1).
func unreadable(code string) bool {
	return code == keylog.EUnsupportedKeyEvent || code == keylog.EUnsupportedAlg
}

// resultCode returns the error code of a VerifyKeyEvents result, "" for
// none.
func resultCode(r keylog.Result) string {
	if r.Error == nil {
		return ""
	}
	return *r.Error
}

// heldEvents returns the key events held for identity x, in the
// snapshot's order (by id).
func heldEvents(snap *authstore.Snapshot, x string) []authstore.KeyEvent {
	var out []authstore.KeyEvent
	for _, k := range snap.KeyEvents {
		if k.Identity == x {
			out = append(out, k)
		}
	}
	return out
}

// planKELImport merges the key event log data with the key events held for
// owner and verifies the merged log. Every refusal ends with "nothing was
// imported".
func planKELImport(owner string, held []authstore.KeyEvent, data []byte) (*kelImport, error) {
	res := keylog.VerifyKeyEvents(data)
	if res.Verdict == keylog.Invalid {
		return nil, fmt.Errorf("the key event log is not valid (%s); nothing was imported", deref(res.Error))
	}
	root, err := canonical.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("the key event log is not valid (%v); nothing was imported", err)
	}
	file := elems(root, "key_events")
	if len(file) == 0 {
		return nil, fmt.Errorf("the file must hold a key event log of 1 to %d events; nothing was imported", keylog.MaxEvents)
	}
	for _, ev := range file {
		// An element of a reserved type has no identity: it is refused
		// below, as one this version cannot read.
		if x, ok := keylog.EventIdentity(ev); ok && x != owner {
			return nil, fmt.Errorf("the log holds events of another identity than the owner %s; nothing was imported", owner)
		}
	}
	if code := resultCode(res); unreadable(code) {
		return nil, fmt.Errorf("the key event log holds elements this version of warded cannot read (%s): "+
			"upgrade warded, then import it again; nothing was imported", code)
	}

	imp := &kelImport{owner: owner, inFile: len(file), held: held, events: map[string]kelEvent{}}
	all := make([]canonical.Value, 0, len(held)+len(file))
	heldBytes := map[string][]byte{}
	for _, k := range held {
		v, err := canonical.Parse(k.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a key event held for your owner cannot be read (%v); nothing was imported", err)
		}
		all = append(all, v)
		heldBytes[k.ID] = k.Bytes
	}
	// The held copy of an event comes first: it stays unless it is not
	// usable and the file's copy is (keylog.Merge).
	merged := keylog.Merge(append(all, file...))
	if len(merged) > keylog.MaxEvents {
		return nil, tooManyError(len(merged))
	}
	imp.res = keylog.VerifyKeyEvents(canonical.Encode(keylog.Log(merged...)))
	code := resultCode(imp.res)
	switch {
	case imp.res.Verdict == keylog.Invalid:
		// The file alone is not INVALID, so this needs held events.
		return nil, fmt.Errorf("the key events of the file are not valid with the %s held for your owner (%s); "+
			"nothing was imported", plural(len(held), "key event", "key events"), code)
	case unreadable(code):
		return nil, fmt.Errorf("the key events held for your owner include elements this version of warded cannot "+
			"read (%s): upgrade warded; nothing was imported", code)
	}
	for _, v := range merged {
		ev := readKELEvent(v)
		imp.events[ev.id] = ev
		if b := canonical.Encode(v); !bytes.Equal(heldBytes[ev.id], b) {
			imp.add = append(imp.add, authstore.KeyEvent{ID: ev.id, Identity: owner, Bytes: b})
		}
	}
	switch code {
	case "", keylog.EKELDuplicity:
	case keylog.EKELMissing:
		return nil, fmt.Errorf("the key events of your owner would have a gap (%s): %s. Import the missing events "+
			"first; nothing was imported", code, strings.Join(imp.gap(), "; "))
	default:
		return nil, fmt.Errorf("the key event log is not usable (%s); nothing was imported", code)
	}
	i := slices.IndexFunc(imp.res.Identities, func(r keylog.IdentityReport) bool { return r.Identity == owner })
	if i < 0 || imp.res.Identities[i].Tip == nil {
		// Unreachable: every event is the owner's, and with no gap its
		// inception is among them.
		return nil, errors.New("the key events do not start at the owner's inception; nothing was imported")
	}
	imp.report = imp.res.Identities[i]
	return imp, nil
}

// sorted returns the merged events by sequence, then id.
func (k *kelImport) sorted() []kelEvent {
	out := make([]kelEvent, 0, len(k.events))
	for _, ev := range k.events {
		out = append(out, ev)
	}
	slices.SortFunc(out, func(a, b kelEvent) int {
		return cmp.Or(cmp.Compare(a.sequence, b.sequence), cmp.Compare(a.id, b.id))
	})
	return out
}

// gap names the events missing below the dangling rotations of the
// merged log: the parents that are neither held nor in the file.
func (k *kelImport) gap() []string {
	inception := "sha256:" + strings.TrimPrefix(k.owner, identity.DIDWardedPrefix)
	var out []string
	seen := map[string]bool{}
	for _, ev := range k.sorted() {
		if ev.prev == "" || seen[ev.prev] {
			continue
		}
		if _, ok := k.events[ev.prev]; ok {
			continue
		}
		seen[ev.prev] = true
		if ev.prev == inception {
			out = append(out, "its inception (sequence 0) is neither held nor in the file")
			continue
		}
		out = append(out, fmt.Sprintf("event %s (sequence %d), which the rotation %s continues, is neither held "+
			"nor in the file", shortID(ev.prev), ev.sequence-1, shortID(ev.id)))
	}
	return out
}

// keyText describes the key of an event.
func keyText(key string) string {
	if key == "" {
		return "no key (it abandons the identity)"
	}
	return "key " + key
}

// declared describes the keys an event declares compromised.
func declared(keys []string) string {
	if len(keys) == 0 {
		return "declares no key compromised"
	}
	return "declares compromised: " + strings.Join(keys, ", ")
}

// forkLines shows a fork of the merged log in full (RFC-0002 §6.4): the
// event that several rotations continue, then each branch with every event,
// its key and the keys it declares compromised. Events are listed depth
// first; one that does not continue the line above names its parent.
func (k *kelImport) forkLines() []string {
	if k.report.Fork == nil {
		return nil
	}
	f := *k.report.Fork
	children := map[string][]kelEvent{}
	for _, ev := range k.sorted() {
		if ev.prev != "" {
			children[ev.prev] = append(children[ev.prev], ev)
		}
	}
	var out []string
	for _, p := range k.sorted() {
		branches := children[p.id]
		if p.sequence != f-1 || len(branches) < 2 {
			continue
		}
		out = append(out, fmt.Sprintf("Fork at sequence %d: %d rotations continue event %s (sequence %d, %s).",
			f, len(branches), shortID(p.id), p.sequence, keyText(p.key)))
		for i, b := range branches {
			out = append(out, fmt.Sprintf("Branch %d:", i+1))
			last := p.id
			var walk func(ev kelEvent)
			walk = func(ev kelEvent) {
				line := fmt.Sprintf("  sequence %d, event %s", ev.sequence, shortID(ev.id))
				if ev.prev != last {
					line += " (continues " + shortID(ev.prev) + ")"
				}
				out = append(out, line+": "+keyText(ev.key)+", "+declared(ev.compromised))
				last = ev.id
				for _, c := range children[ev.id] {
					walk(c)
				}
			}
			walk(b)
		}
	}
	return out
}

// state describes the owner's key state after the import, for a merged
// log without a fork.
func (k *kelImport) state() string {
	tip := k.events[*k.report.Tip]
	s := fmt.Sprintf("sequence %d, current %s", tip.sequence, keyText(tip.key))
	if tip.key == "" {
		s = fmt.Sprintf("sequence %d, abandoned: no key of the identity is current", tip.sequence)
	}
	if len(k.report.Compromised) > 0 {
		s += "; keys declared compromised: " + strings.Join(k.report.Compromised, ", ")
	}
	return s
}
