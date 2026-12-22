// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded/protocol/keylog"
)

// TestHeldForKeyEvents: heldFor gives CheckLink every key event held for
// the owner and none of another identity. With more than keylog.MaxEvents
// of them (257) it returns an error and no events: it never truncates,
// since the events it would leave out are chosen by id, a hash, and can be
// the newest rotation or compromise declaration.
func TestHeldForKeyEvents(t *testing.T) {
	owner := "did:warded:" + strings.Repeat("a", 64)
	other := "did:warded:" + strings.Repeat("b", 64)
	held := func(ownEvents int) (*authstore.Snapshot, [][]byte, [][]byte) {
		snap := &authstore.Snapshot{Settings: map[string][]byte{
			authstore.SettingOwner: []byte(owner), authstore.SettingOwnerMode: []byte(authstore.OwnerModeDID)}}
		event := func(identity string, i int) authstore.KeyEvent {
			b := fmt.Appendf(nil, "%s/%d", identity, i)
			return authstore.KeyEvent{ID: fmt.Sprintf("sha256:%x", sha256.Sum256(b)), Identity: identity, Bytes: b}
		}
		for i := range ownEvents {
			snap.KeyEvents = append(snap.KeyEvents, event(owner, i))
		}
		// The other identity alone holds more than the limit.
		for i := range keylog.MaxEvents + 44 {
			snap.KeyEvents = append(snap.KeyEvents, event(other, i))
		}
		// By id, as a Snapshot holds them: the two identities interleave.
		slices.SortFunc(snap.KeyEvents, func(a, b authstore.KeyEvent) int { return strings.Compare(a.ID, b.ID) })
		var events [][]byte
		for _, k := range snap.KeyEvents {
			if k.Identity == owner {
				events = append(events, k.Bytes)
			}
		}
		// 40 statuses of the owner, issued at 1..40, and newer ones of
		// another issuer: the 32 newest of the owner are taken.
		var statuses [][]byte
		for i := range 40 {
			b := fmt.Appendf(nil, "status %d", i)
			snap.Statuses = append(snap.Statuses, authstore.Status{ID: fmt.Sprintf("sha256:%x", sha256.Sum256(b)),
				Issuer: owner, IssuedAt: int64(i + 1), Bytes: b})
			if i >= 8 {
				statuses = append([][]byte{b}, statuses...)
			}
		}
		for i := range 3 {
			b := fmt.Appendf(nil, "other status %d", i)
			snap.Statuses = append(snap.Statuses, authstore.Status{ID: fmt.Sprintf("sha256:%x", sha256.Sum256(b)),
				Issuer: other, IssuedAt: int64(100 + i), Bytes: b})
		}
		slices.SortFunc(snap.Statuses, func(a, b authstore.Status) int { return strings.Compare(a.ID, b.ID) })
		return snap, statuses, events
	}

	for _, n := range []int{0, 1, keylog.MaxEvents} {
		snap, wantStatuses, wantEvents := held(n)
		statuses, events, err := heldFor(snap)
		if err != nil {
			t.Fatalf("%d events of the owner: %v", n, err)
		}
		if len(events) != n || !slices.EqualFunc(events, wantEvents, bytes.Equal) {
			t.Errorf("%d events of the owner: got %d events, not every event of the owner in id order", n, len(events))
		}
		if !slices.EqualFunc(statuses, wantStatuses, bytes.Equal) {
			t.Errorf("%d events of the owner: got %d statuses, want the 32 newest of the owner", n, len(statuses))
		}
	}

	snap, _, _ := held(keylog.MaxEvents + 1)
	statuses, events, err := heldFor(snap)
	if err == nil {
		t.Fatalf("257 events of the owner: %d events given to CheckLink, want an error", len(events))
	}
	if want := "your owner identity has 257 key events, more than 256: this version cannot check permissions against them"; err.Error() != want {
		t.Errorf("error %q, want %q", err, want)
	}
	if statuses != nil || events != nil {
		t.Errorf("an error came with %d statuses and %d events", len(statuses), len(events))
	}
}
