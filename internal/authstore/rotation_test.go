// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"context"
	"errors"
	"testing"
)

// The pieces of a rotation of a did:warded owner (design §4.3): key_event
// log entries, the pending_rotation setting and its removal.
func TestRotationRows(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, false)
	if ok, err := RotationPending(ctx, h.st.DB); ok || err != nil {
		t.Fatalf("before Enable: %t %v", ok, err)
	}
	h = newHarness(t, true)
	put := func(name string, f func(tx *Tx) error) {
		t.Helper()
		if err := h.as.Update(ctx, name, f); err != nil {
			t.Fatal(err)
		}
	}
	put("prepare", func(tx *Tx) error {
		if err := tx.PutKeyEvent(KeyEvent{ID: "sha256:k0", Identity: "did:warded:x", Bytes: []byte(`{"k":0}`)}); err != nil {
			return err
		}
		if err := tx.PutKeyEvent(KeyEvent{ID: "sha256:j0", Identity: "did:warded:y", Bytes: []byte(`{"j":0}`)}); err != nil {
			return err
		}
		if _, err := tx.AppendLog(LogEntry{Kind: LogKeyEvent, ObjectID: "sha256:k0", ObjectSHA256: sum("k0"), At: 1}); err != nil {
			return err
		}
		return tx.PutSetting(SettingPendingRotation, []byte(`{"kind":"rotation"}`))
	})
	if ok, err := RotationPending(ctx, h.st.DB); !ok || err != nil {
		t.Fatalf("pending: %t %v", ok, err)
	}
	snap, err := h.as.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := snap.PendingRotation(); !ok || string(p) != `{"kind":"rotation"}` {
		t.Fatalf("PendingRotation %q %t", p, ok)
	}
	if ks := snap.KeyEventsOf("did:warded:x"); len(ks) != 1 || ks[0].ID != "sha256:k0" {
		t.Fatalf("KeyEventsOf %+v", ks)
	}
	if snap.Log[0].Kind != LogKeyEvent {
		t.Fatalf("log %+v", snap.Log)
	}
	put("commit", func(tx *Tx) error { return tx.DeleteSetting(SettingPendingRotation) })
	if ok, err := RotationPending(ctx, h.st.DB); ok || err != nil {
		t.Fatalf("after DeleteSetting: %t %v", ok, err)
	}
	snap, err = h.as.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.PendingRotation(); ok {
		t.Fatal("still pending")
	}
	// Deleting a setting that is not there is not an error; the MAC of the
	// rest still verifies.
	put("again", func(tx *Tx) error { return tx.DeleteSetting(SettingPendingRotation) })
	// A key_event entry is chained like the others.
	c := *snap
	c.Log = append([]LogEntry(nil), snap.Log...)
	c.Log[0].ObjectID = "sha256:other"
	if err := c.checkLog(); !errors.Is(err, ErrTampered) {
		t.Fatalf("edited key_event entry: %v", err)
	}
}
