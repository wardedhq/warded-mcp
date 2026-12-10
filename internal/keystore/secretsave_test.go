// SPDX-License-Identifier: GPL-3.0-or-later

package keystore

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// fakeItems is a credential store of items that are only ever added,
// counted or updated: it has no way to delete one, so a save through it
// can never lose the previous secret.
type fakeItems struct {
	items      [][]byte
	updateErr  error
	countExtra int // items with the same name in another keychain
	calls      []string
}

func (f *fakeItems) add(data []byte) error {
	f.calls = append(f.calls, "add")
	if len(f.items) > 0 {
		return errItemExists
	}
	f.items = append(f.items, bytes.Clone(data))
	return nil
}

func (f *fakeItems) count() (int, error) {
	f.calls = append(f.calls, "count")
	return len(f.items) + f.countExtra, nil
}

func (f *fakeItems) update(data []byte) error {
	f.calls = append(f.calls, "update")
	if f.updateErr != nil {
		return f.updateErr
	}
	f.items[0] = bytes.Clone(data)
	return nil
}

// TestSaveSecretInPlace: a secret is created, then replaced in place; a
// replacement that fails leaves the previous secret, and several items
// with the same name are refused rather than chosen between.
func TestSaveSecretInPlace(t *testing.T) {
	f := &fakeItems{}
	if err := saveSecret(f, []byte("seed-1")); err != nil || string(f.items[0]) != "seed-1" {
		t.Fatalf("create: %v %q", err, f.items)
	}
	if err := saveSecret(f, []byte("seed-1, head 2")); err != nil || string(f.items[0]) != "seed-1, head 2" {
		t.Fatalf("replace: %v %q", err, f.items)
	}
	if got := strings.Join(f.calls, ","); got != "add,add,count,update" {
		t.Fatalf("calls %s", got)
	}
	// The write is refused (keychain locked, process killed mid-way):
	// the previous secret is still there.
	f.updateErr = errors.New("keychain: user canceled")
	if err := saveSecret(f, []byte("seed-1, head 3")); err == nil {
		t.Fatal("a failed update reported success")
	}
	if len(f.items) != 1 || string(f.items[0]) != "seed-1, head 2" {
		t.Fatalf("after a failed save: %q", f.items)
	}
	f.updateErr = nil
	f.countExtra = 1
	if err := saveSecret(f, []byte("seed-1, head 3")); err == nil || !strings.Contains(err.Error(), "2 items") {
		t.Fatalf("two items: %v", err)
	}
	if string(f.items[0]) != "seed-1, head 2" {
		t.Fatalf("changed with two items: %q", f.items)
	}
}
