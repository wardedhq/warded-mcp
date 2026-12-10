// SPDX-License-Identifier: GPL-3.0-or-later

package keystore

import (
	"errors"
	"fmt"
)

// itemWriter is what saving a secret needs from a credential store whose
// "add" refuses an item that already exists (the macOS keychain).
type itemWriter interface {
	// add creates the item with data; errItemExists when it exists.
	add(data []byte) error
	// count returns the number of items that match.
	count() (int, error)
	// update replaces the data of the item that matches, in place.
	update(data []byte) error
}

// errItemExists is returned by itemWriter.add for an existing item.
var errItemExists = errors.New("keystore: the item exists")

// saveSecret stores data in w: it creates the item, or replaces the data
// of the existing one in place. It never deletes the item first: a save
// that fails or is interrupted leaves the previous secret (an owner seed
// and its signing log head) as it was, never no secret at all.
func saveSecret(w itemWriter, data []byte) error {
	err := w.add(data)
	if !errors.Is(err, errItemExists) {
		return err
	}
	n, err := w.count()
	switch {
	case err != nil:
		return err
	case n == 0: // deleted meanwhile
		return w.add(data)
	case n > 1:
		return fmt.Errorf("keystore: %d items with this name exist; warded cannot tell which one it created, "+
			"so it changed none", n)
	}
	return w.update(data)
}
