// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/wardedhq/warded-mcp/internal/lock"
)

// ErrOwnerBusy: another command of this install holds the owner lock.
var ErrOwnerBusy = errors.New("another warded command is using your owner identity (a grant, a renewal or an owner " +
	"ceremony, maybe waiting for an answer in a dialog or in another terminal)")

// OwnerLockPath returns the path of the owner lock of an install.
func OwnerLockPath(dataDir string) string { return filepath.Join(dataDir, "owner.lock") }

// LockOwner takes the owner lock of an install, without waiting. One
// command at a time signs with the owner key, or creates, rotates,
// recovers, moves or deletes it: a ceremony spends minutes in its dialogs,
// and what it read before them (the state it rotates, the permissions it
// seals, the candidate key it wrote) must still hold after them.
func LockOwner(dataDir string) (release func(), err error) {
	lk, err := lock.Acquire(OwnerLockPath(dataDir))
	if errors.Is(err, lock.ErrHeld) {
		return nil, ErrOwnerBusy
	}
	if err != nil {
		return nil, fmt.Errorf("take the owner lock: %w", err)
	}
	return func() { _ = lk.Release() }, nil
}

// lockOwner is LockOwner for this install, for a command that did nothing
// yet. Commands call it, helpers never do: the lock is not reentrant.
func (e *Env) lockOwner() (release func(), err error) {
	if e.DataDir == "" { // no install (unit tests)
		return func() {}, nil
	}
	release, err = LockOwner(e.DataDir)
	if errors.Is(err, ErrOwnerBusy) {
		return nil, fmt.Errorf("%w; nothing was changed. Finish it, then run this command again", err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w; nothing was changed", err)
	}
	return release, nil
}
