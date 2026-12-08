// Package lock ensures a single warded instance owns the WhatsApp
// connection (two connections on one session replace each other).
package lock

import "errors"

// ErrHeld means another warded instance holds the lock.
var ErrHeld = errors.New("lock: another warded instance is already running with this data directory")

// Lock is a held exclusive lock.
type Lock interface{ Release() error }

// Acquire takes the exclusive lock at path without blocking.
func Acquire(path string) (Lock, error) { return acquire(path) }

// AcquireShared takes a shared lock at path without blocking. Any number of
// shared holders may coexist; it fails with ErrHeld while an exclusive lock
// (Acquire on the same path) is held, and vice versa. warded uses it on the
// "database in use" lock: every server holds it shared for as long as the
// database is open, and destructive commands (reset, logout, setup) need it
// exclusively.
func AcquireShared(path string) (Lock, error) { return acquireShared(path) }
