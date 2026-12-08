package lock

import (
	"fmt"

	"github.com/gofrs/flock"
)

type fileLock struct{ f *flock.Flock }

func (l *fileLock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	return l.f.Unlock()
}

func acquire(path string) (Lock, error) {
	f := flock.New(path, flock.SetPermissions(0o600))
	ok, err := f.TryLock()
	if err != nil {
		return nil, fmt.Errorf("lock: acquire: %w", err)
	}
	if !ok {
		return nil, ErrHeld
	}
	return &fileLock{f: f}, nil
}

func acquireShared(path string) (Lock, error) {
	f := flock.New(path, flock.SetPermissions(0o600))
	ok, err := f.TryRLock()
	if err != nil {
		return nil, fmt.Errorf("lock: acquire: %w", err)
	}
	if !ok {
		return nil, ErrHeld
	}
	return &fileLock{f: f}, nil
}
