package lock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAcquireExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warded.lock")

	first, err := Acquire(path)
	if err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	if fi, err := os.Stat(path); err != nil {
		t.Fatalf("stat: %v", err)
	} else if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("lock file mode = %v, want no group/other bits", perm)
	}

	if _, err := Acquire(path); !errors.Is(err, ErrHeld) {
		t.Fatalf("second Acquire while held: err = %v, want ErrHeld", err)
	}

	if err := first.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}

	second, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	if err := second.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
}

func TestSharedAndExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inuse.lock")
	s1, err := AcquireShared(path)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := AcquireShared(path)
	if err != nil {
		t.Fatalf("second shared lock refused: %v", err)
	}
	if _, err := Acquire(path); !errors.Is(err, ErrHeld) {
		t.Fatalf("exclusive lock granted while shared held: %v", err)
	}
	_ = s1.Release()
	if _, err := Acquire(path); !errors.Is(err, ErrHeld) {
		t.Fatalf("exclusive lock granted while one shared holder remains: %v", err)
	}
	_ = s2.Release()
	ex, err := Acquire(path)
	if err != nil {
		t.Fatalf("exclusive after release: %v", err)
	}
	if _, err := AcquireShared(path); !errors.Is(err, ErrHeld) {
		t.Fatalf("shared lock granted while exclusive held: %v", err)
	}
	_ = ex.Release()
}
