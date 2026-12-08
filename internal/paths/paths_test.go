package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWardedHomeIsNotPlatformDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WARDED_HOME", home)
	p, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if p.IsPlatformDefault() {
		t.Fatal("WARDED_HOME data dir reported as the platform default")
	}
	if p.InUse() != filepath.Join(home, "data", "warded.inuse") || p.InUse() == p.Lock() {
		t.Fatalf("InUse = %q", p.InUse())
	}
	def, err := Platform()
	if err != nil {
		t.Skip("no user config dir:", err)
	}
	if !def.IsPlatformDefault() {
		t.Fatal("platform paths not recognised as default")
	}
}

// Regression: the same directory spelled through a symbolic link or with a
// different letter case (case-insensitive file systems) gave a different
// credential-store account, so the key looked lost.
func TestCanonicalSpellings(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "WardedHome", "data")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(base, "WardedHome"), link); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	want := Canonical(real)
	for _, s := range []string{
		filepath.Join(link, "data"),
		filepath.Join(base, "WardedHome", "x", "..", "data") + string(filepath.Separator),
	} {
		if got := Canonical(s); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", s, got, want)
		}
	}
	upper := filepath.Join(base, "WARDEDHOME", "DATA")
	if _, err := os.Stat(upper); err == nil { // case-insensitive file system
		if got := Canonical(upper); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", upper, got, want)
		}
	}
	missing := filepath.Join(base, "missing", "data")
	if got := Canonical(missing); got != filepath.Clean(missing) {
		t.Errorf("Canonical(missing) = %q", got)
	}
}
