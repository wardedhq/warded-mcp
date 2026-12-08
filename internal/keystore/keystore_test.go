package keystore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/paths"
)

func fixedMaster(b byte) []byte { return bytes.Repeat([]byte{b}, KeySize) }

func TestNewMasterKey(t *testing.T) {
	a, err := NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != KeySize || len(b) != KeySize {
		t.Fatalf("lengths %d, %d; want %d", len(a), len(b), KeySize)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two master keys are equal")
	}
}

func TestSubKeyDeterministicAndIndependent(t *testing.T) {
	m := fixedMaster(0x42)
	purposes := []string{"db", "audit", "draft", "d", "b"}
	seen := map[string]string{}
	for _, p := range purposes {
		k1, err := SubKey(m, p)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		k2, err := SubKey(m, p)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		if len(k1) != KeySize {
			t.Fatalf("%q: length %d", p, len(k1))
		}
		if !bytes.Equal(k1, k2) {
			t.Fatalf("%q: not deterministic", p)
		}
		if bytes.Equal(k1, m) {
			t.Fatalf("%q: sub-key equals master", p)
		}
		if prev, dup := seen[string(k1)]; dup {
			t.Fatalf("purposes %q and %q derive the same key", prev, p)
		}
		seen[string(k1)] = p
	}
	// Different masters give different sub-keys for the same purpose.
	a, _ := SubKey(fixedMaster(1), "db")
	b, _ := SubKey(fixedMaster(2), "db")
	if bytes.Equal(a, b) {
		t.Fatal("different masters derive the same sub-key")
	}
}

func TestSubKeyDoesNotAliasMaster(t *testing.T) {
	m := fixedMaster(7)
	k, err := SubKey(m, "db")
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), k...)
	clear(m)
	if !bytes.Equal(k, want) {
		t.Fatal("sub-key changed after master was cleared")
	}
}

func TestSubKeyValidation(t *testing.T) {
	tests := []struct {
		name    string
		master  []byte
		purpose string
	}{
		{"nil master", nil, "db"},
		{"short master", make([]byte, KeySize-1), "db"},
		{"long master", make([]byte, KeySize+1), "db"},
		{"empty purpose", fixedMaster(1), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if k, err := SubKey(tt.master, tt.purpose); err == nil {
				t.Fatalf("got key %x, want error", k)
			}
		})
	}
}

func TestMemoryStore(t *testing.T) {
	s := NewMemory()
	if s.Backend() != "memory" {
		t.Fatalf("backend %q", s.Backend())
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty Load: %v, want ErrNotFound", err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("Delete of missing key: %v", err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 16), make([]byte, KeySize+1)} {
		if err := s.Store(bad); err == nil {
			t.Fatalf("Store accepted %d-byte key", len(bad))
		}
	}

	k1 := fixedMaster(1)
	if err := s.Store(k1); err != nil {
		t.Fatal(err)
	}
	k1[0] = 0xff // caller mutation must not affect stored key
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, fixedMaster(1)) {
		t.Fatal("stored key aliased caller slice")
	}
	got[0] = 0xee // returned copy mutation must not affect stored key
	again, _ := s.Load()
	if !bytes.Equal(again, fixedMaster(1)) {
		t.Fatal("Load returned an aliased slice")
	}

	if err := s.Store(fixedMaster(2)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Load(); !bytes.Equal(got, fixedMaster(2)) {
		t.Fatal("Store did not replace key")
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load after Delete: %v", err)
	}
}

func TestMemoryStoreConcurrent(t *testing.T) {
	s := NewMemory()
	done := make(chan struct{})
	for i := range 8 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 100 {
				_ = s.Store(fixedMaster(byte(i)))
				_, _ = s.Load()
				_ = s.Delete()
			}
		}()
	}
	for range 8 {
		<-done
	}
}

func TestWithTimeout(t *testing.T) {
	v, err := withTimeout(time.Second, func() (int, error) { return 3, nil })
	if err != nil || v != 3 {
		t.Fatalf("got %d, %v", v, err)
	}
	sentinel := errors.New("boom")
	if _, err := withTimeout(time.Second, func() (int, error) { return 0, sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("error not propagated: %v", err)
	}
	release := make(chan struct{})
	defer close(release)
	_, err = withTimeout(20*time.Millisecond, func() (int, error) { <-release; return 1, nil })
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("timeout: %v, want ErrUnavailable", err)
	}
}

func TestUnavailableWrapsCause(t *testing.T) {
	cause := errors.New("no dbus")
	err := unavailable(cause)
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, cause) {
		t.Fatalf("%v does not wrap both", err)
	}
	if !errors.Is(unavailable(nil), ErrUnavailable) {
		t.Fatal("nil cause")
	}
}

func TestNewReturnsBackend(t *testing.T) {
	if New().Backend() == "" {
		t.Fatal("empty backend name")
	}
}

// testService is used by the opt-in OS credential store tests so they never
// touch a real warded key.
const testService = Service + ".test"

// realStoreTest exercises an OS-backed store. It runs only with
// WARDED_KEYSTORE_TEST=1 because it writes to the user's credential store
// and may show OS prompts.
func realStoreTest(t *testing.T, s KeyStore) {
	t.Helper()
	if os.Getenv("WARDED_KEYSTORE_TEST") != "1" {
		t.Skip("set WARDED_KEYSTORE_TEST=1 to test the OS credential store")
	}
	t.Cleanup(func() { _ = s.Delete() })
	if err := s.Delete(); err != nil {
		t.Fatalf("initial Delete: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load empty: %v, want ErrNotFound", err)
	}
	if err := s.Store(make([]byte, 5)); err == nil {
		t.Fatal("Store accepted short key")
	}
	for _, b := range []byte{1, 2} {
		k := fixedMaster(b)
		if err := s.Store(k); err != nil {
			t.Fatalf("Store: %v", err)
		}
		got, err := s.Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !bytes.Equal(got, k) {
			t.Fatal("round-trip mismatch")
		}
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load after Delete: %v", err)
	}
}

// Regression: an install under WARDED_HOME must not share (and so must not
// delete on reset) the default install's master key.
func TestAccountForIsScopedToDataDir(t *testing.T) {
	a := AccountFor("/home/u/.config/warded/data", true)
	if a != Account {
		t.Fatalf("platform default account = %q, want legacy %q", a, Account)
	}
	b := AccountFor("/tmp/test-home/data", false)
	c := AccountFor("/tmp/other-home/data", false)
	if b == Account || c == Account || b == c {
		t.Fatalf("accounts not scoped: %q %q", b, c)
	}
	if AccountFor("/tmp/test-home/data/", false) != b || AccountFor("/tmp/test-home/x/../data", false) != b {
		t.Fatalf("account not stable for equivalent paths")
	}
	if strings.Contains(b, "test-home") {
		t.Fatalf("account leaks the path: %q", b)
	}
}

// Regression: on macOS without cgo the /usr/bin/security backend leaves the
// key readable by any process; it is refused unless explicitly accepted.
func TestCLIKeychainGuard(t *testing.T) {
	none := func(string) string { return "" }
	optIn := func(k string) string {
		if k == InsecureCLIEnv {
			return "1"
		}
		return ""
	}
	if err := cliKeychainGuard("darwin", none); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("darwin without opt-in: %v", err)
	}
	if err := cliKeychainGuard("darwin", optIn); err != nil {
		t.Fatalf("darwin with opt-in: %v", err)
	}
	for _, goos := range []string{"linux", "windows", "freebsd"} {
		if err := cliKeychainGuard(goos, none); err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
	}
}

// Regression: a symlinked or differently-cased spelling of the same data
// directory hashed to another account, and the user was told to reset.
func TestAccountForCanonicalAndPrevious(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "home", "data")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "alias")
	if err := os.Symlink(filepath.Join(base, "home"), link); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	viaLink := filepath.Join(link, "data")
	if AccountFor(viaLink, false) != AccountFor(real, false) {
		t.Fatal("symlinked spelling gives another account")
	}
	// Items written by earlier versions under the non-canonical spelling
	// are still found.
	prev := PreviousAccountsFor(viaLink, false)
	if len(prev) != 3 || prev[0] != hashedAccount(absClean(viaLink)) || prev[1] != Account || prev[2] != LegacyBackupAccount {
		t.Fatalf("PreviousAccountsFor = %q", prev)
	}
	if p := PreviousAccountsFor(paths.Canonical(real), true); len(p) != 0 {
		t.Fatalf("default install, canonical spelling: %q", p)
	}
}
