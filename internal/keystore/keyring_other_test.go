//go:build !(darwin && cgo)

package keystore

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestKeyringStoreReal(t *testing.T) {
	t.Setenv(InsecureCLIEnv, "1")
	realStoreTest(t, newKeyringStore(testService, Account))
}

func TestMapKeyringErr(t *testing.T) {
	cause := errors.New("org.freedesktop.DBus.Error.ServiceUnknown")
	tests := []struct {
		in   error
		want error
	}{
		{keyring.ErrNotFound, ErrNotFound},
		{keyring.ErrUnsupportedPlatform, ErrUnavailable},
		{cause, ErrUnavailable},
		{unavailable(nil), ErrUnavailable},
	}
	for _, tt := range tests {
		if got := mapKeyringErr(tt.in); !errors.Is(got, tt.want) {
			t.Errorf("%v -> %v, want %v", tt.in, got, tt.want)
		}
	}
	if got := mapKeyringErr(keyring.ErrSetDataTooBig); errors.Is(got, ErrUnavailable) {
		t.Errorf("ErrSetDataTooBig mapped to ErrUnavailable")
	}
}

// TestKeyringStoreMock uses go-keyring's in-memory mock provider to check
// encoding, validation and error mapping without touching the OS store.
func TestKeyringStoreMock(t *testing.T) {
	t.Setenv(InsecureCLIEnv, "1") // macOS builds without cgo refuse the CLI backend otherwise
	keyring.MockInit()
	s := newKeyringStore(testService, Account)
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load empty: %v", err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
	k := fixedMaster(9)
	if err := s.Store(k); err != nil {
		t.Fatal(err)
	}
	raw, err := keyring.Get(testService, Account)
	if err != nil || raw != hex.EncodeToString(k) {
		t.Fatalf("stored %q, %v; want hex", raw, err)
	}
	got, err := s.Load()
	if err != nil || string(got) != string(k) {
		t.Fatalf("Load: %x, %v", got, err)
	}

	// Corrupted or wrong-length values are rejected, not returned.
	for _, bad := range []string{"zz", hex.EncodeToString(make([]byte, 16))} {
		if err := keyring.Set(testService, Account, bad); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(); err == nil || errors.Is(err, ErrNotFound) {
			t.Fatalf("Load of %q: %v, want validation error", bad, err)
		}
	}

	keyring.MockInitWithError(errors.New("secret service locked"))
	if _, err := s.Load(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Load with backend error: %v, want ErrUnavailable", err)
	}
	if err := s.Store(k); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Store with backend error: %v, want ErrUnavailable", err)
	}
}

// TestKeyringSecretMock checks the secret encoding and limits through
// go-keyring's in-memory mock provider.
func TestKeyringSecretMock(t *testing.T) {
	t.Setenv(InsecureCLIEnv, "1")
	keyring.MockInit()
	s := newPlatformSecret("owner-key:test")
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load empty: %v", err)
	}
	if err := s.Store(make([]byte, MaxSecretSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized secret: %v", err)
	}
	b := []byte("owner item bytes")
	if err := s.Store(b); err != nil {
		t.Fatal(err)
	}
	raw, err := keyring.Get(Service, "owner-key:test")
	if err != nil || raw != encodeSecret(b) {
		t.Fatalf("stored %q, %v", raw, err)
	}
	if got, err := s.Load(); err != nil || string(got) != string(b) {
		t.Fatalf("Load = %q, %v", got, err)
	}
	if err := keyring.Set(Service, "owner-key:test", hex.EncodeToString(b)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("garbage accepted")
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
	if err := s.Create(b); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := s.Create([]byte("another")); !errors.Is(err, ErrExists) {
		t.Fatalf("Create over an item: %v", err)
	}
	if got, err := s.Load(); err != nil || string(got) != string(b) {
		t.Fatalf("after a refused Create: %q, %v", got, err)
	}
	keyring.MockInitWithError(errors.New("secret service locked"))
	if err := s.Create(b); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Create with backend error: %v, want ErrUnavailable", err)
	}
}
