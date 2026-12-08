//go:build darwin && cgo

package keystore

import (
	"errors"
	"testing"

	"github.com/keybase/go-keychain"
)

func TestKeychainStoreReal(t *testing.T) {
	realStoreTest(t, newKeychainStore(testService, Account))
}

func TestMapKeychainErr(t *testing.T) {
	tests := []struct {
		in   error
		want error
	}{
		{keychain.ErrorItemNotFound, ErrNotFound},
		{keychain.ErrorInteractionNotAllowed, ErrUnavailable},
		{keychain.ErrorUserCanceled, ErrUnavailable},
		{keychain.ErrorAuthFailed, ErrUnavailable},
		{keychain.ErrorNotAvailable, ErrUnavailable},
	}
	for _, tt := range tests {
		if got := mapKeychainErr(tt.in); !errors.Is(got, tt.want) {
			t.Errorf("%v -> %v, want %v", tt.in, got, tt.want)
		}
	}
	got := mapKeychainErr(keychain.ErrorParam)
	if errors.Is(got, ErrUnavailable) || errors.Is(got, ErrNotFound) {
		t.Errorf("ErrorParam mapped to sentinel: %v", got)
	}
	if b := newKeychainStore(testService, Account).Backend(); b != "macos-keychain" {
		t.Errorf("backend %q", b)
	}
}
