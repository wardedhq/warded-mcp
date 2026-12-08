//go:build !(darwin && cgo)

package keystore

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/zalando/go-keyring"
)

// backendTimeout bounds every call into an OS credential store whose
// prompts can block indefinitely (e.g. Secret Service unlock dialogs).
const backendTimeout = 15 * time.Second

func newPlatform(account string) KeyStore { return newKeyringStore(Service, account) }

// keyringStore keeps the key hex-encoded in the platform credential store
// through github.com/zalando/go-keyring: Secret Service on Linux/BSD,
// Credential Manager on Windows, and the `security` CLI on macOS builds
// without cgo. Every call is bounded by a timeout because unlock prompts
// may block forever.
type keyringStore struct {
	service, account string
	timeout          time.Duration
}

func newKeyringStore(service, account string) *keyringStore {
	return &keyringStore{service: service, account: account, timeout: backendTimeout}
}

func (k *keyringStore) Load() ([]byte, error) {
	if err := cliKeychainGuard(runtime.GOOS, os.Getenv); err != nil {
		return nil, err
	}
	s, err := withTimeout(k.timeout, func() (string, error) {
		return keyring.Get(k.service, k.account)
	})
	if err != nil {
		return nil, mapKeyringErr(err)
	}
	key, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("keystore: stored master key is not valid hex")
	}
	if err := checkKey(key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

func (k *keyringStore) Store(key []byte) error {
	if err := checkKey(key); err != nil {
		return err
	}
	if err := cliKeychainGuard(runtime.GOOS, os.Getenv); err != nil {
		return err
	}
	enc := hex.EncodeToString(key)
	_, err := withTimeout(k.timeout, func() (struct{}, error) {
		return struct{}{}, keyring.Set(k.service, k.account, enc)
	})
	if err != nil {
		return mapKeyringErr(err)
	}
	return nil
}

func (k *keyringStore) Delete() error {
	_, err := withTimeout(k.timeout, func() (struct{}, error) {
		return struct{}{}, keyring.Delete(k.service, k.account)
	})
	if err == nil || errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return mapKeyringErr(err)
}

func (k *keyringStore) Backend() string {
	switch runtime.GOOS {
	case "windows":
		return "windows-credential-manager"
	case "darwin":
		return "macos-keychain-cli"
	default:
		return "secret-service"
	}
}

// mapKeyringErr translates go-keyring errors. Anything other than "not
// found" or an oversized value means the backend could not serve the
// request (no D-Bus session, no Secret Service, locked collection, denied
// prompt, unsupported platform) and is reported as ErrUnavailable.
func mapKeyringErr(err error) error {
	switch {
	case errors.Is(err, ErrUnavailable), errors.Is(err, ErrNotFound):
		return err
	case errors.Is(err, keyring.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, keyring.ErrSetDataTooBig):
		return fmt.Errorf("keystore: %w", err)
	default:
		return unavailable(err)
	}
}
