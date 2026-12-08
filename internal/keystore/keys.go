package keystore

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/wardedhq/warded/internal/paths"
)

// subKeyInfoPrefix domain-separates warded's HKDF derivations.
const subKeyInfoPrefix = "warded/"

// backendTimeout bounds every call into an OS credential store whose
// prompts can block indefinitely (e.g. Secret Service unlock dialogs).
const backendTimeout = 15 * time.Second

func newMasterKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("keystore: generate master key: %w", err)
	}
	return k, nil
}

func subKey(master []byte, purpose string) ([]byte, error) {
	if len(master) != KeySize {
		return nil, fmt.Errorf("keystore: master key must be %d bytes, got %d", KeySize, len(master))
	}
	if purpose == "" {
		return nil, errors.New("keystore: empty sub-key purpose")
	}
	k, err := hkdf.Key(sha256.New, master, nil, subKeyInfoPrefix+purpose, KeySize)
	if err != nil {
		return nil, fmt.Errorf("keystore: derive sub-key: %w", err)
	}
	return k, nil
}

// checkKey validates a key before it is stored or after it is loaded.
func checkKey(key []byte) error {
	if len(key) != KeySize {
		return fmt.Errorf("keystore: invalid master key length %d (want %d)", len(key), KeySize)
	}
	return nil
}

// unavailable wraps cause so that errors.Is(err, ErrUnavailable) holds while
// the cause remains inspectable.
func unavailable(cause error) error {
	if cause == nil {
		return ErrUnavailable
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, cause)
}

// withTimeout runs fn and returns ErrUnavailable if it does not complete
// within d. On timeout fn keeps running in the background; its result is
// discarded.
func withTimeout[T any](d time.Duration, fn func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := fn()
		ch <- result{v, err}
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-t.C:
		var zero T
		return zero, unavailable(fmt.Errorf("credential store did not respond within %s", d))
	}
}

// memoryStore is an in-process KeyStore.
type memoryStore struct {
	mu  sync.Mutex
	key []byte
}

// NewMemory returns an in-memory KeyStore. It is intended for tests of other
// packages only: the key lives in process memory and is lost on exit. It
// applies the same validation as the OS-backed stores (Store rejects keys
// that are not KeySize bytes; Load of an empty store returns ErrNotFound).
func NewMemory() KeyStore { return &memoryStore{} }

func (m *memoryStore) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key == nil {
		return nil, ErrNotFound
	}
	return append([]byte(nil), m.key...), nil
}

func (m *memoryStore) Store(key []byte) error {
	if err := checkKey(key); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.key)
	m.key = append([]byte(nil), key...)
	return nil
}

func (m *memoryStore) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.key)
	m.key = nil
	return nil
}

func (m *memoryStore) Backend() string { return "memory" }

func accountFor(dataDir string, platformDefault bool) string {
	if platformDefault {
		return Account
	}
	return hashedAccount(paths.Canonical(dataDir))
}

func hashedAccount(dir string) string {
	sum := sha256.Sum256([]byte(dir))
	return Account + ":" + hex.EncodeToString(sum[:8])
}

// absClean is how earlier versions spelled the directory they hashed.
func absClean(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return filepath.Clean(dir)
}

func previousAccountsFor(dataDir string, platformDefault bool) []string {
	var out []string
	if old := absClean(dataDir); old != paths.Canonical(dataDir) {
		out = append(out, hashedAccount(old))
	}
	if !platformDefault {
		out = append(out, Account, LegacyBackupAccount)
	}
	return out
}

// errInsecureCLIKeychain explains why a macOS build without cgo refuses to
// use the Keychain.
var errInsecureCLIKeychain = errors.New("this macOS build of warded has no cgo, so its Keychain item " +
	"would be created by /usr/bin/security and readable by any of your processes without a prompt; " +
	"rebuild with CGO_ENABLED=1 (Xcode Command Line Tools), or set " + InsecureCLIEnv + "=1 to accept this")

// cliKeychainGuard refuses the /usr/bin/security backend on macOS unless
// the user explicitly accepted it.
func cliKeychainGuard(goos string, getenv func(string) string) error {
	if goos != "darwin" || getenv(InsecureCLIEnv) == "1" {
		return nil
	}
	return unavailable(errInsecureCLIKeychain)
}
