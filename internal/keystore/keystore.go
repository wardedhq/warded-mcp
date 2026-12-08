// Package keystore keeps warded's 32-byte master key in the OS credential
// store (macOS Keychain, Linux Secret Service, Windows Credential Manager).
// It never falls back silently to plaintext storage.
package keystore

import "errors"

// KeySize is the master key length in bytes.
const KeySize = 32

// ErrNotFound means no key is stored yet (fresh install).
var ErrNotFound = errors.New("keystore: master key not found")

// ErrUnavailable means the OS credential store cannot be reached (e.g. no
// Secret Service on a headless Linux box). Callers must not fall back to
// plaintext.
var ErrUnavailable = errors.New("keystore: OS credential store unavailable")

// KeyStore stores and retrieves the master key.
type KeyStore interface {
	// Load returns the stored key, ErrNotFound, or ErrUnavailable.
	Load() ([]byte, error)
	// Store saves the key, replacing any existing one.
	Store(key []byte) error
	// Delete removes the key. Deleting a missing key is not an error.
	Delete() error
	// Backend names the implementation, for `warded status`.
	Backend() string
}

// Service and Account identify warded's item in the OS credential store.
const (
	Service = "dev.warded"
	Account = "master-key"
)

// New returns the best KeyStore for this platform, using the legacy
// Account name. Implemented per platform.
func New() KeyStore { return newPlatform(Account) }

// NewFor returns the platform KeyStore for a specific account name (see
// AccountFor), so that installs in different data directories never share,
// or delete, each other's master key.
func NewFor(account string) KeyStore { return newPlatform(account) }

// AccountFor returns the credential-store account for the data directory
// dataDir: the legacy Account for the platform default directory (existing
// installs keep working), and "master-key:<hash of the canonical path>" for
// any other one (e.g. WARDED_HOME). The path is canonicalised (see
// paths.Canonical) so that every spelling of the same directory (symbolic
// links, letter case) finds the same item.
func AccountFor(dataDir string, platformDefault bool) string {
	return accountFor(dataDir, platformDefault)
}

// LegacyBackupAccount holds a copy of the shared legacy key kept by
// `warded reset` of the default install when the user says other installs
// (WARDED_HOME) created by older versions may still need it.
const LegacyBackupAccount = Account + ":legacy-backup"

// PreviousAccountsFor lists, most specific first, the other accounts under
// which the key of the install in dataDir may still be stored by earlier
// versions: the hash of its non-canonical absolute path (when it differs),
// and, outside the default directory, the shared legacy Account and its
// backup copy. A key found there must only be adopted after checking that
// it decrypts the install's database.
func PreviousAccountsFor(dataDir string, platformDefault bool) []string {
	return previousAccountsFor(dataDir, platformDefault)
}

// InsecureCLIEnv is the environment variable that must be set to "1" to
// accept a macOS build without cgo, whose Keychain item is created through
// /usr/bin/security and is then readable by any process of the user
// without a prompt.
const InsecureCLIEnv = "WARDED_ALLOW_INSECURE_KEYCHAIN"

// NewMasterKey returns KeySize bytes from crypto/rand.
func NewMasterKey() ([]byte, error) { return newMasterKey() }

// SubKey derives an independent purpose-bound key from the master key with
// HKDF-SHA256 (e.g. purpose "db", "audit", "draft").
func SubKey(master []byte, purpose string) ([]byte, error) { return subKey(master, purpose) }
