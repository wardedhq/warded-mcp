// SPDX-License-Identifier: GPL-3.0-or-later

package keystore

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/wardedhq/warded-mcp/internal/paths"
)

// SecretStore stores one variable-length secret (at most MaxSecretSize
// bytes) in the OS credential store, next to the master key: the owner
// identity and the agent keys of per-agent permissions. Like KeyStore it
// never falls back to plaintext.
type SecretStore interface {
	// Load returns the stored secret, ErrNotFound, or ErrUnavailable.
	Load() ([]byte, error)
	// Store saves b, replacing any existing secret. It returns an error
	// wrapping ErrTooLarge, storing nothing, when b is empty or longer
	// than MaxSecretSize.
	Store(b []byte) error
	// Create saves b as a new item. It returns ErrExists, changing nothing,
	// when there is one already: on macOS an existing item keeps the access
	// control list of whoever created it, so a new key never goes into an
	// item that another program may have put there. Same limits as Store.
	Create(b []byte) error
	// Delete removes the secret. Deleting a missing secret is not an error.
	Delete() error
	// Backend names the implementation, for `warded status`.
	Backend() string
}

// MaxSecretSize is the largest secret, in raw bytes, on every platform:
// its encoding fits Windows Credential Manager (2560 bytes) and the
// command line of the macOS `security` tool, so behaviour is the same
// everywhere and tests with the memory store exercise the real limit.
const MaxSecretSize = 1900

// ErrTooLarge means a secret is empty or longer than MaxSecretSize.
var ErrTooLarge = errors.New("keystore: secret is empty or larger than the credential store allows")

// ErrExists means Create found an item already stored under the same name.
var ErrExists = errors.New("keystore: the credential store already holds an item with this name")

// Accounts of the per-agent permission secrets (see OwnerAccountFor and
// AgentAccountFor).
const (
	OwnerAccount = "owner-key"
	// OwnerNextAccount holds the candidate owner item of a did:warded
	// owner while a ceremony (creation, rotation, recovery, migration) is
	// in progress: the next op key, until it replaces OwnerAccount.
	OwnerNextAccount = "owner-key-next"
	AgentAccount     = "agent-key"
)

// NewSecretFor returns the platform SecretStore for account. Implemented
// per platform.
func NewSecretFor(account string) SecretStore { return newPlatformSecret(account) }

// NewMemorySecret returns an in-memory SecretStore with the same limits as
// the OS-backed stores. It is intended for tests only.
func NewMemorySecret() SecretStore { return &memorySecret{} }

// OwnerAccountFor returns the credential-store account of the owner
// identity of the install in dataDir: "owner-key" for the platform default
// directory, "owner-key:<hash of the canonical path>" otherwise.
func OwnerAccountFor(dataDir string, platformDefault bool) string {
	if platformDefault {
		return OwnerAccount
	}
	return OwnerAccount + ":" + dirHash(paths.Canonical(dataDir))
}

// OwnerNextAccountFor returns the credential-store account of the
// candidate owner item of the install in dataDir: "owner-key-next" for the
// platform default directory, "owner-key-next:<hash of the canonical
// path>" otherwise.
func OwnerNextAccountFor(dataDir string, platformDefault bool) string {
	if platformDefault {
		return OwnerNextAccount
	}
	return OwnerNextAccount + ":" + dirHash(paths.Canonical(dataDir))
}

// agentNameRe is the syntax of an agent name.
var agentNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ValidAgentName reports whether name is a valid agent name: a lowercase
// letter, then up to 31 lowercase letters, digits or dashes.
func ValidAgentName(name string) bool { return agentNameRe.MatchString(name) }

// AgentAccountFor returns the credential-store account of agent name of the
// install in dataDir: "agent-key:<name>" for the platform default
// directory, "agent-key:<hash of the canonical path>:<name>" otherwise. It
// panics if name is not a valid agent name (callers validate it first).
func AgentAccountFor(dataDir string, platformDefault bool, name string) string {
	if !ValidAgentName(name) {
		panic("keystore: invalid agent name")
	}
	if platformDefault {
		return AgentAccount + ":" + name
	}
	return AgentAccount + ":" + dirHash(paths.Canonical(dataDir)) + ":" + name
}

// dirHash is the 8-byte hash of a canonical directory used in accounts.
func dirHash(dir string) string {
	h := hashedAccount(dir)
	return h[strings.LastIndexByte(h, ':')+1:]
}

// checkSecret validates a secret before it is stored or after it is loaded.
func checkSecret(b []byte) error {
	if len(b) == 0 || len(b) > MaxSecretSize {
		return fmt.Errorf("%w (%d bytes, at most %d)", ErrTooLarge, len(b), MaxSecretSize)
	}
	return nil
}

// secretPrefix marks the text encoding of a secret in credential stores
// that hold strings.
const secretPrefix = "v1:"

// encodeSecret returns the string form of a secret: "v1:" + base64.
func encodeSecret(b []byte) string {
	return secretPrefix + base64.StdEncoding.EncodeToString(b)
}

// decodeSecret parses the string form of a secret. Anything else (another
// version, bad base64, a size out of bounds) is refused.
func decodeSecret(s string) ([]byte, error) {
	enc, ok := strings.CutPrefix(s, secretPrefix)
	if !ok {
		return nil, errors.New("keystore: stored secret has an unknown encoding")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(enc)
	if err != nil {
		return nil, errors.New("keystore: stored secret is not valid base64")
	}
	if err := checkSecret(b); err != nil {
		clear(b)
		return nil, err
	}
	return b, nil
}

// secretLabel is the human-visible name of a secret's credential item.
func secretLabel(account string) string {
	switch {
	case strings.HasPrefix(account, OwnerNextAccount):
		return "warded owner identity (next key)"
	case strings.HasPrefix(account, OwnerAccount):
		return "warded owner identity"
	case strings.HasPrefix(account, AgentAccount):
		return "warded agent key"
	default:
		return "warded secret"
	}
}

// memorySecret is an in-process SecretStore.
type memorySecret struct {
	mu sync.Mutex
	b  []byte
}

func (m *memorySecret) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.b == nil {
		return nil, ErrNotFound
	}
	return append([]byte(nil), m.b...), nil
}

func (m *memorySecret) Store(b []byte) error {
	if err := checkSecret(b); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.b)
	m.b = append([]byte(nil), b...)
	return nil
}

func (m *memorySecret) Create(b []byte) error {
	if err := checkSecret(b); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.b != nil {
		return ErrExists
	}
	m.b = append([]byte(nil), b...)
	return nil
}

func (m *memorySecret) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.b)
	m.b = nil
	return nil
}

func (m *memorySecret) Backend() string { return "memory" }
