// SPDX-License-Identifier: GPL-3.0-or-later

package agentkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/keystore"
)

// The leaves file lists the permissions (leaf delegations) an agent holds,
// so that its relay can name one in each request. It is written by the
// command line after each change and read by the relay. It holds no secret
// (the gateway checks every request against what it holds itself, so an
// edited file can only make the relay name a wrong permission, which is
// refused), but nothing is kept in plain text at rest: it is encrypted
// with a key derived from the agent's seed, and tampering is detected.

const (
	leavesInfo    = "warded/agent-leaves"
	leavesVersion = 1
	// maxLeavesFile bounds what the relay reads.
	maxLeavesFile = 1 << 20
)

// ErrLeavesTampered means the leaves file cannot be decrypted.
var ErrLeavesTampered = errors.New("agentkey: the agent's permission list is unreadable or was modified")

// Leaf is a permission the agent holds.
type Leaf struct {
	ID        string   `json:"id"` // delegation_id
	Action    string   `json:"action"`
	Resources []string `json:"resources"`
	NotBefore int64    `json:"not_before"` // Unix seconds
	NotAfter  int64    `json:"not_after"`
	IssuedAt  int64    `json:"issued_at"`
	Agreement string   `json:"agreement,omitempty"`
}

type leavesDoc struct {
	Version int    `json:"version"`
	Leaves  []Leaf `json:"leaves"`
}

// Dir returns the directory of the agents' files under the data
// directory. The CLI creates it before it creates the first owner or agent
// key, so that its presence tells `warded reset` that such keys may exist
// (an install that never used per-agent permissions does not have it).
func Dir(dataDir string) string { return filepath.Join(dataDir, "agents") }

// EnsureDir creates Dir(dataDir), owner-only.
func EnsureDir(dataDir string) error { return os.MkdirAll(Dir(dataDir), 0o700) }

// LeavesPath returns the leaves file of agent name under the data
// directory.
func LeavesPath(dataDir, name string) string {
	if !keystore.ValidAgentName(name) {
		panic("agentkey: invalid agent name " + name)
	}
	return filepath.Join(Dir(dataDir), name+".leaves")
}

// LeavesNames returns the names of the agents that have a leaves file in
// Dir(dataDir), sorted.
func LeavesNames(dataDir string) []string {
	ents, err := os.ReadDir(Dir(dataDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".leaves")
		if ok && e.Type().IsRegular() && keystore.ValidAgentName(name) {
			out = append(out, name)
		}
	}
	return out
}

func (a *Agent) leavesAEAD() (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, a.item.Seed, nil, leavesInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// additional data: binds the file to the agent's name.
func (a *Agent) leavesAD() []byte { return []byte("warded/agent-leaves/v1\x00" + a.name) }

// WriteLeaves encrypts leaves and writes them to path (mode 0600, through
// a temporary file and a rename, so the relay never reads half a file).
func (a *Agent) WriteLeaves(path string, leaves []Leaf, r io.Reader) error {
	plain, err := json.Marshal(leavesDoc{Version: leavesVersion, Leaves: slices.Clone(leaves)})
	if err != nil {
		return err
	}
	aead, err := a.leavesAEAD()
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(r, nonce); err != nil {
		return fmt.Errorf("agentkey: random: %w", err)
	}
	out := aead.Seal(nonce, nonce, plain, a.leavesAD())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".leaves-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadLeaves decrypts the leaves file at path. A missing file is no
// leaves; an unreadable or modified one is ErrLeavesTampered.
func (a *Agent) ReadLeaves(path string) ([]Leaf, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > maxLeavesFile {
		return nil, ErrLeavesTampered
	}
	aead, err := a.leavesAEAD()
	if err != nil {
		return nil, err
	}
	if len(b) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrLeavesTampered
	}
	plain, err := aead.Open(nil, b[:aead.NonceSize()], b[aead.NonceSize():], a.leavesAD())
	if err != nil {
		return nil, ErrLeavesTampered
	}
	var doc leavesDoc
	if err := json.Unmarshal(plain, &doc); err != nil || doc.Version != leavesVersion {
		return nil, ErrLeavesTampered
	}
	return doc.Leaves, nil
}

// RemoveLeaves deletes the leaves file at path (no error if absent).
func RemoveLeaves(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Pick returns the permission a request for action on resource ("" for
// an operation on the granted set) names at now. The relay and native
// signers use it, so that both name the same one:
//   - one whose action matches and whose resources contain the resource
//     (any one with the action for an operation on the granted set),
//     within its window; if several do, the most recently issued;
//   - otherwise the closest, so that the gateway's refusal is
//     informative: one with the same action that has not ended, then any
//     one that has not ended, then the most recently issued of those that
//     have ended.
//
// It reports false when leaves is empty. Naming a permission decides
// nothing: the gateway checks every request against what it holds.
func Pick(leaves []Leaf, action, resource string, now time.Time) (Leaf, bool) {
	t := now.Unix()
	unexpired := func(l Leaf) bool { return t < l.NotAfter }
	covers := func(l Leaf) bool {
		return l.Action == action && l.NotBefore <= t && unexpired(l) &&
			(resource == "" || slices.Contains(l.Resources, resource))
	}
	for _, match := range []func(Leaf) bool{
		covers,
		func(l Leaf) bool { return l.Action == action && unexpired(l) },
		unexpired,
		func(Leaf) bool { return true },
	} {
		var best *Leaf
		for i := range leaves {
			l := &leaves[i]
			if !match(*l) {
				continue
			}
			if best == nil || l.IssuedAt > best.IssuedAt || (l.IssuedAt == best.IssuedAt && l.ID > best.ID) {
				best = l
			}
		}
		if best != nil {
			return *best, true
		}
	}
	return Leaf{}, false
}
