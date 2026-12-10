// SPDX-License-Identifier: GPL-3.0-or-later

// Package ownerkey holds the owner identity of a local-key install: the
// keychain item with its Ed25519 seed, the revoked ids that have not
// expired, and the head of the owner signing log, and the protocol that
// signs with it ("log before release": an object is recorded in the
// database's signing log before it leaves the command).
//
// Only the terminal commands that sign as the owner import this package.
// The server, the relay and the gate never do (an import-graph test in
// cmd/warded enforces it): an AI app can never reach the owner key.
package ownerkey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/keystore"
)

// Item layout (version 1):
//
//	version(1) | flags(1) | seed(32) | log_head(32) | log_len(u32)
//	| n(u16) | n × { id_prefix(16) | not_after(u32 seconds since 2020-01-01Z) }
const (
	itemVersion = 1
	headerLen   = 1 + 1 + ed25519.SeedSize + 32 + 4 + 2
	entryLen    = prefixLen + 4
	prefixLen   = 16
	// epoch is 2020-01-01T00:00:00Z: not_after is stored relative to it.
	epoch = 1577836800
)

// Capacity is the most unexpired ids (permissions and consent
// delegations) an owner may have issued at once: their revoked set must
// always fit in the keychain item.
const Capacity = 90

func init() {
	if headerLen+Capacity*entryLen > keystore.MaxSecretSize {
		panic("ownerkey: capacity does not fit in a keychain item")
	}
}

// ErrCorrupt means the keychain item cannot be decoded.
var ErrCorrupt = errors.New("ownerkey: the owner identity in the keychain is unreadable")

// RevokedID is a revoked id in the keychain item: the first 16 bytes of
// its SHA-256 and the end of its validity.
type RevokedID struct {
	Prefix   [prefixLen]byte
	NotAfter int64 // Unix seconds
}

// Item is the decoded owner keychain item.
type Item struct {
	Seed    []byte
	LogHead []byte
	LogLen  uint32
	Revoked []RevokedID
}

// PrefixOf returns the keychain prefix of an id "sha256:<64 hex>".
func PrefixOf(id string) ([prefixLen]byte, bool) {
	var p [prefixLen]byte
	h, ok := strings.CutPrefix(id, "sha256:")
	if !ok || len(h) != 64 || strings.ToLower(h) != h {
		return p, false
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return p, false
	}
	copy(p[:], b)
	return p, true
}

// Encode returns the item bytes.
func (it Item) Encode() ([]byte, error) {
	if len(it.Seed) != ed25519.SeedSize || len(it.LogHead) != 32 {
		return nil, errors.New("ownerkey: invalid item")
	}
	if len(it.Revoked) > Capacity {
		return nil, fmt.Errorf("ownerkey: %d revoked ids exceed the capacity of %d", len(it.Revoked), Capacity)
	}
	b := make([]byte, 0, headerLen+len(it.Revoked)*entryLen)
	b = append(b, itemVersion, 0)
	b = append(b, it.Seed...)
	b = append(b, it.LogHead...)
	b = binary.BigEndian.AppendUint32(b, it.LogLen)
	b = binary.BigEndian.AppendUint16(b, uint16(len(it.Revoked)))
	for _, r := range it.Revoked {
		rel := r.NotAfter - epoch
		if rel < 0 || rel > 1<<32-1 {
			return nil, fmt.Errorf("ownerkey: not_after %d out of range", r.NotAfter)
		}
		b = append(b, r.Prefix[:]...)
		b = binary.BigEndian.AppendUint32(b, uint32(rel))
	}
	return b, nil
}

// Decode parses item bytes.
func Decode(b []byte) (Item, error) {
	if len(b) < headerLen || b[0] != itemVersion || b[1] != 0 {
		return Item{}, ErrCorrupt
	}
	it := Item{
		Seed:    bytes.Clone(b[2 : 2+ed25519.SeedSize]),
		LogHead: bytes.Clone(b[2+ed25519.SeedSize : 2+ed25519.SeedSize+32]),
	}
	off := 2 + ed25519.SeedSize + 32
	it.LogLen = binary.BigEndian.Uint32(b[off:])
	n := int(binary.BigEndian.Uint16(b[off+4:]))
	off += 6
	if n > Capacity || len(b) != off+n*entryLen {
		return Item{}, ErrCorrupt
	}
	for range n {
		var r RevokedID
		copy(r.Prefix[:], b[off:off+prefixLen])
		r.NotAfter = int64(binary.BigEndian.Uint32(b[off+prefixLen:])) + epoch
		it.Revoked = append(it.Revoked, r)
		off += entryLen
	}
	return it, nil
}

// withRevoked returns the revoked set with ids added and the ids expired
// at now removed, sorted.
func withRevoked(set []RevokedID, add []RevokedID, now int64) []RevokedID {
	out := make([]RevokedID, 0, len(set)+len(add))
	for _, r := range append(slices.Clone(set), add...) {
		if r.NotAfter < now {
			continue
		}
		if i := slices.IndexFunc(out, func(x RevokedID) bool { return x.Prefix == r.Prefix }); i >= 0 {
			out[i].NotAfter = max(out[i].NotAfter, r.NotAfter)
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b RevokedID) int { return bytes.Compare(a.Prefix[:], b.Prefix[:]) })
	return out
}
