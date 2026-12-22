// SPDX-License-Identifier: GPL-3.0-or-later

// Package ownerkey holds the owner identity whose key is on this computer:
// the keychain item with its Ed25519 seed, the revoked ids that have not
// expired, and the head of the owner signing log, and the protocol that
// signs with it ("log before release": an object is recorded in the
// database's signing log before it leaves the command).
//
// The owner is a did:key (item version 1), or a did:warded created,
// recovered or migrated here (item version 2), whose current op key is in
// the item and whose rotation keys are recovery codes kept off the
// computer (package recovery). The key events of a did:warded owner are
// entries of the signing log too, so the keychain head anchors them; a
// ceremony writes the next key to a candidate item before anything is
// signed with the recovery codes (see warded.go).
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
	"math"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded/protocol/identity"
)

// Item layouts. Version 1 (a did:key owner):
//
//	version(1) | flags(1) | seed(32) | log_head(32) | log_len(u32)
//	| n(u16) | n × { id_prefix(16) | not_after(u32 seconds since 2020-01-01Z) }
//
// Version 2 (a did:warded owner) adds, after the seed, the identity, the 32
// bytes whose lowercase hex follows "did:warded:" (RFC-0002 §2.2), which
// binds the item to the pinned owner (a did:warded is not its own key), and
// the last key event known when the key was put there: the 32 bytes of its
// event_id and its sequence. Key events that lack that event are older than
// the key, also after a rotation that kept the key. A candidate item, whose
// event is not recorded yet, has 32 zero bytes and sequence 0 there. Bit 0
// of its flags says that a fork of the identity was stored as evidence on
// this computer: nothing is signed with it any more, whatever becomes of the
// database and of owner-kel.json. The other bits are 0.
//
//	version(1) = 2 | flags(1) | op_seed(32) | identity(32) | event_id(32)
//	| sequence(u32) | log_head(32) | log_len(u32) | n(u16)
//	| n × { id_prefix(16) | not_after(u32) }
//
// Integers are big-endian.
const (
	itemVersion   = 1
	itemVersionV2 = 2
	headerLen     = 1 + 1 + ed25519.SeedSize + 32 + 4 + 2
	headerLenV2   = headerLen + identityLen + eventLen + 4
	identityLen   = 32
	eventLen      = 32
	entryLen      = prefixLen + 4
	prefixLen     = 16
	// flagForked is Item.Forked.
	flagForked = 0x01
	// epoch is 2020-01-01T00:00:00Z: not_after is stored relative to it.
	epoch = 1577836800
)

// Capacity is the most unexpired ids (permissions and consent
// delegations) a did:key owner may have issued at once: their revoked set
// must always fit in the keychain item.
const Capacity = 90

// CapacityV2 is Capacity for a did:warded owner, whose item header is 68
// bytes longer: 140 + 88 × 20 = 1900 bytes, keystore.MaxSecretSize.
const CapacityV2 = 88

func init() {
	if headerLen+Capacity*entryLen > keystore.MaxSecretSize || headerLenV2+CapacityV2*entryLen > keystore.MaxSecretSize {
		panic("ownerkey: capacity does not fit in a keychain item")
	}
}

// CapacityOf returns the capacity of an item of version v.
func CapacityOf(v int) int {
	if v == itemVersionV2 {
		return CapacityV2
	}
	return Capacity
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
	// Version is 1 (a did:key owner; 0 also means 1) or 2 (a did:warded
	// owner).
	Version int
	Seed    []byte
	// Identity is the did:warded identifier's 32 bytes (version 2 only).
	Identity []byte
	// Event is the 32 bytes of the event_id of the last key event of the
	// identity known when Seed was put in the owner item, or since, and
	// Sequence its sequence (version 2 only). Event is empty in a candidate
	// item: Promote fills it in.
	Event    []byte
	Sequence uint32
	// Forked: the human stored the evidence that the key events of the
	// identity fork (version 2 only). It is never cleared: only another
	// identity, or `warded reset --forget-owner`, replaces the item.
	Forked  bool
	LogHead []byte
	LogLen  uint32
	Revoked []RevokedID
}

// version returns the item version, 0 read as 1.
func (it Item) version() int {
	if it.Version == 0 {
		return itemVersion
	}
	return it.Version
}

// Capacity returns the capacity of the item's version.
func (it Item) Capacity() int { return CapacityOf(it.version()) }

// IdentityDID returns the did:warded identifier of a version 2 item, ""
// for version 1.
func (it Item) IdentityDID() string {
	if it.version() != itemVersionV2 || len(it.Identity) != identityLen {
		return ""
	}
	return identity.DIDWardedPrefix + hex.EncodeToString(it.Identity)
}

// EventIn reports whether k holds the key event that a version 2 item
// records. If not, k is older than the item: it misses at least the rotation
// that made it, whether that one replaced the key or kept it.
func (it Item) EventIn(k *KEL) bool {
	return len(it.Event) == eventLen && slices.ContainsFunc(k.Events, func(ev Event) bool {
		b, ok := eventBytes(ev.ID)
		return ok && bytes.Equal(b, it.Event) && ev.Sequence == int64(it.Sequence)
	})
}

// EventID returns the event_id that a version 2 item records, "" for none.
func (it Item) EventID() string {
	if len(it.Event) != eventLen {
		return ""
	}
	return "sha256:" + hex.EncodeToString(it.Event)
}

// eventBytes returns the 32 bytes of an event_id "sha256:<64 hex>".
func eventBytes(id string) ([]byte, bool) {
	h, ok := strings.CutPrefix(id, "sha256:")
	if !ok || strings.ToLower(h) != h {
		return nil, false
	}
	b, err := hex.DecodeString(h)
	return b, err == nil && len(b) == eventLen
}

// withEvent returns the item with ev recorded as its last key event.
func (it Item) withEvent(ev Event) (Item, error) {
	b, ok := eventBytes(ev.ID)
	if it.version() != itemVersionV2 || !ok || ev.Sequence < 0 || ev.Sequence > math.MaxUint32 {
		return Item{}, errors.New("ownerkey: not a key event of the owner item")
	}
	it.Event, it.Sequence = b, uint32(ev.Sequence)
	return it, nil
}

// IdentityBytes returns the 32 bytes of a did:warded identifier.
func IdentityBytes(x string) ([]byte, bool) {
	h, ok := strings.CutPrefix(x, identity.DIDWardedPrefix)
	if !ok || !identity.IsDIDWarded(x) {
		return nil, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != identityLen {
		return nil, false
	}
	return b, true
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
	v := it.version()
	if len(it.Seed) != ed25519.SeedSize || len(it.LogHead) != 32 || v != itemVersion && v != itemVersionV2 ||
		v == itemVersionV2 && (len(it.Identity) != identityLen || len(it.Event) != 0 && len(it.Event) != eventLen ||
			len(it.Event) == 0 && it.Sequence != 0) || v == itemVersion && it.Forked {
		return nil, errors.New("ownerkey: invalid item")
	}
	if c := CapacityOf(v); len(it.Revoked) > c {
		return nil, fmt.Errorf("ownerkey: %d revoked ids exceed the capacity of %d", len(it.Revoked), c)
	}
	b := make([]byte, 0, headerLenV2+len(it.Revoked)*entryLen)
	flags := byte(0)
	if it.Forked {
		flags = flagForked
	}
	b = append(b, byte(v), flags)
	b = append(b, it.Seed...)
	if v == itemVersionV2 {
		b = append(b, it.Identity...)
		if len(it.Event) == 0 {
			b = append(b, make([]byte, eventLen)...)
		} else {
			b = append(b, it.Event...)
		}
		b = binary.BigEndian.AppendUint32(b, it.Sequence)
	}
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

// Decode parses item bytes of either version.
func Decode(b []byte) (Item, error) {
	if len(b) > 0 && b[0] == itemVersionV2 {
		return decodeV2(b)
	}
	return decodeV1(b)
}

// decodeV1 parses a version 1 item (the decoder of M5, which refuses a
// version 2 item as ErrCorrupt).
func decodeV1(b []byte) (Item, error) {
	if len(b) < headerLen || b[0] != itemVersion || b[1] != 0 {
		return Item{}, ErrCorrupt
	}
	it := Item{
		Version: itemVersion,
		Seed:    bytes.Clone(b[2 : 2+ed25519.SeedSize]),
		LogHead: bytes.Clone(b[2+ed25519.SeedSize : 2+ed25519.SeedSize+32]),
	}
	off := 2 + ed25519.SeedSize + 32
	return decodeTail(it, b, off, Capacity)
}

// decodeV2 parses a version 2 item: in order, the length is 140 + 20·n,
// the version is 2, the flags are known, an item without an event has sequence
// 0, and n ≤ CapacityV2.
func decodeV2(b []byte) (Item, error) {
	if len(b) < headerLenV2 || b[0] != itemVersionV2 || b[1]&^flagForked != 0 {
		return Item{}, ErrCorrupt
	}
	off := 2 + ed25519.SeedSize
	it := Item{
		Version:  itemVersionV2,
		Forked:   b[1]&flagForked != 0,
		Seed:     bytes.Clone(b[2:off]),
		Identity: bytes.Clone(b[off : off+identityLen]),
	}
	off += identityLen
	event := b[off : off+eventLen]
	off += eventLen
	it.Sequence = binary.BigEndian.Uint32(b[off:])
	off += 4
	if !bytes.Equal(event, make([]byte, eventLen)) {
		it.Event = bytes.Clone(event)
	} else if it.Sequence != 0 {
		return Item{}, ErrCorrupt
	}
	it.LogHead = bytes.Clone(b[off : off+32])
	return decodeTail(it, b, off+32, CapacityV2)
}

// decodeTail reads log_len, n and the revoked entries from off.
func decodeTail(it Item, b []byte, off, capacity int) (Item, error) {
	it.LogLen = binary.BigEndian.Uint32(b[off:])
	n := int(binary.BigEndian.Uint16(b[off+4:]))
	off += 6
	if n > capacity || len(b) != off+n*entryLen {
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
