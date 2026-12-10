// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/wardedhq/warded/protocol/canonical"
)

// The database is encrypted with an unauthenticated mode (AES-XTS), so its
// pages can be rolled back one by one by anyone able to write the file.
// The authority tables are therefore authenticated twice, like the signed
// policy:
//
//   - each row carries a MAC over its table and content, so an edited row
//     is detected when it is read;
//   - the set of rows (table, primary key and row MAC of every row) carries
//     a MAC bound to the seq of the authority.changed audit entry written
//     in the same transaction, and reading checks that this entry is the
//     newest authority.changed entry of the HMAC-chained audit log. Putting
//     back, deleting or adding any row is detected and fails closed.
//
// Rolling back the whole file, audit log included, is not detected (no
// external anchor; see THREAT_MODEL.md).

const (
	rowTag = "warded-mcp/authority-row/v1"
	setTag = "warded-mcp/authority/v1"
	// setDigestTag domain-separates the digest of the sorted row list.
	setDigestTag = "warded-mcp/authority-set/v1"
	// SetMACSetting is the warded_settings key holding "<seq>:<hex mac>".
	SetMACSetting = "authority.mac"
)

// ErrTampered means the authority tables failed their integrity check: a
// row was edited, added, deleted or rolled back outside warded.
var ErrTampered = errors.New("authstore: the per-agent permission data failed its integrity check " +
	"(it may have been rolled back or tampered with)")

// rowMAC returns HMAC(key, rowTag ‖ 0x00 ‖ table ‖ 0x00 ‖ C(row)).
func rowMAC(key []byte, table string, row canonical.Value) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(rowTag))
	m.Write([]byte{0})
	m.Write([]byte(table))
	m.Write([]byte{0})
	m.Write(canonical.Encode(row))
	return m.Sum(nil)
}

// rowRef names one MAC-bound row in the set MAC.
type rowRef struct {
	table, pk string
	mac       []byte
}

// setDigest returns H(setDigestTag, [[table, pk, hex(mac)], …]) over the
// rows sorted by table, then primary key.
func setDigest(refs []rowRef) [32]byte {
	sorted := slices.Clone(refs)
	slices.SortFunc(sorted, func(a, b rowRef) int {
		if c := strings.Compare(a.table, b.table); c != 0 {
			return c
		}
		return strings.Compare(a.pk, b.pk)
	})
	elems := make([]canonical.Value, len(sorted))
	for i, r := range sorted {
		elems[i] = canonical.Array(canonical.String(r.table), canonical.String(r.pk),
			canonical.String(hex.EncodeToString(r.mac)))
	}
	return canonical.H(setDigestTag, canonical.Array(elems...))
}

// setMAC returns HMAC(key, setTag ‖ 0x00 ‖ be64(seq) ‖ setDigest(refs)).
func setMAC(key []byte, seq int64, refs []rowRef) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(setTag))
	m.Write([]byte{0})
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(seq))
	m.Write(b[:])
	d := setDigest(refs)
	m.Write(d[:])
	return m.Sum(nil)
}

// encodeSetMAC is the stored form "<seq>:<hex>".
func encodeSetMAC(seq int64, mac []byte) []byte {
	return []byte(strconv.FormatInt(seq, 10) + ":" + hex.EncodeToString(mac))
}

// decodeSetMAC parses the stored form.
func decodeSetMAC(raw []byte) (int64, []byte, bool) {
	seqStr, macHex, ok := strings.Cut(string(raw), ":")
	if !ok {
		return 0, nil, false
	}
	seq, err := strconv.ParseInt(seqStr, 10, 64)
	if err != nil || seq <= 0 || strconv.FormatInt(seq, 10) != seqStr {
		return 0, nil, false
	}
	mac, err := hex.DecodeString(macHex)
	if err != nil || len(mac) != sha256.Size {
		return 0, nil, false
	}
	return seq, mac, true
}
