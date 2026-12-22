// SPDX-License-Identifier: GPL-3.0-or-later

// Package recovery holds the recovery codes of a did:warded owner created
// by warded. Each code is one rotation key of the owner's current state
// (RFC-0002 §5.4): it is shown once in a native dialog, written down by
// the user, and never stored on the computer.
//
// A code is a 128-bit secret r. Its Ed25519 seed is HKDF-SHA256 of r
// (salt "", info "warded-mcp/v1/recovery-seed"); its text is "WR1-"
// followed by the Crockford base32 of r and a 16-bit check, in groups of
// 5-5-5-5-5-4 symbols. The check only catches typos: whether a code counts
// is decided by the commitment of the owner's key event. The tags are in
// warded-mcp's namespace; they are not protocol tags.
//
// Only the terminal commands of the owner import this package (an
// import-graph test in cmd/warded enforces it). A code is never written to
// the database, an audit or log line, a file, stdout, a process argument
// or the environment.
package recovery

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/wardedhq/warded/protocol/identity"
)

const (
	// Prefix starts the text of a code: the version of the format.
	Prefix = "WR1"
	// Size is the number of secret bytes of a code (128 bits).
	Size = 16

	checkSize = 2
	symbols   = 29 // (Size + checkSize) × 8 = 144 bits, plus one zero pad bit

	seedInfo = "warded-mcp/v1/recovery-seed"
	checkTag = "warded-mcp/v1/recovery-check"
)

// alphabet is Crockford's base32 alphabet.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// groups are the lengths of the dash-separated groups of a code's text.
var groups = []int{5, 5, 5, 5, 5, 4}

// ErrCodeSyntax means a text is not a recovery code: a typo, a missing or
// extra symbol, a symbol outside the alphabet, another prefix, a nonzero
// pad bit or a check that does not match. The message says nothing more.
var ErrCodeSyntax = errors.New("this is not a recovery code (check for a typo)")

// Secret is the secret of one recovery code.
type Secret [Size]byte

// New returns a fresh secret read from r (crypto/rand in production).
func New(r io.Reader) (Secret, error) {
	var s Secret
	if _, err := io.ReadFull(r, s[:]); err != nil {
		return Secret{}, fmt.Errorf("recovery: random: %w", err)
	}
	return s, nil
}

// check returns the 16-bit check of s.
func (s Secret) check() [checkSize]byte {
	h := sha256.New()
	h.Write([]byte(checkTag))
	h.Write([]byte{0})
	h.Write(s[:])
	var c [checkSize]byte
	copy(c[:], h.Sum(nil))
	return c
}

// String returns the text of the code: "WR1-" and 29 symbols in groups of
// 5-5-5-5-5-4. It is a secret: show it only in a native dialog.
func (s Secret) String() string {
	c := s.check()
	sym := encode(append(s[:], c[:]...))
	var b strings.Builder
	b.WriteString(Prefix)
	off := 0
	for _, n := range groups {
		b.WriteByte('-')
		b.WriteString(sym[off : off+n])
		off += n
	}
	return b.String()
}

// Parse reads the text of a code. Case is ignored, and so are spaces and
// dashes; O reads as 0, I and L read as 1. The WR1 prefix is optional.
// Anything else is ErrCodeSyntax.
func Parse(text string) (Secret, error) {
	norm := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == ' ' || c == '-' || c == '\t' || c == '\n' || c == '\r':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		norm = append(norm, c)
	}
	if len(norm) == len(Prefix)+symbols && string(norm[:len(Prefix)]) == Prefix {
		norm = norm[len(Prefix):]
	}
	if len(norm) != symbols {
		return Secret{}, ErrCodeSyntax
	}
	raw, ok := decode(norm)
	if !ok {
		return Secret{}, ErrCodeSyntax
	}
	var s Secret
	copy(s[:], raw[:Size])
	c := s.check()
	if subtle.ConstantTimeCompare(c[:], raw[Size:]) != 1 {
		return Secret{}, ErrCodeSyntax
	}
	return s, nil
}

// Seed returns the Ed25519 seed of the code's key.
func (s Secret) Seed() []byte {
	seed, err := hkdf.Key(sha256.New, s[:], nil, seedInfo, ed25519.SeedSize)
	if err != nil {
		panic("recovery: hkdf: " + err.Error()) // cannot happen for 32 bytes of SHA-256
	}
	return seed
}

// PrivateKey returns the code's Ed25519 key: a rotation key of the state
// whose commitment lists it.
func (s Secret) PrivateKey() ed25519.PrivateKey {
	seed := s.Seed()
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed)
}

// DIDKey returns the did:key of the code's key.
func (s Secret) DIDKey() string {
	return identity.EncodeDIDKey(s.PrivateKey().Public().(ed25519.PublicKey))
}

// Equal reports whether s and t are the same secret (constant time).
func (s Secret) Equal(t Secret) bool { return subtle.ConstantTimeCompare(s[:], t[:]) == 1 }

// Clear zeroes secrets (best effort).
func Clear(ss []Secret) {
	for i := range ss {
		clear(ss[i][:])
	}
}

// Label is the text that names a code in the dialogs that show or ask for
// it, which is not part of the secret: "Recovery code 2 of 3 ·
// did:warded:3fa2…c1 · state 4 · did:key:z6Mk…9Q", with the identity, the
// sequence of the state whose rotation keys the codes are, and the code's
// own key.
func Label(i, n int, x string, state int64, key string) string {
	return fmt.Sprintf("Recovery code %d of %d · %s · state %d · %s", i, n, short(x), state, short(key))
}

// short abbreviates a DID: did:warded:3fa2…c1, did:key:z6Mk…9Q.
func short(did string) string {
	for _, p := range []string{"did:key:", "did:warded:"} {
		if rest, ok := strings.CutPrefix(did, p); ok && len(rest) > 8 {
			return p + rest[:4] + "…" + rest[len(rest)-2:]
		}
	}
	return did
}

// encode returns the Crockford base32 of b, most significant bit first,
// the last symbol padded with zero bits.
func encode(b []byte) string {
	out := make([]byte, 0, (len(b)*8+4)/5)
	var acc uint
	n := 0
	for _, x := range b {
		acc = acc<<8 | uint(x)
		n += 8
		for n >= 5 {
			out = append(out, alphabet[acc>>(n-5)&31])
			n -= 5
		}
		acc &= 1<<n - 1
	}
	if n > 0 {
		out = append(out, alphabet[acc<<(5-n)&31])
	}
	return string(out)
}

// decode reads symbols of the alphabet (already normalized) into
// (Size+checkSize) bytes, requiring the pad bit to be zero.
func decode(sym []byte) ([]byte, bool) {
	out := make([]byte, 0, Size+checkSize)
	var acc uint
	n := 0
	for _, c := range sym {
		v := strings.IndexByte(alphabet, c)
		if v < 0 {
			return nil, false
		}
		acc = acc<<5 | uint(v)
		n += 5
		if n >= 8 {
			out = append(out, byte(acc>>(n-8)))
			n -= 8
			acc &= 1<<n - 1
		}
	}
	// 29 symbols are 145 bits: 18 bytes and one pad bit, which must be 0.
	if len(out) != Size+checkSize || n != 1 || acc != 0 {
		return nil, false
	}
	return out, true
}
