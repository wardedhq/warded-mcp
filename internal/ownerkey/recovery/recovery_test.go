// SPDX-License-Identifier: GPL-3.0-or-later

package recovery

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func seq(start byte) Secret {
	var s Secret
	for i := range s {
		s[i] = start + byte(i)
	}
	return s
}

func fill(b byte) Secret {
	var s Secret
	for i := range s {
		s[i] = b
	}
	return s
}

// TestGolden pins the format (T-A2): the text, the seed and the did:key of
// fixed secrets. The texts and seeds were also computed by an independent
// implementation (Python hashlib and hmac).
func TestGolden(t *testing.T) {
	for _, c := range []struct {
		s               Secret
		text, seed, did string
	}{
		{seq(0), "WR1-000G4-0R40M-30E20-9185G-R38E1-X7Q6",
			"86d575df0821d841603ebd1dc29a1a0a40455058647d6c2421cc35c5781965e3",
			"did:key:z6MkvNSq6footiitpq8ntS7ujgRyHtGtxgQjZQ3UUFRo9Hhx"},
		{fill(0xff), "WR1-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-YZA2",
			"9fe213f33c9d8403420e013fb43338e678278bbef1b61b0bac70f7b2bc4ede80",
			"did:key:z6Mkw7AD5XNEv5AxAeMgF8sH4EudHc1UUUNaXfjFxMRhAuF9"},
		{Secret{}, "WR1-00000-00000-00000-00000-00000-0J90",
			"35fcd395fb5767ed35f60996ce4f1a49b611835bbcd9bba3e4c6810de87e3ef3", ""},
	} {
		if got := c.s.String(); got != c.text {
			t.Errorf("text %x = %s, want %s", c.s[:], got, c.text)
		}
		if got := hex.EncodeToString(c.s.Seed()); got != c.seed {
			t.Errorf("seed %x = %s, want %s", c.s[:], got, c.seed)
		}
		if c.did != "" && c.s.DIDKey() != c.did {
			t.Errorf("did:key %x = %s, want %s", c.s[:], c.s.DIDKey(), c.did)
		}
		got, err := Parse(c.text)
		if err != nil || !got.Equal(c.s) {
			t.Errorf("Parse(%s) = %x, %v", c.text, got[:], err)
		}
	}
}

func TestParseLenient(t *testing.T) {
	s := seq(0)
	text := s.String() // WR1-000G4-0R40M-30E20-9185G-R38E1-X7Q6
	for _, in := range []string{
		text,
		strings.ToLower(text),
		strings.TrimPrefix(text, "WR1-"),
		strings.ReplaceAll(text, "-", " "),
		strings.ReplaceAll(text, "-", ""),
		"  " + text + "\n",
		strings.ReplaceAll(text, "0", "O"),     // O reads as 0
		strings.ReplaceAll(text, "1", "l"),     // l reads as 1
		strings.ReplaceAll(text, "WR1", "WRI"), // the prefix too
	} {
		got, err := Parse(in)
		if err != nil || !got.Equal(s) {
			t.Errorf("Parse(%q) = %x, %v", in, got[:], err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	text := seq(0).String()
	bad := []string{
		"",
		"WR1",
		strings.Replace(text, "X7Q6", "X7Q", 1), // a symbol missing
		text + "0",                              // one too many
		strings.Replace(text, "0R40M", "0R41M", 1),          // a typo: the check fails
		strings.Replace(text, "X7Q6", "X7Q7", 1),            // the pad bit set
		strings.Replace(text, "WR1-", "WR2-", 1),            // another prefix
		strings.Replace(text, "WR1-", "XX1-", 1),            // another prefix
		strings.Replace(text, "9185G", "9185U", 1),          // U is not a symbol
		strings.Replace(text, "9185G", "9185_", 1),          // nor is _
		strings.Replace(text, "9185G", "9185é", 1),          // nor anything else
		"WR1-" + strings.Repeat("0", 29) + "-" + "00000000", // too long
	}
	for _, in := range bad {
		if _, err := Parse(in); !errors.Is(err, ErrCodeSyntax) {
			t.Errorf("Parse(%q) = %v, want ErrCodeSyntax", in, err)
		}
	}
	if ErrCodeSyntax.Error() != "this is not a recovery code (check for a typo)" {
		t.Errorf("message %q", ErrCodeSyntax)
	}
}

func TestRoundTrip(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		s, err := New(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		text := s.String()
		if len(text) != len("WR1-")+29+5 || seen[text] {
			t.Fatalf("text %q", text)
		}
		seen[text] = true
		got, err := Parse(text)
		if err != nil || !got.Equal(s) {
			t.Fatalf("round trip of %q: %v", text, err)
		}
		if s.DIDKey() == "" || s.DIDKey() == seq(0).DIDKey() {
			t.Fatal("bad key")
		}
	}
	if _, err := New(strings.NewReader("short")); err == nil {
		t.Fatal("New accepted a short random source")
	}
}

func TestLabelAndClear(t *testing.T) {
	x := "did:warded:3fa2" + strings.Repeat("0", 58) + "c1"
	k := "did:key:z6Mk" + strings.Repeat("x", 40) + "9Q"
	if got := Label(2, 3, x, 4, k); got != "Recovery code 2 of 3 · did:warded:3fa2…c1 · state 4 · did:key:z6Mk…9Q" {
		t.Fatalf("label %q", got)
	}
	ss := []Secret{seq(1), fill(7)}
	Clear(ss)
	for _, s := range ss {
		if s != (Secret{}) {
			t.Fatal("not cleared")
		}
	}
}
