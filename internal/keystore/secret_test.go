// SPDX-License-Identifier: GPL-3.0-or-later

package keystore

import (
	"bytes"
	"encoding/base64"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestMemorySecret(t *testing.T) {
	s := NewMemorySecret()
	if s.Backend() != "memory" {
		t.Fatalf("Backend = %q", s.Backend())
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load empty: %v", err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
	for _, n := range []int{0, MaxSecretSize + 1} {
		if err := s.Store(make([]byte, n)); !errors.Is(err, ErrTooLarge) {
			t.Errorf("Store(%d bytes) = %v, want ErrTooLarge", n, err)
		}
	}
	for _, n := range []int{1, 200, MaxSecretSize} {
		b := bytes.Repeat([]byte{byte(n)}, n)
		if err := s.Store(b); err != nil {
			t.Fatalf("Store(%d bytes): %v", n, err)
		}
		b[0] ^= 0xff // the store keeps its own copy
		got, err := s.Load()
		if err != nil || len(got) != n || got[0] != byte(n) {
			t.Fatalf("Load after Store(%d bytes): %d bytes, %v", n, len(got), err)
		}
		got[0] ^= 0xff // and returns copies
		if again, _ := s.Load(); again[0] != byte(n) {
			t.Fatal("Load returned the stored slice")
		}
	}
	for range 2 {
		if err := s.Delete(); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Load after Delete: %v", err)
		}
	}
}

// Create never writes into an item that exists: the caller that needs a new
// one deletes it first.
func TestMemorySecretCreate(t *testing.T) {
	s := NewMemorySecret()
	for _, n := range []int{0, MaxSecretSize + 1} {
		if err := s.Create(make([]byte, n)); !errors.Is(err, ErrTooLarge) {
			t.Errorf("Create(%d bytes) = %v, want ErrTooLarge", n, err)
		}
	}
	if err := s.Create([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Create([]byte("two")); !errors.Is(err, ErrExists) {
		t.Fatalf("Create over an item: %v", err)
	}
	if b, err := s.Load(); err != nil || string(b) != "one" {
		t.Fatalf("after a refused Create: %q %v", b, err)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := s.Create([]byte("two")); err != nil {
		t.Fatalf("Create after Delete: %v", err)
	}
}

func TestSecretEncoding(t *testing.T) {
	for _, n := range []int{1, 33, MaxSecretSize} {
		b := bytes.Repeat([]byte{0xa5}, n)
		enc := encodeSecret(b)
		if !strings.HasPrefix(enc, "v1:") {
			t.Fatalf("encoding %q has no version prefix", enc[:8])
		}
		got, err := decodeSecret(enc)
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("round trip of %d bytes: %v", n, err)
		}
	}
	// The encoding of the largest secret fits Windows Credential Manager.
	if n := len(encodeSecret(make([]byte, MaxSecretSize))); n > 2560 {
		t.Fatalf("encoded size %d > 2560", n)
	}
	for _, bad := range []string{
		"",
		"v1:",
		"v2:" + base64.StdEncoding.EncodeToString([]byte("secret")),
		base64.StdEncoding.EncodeToString([]byte("secret")),
		strings.Repeat("ab", KeySize), // a hex master key
		"v1:not base64!",
		"v1:" + base64.RawStdEncoding.EncodeToString([]byte("secre")), // unpadded
		"v1:" + base64.StdEncoding.EncodeToString(make([]byte, MaxSecretSize+1)),
	} {
		if _, err := decodeSecret(bad); err == nil {
			t.Errorf("decodeSecret(%.20q) accepted garbage", bad)
		}
	}
}

func TestSecretAccounts(t *testing.T) {
	if got := OwnerAccountFor("/anything", true); got != "owner-key" {
		t.Errorf("default owner account = %q", got)
	}
	if got := AgentAccountFor("/anything", true, "assistant"); got != "agent-key:assistant" {
		t.Errorf("default agent account = %q", got)
	}
	dir := filepath.Join(t.TempDir(), "data")
	master := AccountFor(dir, false)
	hash := strings.TrimPrefix(master, Account+":")
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(hash) {
		t.Fatalf("master account %q", master)
	}
	if got := OwnerAccountFor(dir, false); got != "owner-key:"+hash {
		t.Errorf("owner account = %q, want the hash of the master account", got)
	}
	if got := OwnerNextAccountFor("/anything", true); got != "owner-key-next" {
		t.Errorf("default candidate owner account = %q", got)
	}
	if got := OwnerNextAccountFor(dir, false); got != "owner-key-next:"+hash {
		t.Errorf("candidate owner account = %q, want the hash of the master account", got)
	}
	if got := AgentAccountFor(dir, false, "a-1"); got != "agent-key:"+hash+":a-1" {
		t.Errorf("agent account = %q", got)
	}
	if OwnerAccountFor(dir, false) == OwnerAccountFor(filepath.Join(t.TempDir(), "data"), false) {
		t.Error("two data directories share an owner account")
	}
	for name, ok := range map[string]bool{
		"a": true, "assistant": true, "a-1": true, "z" + strings.Repeat("9", 31): true,
		"": false, "1a": false, "-a": false, "A": false, "aB": false, "a_b": false, "a b": false,
		"a:b": false, "z" + strings.Repeat("9", 32): false, "é": false,
	} {
		if ValidAgentName(name) != ok {
			t.Errorf("ValidAgentName(%q) = %t", name, !ok)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("AgentAccountFor accepted an invalid name")
		}
	}()
	AgentAccountFor(dir, false, "a:b")
}

func TestSecretLabel(t *testing.T) {
	for account, want := range map[string]string{
		"owner-key":             "warded owner identity",
		"owner-key:0123":        "warded owner identity",
		"owner-key-next":        "warded owner identity (next key)",
		"owner-key-next:0123":   "warded owner identity (next key)",
		"agent-key:assistant":   "warded agent key",
		"agent-key:0123:reader": "warded agent key",
		"other":                 "warded secret",
	} {
		if got := secretLabel(account); got != want {
			t.Errorf("secretLabel(%q) = %q, want %q", account, got, want)
		}
	}
}
