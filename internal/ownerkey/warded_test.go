// SPDX-License-Identifier: GPL-3.0-or-later

package ownerkey

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// detReader is a deterministic byte stream (SHA-256 in counter mode).
type detReader struct {
	seed string
	n    uint64
	buf  []byte
}

func (d *detReader) Read(p []byte) (int, error) {
	for len(d.buf) < len(p) {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], d.n)
		d.n++
		sum := sha256.Sum256(append([]byte(d.seed), c[:]...))
		d.buf = append(d.buf, sum[:]...)
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}

// T-A1: item version 2.
func TestItemV2Codec(t *testing.T) {
	x := "did:warded:" + fmt.Sprintf("%x", bytes.Repeat([]byte{0x3f}, 32))
	it, err := NewItemV2(x, bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{8}, 32), 12, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A candidate records no event; Promote records it.
	b, err := it.Encode()
	if err != nil || len(b) != headerLenV2 || !bytes.Equal(b[66:102], make([]byte, 36)) {
		t.Fatalf("candidate: %x %v", b, err)
	}
	if back, err := Decode(b); err != nil || len(back.Event) != 0 || back.Sequence != 0 {
		t.Fatalf("candidate round trip: %+v %v", back.Event, err)
	}
	noEvent := bytes.Clone(b)
	noEvent[101] = 1
	if _, err := Decode(noEvent); !errors.Is(err, ErrCorrupt) {
		t.Fatal("Decode accepted a sequence without an event")
	}
	it.Event, it.Sequence = bytes.Repeat([]byte{7}, 32), 0x01020304
	for i := range CapacityV2 {
		var p [prefixLen]byte
		p[0], p[1] = byte(i), 0xee
		it.Revoked = append(it.Revoked, RevokedID{Prefix: p, NotAfter: t0.Unix()})
	}
	b, err = it.Encode()
	if err != nil || len(b) != 1900 || len(b) > keystore.MaxSecretSize {
		t.Fatalf("88 entries: %d bytes, %v", len(b), err)
	}
	// Golden layout: version, flags, seed, identity, event, sequence, head,
	// length, n.
	want := append([]byte{2, 0}, bytes.Repeat([]byte{9}, 32)...)
	want = append(want, bytes.Repeat([]byte{0x3f}, 32)...)
	want = append(want, bytes.Repeat([]byte{7}, 32)...)
	want = append(want, 1, 2, 3, 4)
	want = append(want, bytes.Repeat([]byte{8}, 32)...)
	want = append(want, 0, 0, 0, 12, 0, 88)
	if !bytes.Equal(b[:headerLenV2], want) {
		t.Fatalf("header %x", b[:headerLenV2])
	}
	it.Forked = true
	forked, err := it.Encode()
	if err != nil || forked[1] != 1 || !bytes.Equal(forked[2:], b[2:]) {
		t.Fatalf("forked: flags %x, %v", forked[1], err)
	}
	if back, err := Decode(forked); err != nil || !back.Forked {
		t.Fatalf("forked round trip: %v", err)
	}
	it.Forked = false
	back, err := Decode(b)
	if err != nil || back.Version != 2 || back.Forked || back.IdentityDID() != x || back.LogLen != 12 || len(back.Revoked) != 88 ||
		!bytes.Equal(back.Event, it.Event) || back.Sequence != it.Sequence ||
		back.Capacity() != CapacityV2 {
		t.Fatalf("round trip: %+v %v", back.IdentityDID(), err)
	}
	if _, err := decodeV1(b); !errors.Is(err, ErrCorrupt) {
		t.Fatal("the version 1 decoder read a version 2 item")
	}
	it.Revoked = append(it.Revoked, RevokedID{NotAfter: t0.Unix()})
	if _, err := it.Encode(); err == nil {
		t.Fatal("89 entries encoded")
	}
	over := append(bytes.Clone(b[:headerLenV2-2]), 0, 89)
	over = append(over, bytes.Repeat([]byte{1}, 89*entryLen)...)
	flags := bytes.Clone(b)
	flags[1] = 2
	for _, bad := range [][]byte{b[:headerLenV2-1], append(bytes.Clone(b), 0), flags, over} {
		if _, err := Decode(bad); !errors.Is(err, ErrCorrupt) {
			t.Errorf("Decode accepted %d bytes", len(bad))
		}
	}
	// Version 1 golden layout unchanged.
	v1 := Item{Seed: bytes.Repeat([]byte{9}, 32), LogHead: bytes.Repeat([]byte{8}, 32), LogLen: 12}
	b1, err := v1.Encode()
	want1 := append([]byte{1, 0}, bytes.Repeat([]byte{9}, 32)...)
	want1 = append(append(want1, bytes.Repeat([]byte{8}, 32)...), 0, 0, 0, 12, 0, 0)
	if err != nil || !bytes.Equal(b1, want1) {
		t.Fatalf("v1: %x %v", b1, err)
	}
	if _, err := NewItemV2("did:key:z6Mk", make([]byte, 32), make([]byte, 32), 0, nil); err == nil {
		t.Fatal("a version 2 item of a did:key")
	}
}

// goldenKEL builds the golden key event log: an inception with 3 codes (2
// needed), then a hard rotation that declares K0 and seals one delegation.
func goldenKEL(t *testing.T) (x string, kel *KEL, st0, st1 *State) {
	t.Helper()
	r := &detReader{seed: "warded-mcp golden owner"}
	st0, err := NewState(r, 3, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	n0, _ := Nonce(r)
	inc := InceptionPayload(st0, n0)
	x = keylog.Identity(inc)
	e0 := SignInception(inc, st0.Seed)
	k0, err := SelfCheck(x, nil, e0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	st1, err = NewState(r, 3, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	n1, _ := Nonce(r)
	d := authority.Delegation{Issuer: x, Audience: testDID(0x41), Nonce: bytes.Repeat([]byte{1}, 16),
		Actions: []string{"msg.read"}, Servers: []string{testDID(0x47)}, Resources: []string{"wa:15550000001@s.whatsapp.net"},
		NotBefore: "2026-12-10T09:00:00Z", NotAfter: "2026-12-10T11:00:00Z", Check: authority.CheckStatus, MaxAge: 7200}
	sealed := Statement{Kind: authstore.LogDelegation, Issuer: x, Key: st0.Key(), Payload: d.Value()}
	declared, _ := k0.Declarable()
	rot := RotationPayload(x, k0.Tip(), st1, n1, declared, []string{sealed.Seal()})
	e1 := SignRotation(x, rot, st0.Codes[1:3], st1.Seed)
	kel, err = SelfCheck(x, [][]byte{e0.Bytes}, e1, 1, []Statement{sealed})
	if err != nil {
		t.Fatal(err)
	}
	return x, kel, st0, st1
}

// T-A3: a golden owner-kel.json, VALID for the reference verifiers
// (scripts/demo-crosscheck.sh checks it with `warded-verify keys` and the
// TypeScript `cli.ts keys`).
func TestGoldenOwnerKEL(t *testing.T) {
	x, kel, st0, st1 := goldenKEL(t)
	if kel.Result.Verdict != keylog.Valid || kel.Tip().Sequence != 1 || !slices.Equal(kel.Report.Compromised, []string{st0.Key()}) ||
		kel.Current() != st1.Key() {
		t.Fatalf("golden KEL: %s %+v", kel.Result.Verdict, kel.Report)
	}
	path := filepath.Join("testdata", "owner-kel.json")
	if os.Getenv("WARDED_UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(path, kel.Bytes, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(want, kel.Bytes) {
		t.Fatalf("%s differs from the built log (%v); identity %s", path, err, x)
	}
	envs, err := ParseKELFile(want)
	if err != nil || len(envs) != 2 {
		t.Fatalf("ParseKELFile: %v", err)
	}
	// K2–K5: a code of the current state, of the previous one, the same
	// code typed twice is the caller's to refuse.
	if key, err := kel.CodeKey(st1.Codes[0]); err != nil || key != st1.Codes[0].DIDKey() {
		t.Fatalf("CodeKey: %v", err)
	}
	if _, err := kel.CodeKey(st0.Codes[0]); !errors.Is(err, ErrCodeNotCurrent) {
		t.Fatalf("a code of state 0: %v", err)
	}
	if kel.SizeWith(kel.Tip().Payload, []string{st1.Key()}) <= len(kel.Bytes) {
		t.Fatal("SizeWith")
	}
}

// S1–S6 failures are SelfCheckError with the step.
func TestSelfCheckSteps(t *testing.T) {
	x, kel, _, st1 := goldenKEL(t)
	held := [][]byte{kel.Events[0].Bytes, kel.Events[1].Bytes}
	r := &detReader{seed: "self-check"}
	st2, _ := NewState(r, 1, 1, nil)
	n2, _ := Nonce(r)
	rot := RotationPayload(x, kel.Tip(), st2, n2, nil, nil)
	good := SignRotation(x, rot, st1.Codes[:2], st2.Seed)
	if _, err := SelfCheck(x, held, good, 2, nil); err != nil {
		t.Fatal(err)
	}
	step := func(err error) string {
		var se *SelfCheckError
		if !errors.As(err, &se) || !errors.Is(err, ErrSelfCheck) {
			t.Fatalf("not a self-check error: %v", err)
		}
		return se.Step
	}
	// One code too few: INVALID.
	if s := step(func() error {
		_, err := SelfCheck(x, held, SignRotation(x, rot, st1.Codes[:1], st2.Seed), 2, nil)
		return err
	}()); s != "S1" {
		t.Fatalf("one code: %s", s)
	}
	if _, err := SelfCheck(x, held, good, 3, nil); step(err) != "S2" {
		t.Fatal("sequence")
	}
	other := Statement{Kind: authstore.LogStatus, Issuer: x, Key: kel.Events[0].Key,
		Payload: authority.Status{Issuer: x, IssuedAt: "2026-12-10T09:00:00Z"}.Value()}
	if _, err := SelfCheck(x, held, good, 2, []Statement{other}); step(err) != "S5" {
		t.Fatal("an unsealed statement")
	}
	inc := InceptionPayload(st2, n2)
	if _, err := SelfCheck(x, nil, SignInception(inc, st2.Seed), 0, nil); step(err) != "S6" {
		t.Fatal("identity")
	}
}

// Declarable and the seal selection (§4.4.1).
func TestDeclarableAndSeals(t *testing.T) {
	x, kel, st0, st1 := goldenKEL(t)
	// From state 1 (K0 declared), only K1 is left.
	if d, rest := kel.Declarable(); !slices.Equal(d, []string{st1.Key()}) || rest != nil {
		t.Fatalf("Declarable %v %v", d, rest)
	}
	k0, k1, k2 := st0.Key(), st1.Key(), testDID(0x55)
	now := t0.Unix()
	deleg := func(id string, key string, end int64) Statement {
		return Statement{Kind: authstore.LogDelegation, ID: id, Issuer: x, Key: key, NotAfter: end,
			Payload: canonical.Object(canonical.M("id", canonical.String(id)))}
	}
	status := func(id, key string, revoked ...string) Statement {
		return Statement{Kind: authstore.LogStatus, ID: id, Issuer: x, Key: key, Revoked: revoked,
			Payload: canonical.Object(canonical.M("id", canonical.String(id)))}
	}
	src := []Statement{
		deleg("d1", k1, now+60), // sealed
		deleg("d2", k1, now-60), // expired
		deleg("d3", k1, now+60), // revoked here
		deleg("d5", k2, now+60), // another key
		status("s1", k1, "d4"),  // revokes d4, of another key: sealed
		status("s2", k1, "d1"),  // revokes its own key's d1: not sealed
		status("s3", k0, "d4"),  // a key not declared now
		{Kind: authstore.LogDelegation, ID: "d6", Issuer: "did:key:other", Key: k1, NotAfter: now + 60},
	}
	held := map[string]Statement{"d4": deleg("d4", k2, now+60)}
	seals, sealed, err := SelectSeals(x, []string{k1}, src, held, func(id string) bool { return id == "d3" }, now)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range sealed {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{"d1", "s1"}) || len(seals) != 2 || !slices.IsSorted(seals) {
		t.Fatalf("sealed %v", ids)
	}
	var many []Statement
	for i := range keylog.MaxSeals + 1 {
		many = append(many, deleg(fmt.Sprint(i), k1, now+60))
	}
	if _, _, err := SelectSeals(x, []string{k1}, many, nil, func(string) bool { return false }, now); !errors.Is(err, ErrSealLimit) {
		t.Fatalf("seal limit: %v", err)
	}
}

// Reissue keeps every caveat but the issuer, the nonce and not_before.
func TestReissue(t *testing.T) {
	o, err := Create(keystore.NewMemorySecret(), zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	g := grant(t, o, testDID(0x41), "msg.send", "15550000001@s.whatsapp.net", t0, 0)
	d, err := Reissue(g.Bytes, "did:warded:00", bytes.Repeat([]byte{2}, 16), "2026-12-11T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	want := g.Delegation
	want.Issuer, want.Nonce, want.NotBefore = "did:warded:00", bytes.Repeat([]byte{2}, 16), "2026-12-11T00:00:00Z"
	if !bytes.Equal(canonical.Encode(d.Value()), canonical.Encode(want.Value())) {
		t.Fatalf("reissued %s", canonical.Encode(d.Value()))
	}
	if _, err := Reissue([]byte(`{}`), "x", nil, ""); err == nil {
		t.Fatal("not a delegation")
	}
}
