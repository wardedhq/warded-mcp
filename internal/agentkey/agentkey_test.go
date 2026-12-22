// SPDX-License-Identifier: GPL-3.0-or-later

package agentkey

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

type fill byte

func (f fill) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(f)
	}
	return len(p), nil
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func TestItemCodec(t *testing.T) {
	it := Item{Seed: bytes.Repeat([]byte{1}, 32), Owner: "did:key:zOwner", Gateway: "did:key:zG"}
	b, err := it.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(b)
	if err != nil || back.Owner != it.Owner || back.Gateway != it.Gateway || !bytes.Equal(back.Seed, it.Seed) {
		t.Fatalf("round trip %+v %v", back, err)
	}
	for _, bad := range [][]byte{nil, b[:20], append(bytes.Clone(b), 0), append([]byte{9}, b[1:]...), b[:len(b)-1]} {
		if _, err := Decode(bad); !errors.Is(err, ErrCorrupt) {
			t.Errorf("Decode accepted %d bytes", len(bad))
		}
	}
	if _, err := (Item{Seed: it.Seed}).Encode(); err == nil {
		t.Fatal("item without owner")
	}
}

func TestCreateOpenDelete(t *testing.T) {
	ss := keystore.NewMemorySecret()
	if _, err := Open(ss, "assistant"); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("Open = %v", err)
	}
	if _, err := Create(ss, "Bad Name", "o", "g", fill(1)); err == nil {
		t.Fatal("invalid name")
	}
	a, err := Create(ss, "assistant", "did:key:zOwner", "did:key:zG", fill(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(ss, "assistant", "o", "g", fill(2)); !errors.Is(err, ErrExists) {
		t.Fatalf("second Create = %v", err)
	}
	b, err := Open(ss, "assistant")
	if err != nil || b.DID() != a.DID() || b.Owner() != "did:key:zOwner" || b.Gateway() != "did:key:zG" || b.Name() != "assistant" {
		t.Fatalf("Open = %v", err)
	}
	if a.DID() != DIDOfSeed(bytes.Repeat([]byte{1}, 32)) {
		t.Fatal("DID")
	}
	if err := Delete(ss); err != nil {
		t.Fatal(err)
	}
	if err := Delete(ss); err != nil {
		t.Fatal("Delete is not idempotent")
	}
	if _, err := Open(ss, "assistant"); !errors.Is(err, ErrNoAgent) {
		t.Fatal("not deleted")
	}
}

func TestLeavesFile(t *testing.T) {
	dir := t.TempDir()
	a, err := Create(keystore.NewMemorySecret(), "assistant", "did:key:zOwner", "did:key:zG", fill(1))
	if err != nil {
		t.Fatal(err)
	}
	path := LeavesPath(dir, "assistant")
	if l, err := a.ReadLeaves(path); err != nil || l != nil {
		t.Fatalf("missing file: %v %v", l, err)
	}
	leaves := []Leaf{
		{ID: "sha256:aa", Action: profile.ActionSend, Resources: []string{"wa:15550000001@s.whatsapp.net"}, NotBefore: 1, NotAfter: 2, IssuedAt: 1},
		{ID: "sha256:bb", Action: profile.ActionRead, Resources: []string{"wa:1@g.us", "wa:2@lid"}, NotBefore: 1, NotAfter: 3, IssuedAt: 1, Agreement: "sha256:v"},
	}
	if err := a.WriteLeaves(path, leaves, fill(9)); err != nil {
		t.Fatal(err)
	}
	got, err := a.ReadLeaves(path)
	if err != nil || len(got) != 2 || got[1].Agreement != "sha256:v" || got[1].Resources[1] != "wa:2@lid" {
		t.Fatalf("ReadLeaves = %+v, %v", got, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("whatsapp")) || bytes.Contains(raw, []byte("sha256")) {
		t.Fatal("the leaves file holds plain text")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v %v", fi.Mode(), err)
		}
	}
	// Tampering is detected.
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ReadLeaves(path); !errors.Is(err, ErrLeavesTampered) {
		t.Fatalf("tampered file = %v", err)
	}
	// Another agent's key (or name) cannot read it.
	if err := a.WriteLeaves(path, leaves, fill(9)); err != nil {
		t.Fatal(err)
	}
	other, _ := Create(keystore.NewMemorySecret(), "assistant", "o", "g", fill(2))
	if _, err := other.ReadLeaves(path); !errors.Is(err, ErrLeavesTampered) {
		t.Fatal("read with another key")
	}
	renamed := &Agent{name: "reader", item: a.item, priv: a.priv, did: a.did}
	if _, err := renamed.ReadLeaves(path); !errors.Is(err, ErrLeavesTampered) {
		t.Fatal("read under another name")
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ReadLeaves(path); !errors.Is(err, ErrLeavesTampered) {
		t.Fatal("short file")
	}
	if err := RemoveLeaves(path); err != nil {
		t.Fatal(err)
	}
	if err := RemoveLeaves(path); err != nil {
		t.Fatal("RemoveLeaves is not idempotent")
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 0 {
		t.Fatalf("leftover files %v", entries)
	}
}

// TestSignedRequestVerifies builds a bundle from an owner-signed resource
// delegation, a status and a request signed by the agent, and checks that
// the reference verifier finds it VALID with the expected fields.
func TestSignedRequestVerifies(t *testing.T) {
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x0a}, 32))
	owner := identity.EncodeDIDKey(ownerKey.Public().(ed25519.PublicKey))
	gateway := DIDOfSeed(bytes.Repeat([]byte{0x0b}, 32))
	a, err := Create(keystore.NewMemorySecret(), "assistant", owner, gateway, fill(0x0c))
	if err != nil {
		t.Fatal(err)
	}
	chat := "15550000001@s.whatsapp.net"
	res := "wa:" + chat
	d := authority.Delegation{
		Issuer: owner, Audience: a.DID(), Nonce: bytes.Repeat([]byte{1}, 16), Actions: []string{profile.ActionSend},
		Servers: []string{gateway}, Resources: []string{res}, NotBefore: ts(t0), NotAfter: ts(t0.Add(time.Hour)),
		Check: authority.CheckStatus, MaxAge: 3600,
	}
	leafID := authority.DelegationID(d.Value())
	leafEnv := authority.SignDelegation(d.Value(), ownerKey)
	status := authority.SignStatus(authority.Status{Issuer: owner, IssuedAt: ts(t0), Active: []string{leafID}, Revoked: []string{}}.Value(), ownerKey)

	salt := bytes.Repeat([]byte{7}, profile.SaltSize)
	args, err := profile.SendMessageArgs(salt, "see you at 6")
	if err != nil {
		t.Fatal(err)
	}
	leaf := Leaf{ID: leafID, Action: profile.ActionSend, Resources: []string{res}, NotBefore: t0.Unix(), NotAfter: t0.Add(time.Hour).Unix()}
	sr, err := a.SignRequest(Call{Leaf: leaf, Action: profile.ActionSend, Resource: res, Args: args}, t0.Add(time.Minute+300*time.Millisecond), fill(0x0d))
	if err != nil {
		t.Fatal(err)
	}
	if !sr.ExpiresAt.Equal(t0.Add(time.Minute + profile.RequestLifetime)) {
		t.Fatalf("expires %v", sr.ExpiresAt)
	}
	bundle := canonical.Encode(request.Bundle{Request: sr.Envelope, Delegations: []canonical.Value{leafEnv},
		Revocations: []canonical.Value{status}}.Value())
	r, err := verifier.VerifyRequest(bundle, ts(t0.Add(2*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	str := func(p *string) string {
		if p == nil {
			return "<nil>"
		}
		return *p
	}
	if r.Verdict != verifier.Valid || str(r.Owner) != owner || str(r.Server) != gateway || str(r.Agent) != a.DID() ||
		str(r.Action) != profile.ActionSend || str(r.Resource) != res || str(r.RequestID) != sr.ID || str(r.Args) != "undisclosed" {
		t.Fatalf("VerifyRequest = %s %s owner=%s server=%s agent=%s args=%s", r.Verdict, str(r.Error), str(r.Owner),
			str(r.Server), str(r.Agent), str(r.Args))
	}
	// With the arguments object disclosed, the digest is verified.
	withArgs := canonical.Encode(request.Bundle{Request: sr.Envelope, Args: &args, Delegations: []canonical.Value{leafEnv},
		Revocations: []canonical.Value{status}}.Value())
	if r, err := verifier.VerifyRequest(withArgs, ts(t0.Add(2*time.Minute))); err != nil || r.Verdict != verifier.Valid ||
		str(r.Args) != "verified" {
		t.Fatalf("with args: %s %s %s %v", r.Verdict, str(r.Error), str(r.Args), err)
	}
	// After its lifetime (and the allowance), the request is refused.
	if r, err := verifier.VerifyRequest(bundle, ts(t0.Add(8*time.Minute))); err != nil || r.Verdict == verifier.Valid {
		t.Fatalf("expired request: %s %v", r.Verdict, err)
	}
	// Two requests never share an id (fresh nonces).
	sr2, err := a.SignRequest(Call{Leaf: leaf, Action: profile.ActionSend, Resource: res, Args: args}, t0.Add(time.Minute), fill(0x0e))
	if err != nil || sr2.ID == sr.ID {
		t.Fatal("request ids")
	}
	// Arguments that do not round-trip are refused before signing.
	bad := canonical.Object(canonical.M("tool", canonical.String("bad ﷐")))
	if _, err := a.SignRequest(Call{Leaf: leaf, Action: profile.ActionSend, Resource: res, Args: bad}, t0, fill(1)); err == nil {
		t.Fatal("arguments that do not round-trip were signed")
	}
}

// TestPick: the covering permission (the most recently issued, then the
// larger id), then the closest one; nothing from no leaves. The relay's
// own test covers the same choice through its leaves file.
func TestPick(t *testing.T) {
	now := t0.Add(30 * time.Minute)
	in := func(from, to time.Duration) (int64, int64) { return t0.Add(from).Unix(), t0.Add(to).Unix() }
	mk := func(id, action string, res []string, issued int64, from, to time.Duration) Leaf {
		nb, na := in(from, to)
		return Leaf{ID: id, Action: action, Resources: res, NotBefore: nb, NotAfter: na, IssuedAt: issued}
	}
	bob, carol := "wa:447700900123@s.whatsapp.net", "wa:447700900456@s.whatsapp.net"
	readA := mk("sha256:aa", profile.ActionRead, []string{bob}, 10, 0, time.Hour)
	readB := mk("sha256:bb", profile.ActionRead, []string{bob}, 10, 0, time.Hour) // same issue time, larger id
	send := mk("sha256:cc", profile.ActionSend, []string{bob}, 20, 0, time.Hour)
	later := mk("sha256:dd", profile.ActionSend, []string{carol}, 30, time.Hour, 2*time.Hour)
	ended := mk("sha256:ee", profile.ActionRead, []string{carol}, 40, -2*time.Hour, -time.Hour)
	all := []Leaf{readA, readB, send, later, ended}
	for _, tc := range []struct {
		name, action, resource string
		leaves                 []Leaf
		want                   string
	}{
		{"covering, tie broken by id", profile.ActionRead, bob, all, readB.ID},
		{"granted set", profile.ActionRead, "", all, readB.ID},
		{"send covering", profile.ActionSend, bob, all, send.ID},
		{"same action, not ended", profile.ActionSend, carol, all, later.ID},
		{"any not ended", profile.ActionRead, carol, []Leaf{ended, send}, send.ID},
		{"only ended ones", profile.ActionSend, bob, []Leaf{ended}, ended.ID},
	} {
		got, ok := Pick(tc.leaves, tc.action, tc.resource, now)
		if !ok || got.ID != tc.want {
			t.Errorf("%s: picked %s (%v), want %s", tc.name, got.ID, ok, tc.want)
		}
	}
	if _, ok := Pick(nil, profile.ActionRead, "", now); ok {
		t.Error("picked a permission from no leaves")
	}
}

// planting is a credential item that another program creates between the
// check that there is none and the write of the new key.
type planting struct {
	keystore.SecretStore
	planted []byte
}

func (p planting) Load() ([]byte, error) {
	b, err := p.SecretStore.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		if err := p.Create(p.planted); err != nil {
			return nil, err
		}
	}
	return b, err
}

// A new agent key never goes into an item that another program made: it
// would keep the access list that program chose.
func TestCreateIntoAPlantedItem(t *testing.T) {
	ss := keystore.NewMemorySecret()
	if _, err := Create(planting{ss, []byte("planted")}, "assistant", "did:key:zOwner", "did:key:zG", fill(1)); !errors.Is(err, ErrExists) {
		t.Fatalf("Create = %v", err)
	}
	if b, err := ss.Load(); err != nil || string(b) != "planted" {
		t.Fatalf("the item holds %d bytes (%v)", len(b), err)
	}
}
