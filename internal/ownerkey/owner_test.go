// SPDX-License-Identifier: GPL-3.0-or-later

package ownerkey

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/verifier"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// faultySecret wraps a secret store and fails the next Store when armed.
type faultySecret struct {
	keystore.SecretStore
	failStore bool
}

func (f *faultySecret) Store(b []byte) error {
	if f.failStore {
		f.failStore = false
		return errors.New("keychain unavailable")
	}
	return f.SecretStore.Store(b)
}

type env struct {
	path   string
	st     *store.Store
	as     *authstore.Store
	ss     *faultySecret
	master []byte
}

func openEnv(t *testing.T, path string, ss *faultySecret) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, path, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	master := bytes.Repeat([]byte{3}, 32)
	as, err := authstore.New(st, lg, master)
	if err != nil {
		t.Fatal(err)
	}
	if err := authstore.Enable(ctx, st); err != nil {
		t.Fatal(err)
	}
	return &env{path: path, st: st, as: as, ss: ss, master: master}
}

func newEnv(t *testing.T) *env {
	return openEnv(t, filepath.Join(t.TempDir(), "warded.db"), &faultySecret{SecretStore: keystore.NewMemorySecret()})
}

func (e *env) snap(t *testing.T) *authstore.Snapshot {
	t.Helper()
	s, err := e.as.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testDID returns the did:key of a fixed test key.
func testDID(b byte) string {
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return identity.EncodeDIDKey(pub)
}

type zeroReader struct{ b byte }

func (z zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = z.b
	}
	return len(p), nil
}

func grant(t *testing.T, o *Owner, agentDID, action, chat string, from time.Time, d time.Duration) Signed {
	t.Helper()
	s, err := o.SignDelegation(authority.Delegation{
		Issuer: o.Issuer(), Audience: agentDID, Nonce: bytes.Repeat([]byte{byte(from.Unix())}, 16), Actions: []string{action},
		Servers: []string{testDID(0x47)}, Resources: []string{"wa:" + chat}, NotBefore: Timestamp(from),
		NotAfter: Timestamp(from.Add(d)), Check: authority.CheckStatus, MaxAge: int64(d / time.Second),
	}, "assistant")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// signAndCommit signs a grant plus the renewal status, and commits them.
func signAndCommit(t *testing.T, e *env, o *Owner, at time.Time) (Signed, error) {
	t.Helper()
	ctx := context.Background()
	if err := o.Sync(e.snap(t), at.Unix()); err != nil {
		return Signed{}, err
	}
	g := grant(t, o, testDID(0x41), "msg.send", "15550000001@s.whatsapp.net", at, time.Hour)
	snap := e.snap(t)
	active := append(o.ActiveIDs(snap, at.Unix()), g.ID)
	st, err := o.SignStatus(authority.Status{Issuer: o.Issuer(), IssuedAt: Timestamp(at), Active: active, Revoked: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	headErr, err := o.Commit(ctx, e.as, "grant", at.Unix(), []Signed{g, st}, nil)
	if err != nil {
		return Signed{}, err
	}
	if headErr != nil {
		return g, fmt.Errorf("head: %w", headErr)
	}
	return g, nil
}

func TestItemCodec(t *testing.T) {
	it := Item{Seed: bytes.Repeat([]byte{9}, 32), LogHead: bytes.Repeat([]byte{8}, 32), LogLen: 12}
	for i := range Capacity {
		var p [prefixLen]byte
		p[0], p[1] = byte(i), 0xff
		it.Revoked = append(it.Revoked, RevokedID{Prefix: p, NotAfter: t0.Unix() + int64(i)})
	}
	b, err := it.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > keystore.MaxSecretSize {
		t.Fatalf("a full item is %d bytes", len(b))
	}
	back, err := Decode(b)
	if err != nil || !bytes.Equal(back.Seed, it.Seed) || back.LogLen != 12 || len(back.Revoked) != Capacity ||
		back.Revoked[89] != it.Revoked[89] {
		t.Fatalf("round trip: %v", err)
	}
	it.Revoked = append(it.Revoked, RevokedID{NotAfter: t0.Unix()})
	if _, err := it.Encode(); err == nil {
		t.Fatal("over capacity")
	}
	for _, bad := range [][]byte{nil, b[:10], append(bytes.Clone(b), 0), append([]byte{2}, b[1:]...), append([]byte{1, 1}, b[2:]...)} {
		if _, err := Decode(bad); !errors.Is(err, ErrCorrupt) {
			t.Errorf("Decode accepted %d bytes", len(bad))
		}
	}
	if _, err := (Item{Seed: make([]byte, 32), LogHead: make([]byte, 32),
		Revoked: []RevokedID{{NotAfter: 100}}}).Encode(); err == nil {
		t.Fatal("not_after before 2020")
	}
	if p, ok := PrefixOf("sha256:" + string(bytes.Repeat([]byte("ab"), 32))); !ok || p[0] != 0xab {
		t.Fatal("PrefixOf")
	}
	for _, bad := range []string{"", "sha256:AB", "md5:" + string(bytes.Repeat([]byte("ab"), 32)),
		"sha256:" + string(bytes.Repeat([]byte("AB"), 32))} {
		if _, ok := PrefixOf(bad); ok {
			t.Errorf("PrefixOf(%q)", bad)
		}
	}
}

func TestCreateOpen(t *testing.T) {
	ss := keystore.NewMemorySecret()
	if _, err := Open(ss); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("Open = %v", err)
	}
	o, err := Create(ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(ss, zeroReader{6}); !errors.Is(err, ErrExists) {
		t.Fatalf("second Create = %v", err)
	}
	o2, err := Open(ss)
	if err != nil || o2.Issuer() != o.Issuer() {
		t.Fatalf("Open = %v", err)
	}
	if o.Item().Seed != nil {
		t.Fatal("Item hands out the seed")
	}
	if _, err := Create(keystore.NewMemorySecret(), io.LimitReader(zeroReader{1}, 3)); err == nil {
		t.Fatal("short random")
	}
	if err := Forget(ss); err != nil {
		t.Fatal(err)
	}
	if err := Forget(ss); err != nil {
		t.Fatal("Forget is not idempotent")
	}
	if _, err := Open(ss); !errors.Is(err, ErrNoOwner) {
		t.Fatal("not forgotten")
	}
}

func TestCommitAndSync(t *testing.T) {
	e := newEnv(t)
	o, err := Create(e.ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	g, err := signAndCommit(t, e, o, t0)
	if err != nil {
		t.Fatal(err)
	}
	snap := e.snap(t)
	if len(snap.Log) != 2 || snap.Log[0].ObjectID != g.ID || snap.Log[0].Agent != "assistant" ||
		snap.Log[0].NotAfter != t0.Add(time.Hour).Unix() || snap.Log[1].Kind != authstore.LogStatus {
		t.Fatalf("log %+v", snap.Log)
	}
	sum := sha256.Sum256(g.Bytes)
	if !bytes.Equal(snap.Log[0].ObjectSHA256, sum[:]) {
		t.Fatal("object hash")
	}
	d, ok := snap.Delegation(g.ID)
	if !ok || d.Kind != authstore.KindResource || d.Action != "msg.send" || d.Origin != authstore.OriginSigned || d.Agent != "assistant" {
		t.Fatalf("row %+v", d)
	}
	head, n := snap.LogHead()
	reopened, err := Open(e.ss)
	if err != nil {
		t.Fatal(err)
	}
	if it := reopened.Item(); !bytes.Equal(it.LogHead, head) || int64(it.LogLen) != n {
		t.Fatal("the keychain head was not moved forward")
	}
	if err := reopened.Sync(snap, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	// The objects verify: CheckLink is VALID and fresh with the status.
	var status []byte
	for _, s := range snap.Statuses {
		status = s.Bytes
	}
	res, err := verifier.CheckLink(g.Bytes, [][]byte{status}, nil, Timestamp(t0.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verifier.Valid || res.DelegationRevocation == nil || *res.DelegationRevocation != "fresh" {
		t.Fatalf("CheckLink = %s %v %v", res.Verdict, deref(res.Error), deref(res.DelegationRevocation))
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

// TestCrashAfterCommit: the database committed but the keychain head was
// not saved. The database is ahead; the next command moves the head.
func TestCrashAfterCommit(t *testing.T) {
	e := newEnv(t)
	o, err := Create(e.ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	e.ss.failStore = true
	if _, err := signAndCommit(t, e, o, t0); err == nil {
		t.Fatal("head error not reported")
	}
	stale, err := Open(e.ss)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stale.Item().LogHead, authstore.ZeroHead) {
		t.Fatal("the head was saved")
	}
	if _, err := signAndCommit(t, e, stale, t0.Add(time.Minute)); err != nil {
		t.Fatalf("the next command did not resync: %v", err)
	}
	head, n := e.snap(t).LogHead()
	if it := stale.Item(); !bytes.Equal(it.LogHead, head) || int64(it.LogLen) != n || n != 4 {
		t.Fatal("head after resync")
	}
}

// TestCrashBeforeCommit: nothing was committed (the transaction failed):
// the keychain and the database agree, nothing was released.
func TestCrashBeforeCommit(t *testing.T) {
	e := newEnv(t)
	o, err := Create(e.ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	g := grant(t, o, testDID(0x41), "msg.send", "15550000001@s.whatsapp.net", t0, time.Hour)
	boom := errors.New("boom")
	if _, err := o.Commit(context.Background(), e.as, "grant", t0.Unix(), []Signed{g},
		func(*authstore.Tx) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("Commit = %v", err)
	}
	snap := e.snap(t)
	if len(snap.Log) != 0 || len(snap.Delegations) != 0 {
		t.Fatal("a failed commit left objects")
	}
	if err := o.Sync(snap, t0.Unix()); err != nil {
		t.Fatal(err)
	}
}

// TestRestoredDatabase: a database restored from a backup is behind the
// keychain: signing is refused.
func TestRestoredDatabase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "warded.db")
	ss := &faultySecret{SecretStore: keystore.NewMemorySecret()}
	e := openEnv(t, path, ss)
	o, err := Create(ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signAndCommit(t, e, o, t0); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup.db")
	copyDB(t, path, backup)
	e = openEnv(t, path, ss)
	if _, err := signAndCommit(t, e, o, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	restored := openEnv(t, backup, ss)
	o2, err := Open(ss)
	if err != nil {
		t.Fatal(err)
	}
	if err := o2.Sync(restored.snap(t), t0.Unix()); !errors.Is(err, ErrLogBehind) {
		t.Fatalf("Sync on a restored database = %v", err)
	}
	if _, err := signAndCommit(t, restored, o2, t0.Add(2*time.Minute)); !errors.Is(err, ErrLogBehind) {
		t.Fatalf("signing on a restored database = %v", err)
	}
	// A fresh database (empty log) is behind too, unless adopted.
	fresh := newEnv(t)
	if err := o2.Sync(fresh.snap(t), t0.Unix()); !errors.Is(err, ErrLogBehind) {
		t.Fatalf("Sync on an empty database = %v", err)
	}
	if _, err := o2.Commit(context.Background(), fresh.as, "x", t0.Unix(), nil, nil); !errors.Is(err, ErrLogBehind) {
		t.Fatalf("Commit on an empty database = %v", err)
	}
}

func copyDB(t *testing.T, from, to string) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(from + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to+suffix, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRaced: another command signed meanwhile; the stale one is refused.
func TestRaced(t *testing.T) {
	e := newEnv(t)
	o, err := Create(e.ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(e.ss)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Sync(e.snap(t), t0.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := signAndCommit(t, e, other, t0); err != nil {
		t.Fatal(err)
	}
	g := grant(t, o, testDID(0x41), "msg.read", "15550000001@s.whatsapp.net", t0, time.Hour)
	if _, err := o.Commit(context.Background(), e.as, "late", t0.Unix(), []Signed{g}, nil); !errors.Is(err, ErrRaced) {
		t.Fatalf("Commit = %v", err)
	}
}

// TestRevokedFirst: revoked ids are recorded in the database, then in the
// keychain; a crash in between is repaired by the next Sync, and renewals
// never list them.
func TestRevokedFirst(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	o, err := Create(e.ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	g, err := signAndCommit(t, e, o, t0)
	if err != nil {
		t.Fatal(err)
	}
	if ids := o.ActiveIDs(e.snap(t), t0.Unix()); len(ids) != 1 || ids[0] != g.ID {
		t.Fatalf("active %v", ids)
	}
	rev := authstore.Revoked{ID: g.ID, NotAfter: t0.Add(time.Hour).Unix(), RevokedAt: t0.Unix()}
	if err := e.as.Update(ctx, "revoke", func(tx *authstore.Tx) error { return tx.PutRevoked(rev) }); err != nil {
		t.Fatal(err)
	}
	// Crash before the keychain was updated.
	stale, err := Open(e.ss)
	if err != nil {
		t.Fatal(err)
	}
	if stale.IsRevoked(g.ID) {
		t.Fatal("already in the keychain")
	}
	if ids := stale.ActiveIDs(e.snap(t), t0.Unix()); len(ids) != 0 {
		t.Fatalf("a revoked id is listed as active: %v", ids)
	}
	if err := stale.Sync(e.snap(t), t0.Unix()); err != nil {
		t.Fatal(err)
	}
	again, err := Open(e.ss)
	if err != nil || !again.IsRevoked(g.ID) {
		t.Fatalf("Sync did not record the revoked id: %v", err)
	}
	// Renewal: active lists nothing revoked; revoked lists the id, whose
	// revocation no signed status carries yet (the command stopped before
	// signing it), unless another status of the same commit revokes it.
	st := again.RenewStatus(e.snap(t), t0.Add(time.Minute))
	if len(st.Active) != 0 || !slices.Equal(st.Revoked, []string{g.ID}) || st.Issuer != again.Issuer() {
		t.Fatalf("renewal %+v", st)
	}
	if st := again.RenewStatus(e.snap(t), t0.Add(time.Minute), g.ID); st.Revoked == nil || len(st.Revoked) != 0 {
		t.Fatalf("renewal %+v", st)
	}
	// The keychain alone also keeps it out (database rows pruned), and
	// still has it signed.
	if err := again.RecordRevoked([]authstore.Revoked{rev}, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := e.as.Update(ctx, "prune", func(tx *authstore.Tx) error { return tx.DeleteRevoked(g.ID) }); err != nil {
		t.Fatal(err)
	}
	if ids := again.ActiveIDs(e.snap(t), t0.Unix()); len(ids) != 0 {
		t.Fatalf("active %v", ids)
	}
	if ids := again.PendingRevoked(e.snap(t), t0.Unix()); !slices.Equal(ids, []string{g.ID}) {
		t.Fatalf("pending %v", ids)
	}
	// Once a held status revokes it, nothing is pending.
	signed, err := again.SignStatus(again.RenewStatus(e.snap(t), t0.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Commit(ctx, e.as, "renew", t0.Add(time.Minute).Unix(), []Signed{signed}, nil); err != nil {
		t.Fatal(err)
	}
	if ids := again.PendingRevoked(e.snap(t), t0.Unix()); len(ids) != 0 {
		t.Fatalf("pending after the status: %v", ids)
	}
	// Expired ids leave the keychain item.
	if err := again.RecordRevoked(nil, t0.Add(2*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if again.IsRevoked(g.ID) {
		t.Fatal("expired id kept")
	}
}

func TestCapacity(t *testing.T) {
	o, err := Create(keystore.NewMemorySecret(), zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	snap := &authstore.Snapshot{}
	for i := range Capacity {
		snap.Log = append(snap.Log, authstore.LogEntry{Kind: authstore.LogDelegation, ObjectID: fmt.Sprint(i),
			NotAfter: t0.Unix() + 100 + int64(i)})
	}
	snap.Log = append(snap.Log, authstore.LogEntry{Kind: authstore.LogDelegation, ObjectID: "expired", NotAfter: t0.Unix() - 1},
		authstore.LogEntry{Kind: authstore.LogStatus, ObjectID: "status"})
	if err := o.CheckCapacity(snap, t0.Unix(), 0); err != nil {
		t.Fatal(err)
	}
	var full *FullError
	if err := o.CheckCapacity(snap, t0.Unix(), 1); !errors.As(err, &full) || full.Next.Unix() != t0.Unix()+100 {
		t.Fatalf("CheckCapacity = %v", err)
	}
	if err := o.CheckCapacity(snap, t0.Unix()+101, 1); err != nil {
		t.Fatalf("after one expiry: %v", err)
	}
}

// idOf returns a delegation id for i.
func idOf(i int) string {
	s := sha256.Sum256([]byte(fmt.Sprint(i)))
	return fmt.Sprintf("sha256:%x", s[:])
}

// TestCapacityAdopted: the revoked ids an adopted identity carries from
// an earlier install count against the capacity, together with the
// unexpired delegations of the new database's log, so that recording the
// revocation of everything the new install issued always fits.
func TestCapacityAdopted(t *testing.T) {
	ctx := context.Background()
	ss := &faultySecret{SecretStore: keystore.NewMemorySecret()}
	_ = openEnv(t, filepath.Join(t.TempDir(), "a.db"), ss)
	o, err := Create(ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	// The earlier install revoked 60 permissions that end in 20 days.
	end := t0.Add(20 * 24 * time.Hour).Unix()
	var old []authstore.Revoked
	for i := range 60 {
		old = append(old, authstore.Revoked{ID: idOf(i), NotAfter: end})
	}
	if err := o.RecordRevoked(old, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	// A new database adopts the identity.
	second := openEnv(t, filepath.Join(t.TempDir(), "b.db"), ss)
	kept, err := Open(ss)
	if err != nil {
		t.Fatal(err)
	}
	kept.Adopt()
	if _, err := kept.Commit(ctx, second.as, "adopt", t0.Unix(), nil, nil); err != nil {
		t.Fatal(err)
	}
	snap := second.snap(t)
	if err := kept.Sync(snap, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	var full *FullError
	if err := kept.CheckCapacity(snap, t0.Unix(), Capacity-60+1); !errors.As(err, &full) || full.Next.Unix() != end {
		t.Fatalf("CheckCapacity(+%d) = %v", Capacity-60+1, err)
	}
	if err := kept.CheckCapacity(snap, t0.Unix(), Capacity-60); err != nil {
		t.Fatalf("CheckCapacity(+%d) = %v", Capacity-60, err)
	}
	// Everything it may issue can be revoked: the item never overflows.
	var now []authstore.Revoked
	for i := range Capacity - 60 {
		now = append(now, authstore.Revoked{ID: idOf(1000 + i), NotAfter: end})
	}
	if err := kept.RecordRevoked(now, t0.Unix()); err != nil {
		t.Fatalf("RecordRevoked: %v", err)
	}
	if n := len(kept.Item().Revoked); n != Capacity {
		t.Fatalf("%d revoked ids held", n)
	}
	// Full: nothing more can be issued until the first ids expire.
	if err := kept.CheckCapacity(snap, t0.Unix(), 1); !errors.As(err, &full) {
		t.Fatalf("CheckCapacity(+1) when full = %v", err)
	}
	if err := kept.CheckCapacity(snap, end+1, Capacity); err != nil {
		t.Fatalf("after they expire: %v", err)
	}
}

// TestAdoption: an identity kept from an earlier install starts a new
// database log with an adopt entry chained to the keychain head.
func TestAdoption(t *testing.T) {
	ss := &faultySecret{SecretStore: keystore.NewMemorySecret()}
	first := openEnv(t, filepath.Join(t.TempDir(), "a.db"), ss)
	o, err := Create(ss, zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	g, err := signAndCommit(t, first, o, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.RecordRevoked([]authstore.Revoked{{ID: g.ID, NotAfter: t0.Add(time.Hour).Unix()}}, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	oldHead := o.Item().LogHead

	second := openEnv(t, filepath.Join(t.TempDir(), "b.db"), ss)
	kept, err := Open(ss)
	if err != nil {
		t.Fatal(err)
	}
	if err := kept.Sync(second.snap(t), t0.Unix()); !errors.Is(err, ErrLogBehind) {
		t.Fatalf("Sync = %v", err)
	}
	kept.Adopt()
	if _, err := kept.Commit(context.Background(), second.as, "adopt", t0.Unix(), nil, nil); err != nil {
		t.Fatal(err)
	}
	snap := second.snap(t)
	if len(snap.Log) != 1 || snap.Log[0].Kind != authstore.LogAdopt || !bytes.Equal(snap.Log[0].Prev, oldHead) ||
		snap.Log[0].ObjectID != kept.Issuer() {
		t.Fatalf("log %+v", snap.Log)
	}
	if err := kept.Sync(snap, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	if !kept.IsRevoked(g.ID) {
		t.Fatal("the revoked set was not kept")
	}
	if _, err := signAndCommit(t, second, kept, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestSignRefusesOtherIssuer(t *testing.T) {
	o, err := Create(keystore.NewMemorySecret(), zeroReader{5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.SignDelegation(authority.Delegation{Issuer: "did:key:zOther"}, ""); err == nil {
		t.Fatal("delegation")
	}
	if _, err := o.SignStatus(authority.Status{Issuer: "did:key:zOther"}); err == nil {
		t.Fatal("status")
	}
}

// plantingSecret is a credential store in which another program creates the
// item right after a Load that found none.
type plantingSecret struct {
	keystore.SecretStore
	planted []byte
}

func (p plantingSecret) Load() ([]byte, error) {
	b, err := p.SecretStore.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		if err := p.Create(p.planted); err != nil {
			return nil, err
		}
	}
	return b, err
}

// An owner item that is gone when the key is saved is created again, never
// updated: what appears there meanwhile belongs to another program.
func TestSaveCreatesAnItemThatIsGone(t *testing.T) {
	ss := keystore.NewMemorySecret()
	o, err := Create(ss, &detReader{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := o.save(); err != nil {
		t.Fatalf("save after the item is gone: %v", err)
	}
	if again, err := Open(ss); err != nil || again.Issuer() != o.Issuer() {
		t.Fatalf("the item was not created again: %v", err)
	}

	if err := ss.Delete(); err != nil {
		t.Fatal(err)
	}
	planted := []byte("planted")
	o.ss = plantingSecret{ss, planted}
	if err := o.save(); !errors.Is(err, ErrItemChanged) {
		t.Errorf("save over the item of another program: %v", err)
	}
	if b, err := ss.Load(); err != nil || !bytes.Equal(b, planted) {
		t.Errorf("the owner key was written into the item of another program (%v)", err)
	}
}
