// SPDX-License-Identifier: GPL-3.0-or-later

package ownerkey

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

var (
	// ErrNoOwner means the keychain holds no owner identity for this home.
	ErrNoOwner = errors.New("ownerkey: no owner identity in the keychain")
	// ErrExists means the keychain already holds an owner identity.
	ErrExists = errors.New("ownerkey: an owner identity already exists in the keychain")
	// ErrLogBehind means the database's signing log is older than, or
	// diverges from, the one recorded in the keychain (a database restored
	// from a backup): signing could make a revoked permission count again.
	ErrLogBehind = errors.New("ownerkey: this database's owner signing log is older than the one recorded in your keychain")
	// ErrRaced means another command changed the signing log meanwhile.
	ErrRaced = errors.New("ownerkey: another command changed the owner signing log meanwhile; nothing was signed, run the command again")
	// ErrItemChanged means the keychain item is not the one this command
	// loaded: another program replaced it, and may read what is written there.
	ErrItemChanged = errors.New("ownerkey: another program replaced the owner identity in your keychain while this " +
		"command ran; your key was not written there")
)

// FullError means issuing more permissions would exceed the capacity of
// the owner item (Capacity, or CapacityV2 for a did:warded owner).
type FullError struct {
	Next     time.Time // when the next unexpired id expires
	Capacity int       // the capacity of the owner item
}

func (e *FullError) Error() string {
	return fmt.Sprintf("ownerkey: %d permissions have not ended yet (in force or revoked), the most the owner "+
		"identity can track; the next one ends at %s", e.capacity(), e.Next.Format("2006-01-02 15:04"))
}

func (e *FullError) capacity() int {
	if e.Capacity == 0 {
		return Capacity
	}
	return e.Capacity
}

// Owner is a loaded owner identity.
type Owner struct {
	ss       keystore.SecretStore
	item     Item
	stored   [sha256.Size]byte // of the item bytes last read from or written to ss (save)
	priv     ed25519.PrivateKey
	keyDID   string // the did:key of the (op) key
	issuer   string // the owner: keyDID, or the did:warded of a version 2 item
	adopting bool
	// kel, when set (UseKEL), is the key event log PendingRevoked judges
	// held statuses against, instead of the events held in the snapshot
	// (a rotation renews against the log that includes it).
	kel *KEL
}

// UseKEL makes PendingRevoked and RenewStatus judge the owner's held
// statuses against k (a rotation's renewal: the log with the rotation).
func (o *Owner) UseKEL(k *KEL) { o.kel = k }

// mine reports whether id is not a delegation held here from another
// issuer: after `owner migrate`, the signing log and the revoked rows also
// hold the earlier owner's delegations, which the new owner neither
// counts, renews nor revokes.
func (o *Owner) mine(snap *authstore.Snapshot, id string) bool {
	d, ok := snap.Delegation(id)
	return !ok || d.Issuer == o.issuer
}

// own returns the revoked rows of the owner's own delegations.
func (o *Owner) own(snap *authstore.Snapshot) []authstore.Revoked {
	var out []authstore.Revoked
	for _, r := range snap.Revoked {
		if o.mine(snap, r.ID) {
			out = append(out, r)
		}
	}
	return out
}

// newOwner returns the owner of the item it, whose bytes in ss are raw.
func newOwner(ss keystore.SecretStore, it Item, raw []byte) *Owner {
	priv := ed25519.NewKeyFromSeed(it.Seed)
	o := &Owner{ss: ss, item: it, stored: sha256.Sum256(raw), priv: priv, keyDID: identity.EncodeDIDKey(priv.Public().(ed25519.PublicKey))}
	o.issuer = o.keyDID
	if x := it.IdentityDID(); x != "" {
		o.issuer = x
	}
	return o
}

// Create makes a new owner identity from 32 bytes of r and stores it. It
// refuses (ErrExists) when the keychain already holds one.
func Create(ss keystore.SecretStore, r io.Reader) (*Owner, error) {
	switch _, err := ss.Load(); {
	case err == nil:
		return nil, ErrExists
	case !errors.Is(err, keystore.ErrNotFound):
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, fmt.Errorf("ownerkey: random: %w", err)
	}
	it := Item{Seed: seed, LogHead: bytes.Clone(authstore.ZeroHead)}
	b, err := it.Encode()
	if err != nil {
		return nil, err
	}
	defer clear(b)
	o := newOwner(ss, it, b)
	switch err := ss.Create(b); {
	case errors.Is(err, keystore.ErrExists): // stored since Load
		return nil, ErrExists
	case err != nil:
		return nil, fmt.Errorf("ownerkey: save: %w", err)
	}
	return o, nil
}

// Open loads the owner identity (ErrNoOwner when there is none).
func Open(ss keystore.SecretStore) (*Owner, error) {
	raw, err := ss.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		return nil, ErrNoOwner
	}
	if err != nil {
		return nil, err
	}
	it, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	return newOwner(ss, it, raw), nil
}

// Forget deletes the owner identity from the keychain.
func Forget(ss keystore.SecretStore) error {
	if err := ss.Delete(); err != nil && !errors.Is(err, keystore.ErrNotFound) {
		return err
	}
	return nil
}

// save writes the item, which holds the seed. Store updates an item in
// place and keeps its access control list, so it is only for the item this
// owner was read from or saved to: another program may have replaced it
// since (a dialog lasts minutes) by one that it can read. An item that is
// gone is created again, never updated.
func (o *Owner) save() error {
	b, err := o.item.Encode()
	if err != nil {
		return err
	}
	defer clear(b)
	cur, err := o.ss.Load()
	switch {
	case errors.Is(err, keystore.ErrNotFound):
		err = o.ss.Create(b)
	case err != nil:
	case sha256.Sum256(cur) != o.stored:
		return ErrItemChanged
	default:
		err = o.ss.Store(b)
	}
	clear(cur)
	if errors.Is(err, keystore.ErrExists) { // put there since Load
		return ErrItemChanged
	}
	if err != nil {
		return fmt.Errorf("ownerkey: save: %w", err)
	}
	o.stored = sha256.Sum256(b)
	return nil
}

// Issuer returns the owner: the did:key of a version 1 item, the
// did:warded of a version 2 item. Statements the owner signs name it as
// their issuer.
func (o *Owner) Issuer() string { return o.issuer }

// KeyDID returns the did:key of the key in the item: the owner itself for
// a did:key owner, the current op key for a did:warded owner. It is the
// signature.key of every statement signed here (RFC-0003 §4.2).
func (o *Owner) KeyDID() string { return o.keyDID }

// Warded reports whether the owner is a did:warded (item version 2).
func (o *Owner) Warded() bool { return o.item.version() == itemVersionV2 }

// Capacity returns the capacity of the owner's item.
func (o *Owner) Capacity() int { return o.item.Capacity() }

// Item returns a copy of the keychain item.
func (o *Owner) Item() Item {
	it := o.item
	it.Seed = nil // never handed out
	it.Event, it.LogHead = bytes.Clone(it.Event), bytes.Clone(it.LogHead)
	it.Revoked = slices.Clone(it.Revoked)
	return it
}

// Sync checks the keychain item against the database's signing log:
//   - same head: nothing to do;
//   - the database is ahead, chained from the keychain head (a command
//     crashed after its commit): the keychain head is moved forward;
//   - otherwise (the database is behind or diverges): ErrLogBehind. So it is
//     when the database, of which a did:warded o is the owner, lacks the key
//     event that the item records.
//
// It also adds the revoked ids the database records to the keychain item
// (a command may have crashed between the two writes).
func (o *Owner) Sync(snap *authstore.Snapshot, now int64) error {
	if err := o.checkLog(snap); err != nil {
		return err
	}
	head, n := snap.LogHead()
	add := revokedIDs(o.own(snap))
	merged := withRevoked(o.item.Revoked, add, now)
	if bytes.Equal(head, o.item.LogHead) && uint32(n) == o.item.LogLen && slices.Equal(merged, o.item.Revoked) {
		return nil
	}
	o.item.LogHead, o.item.LogLen, o.item.Revoked = head, uint32(n), merged
	return o.save()
}

// CheckLog reports, without changing anything, whether the database's
// signing log is at or ahead of the keychain's (nil) or behind or diverging
// from it (ErrLogBehind), its key events included (Sync).
func (o *Owner) CheckLog(snap *authstore.Snapshot) error { return o.checkLog(snap) }

func (o *Owner) checkLog(snap *authstore.Snapshot) error {
	if o.missesEvent(snap) {
		return ErrLogBehind
	}
	h := o.item.LogHead
	log := snap.Log
	if len(log) == 0 {
		if bytes.Equal(h, authstore.ZeroHead) {
			return nil
		}
		return ErrLogBehind
	}
	if bytes.Equal(log[0].Prev, h) {
		return nil // ahead from the start (or from an adopted head)
	}
	for _, e := range log {
		if bytes.Equal(e.Head, h) {
			return nil
		}
	}
	return ErrLogBehind
}

// missesEvent reports whether the database, of which o is the did:warded
// owner held here, lacks the key event that the item records.
func (o *Owner) missesEvent(snap *authstore.Snapshot) bool {
	if len(o.item.Event) == 0 || snap.Owner() != o.issuer || snap.OwnerMode() != authstore.OwnerModeWarded {
		return false
	}
	return !slices.ContainsFunc(snap.KeyEventsOf(o.issuer), func(k authstore.KeyEvent) bool {
		b, ok := eventBytes(k.ID)
		return ok && bytes.Equal(b, o.item.Event)
	})
}

// RecordEvent records ev, the current state of the owner whose key is the
// one of the item, as the last key event of the item. The next write of the
// item stores it. Call it only for an event that the database holds, or that
// the next Commit stores.
func (o *Owner) RecordEvent(ev Event) error {
	if ev.Key != o.keyDID {
		return ErrKeyNotCurrent
	}
	it, err := o.item.withEvent(ev)
	if err != nil {
		return err
	}
	o.item = it
	return nil
}

// RecordFork records in the keychain item that the key events of the owner
// fork (Item.Forked): from then on nothing is signed with its identity here.
func (o *Owner) RecordFork() error {
	if !o.Warded() {
		return ErrOwnerItem
	}
	if o.item.Forked {
		return nil
	}
	o.item.Forked = true
	return o.save()
}

// Adopt makes the next Commit start the (empty) database log with an adopt
// entry chained to the keychain head: the identity of an earlier install,
// kept in the keychain, is reused by this database, with its revoked ids.
// Call it only after the user agreed to reuse the identity.
func (o *Owner) Adopt() { o.adopting = true }

// AdoptEntry returns the entry that starts a new database log from the
// keychain head.
func (o *Owner) AdoptEntry(now int64) authstore.LogEntry {
	sum := sha256.Sum256([]byte(o.issuer))
	return authstore.LogEntry{Kind: authstore.LogAdopt, ObjectID: o.issuer, ObjectSHA256: sum[:],
		Prev: bytes.Clone(o.item.LogHead), At: now}
}

func revokedIDs(rs []authstore.Revoked) []RevokedID {
	out := make([]RevokedID, 0, len(rs))
	for _, r := range rs {
		if p, ok := PrefixOf(r.ID); ok {
			out = append(out, RevokedID{Prefix: p, NotAfter: r.NotAfter})
		}
	}
	return out
}

// RecordRevoked adds revoked ids to the keychain item (after the database
// recorded them: RFC-0003 §5.3, the revoked set is persisted before any
// further status is signed). Expired ids are dropped. It does not run out
// of room as long as every delegation was issued after CheckCapacity
// allowed it: the revoked ids are then among the ids CheckCapacity counts.
func (o *Owner) RecordRevoked(rs []authstore.Revoked, now int64) error {
	o.item.Revoked = withRevoked(o.item.Revoked, revokedIDs(rs), now)
	return o.save()
}

// IsRevoked reports whether the keychain item lists id as revoked.
func (o *Owner) IsRevoked(id string) bool {
	p, ok := PrefixOf(id)
	return ok && slices.ContainsFunc(o.item.Revoked, func(r RevokedID) bool { return r.Prefix == p })
}

// Signed is an object signed by the owner, not yet released.
type Signed struct {
	Kind  string // authstore.LogDelegation, authstore.LogStatus or authstore.LogKeyEvent
	ID    string // delegation_id, status_id or event_id
	Bytes []byte // canonical signed envelope
	// Delegations only.
	Delegation authority.Delegation
	Agent      string // the agent's name
	// Statuses only.
	Status authority.Status
	// Key events only: the did:warded identity.
	Identity string
}

// SignDelegation signs d (its issuer must be the owner).
func (o *Owner) SignDelegation(d authority.Delegation, agent string) (Signed, error) {
	if d.Issuer != o.issuer {
		return Signed{}, errors.New("ownerkey: the delegation's issuer is not the owner")
	}
	p := d.Value()
	env := authority.SignDelegation(p, o.priv)
	return Signed{Kind: authstore.LogDelegation, ID: authority.DelegationID(p), Bytes: canonical.Encode(env),
		Delegation: d, Agent: agent}, nil
}

// SignStatus signs s (its issuer must be the owner).
func (o *Owner) SignStatus(s authority.Status) (Signed, error) {
	if s.Issuer != o.issuer {
		return Signed{}, errors.New("ownerkey: the status's issuer is not the owner")
	}
	p := s.Value()
	env := authority.SignStatus(p, o.priv)
	return Signed{Kind: authstore.LogStatus, ID: authority.StatusID(p), Bytes: canonical.Encode(env), Status: s}, nil
}

// DelegationRow returns the database row of a signed delegation.
func DelegationRow(s Signed, origin string, issuedAt int64) authstore.Delegation {
	d := s.Delegation
	row := authstore.Delegation{
		ID: s.ID, Kind: authstore.KindConsent, Origin: origin, Issuer: d.Issuer, Audience: d.Audience, Agent: s.Agent,
		NotBefore: unix(d.NotBefore), NotAfter: unix(d.NotAfter), IssuedAt: issuedAt, Bytes: s.Bytes,
	}
	if d.IsResource() {
		row.Kind = authstore.KindResource
		if len(d.Actions) == 1 {
			row.Action = d.Actions[0]
		}
	}
	if len(d.Agreements) == 1 {
		row.Agreement = d.Agreements[0]
	}
	return row
}

// Commit records signed objects in one database transaction: the signing
// log entries, the delegation and status rows, and the caller's own writes
// (rows may be nil). The keychain head is then moved forward. Release the
// objects (print, write files) only after Commit returned a nil err.
//
// headErr reports a failure to save the keychain head after the commit:
// the database is then ahead, which is safe, and the next owner command
// moves the head forward.
func (o *Owner) Commit(ctx context.Context, as *authstore.Store, detail string, now int64, objs []Signed,
	rows func(*authstore.Tx) error) (headErr, err error) {
	var head []byte
	var n int64
	err = as.Update(ctx, detail, func(tx *authstore.Tx) error {
		// The log must still be the one Sync checked (or, when adopting,
		// still empty).
		h, l := tx.Before.LogHead()
		switch {
		case len(tx.Before.Log) == 0 && o.adopting:
			e, err := tx.AppendLog(o.AdoptEntry(now))
			if err != nil {
				return err
			}
			head, n = e.Head, e.Seq
		case len(tx.Before.Log) == 0 && !bytes.Equal(o.item.LogHead, authstore.ZeroHead):
			return ErrLogBehind
		case !bytes.Equal(h, o.item.LogHead) || uint32(l) != o.item.LogLen:
			return ErrRaced
		}
		for _, s := range objs {
			sum := sha256.Sum256(s.Bytes)
			e := authstore.LogEntry{Kind: s.Kind, ObjectID: s.ID, ObjectSHA256: sum[:], At: now}
			switch s.Kind {
			case authstore.LogDelegation:
				e.Audience, e.Agent, e.NotAfter = s.Delegation.Audience, s.Agent, unix(s.Delegation.NotAfter)
				if err := tx.PutDelegation(DelegationRow(s, authstore.OriginSigned, now)); err != nil {
					return err
				}
			case authstore.LogStatus:
				if err := tx.PutStatus(authstore.Status{ID: s.ID, Issuer: s.Status.Issuer,
					IssuedAt: unix(s.Status.IssuedAt), Bytes: s.Bytes}); err != nil {
					return err
				}
			case authstore.LogKeyEvent:
				if s.Identity == "" {
					return errors.New("ownerkey: a key event without its identity")
				}
				if err := tx.PutKeyEvent(authstore.KeyEvent{ID: s.ID, Identity: s.Identity, Bytes: s.Bytes}); err != nil {
					return err
				}
			default:
				return fmt.Errorf("ownerkey: unknown object kind %q", s.Kind)
			}
			le, err := tx.AppendLog(e)
			if err != nil {
				return err
			}
			head, n = le.Head, le.Seq
		}
		if rows != nil {
			return rows(tx)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	o.adopting = false
	if head == nil {
		return nil, nil
	}
	o.item.LogHead, o.item.LogLen = bytes.Clone(head), uint32(n)
	return o.save(), nil
}

// Unexpired returns the delegation entries of the signing log that have not
// expired at now (both kinds), oldest first.
func Unexpired(snap *authstore.Snapshot, now int64) []authstore.LogEntry {
	var out []authstore.LogEntry
	for _, e := range snap.Log {
		if e.Kind == authstore.LogDelegation && e.NotAfter >= now {
			out = append(out, e)
		}
	}
	return out
}

// CheckCapacity returns a *FullError when issuing n more delegations at now
// would make the ids that the keychain item may have to hold as revoked
// exceed Capacity: the unexpired delegations of the signing log, together
// with the unexpired revoked ids the item already holds (an identity
// adopted from an earlier install keeps those of its first database, which
// this database's log does not show). Call it before signing anything:
// RecordRevoked then never runs out of room.
func (o *Owner) CheckCapacity(snap *authstore.Snapshot, now int64, n int) error {
	ends := map[string]int64{} // by id prefix
	key := func(id string) string {
		if p, ok := PrefixOf(id); ok {
			return hex.EncodeToString(p[:])
		}
		return "id:" + id
	}
	for _, e := range Unexpired(snap, now) {
		if !o.mine(snap, e.ObjectID) {
			continue
		}
		k := key(e.ObjectID)
		ends[k] = max(ends[k], e.NotAfter)
	}
	for _, r := range o.item.Revoked {
		if r.NotAfter >= now {
			k := hex.EncodeToString(r.Prefix[:])
			ends[k] = max(ends[k], r.NotAfter)
		}
	}
	if len(ends)+n <= o.Capacity() {
		return nil
	}
	next := int64(math.MaxInt64)
	for _, end := range ends {
		next = min(next, end)
	}
	return &FullError{Next: time.Unix(next, 0), Capacity: o.Capacity()}
}

// ActiveIDs returns the ids a renewal lists as active: every unrevoked,
// unexpired delegation id of the signing log, in log order. Ids revoked in
// the database, in the keychain item, or listed in also are left out, and
// so are the ids issued to an agent revoked here: they are never renewed,
// so those not revoked (`agent revoke --grants-only`) go stale.
func (o *Owner) ActiveIDs(snap *authstore.Snapshot, now int64, also ...string) []string {
	var out []string
	for _, e := range Unexpired(snap, now) {
		if !o.mine(snap, e.ObjectID) || snap.IsRevoked(e.ObjectID) || o.IsRevoked(e.ObjectID) ||
			slices.Contains(also, e.ObjectID) || slices.Contains(out, e.ObjectID) {
			continue
		}
		if a, ok := snap.AgentByDID(e.Audience); ok && a.Status == authstore.AgentRevoked {
			continue
		}
		out = append(out, e.ObjectID)
	}
	return out
}

// PendingRevoked returns, sorted, the ids this install revoked that no
// held status of the owner lists as revoked yet and that have not ended at
// now: those the database records as revoked, and the delegations of the
// signing log that the keychain item lists as revoked. Ids in also are
// left out. Every status the owner signs lists them in revoked: a
// revocation recorded here whose status was never signed (the keychain
// could not be written, the command was interrupted) is then carried by
// the next signature, instead of being lost to the permissions that a
// later command no longer sees as held.
//
// For a did:warded owner, a held status carries its revoked ids only if
// it counts in full for whoever holds the owner's key events: its key is
// not declared compromised, or its seal is in a rotation (RFC-0002 §7.4).
// The ids of a status that does not count are listed again, by a status
// signed with the current key.
func (o *Owner) PendingRevoked(snap *authstore.Snapshot, now int64, also ...string) []string {
	counts := o.statusCounts(snap)
	signed := map[string]bool{}
	for _, s := range snap.Statuses {
		if s.Issuer != o.issuer || !counts(s.Bytes) {
			continue
		}
		if _, revoked, ok := authstore.StatusLists(s.Bytes); ok {
			for _, id := range revoked {
				signed[id] = true
			}
		}
	}
	var out []string
	add := func(id string, notAfter int64) {
		if notAfter < now || signed[id] || slices.Contains(also, id) || slices.Contains(out, id) {
			return
		}
		out = append(out, id)
	}
	for _, r := range o.own(snap) {
		add(r.ID, r.NotAfter)
	}
	for _, e := range snap.Log {
		if e.Kind == authstore.LogDelegation && o.IsRevoked(e.ObjectID) && o.mine(snap, e.ObjectID) {
			add(e.ObjectID, e.NotAfter)
		}
	}
	slices.Sort(out)
	return out
}

// RenewStatus returns the renewal status at issuedAt: active lists exactly
// ActiveIDs; revoked lists PendingRevoked, except the ids in revokedWith
// (revoked by another status signed in the same commit).
func (o *Owner) RenewStatus(snap *authstore.Snapshot, issuedAt time.Time, revokedWith ...string) authority.Status {
	return authority.Status{Issuer: o.issuer, IssuedAt: Timestamp(issuedAt), Active: nonNil(o.ActiveIDs(snap, issuedAt.Unix())),
		Revoked: nonNil(o.PendingRevoked(snap, issuedAt.Unix(), revokedWith...))}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// unix returns the Unix seconds of a timestamp this package wrote (0 if
// it is not one; the verifier refuses such objects anyway).
func unix(ts string) int64 {
	n, _ := authstore.UnixTime(ts)
	return n
}

// Timestamp formats t as an RFC-0006 timestamp (UTC, seconds).
func Timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
