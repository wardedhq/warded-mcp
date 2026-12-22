// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"github.com/wardedhq/warded/protocol/canonical"
)

// Table names of the MAC-bound authority tables.
const (
	tableSettings    = "warded_auth_settings"
	tableAgents      = "warded_auth_agents"
	tableDelegations = "warded_auth_delegations"
	tableStatuses    = "warded_auth_statuses"
	tableKeyEvents   = "warded_auth_key_events"
	tableAgreements  = "warded_auth_agreements"
	tableConsents    = "warded_auth_consents"
	tableOwnerLog    = "warded_auth_owner_log"
	tableRevoked     = "warded_auth_revoked"
)

// Authority settings keys.
const (
	SettingOwner     = "owner"      // the pinned owner DID
	SettingOwnerMode = "owner_mode" // one of the owner modes
	SettingGateway   = "gateway"    // this gateway's DID (G), cached
	// SettingPendingRotation holds the canonical bytes of the complete
	// payload of a rotation of a did:warded owner, from its preparation
	// to its commit: nothing is signed before it is stored, and only it
	// is ever signed from that state.
	SettingPendingRotation = "pending_rotation"
	// SettingPendingMigration lists the permissions that an `owner migrate
	// --revoke-old` recorded as revoked and was to sign again under the new
	// owner, from that record to the commit of the move: a move
	// interrupted between the two is finished from it.
	SettingPendingMigration = "pending_migration"
	// SettingRecoverMode holds the owner mode that an `owner recover` found
	// when it prepared its rotation, if it was not OwnerModeWarded: it is
	// put back when the rotation is discarded, since no key is here then.
	// The commit deletes it.
	SettingRecoverMode = "recover_mode"
	// SettingPendingRevocation names the status, signed by the previous
	// owner in the commit of `owner migrate --revoke-old`, that was not
	// written to its file yet: the next owner command writes it.
	// The value is a PendingRevocation, in JSON.
	SettingPendingRevocation = "pending_revocation"
)

// PendingRevocation is the value of SettingPendingRevocation: the id of the
// status, and the name of its file in the statuses folder.
type PendingRevocation struct {
	Status string `json:"status"`
	File   string `json:"file"`
}

// Owner modes.
const (
	OwnerModeKey = "key" // a did:key whose key is in this computer's keychain
	OwnerModeDID = "did" // an external signer: objects signed elsewhere are enrolled
	// OwnerModeWarded is a did:warded created, recovered or migrated
	// here, whose current op key is in this computer's keychain (owner
	// item version 2) and whose rotation keys are recovery codes kept off
	// it. `warded reset`, which keeps the owner's keychain item, counts it
	// as local (LocalOwner).
	OwnerModeWarded = "warded"
)

// LocalOwner reports whether an owner in mode mode has its key in this
// computer's keychain.
func LocalOwner(mode string) bool { return mode == OwnerModeKey || mode == OwnerModeWarded }

// Agent statuses.
const (
	AgentEnabled = "enabled"
	AgentRevoked = "revoked"
)

// Delegation kinds and origins.
const (
	KindResource    = "resource"
	KindConsent     = "consent"
	OriginSigned    = "signed"    // signed by the owner key on this computer
	OriginEnrolled  = "enrolled"  // signed elsewhere (DID-only mode)
	OriginAgreement = "agreement" // carried by a stored agreement bundle
)

// Owner signing-log entry kinds.
const (
	LogDelegation = "delegation"
	LogStatus     = "status"
	LogAdopt      = "adopt"
	// LogKeyEvent records a key event of a did:warded owner committed
	// here: ObjectID is its event_id and ObjectSHA256 the SHA-256 of its
	// canonical envelope. The keychain head then anchors the owner's key
	// events too.
	LogKeyEvent = "key_event"
)

// Setting is an authority setting.
type Setting struct {
	Key   string
	Value []byte
}

// Agent is an enrolled agent.
type Agent struct {
	Name      string
	DID       string
	Account   string // its credential-store account
	Status    string // AgentEnabled or AgentRevoked
	CreatedAt int64  // Unix seconds
	RevokedAt int64  // Unix seconds, 0 while enabled
}

// Delegation is a stored delegation envelope (resource or consent).
type Delegation struct {
	ID        string // delegation_id
	Kind      string // KindResource or KindConsent
	Origin    string // OriginSigned, OriginEnrolled or OriginAgreement
	Issuer    string
	Audience  string
	Agent     string // the agent's name, "" for none
	Action    string // resource delegations: the one action
	Agreement string // the bound agreement version, ""
	NotBefore int64
	NotAfter  int64
	IssuedAt  int64
	Bytes     []byte // the canonical signed envelope
}

// Status is a stored revocation status envelope.
type Status struct {
	ID       string // status_id
	Issuer   string
	IssuedAt int64
	Bytes    []byte
}

// KeyEvent is a stored key event envelope of a did:warded identity.
type KeyEvent struct {
	ID       string
	Identity string
	Bytes    []byte
}

// Agreement is a stored agreement (RFC-0004 object, canonical bytes).
type Agreement struct {
	VersionID string
	Title     string
	Agreement []byte
	AddedAt   int64
}

// Consent is a stored consent envelope.
type Consent struct {
	ID        string
	VersionID string
	Signer    string
	Bytes     []byte
}

// LogEntry is one entry of the owner signing log. Head chains the entries:
// see LogHead.
type LogEntry struct {
	Seq          int64
	Kind         string // LogDelegation, LogStatus, LogKeyEvent or LogAdopt
	ObjectID     string
	Audience     string // delegations: the audience DID
	Agent        string // delegations: the agent's name
	NotAfter     int64  // delegations: the end of validity, 0 otherwise
	ObjectSHA256 []byte // SHA-256 of the signed object's canonical bytes
	Prev         []byte
	Head         []byte
	At           int64
}

// Revoked is a delegation id this install revoked.
type Revoked struct {
	ID        string
	NotAfter  int64 // the delegation's end of validity
	RevokedAt int64
}

func str(s string) canonical.Value { return canonical.String(s) }

func optStr(s string) canonical.Value {
	if s == "" {
		return canonical.Null()
	}
	return canonical.String(s)
}

func num(n int64) canonical.Value { return canonical.Int(n) }

func optNum(n int64) canonical.Value {
	if n == 0 {
		return canonical.Null()
	}
	return canonical.Int(n)
}

func blob(b []byte) canonical.Value { return canonical.String(base64.RawURLEncoding.EncodeToString(b)) }

func obj(members ...canonical.Member) canonical.Value { return canonical.Object(members...) }

var m = canonical.M

func (s Setting) row() (string, string, canonical.Value) {
	return tableSettings, s.Key, obj(m("key", str(s.Key)), m("value", blob(s.Value)))
}

func (a Agent) row() (string, string, canonical.Value) {
	return tableAgents, a.Name, obj(m("name", str(a.Name)), m("did", str(a.DID)), m("account", str(a.Account)),
		m("status", str(a.Status)), m("created_at", num(a.CreatedAt)), m("revoked_at", optNum(a.RevokedAt)))
}

func (d Delegation) row() (string, string, canonical.Value) {
	return tableDelegations, d.ID, obj(m("id", str(d.ID)), m("kind", str(d.Kind)), m("origin", str(d.Origin)),
		m("issuer", str(d.Issuer)), m("audience", str(d.Audience)), m("agent", optStr(d.Agent)),
		m("action", optStr(d.Action)), m("agreement", optStr(d.Agreement)), m("not_before", num(d.NotBefore)),
		m("not_after", num(d.NotAfter)), m("issued_at", num(d.IssuedAt)), m("bytes", blob(d.Bytes)))
}

func (s Status) row() (string, string, canonical.Value) {
	return tableStatuses, s.ID, obj(m("id", str(s.ID)), m("issuer", str(s.Issuer)), m("issued_at", num(s.IssuedAt)),
		m("bytes", blob(s.Bytes)))
}

func (k KeyEvent) row() (string, string, canonical.Value) {
	return tableKeyEvents, k.ID, obj(m("id", str(k.ID)), m("identity", str(k.Identity)), m("bytes", blob(k.Bytes)))
}

func (a Agreement) row() (string, string, canonical.Value) {
	return tableAgreements, a.VersionID, obj(m("version_id", str(a.VersionID)), m("title", str(a.Title)),
		m("agreement", blob(a.Agreement)), m("added_at", num(a.AddedAt)))
}

func (c Consent) row() (string, string, canonical.Value) {
	return tableConsents, c.ID, obj(m("id", str(c.ID)), m("version_id", str(c.VersionID)), m("signer", str(c.Signer)),
		m("bytes", blob(c.Bytes)))
}

func (e LogEntry) row() (string, string, canonical.Value) {
	return tableOwnerLog, seqKey(e.Seq), obj(m("seq", num(e.Seq)), m("kind", str(e.Kind)), m("object_id", str(e.ObjectID)),
		m("audience", optStr(e.Audience)), m("agent", optStr(e.Agent)), m("not_after", optNum(e.NotAfter)),
		m("object_sha256", blob(e.ObjectSHA256)), m("prev", blob(e.Prev)), m("head", blob(e.Head)), m("at", num(e.At)))
}

func (r Revoked) row() (string, string, canonical.Value) {
	return tableRevoked, r.ID, obj(m("id", str(r.ID)), m("not_after", num(r.NotAfter)), m("revoked_at", num(r.RevokedAt)))
}

// seqKey is the primary key of a log entry as it enters the set MAC: the
// zero-padded decimal sequence number, so that sorting keys sorts entries.
func seqKey(seq int64) string {
	const width = 19
	s := []byte("0000000000000000000")
	n := seq
	for i := width - 1; i >= 0 && n > 0; i-- {
		s[i] = byte('0' + n%10)
		n /= 10
	}
	return string(s)
}

// logTag domain-separates the owner signing-log chain.
const logTag = "warded-mcp/owner-log/v1"

// LogHead returns the head of a log entry chained onto prev:
// SHA-256("warded-mcp/owner-log/v1" ‖ 0x00 ‖ prev ‖ C(entry)), where the
// entry is everything but its prev, head and MAC.
func LogHead(prev []byte, e LogEntry) []byte {
	v := obj(m("seq", num(e.Seq)), m("kind", str(e.Kind)), m("object_id", str(e.ObjectID)),
		m("audience", optStr(e.Audience)), m("agent", optStr(e.Agent)), m("not_after", optNum(e.NotAfter)),
		m("object_sha256", str(hex.EncodeToString(e.ObjectSHA256))), m("at", num(e.At)))
	h := sha256.New()
	h.Write([]byte(logTag))
	h.Write([]byte{0})
	h.Write(prev)
	h.Write(canonical.Encode(v))
	return h.Sum(nil)
}

// ZeroHead is the prev of the first entry of a new owner's log.
var ZeroHead = make([]byte, sha256.Size)

// unixEpoch is secs("1970-01-01T00:00:00Z") of RFC-0006 §4.2.
const unixEpoch = 62135596800

// UnixTime returns the Unix seconds of an RFC-0006 timestamp, and false
// when ts is not one.
func UnixTime(ts string) (int64, bool) {
	if !canonical.IsTimestamp(ts) {
		return 0, false
	}
	return canonical.Secs(ts) - unixEpoch, true
}
