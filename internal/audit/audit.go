// Package audit is an append-only, HMAC-chained log of security-relevant
// events (confirmed sends, declined sends, policy changes, pairing), stored
// in the encrypted database. Each entry's MAC covers the previous MAC, so
// any modification or reordering is detected by Verify.
package audit

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/wardedhq/warded-mcp/internal/store"
)

// Kinds of audit entries.
const (
	KindSendConfirmed = "send.confirmed"
	// KindSendApproved is written after the human approved a message and
	// before it is handed to WhatsApp; sending is refused if it cannot be
	// written. Rate limits count it, so a message whose outcome could not
	// be recorded still counts.
	KindSendApproved  = "send.approved"
	KindSendDeclined  = "send.declined"
	KindSendFailed    = "send.failed"
	KindPolicyChanged = "policy.changed"
	KindPaired        = "device.paired"
	KindUnpaired      = "device.unpaired"
)

// Kinds of per-agent permission entries (M5). They are only written once
// an install opted in (the authority schema exists), so a database used
// only without per-agent permissions keeps the kinds above, and an older
// build, which refuses the opted-in schema version first, never meets
// them.
const (
	// KindAuthorityChanged is written with every change of the authority
	// tables, in the same transaction; their MAC is bound to its seq.
	KindAuthorityChanged = "authority.changed"
	// KindAuthorityDenied records a gated call refused (rate-capped).
	KindAuthorityDenied = "authority.denied"
	KindAgentAdded      = "agent.added"
	KindAgentRevoked    = "agent.revoked"
)

// KindAuthorityPreview records a call that preview mode checked and that
// require mode would have refused, with the same detail and the same cap
// as authority.denied; the call itself ran under the off-mode rules. It is
// also written, with unchecked=N, for calls that preview could not check.
// Builds before preview mode do not know this kind: their audit check
// fails on it, so they serve read-only, as they refuse the policy that
// holds preview.
const KindAuthorityPreview = "authority.preview"

// ErrTampered means the chain does not verify.
var ErrTampered = errors.New("audit: log chain verification failed")

// Entry is one audit record. Detail must never contain message bodies;
// store a hash of the text instead.
type Entry struct {
	Seq    int64
	Time   time.Time
	Kind   string
	Detail string
	MAC    []byte
}

// Log is the audit log.
type Log struct {
	st  *store.Store
	key []byte
}

// New returns a Log using key (derive it with keystore.SubKey(master, "audit")).
// It creates its table if needed.
func New(ctx context.Context, st *store.Store, key []byte) (*Log, error) { return newLog(ctx, st, key) }

// Append adds an entry and returns it.
func (l *Log) Append(ctx context.Context, kind, detail string) (Entry, error) {
	return l.append(ctx, kind, detail)
}

// AppendTx adds an entry inside the caller's write transaction (which must
// have been started with BEGIN IMMEDIATE, the store's default), so the entry
// and the caller's other writes commit or roll back together.
func (l *Log) AppendTx(ctx context.Context, tx *sql.Tx, kind, detail string) (Entry, error) {
	return l.appendTx(ctx, tx, kind, detail)
}

// Last returns the newest entry of kind, and false when there is none.
func (l *Log) Last(ctx context.Context, kind string) (Entry, bool, error) {
	return l.last(ctx, kind)
}

// Verify checks the whole chain and returns ErrTampered on mismatch.
func (l *Log) Verify(ctx context.Context) error { return l.verify(ctx) }

// CountSince counts entries of kind newer than since (used for rate limits).
func (l *Log) CountSince(ctx context.Context, kind string, since time.Time) (int, error) {
	return l.countSince(ctx, kind, since)
}

// Tail returns the last n entries, newest first.
func (l *Log) Tail(ctx context.Context, n int) ([]Entry, error) { return l.tail(ctx, n) }

// Since returns the entries of kinds starting with prefix written at or
// after since, oldest first (evidence export). Entries are returned as
// stored; Verify checks the chain.
func (l *Log) Since(ctx context.Context, prefix string, since time.Time) ([]Entry, error) {
	return l.since(ctx, prefix, since)
}
