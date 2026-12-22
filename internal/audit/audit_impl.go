package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/wardedhq/warded-mcp/internal/store"
)

// Limits.
const (
	// KeySize is the required HMAC key length in bytes.
	KeySize = 32
	// MaxDetailLen is the maximum detail length in bytes.
	MaxDetailLen = 2048
	maxTail      = 1000
)

// Security note: the chain detects modification, deletion inside the log,
// insertion and reordering of entries. It does NOT detect truncation of the
// tail (dropping the newest entries) or a full wipe, because nothing outside
// the database remembers the latest seq/MAC. Detecting that needs an
// external anchor (e.g. last seq+MAC kept in the keychain); future work.

const schema = `CREATE TABLE IF NOT EXISTS warded_audit (
	seq    INTEGER PRIMARY KEY,
	ts     INTEGER NOT NULL,
	kind   TEXT    NOT NULL,
	detail TEXT    NOT NULL,
	mac    BLOB    NOT NULL
)`

var knownKinds = map[string]struct{}{
	KindSendConfirmed: {},
	KindSendApproved:  {},
	KindSendDeclined:  {},
	KindSendFailed:    {},
	KindPolicyChanged: {},
	KindPaired:        {},
	KindUnpaired:      {},

	KindAuthorityChanged: {},
	KindAuthorityDenied:  {},
	KindAgentAdded:       {},
	KindAgentRevoked:     {},
	KindAuthorityPreview: {},
}

// appendMu serializes appends within the process; the IMMEDIATE transaction
// serializes them across connections.
var appendMu sync.Mutex

func newLog(ctx context.Context, st *store.Store, key []byte) (*Log, error) {
	if st == nil || st.DB == nil {
		return nil, errors.New("audit: nil store")
	}
	if len(key) != KeySize {
		return nil, fmt.Errorf("audit: key must be %d bytes", KeySize)
	}
	if _, err := st.DB.ExecContext(ctx, schema); err != nil {
		return nil, fmt.Errorf("audit: create table: %w", err)
	}
	k := make([]byte, KeySize)
	copy(k, key)
	return &Log{st: st, key: k}, nil
}

// computeMAC returns HMAC-SHA256(key, prev || be64(seq) || be64(ts) ||
// lp(kind) || lp(detail)) where lp is a big-endian uint64 length prefix.
func computeMAC(key, prev []byte, seq, ts int64, kind, detail string) []byte {
	m := hmac.New(sha256.New, key)
	var b [8]byte
	m.Write(prev)
	binary.BigEndian.PutUint64(b[:], uint64(seq))
	m.Write(b[:])
	binary.BigEndian.PutUint64(b[:], uint64(ts))
	m.Write(b[:])
	binary.BigEndian.PutUint64(b[:], uint64(len(kind)))
	m.Write(b[:])
	m.Write([]byte(kind))
	binary.BigEndian.PutUint64(b[:], uint64(len(detail)))
	m.Write(b[:])
	m.Write([]byte(detail))
	return m.Sum(nil)
}

func validKind(kind string) bool {
	_, ok := knownKinds[kind]
	return ok
}

func checkEntry(kind, detail string) error {
	if !validKind(kind) {
		return errors.New("audit: unknown entry kind")
	}
	if len(detail) > MaxDetailLen {
		return fmt.Errorf("audit: detail exceeds %d bytes", MaxDetailLen)
	}
	return nil
}

func (l *Log) append(ctx context.Context, kind, detail string) (Entry, error) {
	if err := checkEntry(kind, detail); err != nil {
		return Entry{}, err
	}

	appendMu.Lock()
	defer appendMu.Unlock()

	// LevelSerializable maps to BEGIN IMMEDIATE in the ncruces driver: the
	// write lock is taken before reading the chain head, so two appends can
	// never both build on the same previous entry.
	tx, err := l.st.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Entry{}, fmt.Errorf("audit: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	e, err := l.insert(ctx, tx, kind, detail)
	if err != nil {
		return Entry{}, err
	}
	if err := tx.Commit(); err != nil {
		return Entry{}, fmt.Errorf("audit: commit: %w", err)
	}
	return e, nil
}

func (l *Log) appendTx(ctx context.Context, tx *sql.Tx, kind, detail string) (Entry, error) {
	if tx == nil {
		return Entry{}, errors.New("audit: nil transaction")
	}
	if err := checkEntry(kind, detail); err != nil {
		return Entry{}, err
	}
	return l.insert(ctx, tx, kind, detail)
}

// insert chains a new entry onto the head read inside tx.
func (l *Log) insert(ctx context.Context, tx *sql.Tx, kind, detail string) (Entry, error) {
	var lastSeq int64
	prev := make([]byte, sha256.Size)
	row := tx.QueryRowContext(ctx, `SELECT seq, mac FROM warded_audit ORDER BY seq DESC LIMIT 1`)
	var lastMAC []byte
	switch err := row.Scan(&lastSeq, &lastMAC); {
	case errors.Is(err, sql.ErrNoRows):
		lastSeq = 0
	case err != nil:
		return Entry{}, fmt.Errorf("audit: read head: %w", err)
	default:
		prev = lastMAC
	}

	now := time.Now()
	e := Entry{
		Seq:    lastSeq + 1,
		Time:   time.Unix(0, now.UnixNano()),
		Kind:   kind,
		Detail: detail,
	}
	e.MAC = computeMAC(l.key, prev, e.Seq, now.UnixNano(), kind, detail)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO warded_audit (seq, ts, kind, detail, mac) VALUES (?, ?, ?, ?, ?)`,
		e.Seq, now.UnixNano(), kind, detail, e.MAC); err != nil {
		return Entry{}, fmt.Errorf("audit: insert: %w", err)
	}
	return e, nil
}

func (l *Log) last(ctx context.Context, kind string) (Entry, bool, error) {
	if !validKind(kind) {
		return Entry{}, false, errors.New("audit: unknown entry kind")
	}
	var (
		e  Entry
		ts int64
	)
	err := l.st.DB.QueryRowContext(ctx,
		`SELECT seq, ts, kind, detail, mac FROM warded_audit WHERE kind = ? ORDER BY seq DESC LIMIT 1`, kind).
		Scan(&e.Seq, &ts, &e.Kind, &e.Detail, &e.MAC)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, false, nil
	}
	if err != nil {
		return Entry{}, false, fmt.Errorf("audit: last: %w", err)
	}
	e.Time = time.Unix(0, ts)
	return e, true, nil
}

func (l *Log) verify(ctx context.Context) error {
	tx, err := l.st.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("audit: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT seq, ts, kind, detail, mac FROM warded_audit ORDER BY seq ASC`)
	if err != nil {
		return fmt.Errorf("audit: verify: %w", err)
	}
	defer rows.Close()

	prev := make([]byte, sha256.Size)
	want := int64(1)
	for rows.Next() {
		var (
			seq, ts      int64
			kind, detail string
			mac          []byte
		)
		if err := rows.Scan(&seq, &ts, &kind, &detail, &mac); err != nil {
			return fmt.Errorf("%w: unreadable row near seq %d: %v", ErrTampered, want, err)
		}
		if seq != want {
			return fmt.Errorf("%w: sequence gap at seq %d (found %d)", ErrTampered, want, seq)
		}
		if !validKind(kind) {
			return fmt.Errorf("%w: unknown kind at seq %d", ErrTampered, seq)
		}
		exp := computeMAC(l.key, prev, seq, ts, kind, detail)
		if !hmac.Equal(exp, mac) {
			return fmt.Errorf("%w: MAC mismatch at seq %d", ErrTampered, seq)
		}
		prev = mac
		want++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("audit: verify: %w", err)
	}
	return nil
}

func (l *Log) countSince(ctx context.Context, kind string, since time.Time) (int, error) {
	if !validKind(kind) {
		return 0, errors.New("audit: unknown entry kind")
	}
	var n int
	err := l.st.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM warded_audit WHERE kind = ? AND ts > ?`,
		kind, since.UnixNano()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("audit: count: %w", err)
	}
	return n, nil
}

// Count returns the total number of entries in the log.
func (l *Log) Count(ctx context.Context) (int64, error) {
	var n int64
	if err := l.st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM warded_audit`).Scan(&n); err != nil {
		return 0, fmt.Errorf("audit: count: %w", err)
	}
	return n, nil
}

func (l *Log) tail(ctx context.Context, n int) ([]Entry, error) {
	if n < 1 {
		n = 1
	}
	if n > maxTail {
		n = maxTail
	}
	rows, err := l.st.DB.QueryContext(ctx,
		`SELECT seq, ts, kind, detail, mac FROM warded_audit ORDER BY seq DESC LIMIT ?`, n)
	if err != nil {
		return nil, fmt.Errorf("audit: tail: %w", err)
	}
	defer rows.Close()
	out := make([]Entry, 0, n)
	for rows.Next() {
		var (
			e  Entry
			ts int64
		)
		if err := rows.Scan(&e.Seq, &ts, &e.Kind, &e.Detail, &e.MAC); err != nil {
			return nil, fmt.Errorf("audit: tail: %w", err)
		}
		e.Time = time.Unix(0, ts)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: tail: %w", err)
	}
	return out, nil
}

func (l *Log) since(ctx context.Context, prefix string, since time.Time) ([]Entry, error) {
	rows, err := l.st.DB.QueryContext(ctx,
		`SELECT seq, ts, kind, detail, mac FROM warded_audit WHERE ts >= ? AND substr(kind, 1, ?) = ? ORDER BY seq`,
		since.UnixNano(), len(prefix), prefix)
	if err != nil {
		return nil, fmt.Errorf("audit: read: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var (
			e  Entry
			ts int64
		)
		if err := rows.Scan(&e.Seq, &ts, &e.Kind, &e.Detail, &e.MAC); err != nil {
			return nil, fmt.Errorf("audit: read: %w", err)
		}
		e.Time = time.Unix(0, ts)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: read: %w", err)
	}
	return out, nil
}
