// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/ncruces/go-sqlite3"
)

// Decision records are the gateway's declarations of what it decided for
// each gated call (the record format belongs to the evidence package).
// They are written once and never changed. The bundle bytes a decision
// was verified on are stored apart, once, keyed by their SHA-256, and the
// salt of a send's arguments object is stored apart too: the database is
// encrypted, and message text is never stored by this feature.

// Decision is a stored decision record.
type Decision struct {
	RecordID     string // canonical hashref of the record
	RequestID    string // "" when the request could not be decoded
	At           int64  // Unix seconds, gateway clock
	Record       []byte // canonical bytes
	BundleSHA256 string // lowercase hex, "" when no bundle was built
}

// ErrDuplicate means a record with that id already exists.
var ErrDuplicate = errors.New("authstore: record already exists")

func isUnique(err error) bool {
	return errors.Is(err, sqlite3.CONSTRAINT_PRIMARYKEY) || errors.Is(err, sqlite3.CONSTRAINT_UNIQUE)
}

// PutDecision stores a decision record. Records are immutable: an
// existing id is ErrDuplicate.
func PutDecision(ctx context.Context, x Execer, d Decision) error {
	if d.RecordID == "" || len(d.Record) == 0 {
		return errors.New("authstore: empty decision record")
	}
	if _, err := x.ExecContext(ctx, `INSERT INTO warded_decisions (record_id, request_id, at, record, bundle_sha256)
VALUES (?, ?, ?, ?, ?)`, d.RecordID, nullStr(d.RequestID), d.At, d.Record, nullStr(d.BundleSHA256)); err != nil {
		if isUnique(err) {
			return ErrDuplicate
		}
		return fmt.Errorf("authstore: store decision: %w", err)
	}
	return nil
}

// BlobSHA256 returns the key of blob bytes: the lowercase hex SHA-256.
func BlobSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PutBlob stores evidence bytes once and returns their key.
func PutBlob(ctx context.Context, x Execer, b []byte) (string, error) {
	key := BlobSHA256(b)
	if _, err := x.ExecContext(ctx, `INSERT INTO warded_evidence_blobs (sha256, bytes) VALUES (?, ?)
ON CONFLICT (sha256) DO NOTHING`, key, b); err != nil {
		return "", fmt.Errorf("authstore: store evidence: %w", err)
	}
	return key, nil
}

// Blob returns stored evidence bytes; sql.ErrNoRows when absent. The
// bytes are checked against their key.
func Blob(ctx context.Context, x Execer, key string) ([]byte, error) {
	var b []byte
	if err := x.QueryRowContext(ctx, `SELECT bytes FROM warded_evidence_blobs WHERE sha256 = ?`, key).Scan(&b); err != nil {
		return nil, err
	}
	if BlobSHA256(b) != key {
		return nil, fmt.Errorf("authstore: evidence %s does not match its hash", key)
	}
	return b, nil
}

// PutSalt stores the salt of a send's arguments object.
func PutSalt(ctx context.Context, x Execer, requestID string, salt []byte, at int64) error {
	if _, err := x.ExecContext(ctx, `INSERT INTO warded_request_salts (request_id, salt, at) VALUES (?, ?, ?)
ON CONFLICT (request_id) DO NOTHING`, requestID, salt, at); err != nil {
		return fmt.Errorf("authstore: store salt: %w", err)
	}
	return nil
}

// Salt returns the stored salt of a request; sql.ErrNoRows when absent.
func Salt(ctx context.Context, x Execer, requestID string) ([]byte, error) {
	var b []byte
	err := x.QueryRowContext(ctx, `SELECT salt FROM warded_request_salts WHERE request_id = ?`, requestID).Scan(&b)
	return b, err
}

// Decisions returns the records made at or after since, oldest first.
func Decisions(ctx context.Context, x Execer, since int64) ([]Decision, error) {
	rows, err := x.QueryContext(ctx, `SELECT record_id, request_id, at, record, bundle_sha256 FROM warded_decisions
WHERE at >= ? ORDER BY at, rowid`, since)
	if err != nil {
		return nil, fmt.Errorf("authstore: read decisions: %w", err)
	}
	defer rows.Close()
	var out []Decision
	for rows.Next() {
		var (
			d        Decision
			req, sha sql.NullString
		)
		if err := rows.Scan(&d.RecordID, &req, &d.At, &d.Record, &sha); err != nil {
			return nil, fmt.Errorf("authstore: read decisions: %w", err)
		}
		d.RequestID, d.BundleSHA256 = req.String, sha.String
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authstore: read decisions: %w", err)
	}
	return out, nil
}

// PruneRecords deletes the decision records and salts older than before
// (Unix seconds), then the evidence no remaining record refers to. Call it
// with the policy's retention; with no retention, never.
func PruneRecords(ctx context.Context, x Execer, before int64) error {
	for _, q := range []string{
		`DELETE FROM warded_decisions WHERE at < ?`,
		`DELETE FROM warded_request_salts WHERE at < ?`,
	} {
		if _, err := x.ExecContext(ctx, q, before); err != nil {
			return fmt.Errorf("authstore: prune records: %w", err)
		}
	}
	if _, err := x.ExecContext(ctx, `DELETE FROM warded_evidence_blobs WHERE sha256 NOT IN
(SELECT bundle_sha256 FROM warded_decisions WHERE bundle_sha256 IS NOT NULL)`); err != nil {
		return fmt.Errorf("authstore: prune records: %w", err)
	}
	return nil
}
