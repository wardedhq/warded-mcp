// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/wardedhq/warded-mcp/internal/store"
)

// authorityDDL creates the opt-in authority schema (store.AuthorityVersion).
// The warded_auth_* tables are MAC-bound (see mac.go); the others are
// deliberately not: request ids are single use for at most a few minutes,
// and decision records are declarations, not authority.
const authorityDDL = `
CREATE TABLE warded_auth_settings (key TEXT PRIMARY KEY, value BLOB NOT NULL, mac BLOB NOT NULL);
CREATE TABLE warded_auth_agents (
  name TEXT PRIMARY KEY, did TEXT UNIQUE NOT NULL, account TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('enabled','revoked')),
  created_at INTEGER NOT NULL, revoked_at INTEGER, mac BLOB NOT NULL);
CREATE TABLE warded_auth_delegations (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('resource','consent')),
  origin TEXT NOT NULL CHECK (origin IN ('signed','enrolled','agreement')),
  issuer TEXT NOT NULL, audience TEXT NOT NULL, agent TEXT,
  action TEXT, agreement TEXT,
  not_before INTEGER NOT NULL, not_after INTEGER NOT NULL,
  issued_at INTEGER NOT NULL, bytes BLOB NOT NULL, mac BLOB NOT NULL);
CREATE TABLE warded_auth_statuses (
  id TEXT PRIMARY KEY, issuer TEXT NOT NULL, issued_at INTEGER NOT NULL,
  bytes BLOB NOT NULL, mac BLOB NOT NULL);
CREATE TABLE warded_auth_key_events (
  id TEXT PRIMARY KEY, identity TEXT NOT NULL, bytes BLOB NOT NULL, mac BLOB NOT NULL);
CREATE TABLE warded_auth_agreements (
  version_id TEXT PRIMARY KEY, title TEXT NOT NULL, agreement BLOB NOT NULL,
  added_at INTEGER NOT NULL, mac BLOB NOT NULL);
CREATE TABLE warded_auth_consents (
  id TEXT PRIMARY KEY, version_id TEXT NOT NULL, signer TEXT NOT NULL,
  bytes BLOB NOT NULL, mac BLOB NOT NULL);
CREATE TABLE warded_auth_owner_log (
  seq INTEGER PRIMARY KEY, kind TEXT NOT NULL,
  object_id TEXT NOT NULL, audience TEXT, agent TEXT, not_after INTEGER,
  object_sha256 BLOB NOT NULL, prev BLOB NOT NULL, head BLOB NOT NULL,
  at INTEGER NOT NULL, mac BLOB NOT NULL);
CREATE TABLE warded_auth_revoked (
  id TEXT PRIMARY KEY, not_after INTEGER NOT NULL, revoked_at INTEGER NOT NULL, mac BLOB NOT NULL);

CREATE TABLE warded_request_seen (
  request_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','claimed','consumed')),
  bind BLOB, agent TEXT, created_at INTEGER NOT NULL);
CREATE INDEX warded_request_seen_exp ON warded_request_seen (expires_at);
CREATE TABLE warded_request_lwm (id INTEGER PRIMARY KEY CHECK (id = 1), lwm INTEGER NOT NULL);
CREATE TABLE warded_decisions (
  record_id TEXT PRIMARY KEY, request_id TEXT, at INTEGER NOT NULL,
  record BLOB NOT NULL, bundle_sha256 TEXT);
CREATE INDEX warded_decisions_at ON warded_decisions (at);
CREATE TABLE warded_evidence_blobs (sha256 TEXT PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE warded_request_salts (request_id TEXT PRIMARY KEY, salt BLOB NOT NULL, at INTEGER NOT NULL);
`

// ErrNotEnabled means the install never turned per-agent permissions on:
// the authority schema does not exist.
var ErrNotEnabled = errors.New("authstore: per-agent permissions are not set up in this database")

// Enable creates the authority schema and sets the database schema version
// to store.AuthorityVersion, in one IMMEDIATE transaction. It is a no-op
// on a database that already has it. Only the CLI commands that turn
// per-agent permissions on call it: older builds refuse the database
// afterwards (downgrading is not supported).
func Enable(ctx context.Context, st *store.Store) error {
	if st == nil || st.DB == nil {
		return errors.New("authstore: nil store")
	}
	tx, err := beginDurable(ctx, st.DB)
	if err != nil {
		return fmt.Errorf("authstore: enable: %w", err)
	}
	defer tx.close(ctx)
	var v int
	if err := tx.QueryRowContext(ctx, `SELECT schema_version FROM warded_meta LIMIT 1`).Scan(&v); err != nil {
		return fmt.Errorf("authstore: enable: read schema version: %w", err)
	}
	switch {
	case v == store.AuthorityVersion:
		return nil
	case v != store.AuthorityVersion-1:
		return fmt.Errorf("authstore: enable: unexpected schema version %d", v)
	}
	if _, err := tx.ExecContext(ctx, authorityDDL); err != nil {
		return fmt.Errorf("authstore: enable: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE warded_meta SET schema_version = ?`, store.AuthorityVersion); err != nil {
		return fmt.Errorf("authstore: enable: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authstore: enable: %w", err)
	}
	return nil
}

// Enabled reports whether the database has the authority schema. It reads
// only and never creates anything.
func Enabled(ctx context.Context, db *sql.DB) (bool, error) {
	if db == nil {
		return false, errors.New("authstore: nil database")
	}
	var v int
	if err := db.QueryRowContext(ctx, `SELECT schema_version FROM warded_meta LIMIT 1`).Scan(&v); err != nil {
		return false, fmt.Errorf("authstore: read schema version: %w", err)
	}
	return v >= store.AuthorityVersion, nil
}

// ResetInfo returns the agent names, sorted, and whether the owner's key is
// on this computer (LocalOwner: owner_mode key or warded), WITHOUT
// verifying the MACs: only `warded reset` uses it, to find this install's
// agent keys (named after its data directory), which it deletes anyway,
// and to say whether the owner identity is kept. It returns nothing when
// the install never turned per-agent permissions on.
func ResetInfo(ctx context.Context, db *sql.DB) (agents []string, localOwner bool, err error) {
	if ok, err := Enabled(ctx, db); err != nil || !ok {
		return nil, false, err
	}
	rows, err := db.QueryContext(ctx, `SELECT name FROM `+tableAgents+` ORDER BY name`)
	if err != nil {
		return nil, false, fmt.Errorf("authstore: list agents: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, false, fmt.Errorf("authstore: list agents: %w", err)
		}
		agents = append(agents, n)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	var mode []byte
	err = db.QueryRowContext(ctx, `SELECT value FROM `+tableSettings+` WHERE key = ?`, SettingOwnerMode).Scan(&mode)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("authstore: read owner mode: %w", err)
	}
	return agents, LocalOwner(string(mode)), nil
}

// OwnerEvents returns the did:warded identity whose key this install used
// last, whether it is the pinned owner, and the envelopes of its key events,
// WITHOUT verifying the MACs: only `warded reset` uses it, to find out
// whether the database it deletes holds the only copy of an event. The
// identity is the one of the newest key event of the owner signing log: its
// key stays in the keychain when an external owner replaces it (`owner init
// --did DID --replace`). It returns nothing when there is none.
func OwnerEvents(ctx context.Context, db *sql.DB) (owner string, pinned bool, events [][]byte, err error) {
	if ok, err := Enabled(ctx, db); err != nil || !ok {
		return "", false, nil, err
	}
	err = db.QueryRowContext(ctx, `SELECT k.identity FROM `+tableOwnerLog+` l JOIN `+tableKeyEvents+
		` k ON k.id = l.object_id WHERE l.kind = ? ORDER BY l.seq DESC LIMIT 1`, LogKeyEvent).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil, nil
	}
	if err != nil {
		return "", false, nil, fmt.Errorf("authstore: read the owner signing log: %w", err)
	}
	var v []byte
	err = db.QueryRowContext(ctx, `SELECT value FROM `+tableSettings+` WHERE key = ?`, SettingOwner).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, nil, fmt.Errorf("authstore: read the owner: %w", err)
	}
	pinned = string(v) == owner
	rows, err := db.QueryContext(ctx, `SELECT bytes FROM `+tableKeyEvents+` WHERE identity = ? ORDER BY id`, owner)
	if err != nil {
		return "", false, nil, fmt.Errorf("authstore: read the owner's key events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return "", false, nil, fmt.Errorf("authstore: read the owner's key events: %w", err)
		}
		events = append(events, b)
	}
	if err := rows.Err(); err != nil {
		return "", false, nil, fmt.Errorf("authstore: read the owner's key events: %w", err)
	}
	return owner, pinned, events, nil
}

// UnwrittenRevocation returns the status by which a replaced owner revoked
// its permissions and that was not written to a file yet
// (SettingPendingRevocation), with the name of that file, WITHOUT verifying
// the MACs: `warded reset` writes it before it deletes the database, since
// the key that signed it is gone. status is nil when there is none.
func UnwrittenRevocation(ctx context.Context, db *sql.DB) (file string, status []byte, err error) {
	if ok, err := Enabled(ctx, db); err != nil || !ok {
		return "", nil, err
	}
	var v []byte
	err = db.QueryRowContext(ctx, `SELECT value FROM `+tableSettings+` WHERE key = ?`, SettingPendingRevocation).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("authstore: read the pending revocation: %w", err)
	}
	var p PendingRevocation
	if err := json.Unmarshal(v, &p); err != nil {
		return "", nil, fmt.Errorf("authstore: read the pending revocation: %w", err)
	}
	err = db.QueryRowContext(ctx, `SELECT bytes FROM `+tableStatuses+` WHERE id = ?`, p.Status).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) { // everything it revokes ended long ago (PruneExpired)
		return "", nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("authstore: read the pending revocation: %w", err)
	}
	return p.File, status, nil
}

// RotationPending reports, WITHOUT verifying the MACs, whether a rotation
// of the owner is prepared and not committed (SettingPendingRotation):
// `warded reset` refuses then, since deleting the database would lose the
// payload while the next key waits in the keychain. It returns false when
// the install never turned per-agent permissions on.
func RotationPending(ctx context.Context, db *sql.DB) (bool, error) {
	if ok, err := Enabled(ctx, db); err != nil || !ok {
		return false, err
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tableSettings+` WHERE key = ?`,
		SettingPendingRotation).Scan(&n); err != nil {
		return false, fmt.Errorf("authstore: read the pending rotation: %w", err)
	}
	return n > 0, nil
}
