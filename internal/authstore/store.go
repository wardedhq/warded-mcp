// SPDX-License-Identifier: GPL-3.0-or-later

// Package authstore holds the opt-in per-agent permission data of an
// install (warded/0.7 resource delegations, statuses, key events,
// agreements, the owner signing log and the enrolled agents), its
// integrity MACs, and the single-use and decision records of the gate.
//
// Nothing here is created unless the user turns per-agent permissions on
// from the command line (Enable): an install that never does keeps the
// exact database of earlier versions. Only the command line writes the
// MAC-bound tables; the gateway only reads them, through Snapshot.
package authstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wardedhq/warded/protocol/canonical"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// keyPurpose derives the authority MAC key from the master key.
const keyPurpose = "authority"

// Store is the authority data of one database.
type Store struct {
	st  *store.Store
	lg  *audit.Log
	key []byte
}

// New returns the authority store of st. The audit log carries the
// authority.changed entries the set MAC is bound to; master is the
// database master key (the MAC key is derived from it).
func New(st *store.Store, lg *audit.Log, master []byte) (*Store, error) {
	if st == nil || st.DB == nil || lg == nil {
		return nil, errors.New("authstore: missing store or audit log")
	}
	key, err := keystore.SubKey(master, keyPurpose)
	if err != nil {
		return nil, fmt.Errorf("authstore: %w", err)
	}
	return &Store{st: st, lg: lg, key: key}, nil
}

// DB returns the underlying database.
func (s *Store) DB() *sql.DB { return s.st.DB }

// tableSpec describes a MAC-bound table.
type tableSpec struct {
	name string
	pk   string
	cols []string // without mac
}

var specs = []tableSpec{
	{tableSettings, "key", []string{"key", "value"}},
	{tableAgents, "name", []string{"name", "did", "account", "status", "created_at", "revoked_at"}},
	{tableDelegations, "id", []string{"id", "kind", "origin", "issuer", "audience", "agent", "action", "agreement",
		"not_before", "not_after", "issued_at", "bytes"}},
	{tableStatuses, "id", []string{"id", "issuer", "issued_at", "bytes"}},
	{tableKeyEvents, "id", []string{"id", "identity", "bytes"}},
	{tableAgreements, "version_id", []string{"version_id", "title", "agreement", "added_at"}},
	{tableConsents, "id", []string{"id", "version_id", "signer", "bytes"}},
	{tableOwnerLog, "seq", []string{"seq", "kind", "object_id", "audience", "agent", "not_after",
		"object_sha256", "prev", "head", "at"}},
	{tableRevoked, "id", []string{"id", "not_after", "revoked_at"}},
}

func spec(table string) tableSpec {
	for _, t := range specs {
		if t.name == table {
			return t
		}
	}
	panic("authstore: unknown table " + table)
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullInt(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}

// args returns the column values of a row, in spec order.
func args(r record) []any {
	switch v := r.(type) {
	case Setting:
		return []any{v.Key, v.Value}
	case Agent:
		return []any{v.Name, v.DID, v.Account, v.Status, v.CreatedAt, nullInt(v.RevokedAt)}
	case Delegation:
		return []any{v.ID, v.Kind, v.Origin, v.Issuer, v.Audience, nullStr(v.Agent), nullStr(v.Action),
			nullStr(v.Agreement), v.NotBefore, v.NotAfter, v.IssuedAt, v.Bytes}
	case Status:
		return []any{v.ID, v.Issuer, v.IssuedAt, v.Bytes}
	case KeyEvent:
		return []any{v.ID, v.Identity, v.Bytes}
	case Agreement:
		return []any{v.VersionID, v.Title, v.Agreement, v.AddedAt}
	case Consent:
		return []any{v.ID, v.VersionID, v.Signer, v.Bytes}
	case LogEntry:
		return []any{v.Seq, v.Kind, v.ObjectID, nullStr(v.Audience), nullStr(v.Agent), nullInt(v.NotAfter),
			v.ObjectSHA256, v.Prev, v.Head, v.At}
	case Revoked:
		return []any{v.ID, v.NotAfter, v.RevokedAt}
	}
	panic(fmt.Sprintf("authstore: unknown row type %T", r))
}

// record is a row of a MAC-bound table.
type record interface {
	row() (table, pk string, v canonical.Value)
}

// put writes r with its row MAC. Log entries are append-only; other rows
// are inserted or replaced by primary key.
func put(ctx context.Context, tx *sql.Tx, key []byte, r record) error {
	table, _, v := r.row()
	t := spec(table)
	mac := rowMAC(key, table, v)
	cols := append(slices.Clone(t.cols), "mac")
	q := "INSERT INTO " + table + " (" + strings.Join(cols, ", ") + ") VALUES (" +
		strings.TrimSuffix(strings.Repeat("?, ", len(cols)), ", ") + ")"
	if table != tableOwnerLog {
		set := make([]string, 0, len(cols)-1)
		for _, c := range cols {
			if c != t.pk {
				set = append(set, c+" = excluded."+c)
			}
		}
		q += " ON CONFLICT (" + t.pk + ") DO UPDATE SET " + strings.Join(set, ", ")
	}
	if _, err := tx.ExecContext(ctx, q, append(args(r), mac)...); err != nil {
		return fmt.Errorf("authstore: write %s: %w", table, err)
	}
	return nil
}

// del deletes the row of table with primary key pk.
func del(ctx context.Context, tx *sql.Tx, table string, pk any) error {
	t := spec(table)
	if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+t.pk+" = ?", pk); err != nil {
		return fmt.Errorf("authstore: delete from %s: %w", table, err)
	}
	return nil
}

// queryer is the read part of *sql.Tx.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// load reads and verifies every MAC-bound row, then the set MAC, inside q
// (one transaction). It returns ErrTampered on any mismatch.
func (s *Store) load(ctx context.Context, q queryer) (*Snapshot, error) {
	snap := &Snapshot{Settings: map[string][]byte{}}
	var refs []rowRef
	check := func(r record, mac []byte) error {
		table, pk, v := r.row()
		if !hmac.Equal(mac, rowMAC(s.key, table, v)) {
			return ErrTampered
		}
		refs = append(refs, rowRef{table: table, pk: pk, mac: mac})
		return nil
	}
	for _, t := range specs {
		rows, err := q.QueryContext(ctx, "SELECT "+strings.Join(t.cols, ", ")+", mac FROM "+t.name+" ORDER BY "+t.pk)
		if err != nil {
			return nil, fmt.Errorf("authstore: read %s: %w", t.name, err)
		}
		err = scanTable(rows, t.name, snap, check)
		if cerr := rows.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			if errors.Is(err, ErrTampered) {
				return nil, err
			}
			return nil, fmt.Errorf("authstore: read %s: %w", t.name, err)
		}
	}
	var newest int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM warded_audit WHERE kind = ?`,
		audit.KindAuthorityChanged).Scan(&newest); err != nil {
		return nil, fmt.Errorf("authstore: read audit: %w", err)
	}
	var stored []byte
	switch err := q.QueryRowContext(ctx, `SELECT value FROM warded_settings WHERE key = ?`, SetMACSetting).Scan(&stored); {
	case errors.Is(err, sql.ErrNoRows):
		// Never changed: no authority.changed entry and no row at all.
		if newest != 0 || len(refs) != 0 {
			return nil, ErrTampered
		}
		return snap, nil
	case err != nil:
		return nil, fmt.Errorf("authstore: read set MAC: %w", err)
	}
	seq, mac, ok := decodeSetMAC(stored)
	if !ok || seq != newest || !hmac.Equal(mac, setMAC(s.key, seq, refs)) {
		return nil, ErrTampered
	}
	snap.Seq = seq
	if err := snap.checkLog(); err != nil {
		return nil, err
	}
	return snap, nil
}

// scanTable reads the rows of one table into snap.
func scanTable(rows *sql.Rows, table string, snap *Snapshot, check func(record, []byte) error) error {
	for rows.Next() {
		var (
			r   record
			mac []byte
			err error
		)
		switch table {
		case tableSettings:
			var v Setting
			err = rows.Scan(&v.Key, &v.Value, &mac)
			r = v
			if err == nil {
				snap.Settings[v.Key] = v.Value
			}
		case tableAgents:
			var v Agent
			var revoked sql.NullInt64
			err = rows.Scan(&v.Name, &v.DID, &v.Account, &v.Status, &v.CreatedAt, &revoked, &mac)
			v.RevokedAt = revoked.Int64
			r = v
			snap.Agents = append(snap.Agents, v)
		case tableDelegations:
			var v Delegation
			var agent, action, agreement sql.NullString
			err = rows.Scan(&v.ID, &v.Kind, &v.Origin, &v.Issuer, &v.Audience, &agent, &action, &agreement,
				&v.NotBefore, &v.NotAfter, &v.IssuedAt, &v.Bytes, &mac)
			v.Agent, v.Action, v.Agreement = agent.String, action.String, agreement.String
			r = v
			snap.Delegations = append(snap.Delegations, v)
		case tableStatuses:
			var v Status
			err = rows.Scan(&v.ID, &v.Issuer, &v.IssuedAt, &v.Bytes, &mac)
			r = v
			snap.Statuses = append(snap.Statuses, v)
		case tableKeyEvents:
			var v KeyEvent
			err = rows.Scan(&v.ID, &v.Identity, &v.Bytes, &mac)
			r = v
			snap.KeyEvents = append(snap.KeyEvents, v)
		case tableAgreements:
			var v Agreement
			err = rows.Scan(&v.VersionID, &v.Title, &v.Agreement, &v.AddedAt, &mac)
			r = v
			snap.Agreements = append(snap.Agreements, v)
		case tableConsents:
			var v Consent
			err = rows.Scan(&v.ID, &v.VersionID, &v.Signer, &v.Bytes, &mac)
			r = v
			snap.Consents = append(snap.Consents, v)
		case tableOwnerLog:
			var v LogEntry
			var audience, agent sql.NullString
			var notAfter sql.NullInt64
			err = rows.Scan(&v.Seq, &v.Kind, &v.ObjectID, &audience, &agent, &notAfter, &v.ObjectSHA256,
				&v.Prev, &v.Head, &v.At, &mac)
			v.Audience, v.Agent, v.NotAfter = audience.String, agent.String, notAfter.Int64
			r = v
			snap.Log = append(snap.Log, v)
		case tableRevoked:
			var v Revoked
			err = rows.Scan(&v.ID, &v.NotAfter, &v.RevokedAt, &mac)
			r = v
			snap.Revoked = append(snap.Revoked, v)
		}
		if err != nil {
			return err
		}
		if err := check(r, mac); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Snapshot reads every authority row in one read transaction and verifies
// the row MACs, the set MAC and its binding to the newest authority.changed
// audit entry, and the owner signing-log chain. Any mismatch is
// ErrTampered: the caller must fail closed. It returns ErrNotEnabled when
// the install never turned per-agent permissions on.
func (s *Store) Snapshot(ctx context.Context) (*Snapshot, error) {
	tx, err := s.st.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("authstore: snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := requireEnabled(ctx, tx); err != nil {
		return nil, err
	}
	return s.load(ctx, tx)
}

func requireEnabled(ctx context.Context, q queryer) error {
	var v int
	if err := q.QueryRowContext(ctx, `SELECT schema_version FROM warded_meta LIMIT 1`).Scan(&v); err != nil {
		return fmt.Errorf("authstore: read schema version: %w", err)
	}
	if v < store.AuthorityVersion {
		return ErrNotEnabled
	}
	return nil
}

// Tx is a write transaction on the authority tables, opened by Update.
type Tx struct {
	ctx     context.Context
	s       *Store
	tx      *sql.Tx
	changed bool
	// Before is the verified state at the start of the transaction. It is
	// not updated by the writes of this transaction.
	Before *Snapshot
	// Detail is the detail of the authority.changed entry: Update's, unless
	// fn sets another one (it names what fn built from Before).
	Detail string
}

// SQL returns the underlying transaction, for the caller's own writes that
// must commit with the authority change (not for MAC-bound tables).
func (t *Tx) SQL() *sql.Tx { return t.tx }

func (t *Tx) put(r record) error {
	t.changed = true
	return put(t.ctx, t.tx, t.s.key, r)
}

// PutSetting writes an authority setting.
func (t *Tx) PutSetting(key string, value []byte) error {
	return t.put(Setting{Key: key, Value: value})
}

// DeleteSetting deletes an authority setting.
func (t *Tx) DeleteSetting(key string) error {
	t.changed = true
	return del(t.ctx, t.tx, tableSettings, key)
}

// PutAgent inserts or replaces an agent.
func (t *Tx) PutAgent(a Agent) error { return t.put(a) }

// PutDelegation inserts or replaces a delegation.
func (t *Tx) PutDelegation(d Delegation) error { return t.put(d) }

// PutStatus inserts or replaces a status.
func (t *Tx) PutStatus(st Status) error { return t.put(st) }

// PutKeyEvent inserts or replaces a key event.
func (t *Tx) PutKeyEvent(k KeyEvent) error { return t.put(k) }

// PutAgreement inserts or replaces an agreement.
func (t *Tx) PutAgreement(a Agreement) error { return t.put(a) }

// PutConsent inserts or replaces a consent.
func (t *Tx) PutConsent(c Consent) error { return t.put(c) }

// PutRevoked records a revoked delegation id.
func (t *Tx) PutRevoked(r Revoked) error { return t.put(r) }

// DeleteDelegation deletes a delegation.
func (t *Tx) DeleteDelegation(id string) error {
	t.changed = true
	return del(t.ctx, t.tx, tableDelegations, id)
}

// DeleteStatus deletes a status.
func (t *Tx) DeleteStatus(id string) error {
	t.changed = true
	return del(t.ctx, t.tx, tableStatuses, id)
}

// DeleteRevoked deletes a revoked id (once its delegation has expired).
func (t *Tx) DeleteRevoked(id string) error {
	t.changed = true
	return del(t.ctx, t.tx, tableRevoked, id)
}

// DeleteAgreement deletes an agreement version.
func (t *Tx) DeleteAgreement(versionID string) error {
	t.changed = true
	return del(t.ctx, t.tx, tableAgreements, versionID)
}

// DeleteConsent deletes a consent.
func (t *Tx) DeleteConsent(id string) error {
	t.changed = true
	return del(t.ctx, t.tx, tableConsents, id)
}

// AppendLog chains e onto the newest owner signing-log entry (the one
// written last in this transaction, or the stored head) and writes it. Seq,
// Prev and Head are set here.
func (t *Tx) AppendLog(e LogEntry) (LogEntry, error) {
	var (
		last int64
		prev []byte
	)
	switch err := t.tx.QueryRowContext(t.ctx, `SELECT seq, head FROM warded_auth_owner_log ORDER BY seq DESC LIMIT 1`).
		Scan(&last, &prev); {
	case errors.Is(err, sql.ErrNoRows):
		prev = ZeroHead
	case err != nil:
		return LogEntry{}, fmt.Errorf("authstore: read log head: %w", err)
	}
	if e.Kind == LogAdopt {
		if last != 0 {
			return LogEntry{}, errors.New("authstore: an adopt entry must start the log")
		}
		if len(e.Prev) != len(ZeroHead) {
			return LogEntry{}, errors.New("authstore: an adopt entry needs the adopted head")
		}
		prev = e.Prev
	}
	e.Seq = last + 1
	e.Prev = bytes.Clone(prev)
	e.Head = LogHead(e.Prev, e)
	if err := t.put(e); err != nil {
		return LogEntry{}, err
	}
	return e, nil
}

// Audit appends an audit entry inside the transaction.
func (t *Tx) Audit(kind, detail string) error {
	if _, err := t.s.lg.AppendTx(t.ctx, t.tx, kind, detail); err != nil {
		return fmt.Errorf("authstore: audit: %w", err)
	}
	return nil
}

// Update runs fn in one IMMEDIATE transaction, after verifying the stored
// state (a tampered state is never re-signed). If fn wrote any authority
// row, an authority.changed audit entry with detail is appended and the
// set MAC is bound to it. Nothing is written if fn returns an error. When
// Update returns nil, what fn wrote is on the disk (see durableTx).
func (s *Store) Update(ctx context.Context, detail string, fn func(*Tx) error) error {
	tx, err := beginDurable(ctx, s.st.DB)
	if err != nil {
		return fmt.Errorf("authstore: update: %w", err)
	}
	defer tx.close(ctx)
	if err := requireEnabled(ctx, tx.Tx); err != nil {
		return err
	}
	before, err := s.load(ctx, tx.Tx)
	if err != nil {
		return err
	}
	t := &Tx{ctx: ctx, s: s, tx: tx.Tx, Before: before, Detail: detail}
	if err := fn(t); err != nil {
		return err
	}
	if t.changed {
		if err := s.rebind(ctx, tx.Tx, t.Detail); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("authstore: update: %w", err)
	}
	return nil
}

// rebind appends authority.changed and stores the set MAC bound to it.
func (s *Store) rebind(ctx context.Context, tx *sql.Tx, detail string) error {
	var refs []rowRef
	for _, t := range specs {
		rows, err := tx.QueryContext(ctx, "SELECT "+t.pk+", mac FROM "+t.name)
		if err != nil {
			return fmt.Errorf("authstore: rebind: %w", err)
		}
		for rows.Next() {
			var (
				pk  any
				mac []byte
			)
			if err := rows.Scan(&pk, &mac); err != nil {
				_ = rows.Close()
				return fmt.Errorf("authstore: rebind: %w", err)
			}
			refs = append(refs, rowRef{table: t.name, pk: pkString(t.name, pk), mac: mac})
		}
		err = rows.Err()
		if cerr := rows.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("authstore: rebind: %w", err)
		}
	}
	e, err := s.lg.AppendTx(ctx, tx, audit.KindAuthorityChanged, detail)
	if err != nil {
		return fmt.Errorf("authstore: rebind: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO warded_settings (key, value) VALUES (?, ?)
ON CONFLICT (key) DO UPDATE SET value = excluded.value`, SetMACSetting, encodeSetMAC(e.Seq, setMAC(s.key, e.Seq, refs))); err != nil {
		return fmt.Errorf("authstore: rebind: %w", err)
	}
	return nil
}

// pkString renders a scanned primary key as it enters the set MAC (the
// same string as the row's own row() key).
func pkString(table string, pk any) string {
	switch v := pk.(type) {
	case int64:
		if table == tableOwnerLog {
			return seqKey(v)
		}
		return fmt.Sprint(v)
	case []byte:
		return string(v)
	case string:
		return v
	}
	return fmt.Sprint(pk)
}
