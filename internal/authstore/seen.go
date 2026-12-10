// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/wardedhq/warded/protocol/request"
)

// Single use of requests (RFC-0007 §11.4). A request id is recorded once it
// passed every other check, so garbage can never fill the table, and is
// kept until expires_at plus the verifier's allowance: after that the
// verifier itself refuses the request as expired. The low-water mark is
// the greatest expires_at pruned so far; a request that expires at or
// before it is refused even though its row is gone. The mark is never
// lowered, so a clock stepped back cannot revive a pruned request.
//
// These tables are deliberately not MAC-bound: deleting a row can at most
// let a request be presented again within its few minutes of lifetime,
// and every presentation still needs the human's confirmation for a send.

// Seen states.
const (
	// SeenPending is a multi-round-trip first presentation, bound to the
	// hash of the request state it was answered with.
	SeenPending = "pending"
	// SeenClaimed is a confirmation in progress.
	SeenClaimed = "claimed"
	// SeenConsumed is used: executed, declined, refused or a read.
	SeenConsumed = "consumed"
)

// seenGrace is how long a row is kept after the request's expires_at.
const seenGrace = request.Allowance

// ErrReplay means the request was already presented (or expired before
// the low-water mark): it must be refused with E_REQ_REPLAY.
var ErrReplay = errors.New("authstore: the request was already used")

// Execer is the part of *sql.DB and *sql.Tx the single-use and record
// functions need, so that callers can combine them with their own writes
// in one transaction.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// LowWaterMark returns the greatest expires_at pruned so far (0: none).
func LowWaterMark(ctx context.Context, x Execer) (int64, error) {
	var lwm int64
	switch err := x.QueryRowContext(ctx, `SELECT lwm FROM warded_request_lwm WHERE id = 1`).Scan(&lwm); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("authstore: read low-water mark: %w", err)
	}
	return lwm, nil
}

// SeenState returns the state of a request id, "" when it is not recorded.
func SeenState(ctx context.Context, x Execer, id string) (string, error) {
	var state string
	switch err := x.QueryRowContext(ctx, `SELECT state FROM warded_request_seen WHERE request_id = ?`, id).Scan(&state); {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("authstore: read request state: %w", err)
	}
	return state, nil
}

// CheckFresh returns ErrReplay if a first presentation of the request must
// be refused: it expires at or before the low-water mark, or it is
// recorded in any state. It writes nothing.
func CheckFresh(ctx context.Context, x Execer, id string, expiresAt int64) error {
	lwm, err := LowWaterMark(ctx, x)
	if err != nil {
		return err
	}
	if expiresAt <= lwm {
		return ErrReplay
	}
	state, err := SeenState(ctx, x, id)
	if err != nil {
		return err
	}
	if state != "" {
		return ErrReplay
	}
	return nil
}

// PruneSeen deletes the rows whose expires_at plus the allowance is before
// now and raises the low-water mark to the greatest expires_at deleted.
func PruneSeen(ctx context.Context, x Execer, now int64) error {
	var maxExp sql.NullInt64
	cutoff := now - seenGrace
	if err := x.QueryRowContext(ctx, `SELECT MAX(expires_at) FROM warded_request_seen WHERE expires_at < ?`, cutoff).
		Scan(&maxExp); err != nil {
		return fmt.Errorf("authstore: prune requests: %w", err)
	}
	if !maxExp.Valid {
		return nil
	}
	if _, err := x.ExecContext(ctx, `DELETE FROM warded_request_seen WHERE expires_at < ?`, cutoff); err != nil {
		return fmt.Errorf("authstore: prune requests: %w", err)
	}
	if _, err := x.ExecContext(ctx, `INSERT INTO warded_request_lwm (id, lwm) VALUES (1, ?)
ON CONFLICT (id) DO UPDATE SET lwm = MAX(lwm, excluded.lwm)`, maxExp.Int64); err != nil {
		return fmt.Errorf("authstore: raise low-water mark: %w", err)
	}
	return nil
}

// InsertSeen prunes, then records a first presentation of a request in
// state (SeenPending with bind, SeenClaimed or SeenConsumed). It returns
// ErrReplay, writing nothing more, when the request expires at or before
// the low-water mark or is already recorded. Run it in the transaction
// that also writes the decision record.
func InsertSeen(ctx context.Context, x Execer, id string, expiresAt int64, state string, bind []byte, agent string, now int64) error {
	switch state {
	case SeenPending:
		if len(bind) == 0 {
			return errors.New("authstore: a pending request needs its binding")
		}
	case SeenClaimed, SeenConsumed:
		bind = nil
	default:
		return fmt.Errorf("authstore: invalid request state %q", state)
	}
	if err := PruneSeen(ctx, x, now); err != nil {
		return err
	}
	if err := CheckFresh(ctx, x, id, expiresAt); err != nil {
		return err
	}
	if _, err := x.ExecContext(ctx, `INSERT INTO warded_request_seen (request_id, expires_at, state, bind, agent, created_at)
VALUES (?, ?, ?, ?, ?, ?)`, id, expiresAt, state, bind, nullStr(agent), now); err != nil {
		if isUnique(err) {
			return ErrReplay
		}
		return fmt.Errorf("authstore: record request: %w", err)
	}
	return nil
}

// ClaimPending moves a pending request to claimed, if it is pending under
// bind (the hash of the request state presented with the retry). Exactly
// one row must change: anything else is ErrReplay.
func ClaimPending(ctx context.Context, x Execer, id string, bind []byte) error {
	if len(bind) == 0 {
		return ErrReplay
	}
	return transition(ctx, x, `UPDATE warded_request_seen SET state = 'claimed'
WHERE request_id = ? AND state = 'pending' AND bind = ?`, id, bind)
}

// ConsumePending moves a pending request to consumed, if it is pending
// under bind: a retry that carried the human's answer was refused, and the
// request must never reach a human again (RFC-0007 §11.4). Exactly one row
// must change: anything else is ErrReplay.
func ConsumePending(ctx context.Context, x Execer, id string, bind []byte) error {
	if len(bind) == 0 {
		return ErrReplay
	}
	return transition(ctx, x, `UPDATE warded_request_seen SET state = 'consumed'
WHERE request_id = ? AND state = 'pending' AND bind = ?`, id, bind)
}

// ConsumeClaimed moves a claimed request to consumed. Exactly one row must
// change: anything else (already consumed by a concurrent approval, for
// example) is ErrReplay and the action must not run.
func ConsumeClaimed(ctx context.Context, x Execer, id string) error {
	return transition(ctx, x, `UPDATE warded_request_seen SET state = 'consumed'
WHERE request_id = ? AND state = 'claimed'`, id)
}

// Consume moves a recorded request to consumed whatever its state
// (declined, expired, refused after a confirmation). It returns ErrReplay
// when the request is not recorded.
func Consume(ctx context.Context, x Execer, id string) error {
	return transition(ctx, x, `UPDATE warded_request_seen SET state = 'consumed' WHERE request_id = ?`, id)
}

func transition(ctx context.Context, x Execer, q string, args ...any) error {
	res, err := x.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("authstore: update request state: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("authstore: update request state: %w", err)
	}
	if n != 1 {
		return ErrReplay
	}
	return nil
}
