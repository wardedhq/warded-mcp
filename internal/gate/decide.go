// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Decisions are recorded with the single-use transition they go with, in
// one transaction: a request is never consumed without its record, nor
// recorded as executed without being consumed. Refusals before any human
// was asked are rate-capped per agent (records and audit entries alike);
// everything after a human's answer is always recorded.

// record returns the decision record of d with outcome.
func (g *Gate) record(d *Decision, outcome string) evidence.Record {
	mode := d.Mode
	if mode == "" {
		mode = evidence.ModeRequire
	}
	r := evidence.Record{
		At: d.At, Gateway: g.gateway, Owner: d.Owner, Agent: d.AgentDID, Tool: d.Tool,
		Mode: mode, Phase: string(d.Phase), RequestID: d.RequestID, Outcome: outcome,
	}
	if d.Bundle != nil {
		r.BundleSHA256 = authstore.BlobSHA256(d.Bundle)
	}
	if d.Result != nil {
		r.Verdict = d.Result.Verdict
		if d.Result.Error != nil {
			r.Error = *d.Result.Error
		}
	}
	if slices.Contains(profile.GatewayCodes, d.Code) {
		r.GatewayCode = d.Code
	}
	return r
}

// putRecord stores the bundle of d and its record with outcome, inside x.
// The same record stored twice (an identical refusal in the same second)
// is kept once.
func (g *Gate) putRecord(ctx context.Context, x authstore.Execer, d *Decision, outcome string) (string, error) {
	if d.Bundle != nil {
		if _, err := authstore.PutBlob(ctx, x, d.Bundle); err != nil {
			return "", err
		}
	}
	r := g.record(d, outcome)
	id := r.ID()
	err := authstore.PutDecision(ctx, x, authstore.Decision{
		RecordID: id, RequestID: d.RequestID, At: d.At.Unix(), Record: r.Encode(), BundleSHA256: r.BundleSHA256,
	})
	if err != nil && !errors.Is(err, authstore.ErrDuplicate) {
		return "", err
	}
	return id, nil
}

// inTx runs fn in one IMMEDIATE transaction.
func (g *Gate) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := g.db.BeginTx(ctx, nil) // _txlock=immediate
	if err != nil {
		return fmt.Errorf("gate: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("gate: commit: %w", err)
	}
	return nil
}

// deniedDetail is the detail of an authority.denied entry, and of an
// authority.preview entry. It names the agent only when the request's
// signature verified and its issuer is enrolled.
func deniedDetail(d *Decision, recordID string, extra ...string) string {
	parts := []string{"code=" + d.Code, "tool=" + d.Tool, "agent=" + orDash(d.Agent), "phase=" + string(d.Phase),
		"request=" + orDash(d.RequestID), "record=" + orDash(recordID)}
	return strings.Join(append(parts, extra...), " ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// limitKey is the rate-cap bucket of d: the enrolled agent that signed
// the request, or one bucket for everything else (so that made-up
// identities cannot multiply the cap).
func (d *Decision) limitKey() string {
	if d.Agent == "" {
		return ""
	}
	return d.AgentDID
}

// Refuse records a refusal made before any human was asked: the request
// is consumed if this call claimed it (and, for a lifetime refusal,
// recorded as consumed), then the authority.denied entry and the decision
// record are written, unless the agent's refusals of this minute are
// capped. It sets d.RecordID when a record was written.
func (g *Gate) Refuse(ctx context.Context, d *Decision) error {
	write, mark := g.limit.allow(d.limitKey(), limitClass(audit.KindAuthorityDenied, d), d.At)
	d.RecordID = ""
	lifetime := d.Code == profile.ErrReqLifetime && d.RequestID != "" && !d.claimed
	if !write && !d.claimed && !lifetime {
		return nil
	}
	var recordID string
	err := g.inTx(ctx, func(tx *sql.Tx) error {
		switch {
		case d.claimed:
			if err := consume(ctx, tx, d.RequestID); err != nil {
				return err
			}
		case lifetime:
			// Never presented to a human, and never to be: used up.
			err := authstore.InsertSeen(ctx, tx, d.RequestID, d.ExpiresAt.Unix(), authstore.SeenConsumed, nil, d.AgentDID, d.At.Unix())
			if err != nil && !errors.Is(err, authstore.ErrReplay) {
				return err
			}
		}
		if !write {
			return nil
		}
		id, err := g.putRecord(ctx, tx, d, evidence.OutcomeRefused)
		if err != nil {
			return err
		}
		var extra []string
		if mark != "" {
			extra = append(extra, mark)
		}
		if _, err := g.lg.AppendTx(ctx, tx, audit.KindAuthorityDenied, deniedDetail(d, id, extra...)); err != nil {
			return err
		}
		recordID = id
		return nil
	})
	if err == nil {
		d.RecordID = recordID
	}
	return err
}

// Observe records a preview observation: pv is the check of a first
// presentation (Check with PhaseFirst) in preview mode, possibly narrowed
// by the caller (E_REQ_RECIPIENT, E_REQ_LIFETIME), and the call runs under
// the off-mode rules whatever it says. In one transaction:
//   - an OK observation consumes its request, so that it can never run
//     again, in preview or in require mode; if another presentation used
//     it first, the observation becomes E_REQ_REPLAY;
//   - an E_REQ_LIFETIME observation consumes its request too, as Refuse
//     does; any other observation that is not OK consumes nothing;
//   - the record is written, mode preview and outcome observed;
//   - an observation that is not OK appends an authority.preview entry.
//
// Observations that are not OK share the cap of the refusals (records and
// entries alike); OK observations are always recorded, each with the
// request it consumed. Observe sets pv.Mode, and pv.RecordID when a record
// was written. An error means that nothing was recorded or consumed.
func (g *Gate) Observe(ctx context.Context, pv *Decision) error {
	if pv == nil || pv.Phase != PhaseFirst || pv.claimed {
		return errors.New("gate: preview observes first presentations only")
	}
	pv.Mode, pv.RecordID = evidence.ModePreview, ""
	var (
		write bool
		mark  string
	)
	lifetime := func() bool { return pv.Code == profile.ErrReqLifetime && pv.RequestID != "" }
	if !pv.OK() {
		if write, mark = g.limit.allow(pv.limitKey(), limitClass(audit.KindAuthorityPreview, pv), pv.At); !write && !lifetime() {
			return nil
		}
	}
	var recordID string
	err := g.inTx(ctx, func(tx *sql.Tx) error {
		switch {
		case pv.OK():
			err := authstore.InsertSeen(ctx, tx, pv.RequestID, pv.ExpiresAt.Unix(), authstore.SeenConsumed, nil, pv.AgentDID, pv.At.Unix())
			switch {
			case err == nil:
				write = true
			case errors.Is(err, authstore.ErrReplay):
				pv.Code = profile.ErrReqReplay
				write, mark = g.limit.allow(pv.limitKey(), limitClass(audit.KindAuthorityPreview, pv), pv.At)
			default:
				return err
			}
		case lifetime():
			// As in require mode: never to be presented to a human, used up.
			err := authstore.InsertSeen(ctx, tx, pv.RequestID, pv.ExpiresAt.Unix(), authstore.SeenConsumed, nil, pv.AgentDID, pv.At.Unix())
			if err != nil && !errors.Is(err, authstore.ErrReplay) {
				return err
			}
		}
		if !write {
			return nil
		}
		id, err := g.putRecord(ctx, tx, pv, evidence.OutcomeObserved)
		if err != nil {
			return err
		}
		if !pv.OK() {
			var extra []string
			if mark != "" {
				extra = append(extra, mark)
			}
			if _, err := g.lg.AppendTx(ctx, tx, audit.KindAuthorityPreview, deniedDetail(pv, id, extra...)); err != nil {
				return err
			}
		}
		recordID = id
		return nil
	})
	if err == nil {
		pv.RecordID = recordID
	}
	return err
}

// Abandon ends a request that this call claimed and that a check other
// than the gate's refused before any human was asked (the policy, the
// connection, the limits): it is consumed and recorded as refused, with
// no gateway code.
func (g *Gate) Abandon(ctx context.Context, d *Decision) error {
	if !d.Claimed() {
		return nil
	}
	return g.recordIn(ctx, d, evidence.OutcomeRefused, func(tx *sql.Tx) error {
		return consume(ctx, tx, d.RequestID)
	})
}

// Execute records the decision to execute a read: the request is recorded
// as consumed, with its record, in one transaction. authstore.ErrReplay
// means another presentation used it first: nothing may be returned.
func (g *Gate) Execute(ctx context.Context, d *Decision) error {
	return g.recordIn(ctx, d, evidence.OutcomeExecuted, func(tx *sql.Tx) error {
		return authstore.InsertSeen(ctx, tx, d.RequestID, d.ExpiresAt.Unix(), authstore.SeenConsumed, nil, d.AgentDID, d.At.Unix())
	})
}

// Pend records a multi-round-trip first presentation: the request is
// pending, bound to the request state its retry must carry, and recorded.
// authstore.ErrReplay means it was presented already.
func (g *Gate) Pend(ctx context.Context, d *Decision, state string) error {
	return g.recordIn(ctx, d, evidence.OutcomePending, func(tx *sql.Tx) error {
		return authstore.InsertSeen(ctx, tx, d.RequestID, d.ExpiresAt.Unix(), authstore.SeenPending, bindOf(state), d.AgentDID,
			d.At.Unix())
	})
}

// Claim records a first presentation that is about to be confirmed in
// this call (native dialog or elicitation during the call).
// authstore.ErrReplay means it was presented already.
func (g *Gate) Claim(ctx context.Context, d *Decision) error {
	err := g.inTx(ctx, func(tx *sql.Tx) error {
		return authstore.InsertSeen(ctx, tx, d.RequestID, d.ExpiresAt.Unix(), authstore.SeenClaimed, nil, d.AgentDID, d.At.Unix())
	})
	if err == nil {
		d.claimed = true
	}
	return err
}

// Declined records that the human did not approve (or was not reached):
// the request is consumed, so that it never reaches a human twice.
func (g *Gate) Declined(ctx context.Context, d *Decision) error {
	return g.recordIn(ctx, d, evidence.OutcomeDeclined, func(tx *sql.Tx) error {
		return consume(ctx, tx, d.RequestID)
	})
}

// NotSent records an approved request refused at its re-verification (or
// whose approval could not be recorded): consumed, recorded as not_sent,
// and an authority.denied entry, never capped. It is not a decline.
func (g *Gate) NotSent(ctx context.Context, d *Decision) error {
	return g.recordIn(ctx, d, evidence.OutcomeNotSent, func(tx *sql.Tx) error {
		return consume(ctx, tx, d.RequestID)
	}, func(tx *sql.Tx, id string) error {
		_, err := g.lg.AppendTx(ctx, tx, audit.KindAuthorityDenied, deniedDetail(d, id))
		return err
	})
}

// Answered ends a multi-round-trip request whose retry, carrying the
// human's answer, the gate refused (d): if the request is pending under
// state, it is consumed and recorded, never capped, with an
// authority.denied entry: declined when the human declined, not_sent
// otherwise. authstore.ErrReplay means it is not pending under state (the
// retry presented another request): the refusal is then an ordinary one.
func (g *Gate) Answered(ctx context.Context, d *Decision, state string, declined bool) error {
	outcome := evidence.OutcomeNotSent
	if declined {
		outcome = evidence.OutcomeDeclined
	}
	return g.recordIn(ctx, d, outcome, func(tx *sql.Tx) error {
		return authstore.ConsumePending(ctx, tx, d.RequestID, bindOf(state))
	}, func(tx *sql.Tx, id string) error {
		_, err := g.lg.AppendTx(ctx, tx, audit.KindAuthorityDenied, deniedDetail(d, id))
		return err
	})
}

// Approve records the decision to execute an approved send, d being its
// passing re-verification, in one transaction: the claim becomes consumed
// (exactly one row: anything else is authstore.ErrReplay), the bundle,
// salt and record (executed) are stored, and the send.approved entry whose
// detail approved returns for the record id is appended. Any error means
// nothing may be sent.
func (g *Gate) Approve(ctx context.Context, d *Decision, approved func(recordID string) string) error {
	return g.recordIn(ctx, d, evidence.OutcomeExecuted, func(tx *sql.Tx) error {
		if err := authstore.ConsumeClaimed(ctx, tx, d.RequestID); err != nil {
			return err
		}
		if d.Salt != nil {
			return authstore.PutSalt(ctx, tx, d.RequestID, d.Salt, d.At.Unix())
		}
		return nil
	}, func(tx *sql.Tx, id string) error {
		_, err := g.lg.AppendTx(ctx, tx, audit.KindSendApproved, approved(id))
		return err
	})
}

// recordIn runs before, stores the record of d with outcome, then runs
// each of after with the record id, in one transaction; d.RecordID is set
// once it committed.
func (g *Gate) recordIn(ctx context.Context, d *Decision, outcome string, before func(*sql.Tx) error,
	after ...func(tx *sql.Tx, recordID string) error) error {
	var id string
	err := g.inTx(ctx, func(tx *sql.Tx) error {
		if err := before(tx); err != nil {
			return err
		}
		var err error
		if id, err = g.putRecord(ctx, tx, d, outcome); err != nil {
			return err
		}
		for _, f := range after {
			if err := f(tx, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		d.RecordID = id
	}
	return err
}

// consume marks a recorded request as consumed, whatever its state; a
// request that is not recorded (or no request) is left alone.
func consume(ctx context.Context, tx *sql.Tx, id string) error {
	if id == "" {
		return nil
	}
	if err := authstore.Consume(ctx, tx, id); err != nil && !errors.Is(err, authstore.ErrReplay) {
		return err
	}
	return nil
}
