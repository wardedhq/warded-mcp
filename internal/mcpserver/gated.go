// SPDX-License-Identifier: GPL-3.0-or-later

package mcpserver

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Per-agent permissions (require mode; preview mode is in preview.go). In
// off mode none of this runs and the request metadata of a call is never
// read.

// requireInstructions is appended to the instructions when the policy
// requires signed requests at startup. Trusted text; it names no command.
func requireInstructions(p policy.Policy) string {
	var what string
	switch read, send := p.ReadMode() == policy.AuthorityRequire, p.SendMode() == policy.AuthorityRequire; {
	case read && send:
		what = "reading and sending"
	case read:
		what = "reading"
	case send:
		what = "sending"
	default:
		return ""
	}
	return "\n\nPer-agent permissions:\n- The user requires a signed request from an agent the user enrolled for " + what +
		". A call without one, or outside that agent's permission, is refused with NOT ALLOWED before anything is read, shown or sent.\n" +
		"- Only the user can change permissions, from a terminal. Do not retry a refused call, do not try other ways around it, " +
		"and do not run warded commands."
}

// clock returns the gateway clock: the time requests are verified at.
func (h *handlers) clock() time.Time {
	if h.d.Now != nil {
		return h.d.Now()
	}
	return time.Now()
}

// gateCheck runs the gate on a call, with the request metadata of req.
func (h *handlers) gateCheck(ctx context.Context, req *mcp.CallToolRequest, c gate.Call) *gate.Decision {
	if req != nil && req.Params != nil {
		c.Meta = req.Params.Meta
	}
	now := h.clock()
	if h.d.Gate == nil {
		h.d.Log.Error().Str("tool", c.Tool).Msg("per-agent permissions are required but the gate is not available")
		return gate.Refusal(c.Tool, c.Phase, profile.ErrReqInternal, now)
	}
	return h.d.Gate.Check(ctx, c, now)
}

// refuse records a refusal made before the call reaches a human
// (rate-capped) and returns its text. It never counts as a decline. A
// multi-round-trip retry has already been answered in the client, so its
// refusal says that the answer could not be used.
func (h *handlers) refuse(ctx context.Context, d *gate.Decision) *mcp.CallToolResult {
	if h.d.Gate != nil {
		actx, cancel := detached(ctx, bookkeepingTimeout)
		defer cancel()
		if err := h.d.Gate.Refuse(actx, d); err != nil {
			h.d.Log.Error().Err(err).Str("code", d.Code).Msg("record refusal")
		}
	}
	h.d.Log.Info().Str("tool", d.Tool).Str("code", d.Code).Str("phase", string(d.Phase)).Msg("call refused by per-agent permissions")
	text := profile.Refusal(d.Code, d.Reason())
	if d.Phase == gate.PhaseRetry {
		text = profile.NotSent(d.Code, d.Reason())
	}
	return withDecision(errResult("%s", text), d)
}

// endsPending reports whether a multi-round-trip retry refused with code
// ends the request it was pending for: a refusal on authority grounds (the
// verifier, the status limit, the owner, the server, the agent, a
// revocation here). A retry refused for its request (missing or
// undecodable) or its call (another tool, other arguments), as a replay or
// by an internal error leaves it pending: the genuine retry can still come.
func endsPending(code string) bool {
	switch code {
	case profile.ErrReqStatusLimit, profile.ErrReqOwner, profile.ErrReqServer, profile.ErrReqAgent, profile.ErrReqRevoked:
		return true
	}
	return !slices.Contains(profile.GatewayCodes, code)
}

// answered ends the request a refused retry was pending for: the human
// answered in the client, so it is consumed and recorded, never capped
// (Gate.Answered), and a decline is a decline. It returns nil when the
// request was not pending under this state: the refusal is then an
// ordinary one.
func (h *handlers) answered(ctx context.Context, req *mcp.CallToolRequest, d *gate.Decision, to, text string) *mcp.CallToolResult {
	state := req.Params.RequestState
	resp, _ := req.Params.InputResponses[elicitID].(*mcp.ElicitResult)
	declined := !accepted(resp)
	actx, cancel := detached(ctx, bookkeepingTimeout)
	err := h.d.Gate.Answered(actx, d, state, declined)
	cancel()
	switch {
	case errors.Is(err, authstore.ErrReplay):
		return nil
	case err != nil:
		h.d.Log.Error().Err(err).Str("code", d.Code).Msg("record answered request")
		return nil
	}
	h.pending.drop(state)
	h.d.Log.Info().Str("code", d.Code).Bool("declined", declined).Msg("answered request refused by per-agent permissions")
	if declined {
		_ = h.appendAudit(ctx, audit.KindSendDeclined, auditDetail(to, text, "reason=declined"))
		return withDecision(errResult("NOT SENT: the user did not approve this message (declined). Nothing was sent. "+
			"Do not retry or rephrase it unless the user explicitly asks you to send it again."), d)
	}
	return withDecision(errResult("%s", profile.NotSent(d.Code, d.Reason())), d)
}

// notSent records an approved send that cannot be executed (refused at
// re-verification, or its approval not recorded) and returns its text.
func (h *handlers) notSent(ctx context.Context, d *gate.Decision) *mcp.CallToolResult {
	actx, cancel := detached(ctx, bookkeepingTimeout)
	defer cancel()
	if err := h.d.Gate.NotSent(actx, d); err != nil {
		h.d.Log.Error().Err(err).Str("code", d.Code).Msg("record not sent")
	}
	h.d.Log.Info().Str("code", d.Code).Msg("approved message not sent: per-agent permission check failed")
	return withDecision(errResult("%s", profile.NotSent(d.Code, d.Reason())), d)
}

// abandon ends a request this call claimed when a check other than the
// gate's stops the call before any human is asked.
func (h *handlers) abandon(ctx context.Context, d *gate.Decision) {
	if !d.Claimed() || h.d.Gate == nil {
		return
	}
	actx, cancel := detached(ctx, bookkeepingTimeout)
	defer cancel()
	if err := h.d.Gate.Abandon(actx, d); err != nil {
		h.d.Log.Error().Err(err).Msg("record abandoned request")
	}
}

// execute records the decision to execute a read before anything is read:
// the request is used up and recorded, or the call is refused.
func (h *handlers) execute(ctx context.Context, d *gate.Decision) *mcp.CallToolResult {
	err := h.d.Gate.Execute(ctx, d)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, authstore.ErrReplay):
		return h.refuse(ctx, d.With(profile.ErrReqReplay))
	default:
		h.d.Log.Error().Err(err).Msg("record read decision")
		return h.refuse(ctx, d.With(profile.ErrReqInternal))
	}
}

// withDecision adds the gate's decision to a result: the code (OK when the
// gate let the call through, whatever happened next), the request and the
// record. Never on an input-required result, never in off mode (d nil).
func withDecision(res *mcp.CallToolResult, d *gate.Decision) *mcp.CallToolResult {
	if res == nil || d == nil || res.InputRequests != nil {
		return res
	}
	if res.Meta == nil {
		res.Meta = mcp.Meta{}
	}
	res.Meta[profile.MetaDecision] = map[string]any{
		"code": d.Code, "request_id": nullable(d.RequestID), "record_id": nullable(d.RecordID),
	}
	return res
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// permittedChats returns the chats of a permission's resources, in order
// and without repetition.
func permittedChats(d *gate.Decision) []string {
	var out []string
	for _, r := range d.Resources {
		if jid, ok := chatid.JIDOf(r); ok && !slices.Contains(out, jid) {
			out = append(out, jid)
		}
	}
	return out
}

// readableSet returns the chats a set operation covers in require mode:
// the policy's readable chats that the permission lists (RFC-0007 §11.6).
// It is never nil, so that it can never mean "every chat".
func readableSet(p policy.Policy, d *gate.Decision) []string {
	out := []string{}
	for _, jid := range permittedChats(d) {
		if p.CanRead(jid) {
			out = append(out, jid)
		}
	}
	return out
}

// sendExtras are the audit details a gated send adds to send.approved,
// send.confirmed and send.failed.
func sendExtras(d *gate.Decision, recordID string) []string {
	if d == nil {
		return nil
	}
	agent := d.Agent
	if agent == "" {
		agent = "-"
	}
	return []string{"request=" + orDash(d.RequestID), "agent=" + agent, "record=" + orDash(recordID)}
}

// previewExtras are the audit details a send observed in preview mode adds
// to its send.* entries: those of a gated send, naming the observation's
// record ("-" when it was capped or could not be written). Nothing in off
// mode, or for a call that was not observed.
func previewExtras(pv *gate.Decision) []string {
	if pv == nil {
		return nil
	}
	return sendExtras(pv, pv.RecordID)
}
