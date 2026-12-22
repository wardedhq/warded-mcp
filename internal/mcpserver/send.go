// SPDX-License-Identifier: GPL-3.0-or-later

package mcpserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded-mcp/internal/untrusted"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// MaxDeclinedPerHour is the confirmation-fatigue guard: once more than this
// many sends were declined in the last hour, send_message refuses to ask the
// human again until the window passes.
const MaxDeclinedPerHour = 10

// ElicitationDenylist lists MCP client names (clientInfo.name, compared
// case-insensitively) that advertise elicitation but are known to
// auto-decline or not show it to the human. For them warded never uses
// elicitation, so ConfirmAuto falls back to the OS dialog.
var ElicitationDenylist = []string{"claude-ai"}

// elicitID is the input request ID used with multi round-trip requests.
const elicitID = "confirm"

// newProtocol is the first MCP protocol version where server-initiated
// requests during a call are replaced by multi round-trip requests
// (SEP-2322): the tool returns InputRequests and the client retries.
const newProtocol = "2026-07-28"

// SendMessageIn is the input of send_message.
type SendMessageIn struct {
	To   string `json:"to" jsonschema:"recipient: a chat JID from list_chats, or a phone number in international format"`
	Text string `json:"text" jsonschema:"exact message text; the human sees and must approve it before it is sent"`
}

// SendMessageOut is the output of send_message (only on success).
type SendMessageOut struct {
	Status    string `json:"status"`
	MessageID string `json:"message_id"`
}

// confirmSchema is the elicitation form: one checkbox, unticked by default.
func confirmSchema() obj {
	return obj{
		"type": "object",
		"properties": obj{
			"confirm": obj{
				"type":        "boolean",
				"title":       "Send this message",
				"description": "Tick to send exactly this message to this recipient.",
				"default":     false,
			},
		},
		"required": []string{"confirm"},
	}
}

func elicitParams(message string) *mcp.ElicitParams {
	return &mcp.ElicitParams{Mode: "form", Message: message, RequestedSchema: confirmSchema()}
}

// accepted reports whether an elicitation response is an explicit accept
// with the confirm box ticked. Anything else is a refusal.
func accepted(r *mcp.ElicitResult) bool {
	if r == nil || r.Action != "accept" {
		return false
	}
	v, ok := r.Content["confirm"].(bool)
	return ok && v
}

// clientCanElicit reports whether the calling client supports form
// elicitation and is not known to auto-decline it.
func clientCanElicit(req *mcp.CallToolRequest) bool {
	if req == nil {
		return false
	}
	caps := req.ClientCapabilities()
	if caps == nil || caps.Elicitation == nil {
		return false
	}
	if caps.Elicitation.Form == nil && caps.Elicitation.URL != nil {
		return false // URL-only elicitation cannot carry a confirm box
	}
	if info := req.ClientInfo(); info != nil {
		for _, n := range ElicitationDenylist {
			if strings.EqualFold(strings.TrimSpace(info.Name), n) {
				return false
			}
		}
	}
	return true
}

// textDigest is a keyed digest of the text for the audit log: without the
// install's key it cannot be checked against guessed short messages.
func textDigest(text string) string {
	return logx.Digest("audit-text", text)
}

// Timeouts for work that must finish once the human approved a message,
// even if the MCP request is cancelled meanwhile.
const (
	sendTimeout        = 90 * time.Second
	bookkeepingTimeout = 10 * time.Second
)

// detached returns a context that ignores the caller's cancellation (the
// client cancelling the tool call or disconnecting) but has its own
// timeout, for audit writes and for a send the human already approved.
func detached(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), d)
}

// sentCount returns how many messages count toward the rate limits since
// t. Every approved message counts (send.approved is written before the
// send, whatever its outcome); send.confirmed is also consulted so logs
// written before send.approved existed keep counting.
func (h *handlers) sentCount(ctx context.Context, since time.Time) (int, error) {
	approved, err := h.d.Audit.CountSince(ctx, audit.KindSendApproved, since)
	if err != nil {
		return 0, err
	}
	confirmed, err := h.d.Audit.CountSince(ctx, audit.KindSendConfirmed, since)
	if err != nil {
		return 0, err
	}
	return max(approved, confirmed), nil
}

// appendAudit writes an audit entry on a detached context and logs failures.
func (h *handlers) appendAudit(ctx context.Context, kind, detail string) error {
	actx, cancel := detached(ctx, bookkeepingTimeout)
	defer cancel()
	if _, err := h.d.Audit.Append(actx, kind, detail); err != nil {
		h.d.Log.Error().Err(err).Str("kind", kind).Msg("audit append")
		return err
	}
	return nil
}

func draftHash(d confirm.Draft) [32]byte {
	return sha256.Sum256([]byte(d.ChatJID + "\x00" + d.Text))
}

// auditDetail never contains the text or the raw recipient.
func auditDetail(jid, text string, extra ...string) string {
	parts := append([]string{"to=" + logx.Redact(jid), "text_sha256=" + textDigest(text)}, extra...)
	return strings.Join(parts, " ")
}

func (h *handlers) sendMessage(ctx context.Context, req *mcp.CallToolRequest, in SendMessageIn) (*mcp.CallToolResult, SendMessageOut, error) {
	var zero SendMessageOut
	to := strings.TrimSpace(in.To)
	if to == "" {
		return errResult("to is required: a chat JID from list_chats or a phone number"), zero, nil
	}
	if strings.TrimSpace(in.Text) == "" {
		return errResult("text is required"), zero, nil
	}
	if !utf8.ValidString(in.Text) || utf8.RuneCountInString(in.Text) > confirm.MaxTextRunes {
		return errResult("text must be valid UTF-8 and at most %d characters", confirm.MaxTextRunes), zero, nil
	}
	if untrusted.HasHiddenChars(in.Text) {
		return errResult("text must not contain invisible or formatting characters (control, bidirectional, zero-width, " +
			"tag or variation-selector characters, other than in ordinary emoji); the user could not see them. Nothing was sent"), zero, nil
	}
	if untrusted.HasUnusualSpaces(in.Text) {
		return errResult("text must not contain tabs or special spaces (no-break, thin, ideographic...): use ordinary " +
			"spaces and line breaks only; the user could not tell them apart. Nothing was sent"), zero, nil
	}

	// Require mode: the gate runs before the send lock, so that a refusal
	// is immediate even while a confirmation is open, and before anything
	// touches WhatsApp. A retry presents the request it is pending for.
	var d *gate.Decision
	if pre, err := h.d.Policy(ctx); err == nil && pre.SendMode() == policy.AuthorityRequire {
		c := gate.Call{Tool: profile.ToolSendMessage, To: to, Text: in.Text, Phase: gate.PhaseFirst}
		if req != nil && req.Params != nil && req.Params.RequestState != "" {
			c.Phase, c.State = gate.PhaseRetry, req.Params.RequestState
		}
		if d = h.gateCheck(ctx, req, c); !d.OK() {
			if c.Phase == gate.PhaseRetry && endsPending(d.Code) {
				if res := h.answered(ctx, req, d, to, in.Text); res != nil {
					return res, zero, nil
				}
			}
			return h.refuse(ctx, d), zero, nil
		}
	}
	// Preview mode: the check of require mode, made once after the send
	// lock (pv), narrowed by the recipient and lifetime rules, and recorded
	// once: at the first exit below, or just before the prompt. Nothing
	// reads it to decide; d stays nil.
	var pv *gate.Decision
	observed := false
	observe := func() {
		if !observed {
			observed = true
			h.previewRecord(ctx, pv)
		}
	}
	// noted are the audit details of the observation of the first leg of a
	// multi-round-trip send, for the send.* entries of its retry.
	var noted []string
	pvExtras := func() []string {
		if pv != nil {
			return previewExtras(pv)
		}
		return noted
	}
	// stop ends a call that the gate let through and that something else
	// stops before the human is asked.
	stop := func(res *mcp.CallToolResult) (*mcp.CallToolResult, SendMessageOut, error) {
		if d != nil {
			h.abandon(ctx, d)
		}
		observe()
		return withDecision(res, d), zero, nil
	}

	// One send flow at a time: this serialises rate-limit checks with the
	// confirmation and avoids stacking several prompts on the human.
	if err := h.sendMu.lock(ctx); err != nil {
		return stop(errResult("cancelled; nothing was sent"))
	}
	defer h.sendMu.unlock()

	p, res := h.loadPolicy(ctx)
	if res != nil {
		return stop(res)
	}
	if d == nil && p.SendMode() == policy.AuthorityRequire {
		// Turned on while this call was under way: it carries no checked
		// request.
		return h.refuse(ctx, gate.Refusal(profile.ToolSendMessage, gate.PhaseFirst, profile.ErrReqMissing, h.clock())), zero, nil
	}
	// The gate ran before the send lock, and this call may have waited for
	// it while another confirmation was open: a first presentation is
	// checked again now, VerifyRequest included, so that a revocation made
	// meanwhile refuses it before any prompt (RFC-0007 §11.7). A retry
	// carries an answer already given; it is verified again before it is
	// executed.
	if d != nil && d.Phase == gate.PhaseFirst {
		if d = h.gateCheck(ctx, req, gate.Call{Tool: profile.ToolSendMessage, To: to, Text: in.Text, Phase: gate.PhaseFirst}); !d.OK() {
			return h.refuse(ctx, d), zero, nil
		}
	}
	// Preview mode, for a first presentation: a call that started in
	// require mode keeps its checks (d), and a multi-round-trip retry
	// carries an answer to a call already observed.
	if d == nil && p.SendMode() == policy.AuthorityPreview && (req == nil || req.Params == nil || req.Params.RequestState == "") {
		pv = h.previewCheck(ctx, req, gate.Call{Tool: profile.ToolSendMessage, To: to, Text: in.Text, Phase: gate.PhaseFirst})
	}
	if !p.WriteEnabled {
		return stop(errResult("%v. Nothing was sent. Only the user can enable sending, in a terminal.", policy.ErrReadOnly))
	}
	if h.d.WA == nil || !h.d.WA.Connected() {
		return stop(errResult("WhatsApp is not connected right now; nothing was sent. Ask the user to check `warded status`."))
	}
	rcpt, err := h.d.WA.Resolve(ctx, to)
	if err != nil {
		return stop(errResult("could not resolve recipient %q: %v. Nothing was sent.", to, err))
	}
	// The chat the message would reach must be one the permission lists
	// (the alias rule: a phone-number JID and a hidden-identity JID are
	// distinct resources).
	if d != nil && !d.Allows(chatid.Resource(rcpt.JID)) {
		return h.refuse(ctx, d.With(profile.ErrReqRecipient)), zero, nil
	}
	if pv.OK() && !pv.Allows(chatid.Resource(rcpt.JID)) {
		pv = pv.With(profile.ErrReqRecipient)
	}
	now := time.Now()
	hour, err := h.sentCount(ctx, now.Add(-policy.Hour))
	if err != nil {
		h.d.Log.Error().Err(err).Msg("audit count")
		return stop(errResult("warded could not check its send limits; nothing was sent"))
	}
	day, err := h.sentCount(ctx, now.Add(-policy.Day))
	if err != nil {
		h.d.Log.Error().Err(err).Msg("audit count")
		return stop(errResult("warded could not check its send limits; nothing was sent"))
	}
	if err := p.CheckSend(rcpt.JID, hour, day); err != nil {
		msg := err.Error()
		if errors.Is(err, policy.ErrNotAllowed) {
			msg = fmt.Sprintf("%v (recipient %s). Only the user can allow it; tell the user they can run "+
				"`warded policy allow-write %s` themselves in a terminal. Do not run it yourself", err, rcpt.JID, rcpt.JID)
		}
		return stop(errResult("%s. Nothing was sent.", msg))
	}
	declined, err := h.d.Audit.CountSince(ctx, audit.KindSendDeclined, now.Add(-policy.Hour))
	if err != nil {
		h.d.Log.Error().Err(err).Msg("audit count")
		return stop(errResult("warded could not check its send limits; nothing was sent"))
	}
	if declined > MaxDeclinedPerHour {
		return stop(errResult("the user declined too many messages in the last hour; warded will not ask again for now. Nothing was sent. Do not retry."))
	}

	draft := confirm.Draft{ChatJID: rcpt.JID, ChatName: rcpt.Name, Phone: rcpt.Phone, Text: in.Text,
		IdentityChangedAt: rcpt.IdentityChangedAt, NameFromAddressBook: rcpt.NameFromAddressBook}
	if d != nil {
		gnow := h.clock()
		draft.Authority = &confirm.Authority{Agent: d.Agent, Until: d.LeafEnd, Agreement: d.Agreement, With: d.Counterparty,
			Expires: d.ExpiresAt, Now: gnow}
		// Never ask a human about a request that may expire while they
		// decide: an expired approval is not a decision (RFC-0007 §11.5).
		if d.Phase == gate.PhaseFirst && d.ExpiresAt.Sub(gnow) < profile.MinLifetimeForPrompt {
			return h.refuse(ctx, d.With(profile.ErrReqLifetime)), zero, nil
		}
	}
	if pv.OK() && pv.ExpiresAt.Sub(h.clock()) < profile.MinLifetimeForPrompt {
		pv = pv.With(profile.ErrReqLifetime)
	}
	observe()
	// claim records, before a prompt shown in this call, that the request
	// is being confirmed: it can never reach a human twice.
	claim := func() *mcp.CallToolResult {
		if d == nil || d.Claimed() {
			return nil
		}
		err := h.d.Gate.Claim(ctx, d)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, authstore.ErrReplay):
			return h.refuse(ctx, d.With(profile.ErrReqReplay))
		default:
			h.d.Log.Error().Err(err).Msg("claim request")
			return h.refuse(ctx, d.With(profile.ErrReqInternal))
		}
	}

	useElicit := clientCanElicit(req) && (p.Confirm == policy.ConfirmAuto || p.Confirm == policy.ConfirmElicitation)
	var elicit confirm.ElicitFunc
	if useElicit {
		if req.ProtocolVersion() >= newProtocol {
			// Multi round-trip: first call asks the client to elicit, the
			// retry carries the answer.
			if req.Params.RequestState == "" && len(req.Params.InputResponses) == 0 {
				var agent, requestID string
				if d != nil {
					agent, requestID = d.AgentDID, d.RequestID
				}
				state, err := h.pending.put(draftHash(draft), now, agent, requestID)
				if err != nil {
					return stop(errResult("internal error; nothing was sent"))
				}
				if pv != nil {
					h.pending.note(state, previewExtras(pv))
				}
				if d != nil {
					if err := h.d.Gate.Pend(ctx, d, state); err != nil {
						h.pending.drop(state)
						code := profile.ErrReqInternal
						if errors.Is(err, authstore.ErrReplay) {
							code = profile.ErrReqReplay
						} else {
							h.d.Log.Error().Err(err).Msg("record pending request")
						}
						return h.refuse(ctx, d.With(code)), zero, nil
					}
				}
				return &mcp.CallToolResult{
					InputRequests: mcp.InputRequestMap{elicitID: elicitParams(confirm.ElicitationMessage(draft))},
					RequestState:  state,
				}, zero, nil
			}
			if res := claim(); res != nil {
				return res, zero, nil
			}
			var requestID string
			if d != nil {
				requestID = d.RequestID
			}
			ok, extras := h.pending.takeNoted(req.Params.RequestState, draftHash(draft), now, requestID)
			if ok {
				noted = extras
			}
			resp, _ := req.Params.InputResponses[elicitID].(*mcp.ElicitResult)
			answer := ok && accepted(resp)
			elicit = func(context.Context, string) (bool, error) {
				if !ok {
					return false, confirm.ErrExpired
				}
				return answer, nil
			}
		} else {
			if res := claim(); res != nil {
				return res, zero, nil
			}
			ss := req.Session
			elicit = func(ctx context.Context, message string) (bool, error) {
				r, err := ss.Elicit(ctx, elicitParams(message))
				if err != nil {
					return false, err
				}
				return accepted(r), nil
			}
		}
	} else if res := claim(); res != nil {
		return res, zero, nil
	}

	// Require mode: the confirmation ends when the request expires (or
	// after confirm.TTL, whichever comes first). An answer given after that
	// could not be used.
	confirmCtx := ctx
	if d != nil {
		var cancel context.CancelFunc
		confirmCtx, cancel = context.WithDeadline(ctx, promptDeadline(h.clock(), d.ExpiresAt))
		defer cancel()
	}
	cd, err := h.d.Confirmer.Confirm(confirmCtx, p.Confirm, draft, elicit)
	if err == nil && !cd.Valid() {
		err = confirm.ErrExpired
	}
	if err != nil && !errors.Is(err, confirm.ErrDeclined) && d != nil && !h.clock().Before(d.ExpiresAt) {
		// The request expired while the human was asked, who did not
		// decline it: that is not a decision by the human (RFC-0007 §11.5)
		// and never counts as a decline. It ends NOT SENT, with the code
		// of the re-verification. (A decline is a decline, whenever given.)
		actx, cancel := detached(ctx, bookkeepingTimeout)
		ns := h.d.Gate.Recheck(actx, d, gate.Call{Tool: profile.ToolSendMessage, Meta: req.Params.Meta, To: to, Text: in.Text},
			h.clock())
		cancel()
		if ns.OK() {
			ns = ns.With(profile.ErrReqInternal) // not reached: VerifyRequest refuses at or after expires_at
		}
		return h.notSent(ctx, ns), zero, nil
	}
	if err != nil {
		reason := "declined"
		switch {
		case errors.Is(err, confirm.ErrExpired):
			reason = "expired"
		case errors.Is(err, confirm.ErrNoChannel):
			reason = "no_channel"
		case errors.Is(err, confirm.ErrDeclined):
		default:
			reason = "error"
			h.d.Log.Warn().Err(err).Str("to", logx.Redact(rcpt.JID)).Msg("confirmation failed")
		}
		_ = h.appendAudit(ctx, audit.KindSendDeclined, auditDetail(rcpt.JID, in.Text,
			append([]string{"reason=" + reason}, pvExtras()...)...))
		if d != nil {
			actx, cancel := detached(ctx, bookkeepingTimeout)
			if err := h.d.Gate.Declined(actx, d); err != nil {
				h.d.Log.Error().Err(err).Msg("record declined request")
			}
			cancel()
		}
		if reason == "no_channel" {
			return withDecision(errResult("NOT SENT: warded has no way to ask the user for confirmation in this client (%v). "+
				"Tell the user; do not retry.", err), d), zero, nil
		}
		return withDecision(errResult("NOT SENT: the user did not approve this message (%s). Nothing was sent. "+
			"Do not retry or rephrase it unless the user explicitly asks you to send it again.", reason), d), zero, nil
	}

	// Require mode: verify the request again now, with the permissions then
	// held. An approval for a request that is no longer valid cannot be
	// used (RFC-0007 §11.5); it is not a decline either.
	var approved *gate.Decision
	if d != nil {
		actx, cancel := detached(ctx, bookkeepingTimeout)
		approved = h.d.Gate.Recheck(actx, d, gate.Call{Tool: profile.ToolSendMessage, Meta: req.Params.Meta, To: to, Text: in.Text},
			h.clock())
		cancel()
		if !approved.OK() {
			return h.notSent(ctx, approved), zero, nil
		}
	}

	// Record the approval before anything leaves: if it cannot be recorded,
	// the message is not sent (the audit trail and the rate limits must
	// never miss a message).
	if approved == nil {
		if err := h.appendAudit(ctx, audit.KindSendApproved, auditDetail(rcpt.JID, in.Text,
			append([]string{"channel=" + cd.Channel()}, pvExtras()...)...)); err != nil {
			return errResult("NOT SENT: warded could not record the approval in its audit log. Nothing was sent; tell the user."), zero, nil
		}
	} else {
		// One transaction: the request is used up, the decision and its
		// evidence recorded, and send.approved written, or none of it.
		actx, cancel := detached(ctx, bookkeepingTimeout)
		err := h.d.Gate.Approve(actx, approved, func(recordID string) string {
			return auditDetail(rcpt.JID, in.Text, append([]string{"channel=" + cd.Channel()}, sendExtras(approved, recordID)...)...)
		})
		cancel()
		switch {
		case errors.Is(err, authstore.ErrReplay):
			return h.notSent(ctx, approved.With(profile.ErrReqReplay)), zero, nil
		case err != nil:
			h.d.Log.Error().Err(err).Msg("record approval")
			ns := approved.With(profile.ErrReqInternal)
			_ = h.notSent(ctx, ns)
			return withDecision(errResult("NOT SENT: warded could not record the approval in its audit log. Nothing was sent; tell the user."),
				ns), zero, nil
		}
	}
	extras := pvExtras()
	if approved != nil {
		extras = sendExtras(approved, approved.RecordID)
	}

	// The human approved: finish the send even if the tool call is
	// cancelled, so the outcome is known and recorded.
	sendCtx, cancel := detached(ctx, sendTimeout)
	defer cancel()
	id, err := h.d.WA.Send(sendCtx, cd)
	if err != nil {
		unknown := errors.Is(err, wa.ErrDeliveryUnknown)
		outcome := "outcome=failed"
		if unknown {
			outcome = "outcome=unknown"
		}
		_ = h.appendAudit(ctx, audit.KindSendFailed, auditDetail(rcpt.JID, in.Text, append([]string{"channel=" + cd.Channel(), outcome}, extras...)...))
		h.d.Log.Warn().Err(err).Str("to", logx.Redact(rcpt.JID)).Msg("send failed")
		if unknown {
			return withDecision(errResult("DELIVERY UNKNOWN: the user approved this message and it was handed to WhatsApp, but no "+
				"acknowledgement came back. It may well have been delivered. Do NOT retry or resend it; tell the user to "+
				"check the chat in WhatsApp."), approved), zero, nil
		}
		return withDecision(errResult("NOT SENT: the user approved it but WhatsApp failed to send it: %v", err), approved), zero, nil
	}
	_ = h.appendAudit(ctx, audit.KindSendConfirmed, auditDetail(rcpt.JID, in.Text, append([]string{"msg_id=" + id, "channel=" + cd.Channel()}, extras...)...))
	h.d.Log.Info().Str("to", logx.Redact(rcpt.JID)).Str("channel", cd.Channel()).Msg("message sent")
	out := SendMessageOut{Status: "sent", MessageID: id}
	return withDecision(&mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{
		Text: fmt.Sprintf("Message sent to %s after the user's confirmation (message_id %s).", rcpt.JID, id),
	}}}, approved), out, nil
}

// promptDeadline returns the wall-clock time at which a request that
// expires at expiresAt on the gateway clock (now) expires. Tests shorten
// it.
var promptDeadline = func(now, expiresAt time.Time) time.Time {
	return time.Now().Add(expiresAt.Sub(now))
}

// pendingStore remembers elicitations started with a multi round-trip
// input request. The opaque RequestState is a random single-use nonce bound
// server-side to the exact recipient and text, so a retry cannot swap the
// draft or replay an approval.
type pendingStore struct {
	mu sync.Mutex
	m  map[string]pendingEntry
}

type pendingEntry struct {
	hash    [32]byte
	created time.Time
	// agent and requestID are set in require mode: the agent's DID and the
	// signed request the confirmation is for.
	agent     string
	requestID string
	// noted is set in preview mode: the audit details naming the record of
	// the observation of the call that opened the confirmation.
	noted []string
}

const (
	maxPending = profile.MaxPendingGlobal
	// maxPendingPerAgent bounds the open confirmations of one agent, so
	// that one agent cannot push another's out (require mode).
	maxPendingPerAgent = profile.MaxPendingPerAgent
)

func newPendingStore() *pendingStore { return &pendingStore{m: map[string]pendingEntry{}} }

// put opens a confirmation for the draft whose hash is hash. agent and
// requestID are "" in off mode.
func (s *pendingStore) put(hash [32]byte, now time.Time, agent, requestID string) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	state := base64.RawURLEncoding.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		if now.Sub(e.created) > confirm.TTL {
			delete(s.m, k)
		}
	}
	// oldest returns the oldest entry that keep accepts.
	oldest := func(keep func(pendingEntry) bool) (string, int) {
		var (
			key string
			ot  time.Time
			n   int
		)
		for k, e := range s.m {
			if !keep(e) {
				continue
			}
			n++
			if key == "" || e.created.Before(ot) {
				key, ot = k, e.created
			}
		}
		return key, n
	}
	if agent != "" {
		if k, n := oldest(func(e pendingEntry) bool { return e.agent == agent }); n >= maxPendingPerAgent {
			delete(s.m, k)
		}
	}
	if len(s.m) >= maxPending {
		k, _ := oldest(func(pendingEntry) bool { return true })
		delete(s.m, k)
	}
	s.m[state] = pendingEntry{hash: hash, created: now, agent: agent, requestID: requestID}
	return state, nil
}

// drop forgets state.
func (s *pendingStore) drop(state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, state)
}

// note attaches the audit details of preview mode's observation to the
// confirmation state opened (kept server-side: the state stays a random
// nonce, as in off mode).
func (s *pendingStore) note(state string, noted []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.m[state]; ok {
		e.noted = noted
		s.m[state] = e
	}
}

// take consumes state and reports whether it was valid for hash and, in
// require mode (requestID set), for the same signed request.
func (s *pendingStore) take(state string, hash [32]byte, now time.Time, requestID string) bool {
	ok, _ := s.takeNoted(state, hash, now, requestID)
	return ok
}

// takeNoted is take, and returns what note attached to a valid state.
func (s *pendingStore) takeNoted(state string, hash [32]byte, now time.Time, requestID string) (bool, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[state]
	if !ok {
		return false, nil
	}
	delete(s.m, state)
	if now.Sub(e.created) > confirm.TTL {
		return false, nil
	}
	if requestID != "" && subtle.ConstantTimeCompare([]byte(e.requestID), []byte(requestID)) != 1 {
		return false, nil
	}
	if subtle.ConstantTimeCompare(e.hash[:], hash[:]) != 1 {
		return false, nil
	}
	return true, e.noted
}
