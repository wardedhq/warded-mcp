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
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/policy"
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

	// One send flow at a time: this serialises rate-limit checks with the
	// confirmation and avoids stacking several prompts on the human.
	if err := h.sendMu.lock(ctx); err != nil {
		return errResult("cancelled; nothing was sent"), zero, nil
	}
	defer h.sendMu.unlock()

	p, res := h.loadPolicy(ctx)
	if res != nil {
		return res, zero, nil
	}
	if !p.WriteEnabled {
		return errResult("%v. Nothing was sent. Only the user can enable sending, in a terminal.", policy.ErrReadOnly), zero, nil
	}
	if h.d.WA == nil || !h.d.WA.Connected() {
		return errResult("WhatsApp is not connected right now; nothing was sent. Ask the user to check `warded status`."), zero, nil
	}
	rcpt, err := h.d.WA.Resolve(ctx, to)
	if err != nil {
		return errResult("could not resolve recipient %q: %v. Nothing was sent.", to, err), zero, nil
	}
	now := time.Now()
	hour, err := h.sentCount(ctx, now.Add(-policy.Hour))
	if err != nil {
		h.d.Log.Error().Err(err).Msg("audit count")
		return errResult("warded could not check its send limits; nothing was sent"), zero, nil
	}
	day, err := h.sentCount(ctx, now.Add(-policy.Day))
	if err != nil {
		h.d.Log.Error().Err(err).Msg("audit count")
		return errResult("warded could not check its send limits; nothing was sent"), zero, nil
	}
	if err := p.CheckSend(rcpt.JID, hour, day); err != nil {
		msg := err.Error()
		if errors.Is(err, policy.ErrNotAllowed) {
			msg = fmt.Sprintf("%v (recipient %s). Only the user can allow it; tell the user they can run "+
				"`warded policy allow-write %s` themselves in a terminal. Do not run it yourself", err, rcpt.JID, rcpt.JID)
		}
		return errResult("%s. Nothing was sent.", msg), zero, nil
	}
	declined, err := h.d.Audit.CountSince(ctx, audit.KindSendDeclined, now.Add(-policy.Hour))
	if err != nil {
		h.d.Log.Error().Err(err).Msg("audit count")
		return errResult("warded could not check its send limits; nothing was sent"), zero, nil
	}
	if declined > MaxDeclinedPerHour {
		return errResult("the user declined too many messages in the last hour; warded will not ask again for now. Nothing was sent. Do not retry."), zero, nil
	}

	draft := confirm.Draft{ChatJID: rcpt.JID, ChatName: rcpt.Name, Phone: rcpt.Phone, Text: in.Text,
		IdentityChangedAt: rcpt.IdentityChangedAt, NameFromAddressBook: rcpt.NameFromAddressBook}

	useElicit := clientCanElicit(req) && (p.Confirm == policy.ConfirmAuto || p.Confirm == policy.ConfirmElicitation)
	var elicit confirm.ElicitFunc
	if useElicit {
		if req.ProtocolVersion() >= newProtocol {
			// Multi round-trip: first call asks the client to elicit, the
			// retry carries the answer.
			if req.Params.RequestState == "" && len(req.Params.InputResponses) == 0 {
				state, err := h.pending.put(draftHash(draft), now)
				if err != nil {
					return errResult("internal error; nothing was sent"), zero, nil
				}
				return &mcp.CallToolResult{
					InputRequests: mcp.InputRequestMap{elicitID: elicitParams(confirm.ElicitationMessage(draft))},
					RequestState:  state,
				}, zero, nil
			}
			ok := h.pending.take(req.Params.RequestState, draftHash(draft), now)
			resp, _ := req.Params.InputResponses[elicitID].(*mcp.ElicitResult)
			answer := ok && accepted(resp)
			elicit = func(context.Context, string) (bool, error) {
				if !ok {
					return false, confirm.ErrExpired
				}
				return answer, nil
			}
		} else {
			ss := req.Session
			elicit = func(ctx context.Context, message string) (bool, error) {
				r, err := ss.Elicit(ctx, elicitParams(message))
				if err != nil {
					return false, err
				}
				return accepted(r), nil
			}
		}
	}

	cd, err := h.d.Confirmer.Confirm(ctx, p.Confirm, draft, elicit)
	if err == nil && !cd.Valid() {
		err = confirm.ErrExpired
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
		_ = h.appendAudit(ctx, audit.KindSendDeclined, auditDetail(rcpt.JID, in.Text, "reason="+reason))
		if reason == "no_channel" {
			return errResult("NOT SENT: warded has no way to ask the user for confirmation in this client (%v). "+
				"Tell the user; do not retry.", err), zero, nil
		}
		return errResult("NOT SENT: the user did not approve this message (%s). Nothing was sent. "+
			"Do not retry or rephrase it unless the user explicitly asks you to send it again.", reason), zero, nil
	}

	// Record the approval before anything leaves: if it cannot be recorded,
	// the message is not sent (the audit trail and the rate limits must
	// never miss a message).
	if err := h.appendAudit(ctx, audit.KindSendApproved, auditDetail(rcpt.JID, in.Text, "channel="+cd.Channel())); err != nil {
		return errResult("NOT SENT: warded could not record the approval in its audit log. Nothing was sent; tell the user."), zero, nil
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
		_ = h.appendAudit(ctx, audit.KindSendFailed, auditDetail(rcpt.JID, in.Text, "channel="+cd.Channel(), outcome))
		h.d.Log.Warn().Err(err).Str("to", logx.Redact(rcpt.JID)).Msg("send failed")
		if unknown {
			return errResult("DELIVERY UNKNOWN: the user approved this message and it was handed to WhatsApp, but no " +
				"acknowledgement came back. It may well have been delivered. Do NOT retry or resend it; tell the user to " +
				"check the chat in WhatsApp."), zero, nil
		}
		return errResult("NOT SENT: the user approved it but WhatsApp failed to send it: %v", err), zero, nil
	}
	_ = h.appendAudit(ctx, audit.KindSendConfirmed, auditDetail(rcpt.JID, in.Text, "msg_id="+id, "channel="+cd.Channel()))
	h.d.Log.Info().Str("to", logx.Redact(rcpt.JID)).Str("channel", cd.Channel()).Msg("message sent")
	out := SendMessageOut{Status: "sent", MessageID: id}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{
		Text: fmt.Sprintf("Message sent to %s after the user's confirmation (message_id %s).", rcpt.JID, id),
	}}}, out, nil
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
}

const maxPending = 32

func newPendingStore() *pendingStore { return &pendingStore{m: map[string]pendingEntry{}} }

func (s *pendingStore) put(hash [32]byte, now time.Time) (string, error) {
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
	if len(s.m) >= maxPending {
		var oldest string
		var ot time.Time
		for k, e := range s.m {
			if oldest == "" || e.created.Before(ot) {
				oldest, ot = k, e.created
			}
		}
		delete(s.m, oldest)
	}
	s.m[state] = pendingEntry{hash: hash, created: now}
	return state, nil
}

// take consumes state and reports whether it was valid for hash.
func (s *pendingStore) take(state string, hash [32]byte, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[state]
	if !ok {
		return false
	}
	delete(s.m, state)
	if now.Sub(e.created) > confirm.TTL {
		return false
	}
	return subtle.ConstantTimeCompare(e.hash[:], hash[:]) == 1
}
