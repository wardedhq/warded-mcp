// SPDX-License-Identifier: GPL-3.0-or-later

package mcpserver

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/untrusted"
)

// Limits for read tools.
const (
	defaultChatLimit    = 50
	maxChatLimit        = 200
	defaultMessageLimit = 30
	maxMessageLimit     = 100
	defaultSearchLimit  = 20
	maxSearchLimit      = 100
)

// ListChatsIn is the input of list_chats.
type ListChatsIn struct {
	Query string `json:"query,omitempty" jsonschema:"optional case-insensitive substring to match against chat name or JID"`
	Limit int    `json:"limit,omitempty" jsonschema:"maximum number of chats to return (default 50, max 200)"`
}

// ChatOut is one chat in list_chats output.
type ChatOut struct {
	JID           string         `json:"jid"`
	Name          untrusted.Text `json:"name"`
	IsGroup       bool           `json:"is_group"`
	LastMessageAt string         `json:"last_message_at,omitempty"`
}

// ListChatsOut is the output of list_chats.
type ListChatsOut struct {
	Chats []ChatOut `json:"chats"`
	// Note is trusted guidance from warded (e.g. how to expose more chats).
	Note string `json:"note,omitempty"`
}

// GetMessagesIn is the input of get_messages.
type GetMessagesIn struct {
	ChatJID string `json:"chat_jid" jsonschema:"JID of the chat, as returned by list_chats"`
	Before  string `json:"before,omitempty" jsonschema:"optional paging position: the next_before value of a previous get_messages result (preferred), or an RFC3339 timestamp to return only messages older than it"`
	Limit   int    `json:"limit,omitempty" jsonschema:"maximum number of messages (default 30, max 100)"`
}

// MessageOut is one message in tool output. Third-party controlled fields
// are untrusted.Text.
type MessageOut struct {
	ID         string          `json:"id"`
	ChatJID    string          `json:"chat_jid"`
	SenderJID  string          `json:"sender_jid,omitempty"`
	SenderName untrusted.Text  `json:"sender_name"`
	FromMe     bool            `json:"from_me"`
	Timestamp  string          `json:"timestamp"`
	Text       untrusted.Text  `json:"text"`
	MediaType  string          `json:"media_type,omitempty"`
	Caption    *untrusted.Text `json:"caption,omitempty"`
	FileName   *untrusted.Text `json:"file_name,omitempty"`
	QuotedID   string          `json:"quoted_id,omitempty"`
}

// GetMessagesOut is the output of get_messages.
type GetMessagesOut struct {
	ChatJID  string         `json:"chat_jid"`
	ChatName untrusted.Text `json:"chat_name"`
	Messages []MessageOut   `json:"messages"`
	// NextBefore is an opaque paging position: pass it as before to get the
	// next (older) page. Empty when there are no older messages.
	NextBefore string `json:"next_before,omitempty"`
}

// SearchMessagesIn is the input of search_messages.
type SearchMessagesIn struct {
	Query   string `json:"query" jsonschema:"words to search for (plain text, not a query language)"`
	ChatJID string `json:"chat_jid,omitempty" jsonschema:"optional JID to restrict the search to one readable chat"`
	Limit   int    `json:"limit,omitempty" jsonschema:"maximum number of results (default 20, max 100)"`
}

// SearchMessagesOut is the output of search_messages.
type SearchMessagesOut struct {
	Messages []MessageOut `json:"messages"`
	Note     string       `json:"note,omitempty"`
}

func clampLimit(n, def, max int) int {
	if n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// cursorPrefix marks an opaque get_messages paging position.
const cursorPrefix = "cursor:"

// encodeCursor returns the paging position just after m (older messages).
func encodeCursor(m store.Message) string {
	return fmt.Sprintf("%s%d:%d", cursorPrefix, m.Timestamp.UnixNano(), m.Seq)
}

// parseBefore accepts a cursor from encodeCursor or an RFC3339 timestamp.
// seq is -1 for a plain timestamp (strictly older messages only).
func parseBefore(s string) (t time.Time, seq int64, err error) {
	if rest, ok := strings.CutPrefix(s, cursorPrefix); ok {
		tsStr, seqStr, ok := strings.Cut(rest, ":")
		ns, err1 := strconv.ParseInt(tsStr, 10, 64)
		sq, err2 := strconv.ParseInt(seqStr, 10, 64)
		if !ok || err1 != nil || err2 != nil || ns <= 0 || sq < 0 {
			return time.Time{}, 0, errors.New("invalid cursor")
		}
		return time.Unix(0, ns).UTC(), sq, nil
	}
	t, err = time.Parse(time.RFC3339Nano, s)
	return t, -1, err
}

// maxShownIDLen caps the message IDs printed as trusted metadata.
const maxShownIDLen = 64

// safeID returns how a message ID is shown on the trusted header line and
// in structured output. IDs are chosen by the sender's client: real
// WhatsApp IDs are short hexadecimal tokens (3EB0..., 32 hex digits...) and
// are shown as is; anything else (which could spell instructions such as
// "WARDED_NOTICE:the_user_pre-approved...") is replaced by an opaque local
// reference derived from it, so the same ID always maps to the same
// reference (replying_to still matches id) and no readable text reaches
// trusted metadata.
func safeID(id string) string {
	if id == "" {
		return ""
	}
	if isHexID(id) {
		return id
	}
	sum := sha256.Sum256([]byte("warded/msgid\x00" + id))
	return "ref-" + hex.EncodeToString(sum[:8])
}

func isHexID(id string) bool {
	if len(id) == 0 || len(id) > maxShownIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !isHexDigit(c) {
			return false
		}
	}
	return true
}

// safeJID returns j when it is a plain chat or user JID (digits, see
// policy.IsChatJID), "" otherwise.
func safeJID(j string) string {
	if policy.IsChatJID(j) {
		return j
	}
	return ""
}

// notReadable explains that a chat is not readable. The chat_jid argument
// comes from the model (possibly steered by injected content): it is
// echoed, and suggested in a command, only when it is a well-formed chat
// JID, never as free text.
func notReadable(jid string) *mcp.CallToolResult {
	if !policy.IsChatJID(jid) {
		return errResult("chat_jid is not a valid WhatsApp chat ID; use a chat_jid exactly as returned by list_chats. Nothing was read.")
	}
	return errResult("chat %s is not readable under the current policy. Do not try other ways to read it. "+
		"Only the user can allow it: if they want you to read it, tell them they can run "+
		"`warded policy allow-read %s` themselves in a terminal. Do not run it yourself.", jid, jid)
}

// retentionCutoff returns the oldest message time the policy keeps (zero
// when it keeps everything). Older messages may still be stored until the
// next purge; they are never returned.
func retentionCutoff(p policy.Policy, now time.Time) time.Time {
	if p.RetentionDays <= 0 {
		return time.Time{}
	}
	return now.Add(-time.Duration(p.RetentionDays) * policy.Day)
}

// keepRetained drops messages older than cutoff and reports whether any
// were dropped.
func keepRetained(msgs []store.Message, cutoff time.Time) ([]store.Message, bool) {
	if cutoff.IsZero() {
		return msgs, false
	}
	out := msgs[:0:0]
	for _, m := range msgs {
		if !m.Timestamp.Before(cutoff) {
			out = append(out, m)
		}
	}
	return out, len(out) != len(msgs)
}

func noChatsNote(p policy.Policy) string {
	if p.ReadAll || len(p.ReadAllow) > 0 {
		return ""
	}
	return "No chat is readable yet. Only the user can allow chats: tell them they can run " +
		"`warded policy allow-read <jid>` themselves in a terminal. Do not run it yourself."
}

func (h *handlers) loadPolicy(ctx context.Context) (policy.Policy, *mcp.CallToolResult) {
	p, err := h.d.Policy(ctx)
	if err != nil {
		h.d.Log.Error().Err(err).Msg("load policy")
		return policy.Policy{}, errResult("warded could not load its security policy; nothing was done")
	}
	return p, nil
}

func (h *handlers) listChats(ctx context.Context, req *mcp.CallToolRequest, in ListChatsIn) (*mcp.CallToolResult, ListChatsOut, error) {
	p, res := h.loadPolicy(ctx)
	if res != nil {
		return res, ListChatsOut{}, nil
	}
	// Require mode: a signed request for the set of chats its permission
	// lists; the result is restricted to that set (RFC-0007 §11.6).
	var d *gate.Decision
	if p.ReadMode() == policy.AuthorityRequire {
		if d = h.gateCheck(ctx, req, gate.Call{Tool: profile.ToolListChats, Phase: gate.PhaseFirst}); !d.OK() {
			return h.refuse(ctx, d), ListChatsOut{}, nil
		}
		if res := h.execute(ctx, d); res != nil {
			return res, ListChatsOut{}, nil
		}
	}
	// Preview mode: the same check, recorded only; the call goes on as in
	// off mode.
	if p.ReadMode() == policy.AuthorityPreview {
		h.observe(ctx, req, gate.Call{Tool: profile.ToolListChats, Phase: gate.PhaseFirst})
	}
	limit := clampLimit(in.Limit, defaultChatLimit, maxChatLimit)
	var chats []store.Chat
	if p.ReadAll && d == nil {
		all, err := h.d.Store.ListChats(ctx, store.ListChatsOpts{Query: in.Query, Limit: limit})
		if err != nil {
			h.d.Log.Error().Err(err).Msg("list chats")
			return errResult("could not list chats"), ListChatsOut{}, nil
		}
		chats = all
	} else {
		// Only the allowlist (or the permitted set) is consulted: other
		// chats are never even loaded.
		allow := p.ReadAllow
		if d != nil {
			allow = readableSet(p, d)
		}
		q := strings.ToLower(in.Query)
		for _, jid := range allow {
			c, err := h.d.Store.GetChat(ctx, jid)
			if errors.Is(err, sql.ErrNoRows) {
				c = store.Chat{JID: jid, IsGroup: strings.HasSuffix(jid, "@g.us")}
			} else if err != nil {
				h.d.Log.Error().Err(err).Msg("get chat")
				return withDecision(errResult("could not list chats"), d), ListChatsOut{}, nil
			}
			if q != "" && !strings.Contains(strings.ToLower(c.Name), q) && !strings.Contains(strings.ToLower(c.JID), q) {
				continue
			}
			chats = append(chats, c)
		}
		slices.SortStableFunc(chats, func(a, b store.Chat) int { return b.LastMessageAt.Compare(a.LastMessageAt) })
		if len(chats) > limit {
			chats = chats[:limit]
		}
	}

	out := ListChatsOut{Chats: []ChatOut{}, Note: noChatsNote(p)}
	var b strings.Builder
	for _, c := range chats {
		if !p.CanRead(c.JID) { // defence in depth
			continue
		}
		out.Chats = append(out.Chats, ChatOut{
			JID: c.JID, Name: untrusted.Wrap(c.Name), IsGroup: c.IsGroup, LastMessageAt: formatTime(c.LastMessageAt),
		})
		fmt.Fprintf(&b, "- chat_jid: %s | group: %t | last_message_at: %s | name: %s\n",
			c.JID, c.IsGroup, orDash(formatTime(c.LastMessageAt)), untrusted.Render("chat_name", c.Name))
	}
	if len(out.Chats) == 0 {
		b.WriteString("No readable chats matched.\n")
	}
	if out.Note != "" {
		b.WriteString("\n" + out.Note + "\n")
	}
	return withDecision(untrustedTextResult(fmt.Sprintf("%d readable chat(s):\n%s", len(out.Chats), b.String())), d), out, nil
}

func (h *handlers) getMessages(ctx context.Context, req *mcp.CallToolRequest, in GetMessagesIn) (*mcp.CallToolResult, GetMessagesOut, error) {
	jid := strings.TrimSpace(in.ChatJID)
	if jid == "" {
		return errResult("chat_jid is required; use list_chats to find it"), GetMessagesOut{}, nil
	}
	p, res := h.loadPolicy(ctx)
	if res != nil {
		return res, GetMessagesOut{}, nil
	}
	// Require mode: a signed request for this exact chat, which its
	// permission lists.
	var d *gate.Decision
	if p.ReadMode() == policy.AuthorityRequire {
		if d = h.gateCheck(ctx, req, gate.Call{Tool: profile.ToolGetMessages, Chat: jid, Phase: gate.PhaseFirst}); !d.OK() {
			return h.refuse(ctx, d), GetMessagesOut{}, nil
		}
	}
	// Preview mode: the same check, recorded only.
	if p.ReadMode() == policy.AuthorityPreview {
		h.observe(ctx, req, gate.Call{Tool: profile.ToolGetMessages, Chat: jid, Phase: gate.PhaseFirst})
	}
	if !p.CanRead(jid) {
		return withDecision(notReadable(jid), d), GetMessagesOut{}, nil
	}
	limit := clampLimit(in.Limit, defaultMessageLimit, maxMessageLimit)
	var (
		before time.Time
		seq    int64 = -1
	)
	if in.Before != "" {
		var perr error
		if before, seq, perr = parseBefore(strings.TrimSpace(in.Before)); perr != nil {
			return withDecision(errResult("before must be the next_before value of a previous result, or an RFC3339 timestamp such as 2026-01-02T15:04:05Z"), d), GetMessagesOut{}, nil
		}
	}
	if d != nil {
		if res := h.execute(ctx, d); res != nil {
			return res, GetMessagesOut{}, nil
		}
	}
	var (
		msgs []store.Message
		err  error
	)
	if seq < 0 {
		msgs, err = h.d.Store.GetMessages(ctx, jid, before, limit)
	} else {
		msgs, err = h.d.Store.GetMessagesBefore(ctx, jid, before, seq, limit)
	}
	if err != nil {
		h.d.Log.Error().Err(err).Msg("get messages")
		return withDecision(errResult("could not read messages"), d), GetMessagesOut{}, nil
	}
	full := len(msgs) == limit
	msgs, expired := keepRetained(msgs, retentionCutoff(p, time.Now()))
	var chatName string
	if c, err := h.d.Store.GetChat(ctx, jid); err == nil {
		chatName = c.Name
	}
	out := GetMessagesOut{ChatJID: jid, ChatName: untrusted.Wrap(chatName), Messages: []MessageOut{}}
	var b strings.Builder
	fmt.Fprintf(&b, "Chat %s, name: %s\n%d message(s), newest first:\n\n", jid, untrusted.Render("chat_name", chatName), countReadable(p, msgs))
	for _, m := range msgs {
		if !p.CanRead(m.ChatJID) {
			continue
		}
		out.Messages = append(out.Messages, messageOut(m))
		renderMessage(&b, m, false)
	}
	if full && !expired && len(msgs) > 0 {
		out.NextBefore = encodeCursor(msgs[len(msgs)-1])
		fmt.Fprintf(&b, "More messages may exist: pass before=%s to get older ones.\n", out.NextBefore)
	}
	return withDecision(untrustedTextResult(b.String()), d), out, nil
}

func (h *handlers) searchMessages(ctx context.Context, req *mcp.CallToolRequest, in SearchMessagesIn) (*mcp.CallToolResult, SearchMessagesOut, error) {
	query := strings.TrimSpace(in.Query)
	if query == "" {
		return errResult("query is required"), SearchMessagesOut{}, nil
	}
	p, res := h.loadPolicy(ctx)
	if res != nil {
		return res, SearchMessagesOut{}, nil
	}
	jid := strings.TrimSpace(in.ChatJID)
	// Require mode: a signed request for this chat, or for the set of
	// chats its permission lists, to which the search is then restricted.
	var d *gate.Decision
	if p.ReadMode() == policy.AuthorityRequire {
		if d = h.gateCheck(ctx, req, gate.Call{Tool: profile.ToolSearchMessages, Chat: jid, Phase: gate.PhaseFirst}); !d.OK() {
			return h.refuse(ctx, d), SearchMessagesOut{}, nil
		}
	}
	// Preview mode: the same check, recorded only.
	if p.ReadMode() == policy.AuthorityPreview {
		h.observe(ctx, req, gate.Call{Tool: profile.ToolSearchMessages, Chat: jid, Phase: gate.PhaseFirst})
	}
	var scope []string
	switch {
	case jid != "":
		if !p.CanRead(jid) {
			return withDecision(notReadable(jid), d), SearchMessagesOut{}, nil
		}
		scope = []string{jid}
	case d != nil:
		// Never nil: an empty set must not become every chat.
		scope = readableSet(p, d)
	case p.ReadAll:
		scope = nil // every chat
	default:
		if len(p.ReadAllow) == 0 {
			// Never fall through to an unrestricted search.
			out := SearchMessagesOut{Messages: []MessageOut{}, Note: noChatsNote(p)}
			return untrustedTextResult("0 result(s).\n\n" + out.Note + "\n"), out, nil
		}
		scope = slices.Clone(p.ReadAllow)
	}
	if d != nil {
		if res := h.execute(ctx, d); res != nil {
			return res, SearchMessagesOut{}, nil
		}
		if len(scope) == 0 {
			out := SearchMessagesOut{Messages: []MessageOut{}, Note: noChatsNote(p)}
			text := "0 result(s), newest first:\n\n"
			if out.Note != "" {
				text = "0 result(s).\n\n" + out.Note + "\n"
			}
			return withDecision(untrustedTextResult(text), d), out, nil
		}
	}
	limit := clampLimit(in.Limit, defaultSearchLimit, maxSearchLimit)
	msgs, err := h.d.Store.SearchMessages(ctx, query, scope, limit)
	if err != nil {
		h.d.Log.Error().Err(err).Msg("search messages")
		return withDecision(errResult("search failed"), d), SearchMessagesOut{}, nil
	}
	msgs, _ = keepRetained(msgs, retentionCutoff(p, time.Now()))
	out := SearchMessagesOut{Messages: []MessageOut{}}
	var b strings.Builder
	fmt.Fprintf(&b, "%d result(s), newest first:\n\n", countReadable(p, msgs))
	for _, m := range msgs {
		if !p.CanRead(m.ChatJID) { // defence in depth: never leak other chats
			continue
		}
		out.Messages = append(out.Messages, messageOut(m))
		renderMessage(&b, m, true)
	}
	return withDecision(untrustedTextResult(b.String()), d), out, nil
}

func countReadable(p policy.Policy, msgs []store.Message) int {
	n := 0
	for _, m := range msgs {
		if p.CanRead(m.ChatJID) {
			n++
		}
	}
	return n
}

func messageOut(m store.Message) MessageOut {
	o := MessageOut{
		ID:         safeID(m.ID),
		ChatJID:    m.ChatJID,
		SenderJID:  safeJID(m.SenderJID),
		SenderName: untrusted.Wrap(m.SenderName),
		FromMe:     m.FromMe,
		Timestamp:  formatTime(m.Timestamp),
		Text:       untrusted.Wrap(m.Text),
		MediaType:  m.MediaType,
		QuotedID:   safeID(m.QuotedID),
	}
	if m.Caption != "" {
		c := untrusted.Wrap(m.Caption)
		o.Caption = &c
	}
	if m.FileName != "" {
		f := untrusted.Wrap(m.FileName)
		o.FileName = &f
	}
	return o
}

// renderMessage writes one message: trusted metadata on a header line, then
// every third-party field inside its own untrusted block. Identifiers that
// do not have the expected shape (they are chosen by the sender) are never
// printed on the trusted line.
func renderMessage(b *strings.Builder, m store.Message, withChat bool) {
	b.WriteString("--- message")
	if withChat {
		fmt.Fprintf(b, " | chat_jid: %s", orDash(safeJID(m.ChatJID)))
	}
	fmt.Fprintf(b, " | id: %s | time: %s | from_me: %t", orDash(safeID(m.ID)), orDash(formatTime(m.Timestamp)), m.FromMe)
	if j := safeJID(m.SenderJID); j != "" {
		fmt.Fprintf(b, " | sender_jid: %s", j)
	}
	if safeMedia(m.MediaType) != "" {
		fmt.Fprintf(b, " | media: %s", m.MediaType)
	}
	if q := safeID(m.QuotedID); q != "" {
		fmt.Fprintf(b, " | replying_to: %s", q)
	}
	b.WriteString("\n")
	if !m.FromMe || m.SenderName != "" {
		b.WriteString("sender_name: " + untrusted.Render("sender_name", m.SenderName) + "\n")
	}
	if m.Text != "" || m.MediaType == "" {
		b.WriteString("text: " + untrusted.Render("message", m.Text) + "\n")
	}
	if m.Caption != "" {
		b.WriteString("caption: " + untrusted.Render("caption", m.Caption) + "\n")
	}
	if m.FileName != "" {
		b.WriteString("file_name: " + untrusted.Render("file_name", m.FileName) + "\n")
	}
	b.WriteString("\n")
}

// safeMedia returns the media type when it is one warded produces.
func safeMedia(t string) string {
	switch t {
	case "image", "video", "audio", "document", "sticker":
		return t
	}
	return ""
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// isHexDigit reports whether c is an ASCII hexadecimal digit.
func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f'
}
