package wa

import (
	"context"
	"strings"
	"time"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"

	"github.com/wardedhq/warded-mcp/internal/store"
)

// This file holds the pure extraction logic used by ingestion. Nothing here
// talks to the network or the database, so it is unit-testable.

// content is what warded keeps of a WhatsApp message.
type content struct {
	Text      string
	MediaType string // "", "image", "video", "audio", "document", "sticker"
	Caption   string
	FileName  string
	QuotedID  string
}

// empty reports whether there is nothing worth storing.
func (c content) empty() bool {
	return c.Text == "" && c.MediaType == "" && c.Caption == "" && c.FileName == ""
}

// extractContent pulls text, media type, caption, file name and the quoted
// message ID out of an (already unwrapped) message. ok is false for
// messages warded does not store: protocol messages (revokes, key shares,
// history sync notifications...), reactions, polls, locations, contacts and
// anything else without text or a supported media type.
func extractContent(m *waE2E.Message) (c content, ok bool) {
	if m == nil {
		return content{}, false
	}
	var ctxInfo *waE2E.ContextInfo
	switch {
	case m.GetConversation() != "":
		c.Text = m.GetConversation()
	case m.GetExtendedTextMessage() != nil:
		c.Text = m.GetExtendedTextMessage().GetText()
		ctxInfo = m.GetExtendedTextMessage().GetContextInfo()
	case m.GetImageMessage() != nil:
		c.MediaType = "image"
		c.Caption = m.GetImageMessage().GetCaption()
		ctxInfo = m.GetImageMessage().GetContextInfo()
	case m.GetVideoMessage() != nil:
		c.MediaType = "video"
		c.Caption = m.GetVideoMessage().GetCaption()
		ctxInfo = m.GetVideoMessage().GetContextInfo()
	case m.GetPtvMessage() != nil:
		c.MediaType = "video"
		c.Caption = m.GetPtvMessage().GetCaption()
		ctxInfo = m.GetPtvMessage().GetContextInfo()
	case m.GetAudioMessage() != nil:
		c.MediaType = "audio"
		ctxInfo = m.GetAudioMessage().GetContextInfo()
	case m.GetDocumentMessage() != nil:
		c.MediaType = "document"
		c.Caption = m.GetDocumentMessage().GetCaption()
		c.FileName = m.GetDocumentMessage().GetFileName()
		ctxInfo = m.GetDocumentMessage().GetContextInfo()
	case m.GetStickerMessage() != nil:
		c.MediaType = "sticker"
		ctxInfo = m.GetStickerMessage().GetContextInfo()
	default:
		return content{}, false
	}
	// The quoted ID is chosen by the sender: keep it only when it has the
	// shape of a real message ID (it is rendered as trusted metadata).
	if q := ctxInfo.GetStanzaID(); store.ValidMessageID(q) {
		c.QuotedID = q
	}
	if c.empty() {
		return content{}, false
	}
	return c, true
}

// applyEdit turns a live MESSAGE_EDIT protocol message into the edited
// content keyed by the original message ID (ParseWebMessage already does
// this for history sync). It returns the message and ID to store.
func applyEdit(id types.MessageID, m *waE2E.Message) (types.MessageID, *waE2E.Message) {
	pm := m.GetProtocolMessage()
	if pm.GetType() == waE2E.ProtocolMessage_MESSAGE_EDIT && pm.GetEditedMessage() != nil {
		if orig := pm.GetKey().GetID(); orig != "" {
			id = orig
		}
		return id, pm.GetEditedMessage()
	}
	return id, m
}

// isEdit reports whether m is a MESSAGE_EDIT protocol message.
func isEdit(m *waE2E.Message) bool {
	pm := m.GetProtocolMessage()
	return pm.GetType() == waE2E.ProtocolMessage_MESSAGE_EDIT && pm.GetEditedMessage() != nil
}

// editAuthorized reports whether edit (already keyed by the target message
// ID) may replace orig. WhatsApp does not check who edits a message (the
// target ID travels inside the end-to-end encrypted payload), so warded
// does: the original must be known, from_me must match and, for messages
// from others, the editor must be the original sender. sameUser compares
// two normalized user JIDs (PN and LID forms of one user are equal).
func editAuthorized(orig, edit store.Message, found bool, sameUser func(a, b string) bool) bool {
	if !found || orig.FromMe != edit.FromMe {
		return false
	}
	if edit.FromMe {
		return true
	}
	return orig.SenderJID != "" && edit.SenderJID != "" && sameUser(orig.SenderJID, edit.SenderJID)
}

// isIgnoredChat reports whether a chat must never be ingested nor addressed:
// status updates, broadcast lists, newsletters (channels) and anything that
// is not a user or group chat.
func isIgnoredChat(j types.JID) bool {
	switch j.Server {
	case types.DefaultUserServer, types.HiddenUserServer, types.GroupServer:
		return j.User == ""
	default:
		// types.BroadcastServer (status@broadcast and broadcast lists),
		// types.NewsletterServer, bots, interop, hosted, empty...
		return true
	}
}

// lidLookup resolves a LID to a phone-number JID from local storage only.
type lidLookup func(ctx context.Context, lid types.JID) (types.JID, error)

// normalizeUser returns the phone-number form of a user JID when it is
// known: from alt (the alternative address WhatsApp sent alongside) or from
// the local LID store. Device parts are dropped. Non-LID JIDs are returned
// as is (without device).
func normalizeUser(ctx context.Context, j, alt types.JID, lookup lidLookup) types.JID {
	j = j.ToNonAD()
	if j.Server == types.LegacyUserServer {
		j.Server = types.DefaultUserServer
	}
	if j.Server != types.HiddenUserServer {
		return j
	}
	if alt.Server == types.DefaultUserServer && alt.User != "" {
		return alt.ToNonAD()
	}
	if lookup != nil {
		if pn, err := lookup(ctx, j); err == nil && pn.Server == types.DefaultUserServer && pn.User != "" {
			return pn.ToNonAD()
		}
	}
	return j
}

// chatAlt returns the alternative address of the chat of a direct message:
// the recipient's for messages sent by us, the sender's otherwise.
func chatAlt(info *types.MessageInfo) types.JID {
	if info.IsGroup {
		return types.JID{}
	}
	if info.IsFromMe {
		return info.RecipientAlt
	}
	return info.SenderAlt
}

// buildMessage converts a parsed message event into a store.Message for the
// already normalized chat and sender JIDs. ok is false when the message is
// not worth storing (see extractContent).
func buildMessage(evt *events.Message, chat, sender types.JID) (store.Message, bool) {
	if evt == nil {
		return store.Message{}, false
	}
	id, msg := applyEdit(evt.Info.ID, evt.Message)
	if !store.ValidMessageID(id) {
		// Empty, or attacker-shaped (newlines, delimiters...): never stored.
		return store.Message{}, false
	}
	c, ok := extractContent(msg)
	if !ok {
		return store.Message{}, false
	}
	m := store.Message{
		ID:        id,
		ChatJID:   chat.String(),
		SenderJID: sender.String(),
		FromMe:    evt.Info.IsFromMe,
		Timestamp: evt.Info.Timestamp,
		Text:      c.Text,
		MediaType: c.MediaType,
		Caption:   c.Caption,
		FileName:  c.FileName,
		QuotedID:  c.QuotedID,
	}
	if !evt.Info.IsFromMe {
		m.SenderName = evt.Info.PushName
	}
	if m.Timestamp.IsZero() {
		m.Timestamp = time.Now()
	}
	return m, true
}

// contactName picks the best local display name for a user and reports
// whether it comes from the user's own address book (full or first name,
// synced from the phone) rather than from the contact (push or business
// name, which anyone can set to "Mom").
func contactName(ci types.ContactInfo) (name string, fromAddressBook bool) {
	for i, n := range []string{ci.FullName, ci.FirstName, ci.PushName, ci.BusinessName} {
		if n = strings.TrimSpace(n); n != "" {
			return n, i < 2
		}
	}
	return "", false
}

// laterTime returns the later of a and b.
func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
