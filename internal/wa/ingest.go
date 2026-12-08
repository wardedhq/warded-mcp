package wa

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"

	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// groupInfoTimeout bounds the one-off group subject lookup.
const groupInfoTimeout = 15 * time.Second

// handleEvent is registered on the whatsmeow client. whatsmeow calls it
// synchronously, in order. Logs never carry message bodies or raw JIDs.
func (c *client) handleEvent(evt any) {
	ctx := c.ctx
	if ctx.Err() != nil {
		return
	}
	switch e := evt.(type) {
	case *events.Message:
		c.ingestLive(ctx, e)
	case *events.HistorySync:
		c.ingestHistory(ctx, e)
	case *events.PushName:
		c.refreshDirectName(ctx, e.JID, e.JIDAlt)
	case *events.BusinessName:
		c.refreshDirectName(ctx, e.JID, types.JID{})
	case *events.Contact:
		c.refreshDirectName(ctx, e.JID, types.JID{})
	case *events.GroupInfo:
		if e.Name != nil {
			c.setGroupName(ctx, e.JID, e.Name.Name)
		}
	case *events.JoinedGroup:
		c.setGroupName(ctx, e.JID, e.Name)
	case *events.Connected:
		select {
		case c.connected <- struct{}{}:
		default:
		}
	case *events.IdentityChange:
		c.recordIdentityChange(ctx, e.JID, e.Timestamp)
	case *events.LoggedOut:
		c.log.Warn().Msg("WhatsApp unlinked this device; run `warded setup` to link again")
	case *events.StreamReplaced:
		c.log.Warn().Msg("another warded instance took over the WhatsApp connection")
	}
}

// ingestLive stores one real-time message.
func (c *client) ingestLive(ctx context.Context, e *events.Message) {
	m, chat, ok := c.toStoreMessage(ctx, e, types.JID{})
	if !ok || expired(m.Timestamp, c.retentionCutoff()) {
		return
	}
	if isEdit(e.Message) && !c.editAllowed(ctx, m) {
		c.log.Warn().Str("chat", logx.Redact(m.ChatJID)).Msg("ignoring an edit from someone other than the message's author")
		return
	}
	if err := c.st.InsertMessage(ctx, m); err != nil {
		c.log.Warn().Err(err).Str("chat", logx.Redact(m.ChatJID)).Msg("storing message failed")
		return
	}
	c.upsertChat(ctx, chat, c.chatName(ctx, chat, e), m.Timestamp)
}

// editAllowed checks a live edit against the stored original message.
func (c *client) editAllowed(ctx context.Context, edit store.Message) bool {
	orig, err := c.st.GetMessage(ctx, edit.ChatJID, edit.ID)
	return editAuthorized(orig, edit, err == nil, func(a, b string) bool { return c.sameUser(ctx, a, b) })
}

// sameUser reports whether two user JIDs denote the same account, mapping
// LIDs to phone numbers through the local LID store.
func (c *client) sameUser(ctx context.Context, a, b string) bool {
	ja, err1 := types.ParseJID(a)
	jb, err2 := types.ParseJID(b)
	if err1 != nil || err2 != nil {
		return false
	}
	na := normalizeUser(ctx, ja, types.JID{}, c.lookupLID)
	nb := normalizeUser(ctx, jb, types.JID{}, c.lookupLID)
	return na.User == nb.User && na.Server == nb.Server
}

// ingestHistory stores the conversations of a history sync blob.
func (c *client) ingestHistory(ctx context.Context, e *events.HistorySync) {
	for _, conv := range e.Data.GetConversations() {
		if ctx.Err() != nil {
			return
		}
		rawChat, err := types.ParseJID(conv.GetID())
		if err != nil || isIgnoredChat(rawChat) {
			continue
		}
		var alt types.JID
		if pn := conv.GetPnJID(); pn != "" {
			alt, _ = types.ParseJID(pn)
		}
		chat := rawChat.ToNonAD()
		if chat.Server != types.GroupServer {
			chat = normalizeUser(ctx, rawChat, alt, c.lookupLID)
		}
		name := strings.TrimSpace(conv.GetName())
		if name == "" {
			name = strings.TrimSpace(conv.GetDisplayName())
		}
		if chat.Server == types.GroupServer && name != "" {
			c.cacheGroupName(chat, name)
		}

		var last time.Time
		stored := 0
		cutoff := c.retentionCutoff()
		for _, hm := range conv.GetMessages() {
			evt, err := c.cli.ParseWebMessage(rawChat, hm.GetMessage())
			if err != nil {
				continue
			}
			m, _, ok := c.toStoreMessage(ctx, evt, chat)
			if !ok || expired(m.Timestamp, cutoff) {
				// Older than the retention policy: never stored or indexed.
				continue
			}
			if err := c.st.InsertMessage(ctx, m); err != nil {
				c.log.Warn().Err(err).Str("chat", logx.Redact(m.ChatJID)).Msg("storing history message failed")
				continue
			}
			stored++
			last = laterTime(last, m.Timestamp)
		}
		if stored == 0 && name == "" {
			continue
		}
		if name == "" && chat.Server != types.GroupServer {
			name = c.directName(ctx, chat)
		}
		c.upsertChat(ctx, chat, name, last)
	}
}

// SetRetention implements RetentionSetter.
func (c *client) SetRetention(cutoff func() time.Time) {
	c.mu.Lock()
	c.cutoffFn = cutoff
	c.mu.Unlock()
}

// retentionCutoff returns the oldest message time to store (zero: all).
func (c *client) retentionCutoff() time.Time {
	c.mu.Lock()
	f := c.cutoffFn
	c.mu.Unlock()
	if f == nil {
		return time.Time{}
	}
	return f()
}

// expired reports whether a message at ts is older than cutoff.
func expired(ts, cutoff time.Time) bool { return !cutoff.IsZero() && ts.Before(cutoff) }

// toStoreMessage normalizes chat and sender and builds the store.Message.
// chatOverride, when set, is the already normalized chat JID.
func (c *client) toStoreMessage(ctx context.Context, e *events.Message, chatOverride types.JID) (store.Message, types.JID, bool) {
	if e == nil || isIgnoredChat(e.Info.Chat) {
		return store.Message{}, types.JID{}, false
	}
	chat := chatOverride
	if chat.IsEmpty() {
		chat = e.Info.Chat.ToNonAD()
		if chat.Server != types.GroupServer {
			chat = normalizeUser(ctx, e.Info.Chat, chatAlt(&e.Info), c.lookupLID)
		}
	}
	sender := normalizeUser(ctx, e.Info.Sender, e.Info.SenderAlt, c.lookupLID)
	m, ok := buildMessage(e, chat, sender)
	return m, chat, ok
}

// chatName returns the display name for a chat from local data only,
// possibly triggering one background group lookup.
func (c *client) chatName(ctx context.Context, chat types.JID, e *events.Message) string {
	if chat.Server == types.GroupServer {
		if n := c.cachedGroupName(chat); n != "" {
			return n
		}
		if n := c.storedName(ctx, chat); n != "" {
			c.cacheGroupName(chat, n)
			return n
		}
		c.lookupGroupOnce(chat)
		return ""
	}
	if n := c.directName(ctx, chat); n != "" {
		return n
	}
	if e != nil && !e.Info.IsFromMe {
		return strings.TrimSpace(e.Info.PushName)
	}
	return ""
}

// directName looks a user up in whatsmeow's local contact store.
func (c *client) directName(ctx context.Context, user types.JID) string {
	n, _ := c.directNameSource(ctx, user)
	return n
}

// directNameSource is directName that also reports whether the name comes
// from the user's own address book.
func (c *client) directNameSource(ctx context.Context, user types.JID) (string, bool) {
	if c.device.Contacts == nil {
		return "", false
	}
	ci, err := c.device.Contacts.GetContact(ctx, user)
	if err == nil && ci.Found {
		if n, saved := contactName(ci); n != "" {
			return n, saved
		}
	}
	if user.Server == types.DefaultUserServer && c.device.LIDs != nil {
		if lid, err := c.device.LIDs.GetLIDForPN(ctx, user); err == nil && !lid.IsEmpty() {
			if ci, err := c.device.Contacts.GetContact(ctx, lid); err == nil && ci.Found {
				return contactName(ci)
			}
		}
	}
	return "", false
}

// localName returns a chat's name without any network call, and whether
// it is the user's own address-book name for the contact. Group subjects
// and names stored from push names are chosen by others.
func (c *client) localName(ctx context.Context, chat types.JID) (string, bool) {
	if chat.Server == types.GroupServer {
		if n := c.cachedGroupName(chat); n != "" {
			return n, false
		}
		return c.storedName(ctx, chat), false
	}
	if n, saved := c.directNameSource(ctx, chat); n != "" {
		return n, saved
	}
	return c.storedName(ctx, chat), false
}

// storedName returns the name saved in warded's chat table.
func (c *client) storedName(ctx context.Context, chat types.JID) string {
	ch, err := c.st.GetChat(ctx, chat.String())
	if err != nil {
		return ""
	}
	return ch.Name
}

// refreshDirectName updates the name of an existing direct chat after a
// push name or contact change. It never creates chats.
func (c *client) refreshDirectName(ctx context.Context, user, alt types.JID) {
	chat := normalizeUser(ctx, user, alt, c.lookupLID)
	if isIgnoredChat(chat) || chat.Server == types.GroupServer {
		return
	}
	existing, err := c.st.GetChat(ctx, chat.String())
	if err != nil {
		return
	}
	name := c.directName(ctx, chat)
	if name == "" || name == existing.Name {
		return
	}
	existing.Name = name
	if err := c.st.UpsertChat(ctx, existing); err != nil {
		c.log.Warn().Err(err).Str("chat", logx.Redact(existing.JID)).Msg("updating chat name failed")
	}
}

// setGroupName caches a group subject and renames the stored chat when it
// exists.
func (c *client) setGroupName(ctx context.Context, group types.JID, name string) {
	name = strings.TrimSpace(name)
	group = group.ToNonAD()
	if name == "" || group.Server != types.GroupServer {
		return
	}
	c.cacheGroupName(group, name)
	existing, err := c.st.GetChat(ctx, group.String())
	if err != nil || existing.Name == name {
		return
	}
	existing.Name = name
	if err := c.st.UpsertChat(ctx, existing); err != nil {
		c.log.Warn().Err(err).Str("chat", logx.Redact(existing.JID)).Msg("updating group name failed")
	}
}

func (c *client) cacheGroupName(group types.JID, name string) {
	c.mu.Lock()
	c.groupNames[group.String()] = name
	c.mu.Unlock()
}

func (c *client) cachedGroupName(group types.JID) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.groupNames[group.String()]
}

// lookupGroupOnce fetches a group's subject in the background, at most once
// per group per process, so ingestion never waits on the network.
func (c *client) lookupGroupOnce(group types.JID) {
	key := group.String()
	c.mu.Lock()
	if _, done := c.groupLookup[key]; done {
		c.mu.Unlock()
		return
	}
	c.groupLookup[key] = struct{}{}
	c.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(c.ctx, groupInfoTimeout)
		defer cancel()
		info, err := c.cli.GetGroupInfo(ctx, group)
		if err != nil || info == nil {
			return
		}
		c.setGroupName(ctx, group, info.Name)
	}()
}

// upsertChat records chat activity, keeping the existing name when name is
// empty and never moving LastMessageAt backwards.
func (c *client) upsertChat(ctx context.Context, chat types.JID, name string, at time.Time) {
	ch := store.Chat{
		JID:           chat.String(),
		Name:          strings.TrimSpace(name),
		IsGroup:       chat.Server == types.GroupServer,
		LastMessageAt: at,
	}
	existing, err := c.st.GetChat(ctx, ch.JID)
	switch {
	case err == nil:
		if ch.Name == "" {
			ch.Name = existing.Name
		}
		ch.LastMessageAt = laterTime(existing.LastMessageAt, ch.LastMessageAt)
	case !errors.Is(err, sql.ErrNoRows):
		c.log.Debug().Err(err).Msg("reading chat failed")
	}
	if err := c.st.UpsertChat(ctx, ch); err != nil {
		c.log.Warn().Err(err).Str("chat", logx.Redact(ch.JID)).Msg("storing chat failed")
	}
}

// identityKeyPrefix prefixes the settings rows recording when a contact's
// WhatsApp identity (security code) last changed.
const identityKeyPrefix = "wa.identity_changed:"

// recordIdentityChange remembers that user's identity key changed, so the
// next confirmation for that chat warns the human.
func (c *client) recordIdentityChange(ctx context.Context, user types.JID, at time.Time) {
	u := normalizeUser(ctx, user, types.JID{}, c.lookupLID)
	if u.User == "" || (u.Server != types.DefaultUserServer && u.Server != types.HiddenUserServer) {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	if err := c.st.PutSetting(ctx, identityKeyPrefix+u.String(), []byte(at.UTC().Format(time.RFC3339))); err != nil {
		c.log.Warn().Err(err).Str("chat", logx.Redact(u.String())).Msg("recording identity change failed")
	}
}

// identityChangedAt returns when chat's identity last changed (zero if
// never recorded).
func (c *client) identityChangedAt(ctx context.Context, chat types.JID) time.Time {
	if chat.Server == types.GroupServer {
		return time.Time{}
	}
	keys := []types.JID{chat}
	if c.device.LIDs != nil {
		if chat.Server == types.DefaultUserServer {
			if lid, err := c.device.LIDs.GetLIDForPN(ctx, chat); err == nil && !lid.IsEmpty() {
				keys = append(keys, lid.ToNonAD())
			}
		}
	}
	var latest time.Time
	for _, k := range keys {
		raw, err := c.st.GetSetting(ctx, identityKeyPrefix+k.String())
		if err != nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, string(raw)); err == nil {
			latest = laterTime(latest, t)
		}
	}
	return latest
}
