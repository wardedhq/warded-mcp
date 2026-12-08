package wa

import (
	"context"
	"sync"
	"time"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
)

// When a recipient device cannot decrypt a message it sends a retry
// receipt, and whatsmeow re-encrypts the cached plaintext for the device
// that asked, without checking it was one of the original recipients. The
// retry guard records, for every message warded sends, the users the human
// approved it for (the recipient, or the group members at send time, plus
// the user's own devices) and refuses retries from anyone else.

const (
	maxRetryEntries = 256 // matches whatsmeow's recent-message cache
	retryEntryTTL   = 24 * time.Hour
	maxRetryCount   = 5
)

type retryEntry struct {
	chat    string
	allowed map[string]struct{} // user JIDs without device
	at      time.Time
}

type retryGuard struct {
	mu      sync.Mutex
	entries map[types.MessageID]retryEntry
	order   []types.MessageID
	now     func() time.Time
}

func newRetryGuard() *retryGuard {
	return &retryGuard{entries: map[types.MessageID]retryEntry{}, now: time.Now}
}

// record remembers who may ask for a retry of message id in chat.
func (g *retryGuard) record(id types.MessageID, chat string, users []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	allowed := make(map[string]struct{}, len(users))
	for _, u := range users {
		if u != "" {
			allowed[u] = struct{}{}
		}
	}
	if _, ok := g.entries[id]; !ok {
		g.order = append(g.order, id)
	}
	g.entries[id] = retryEntry{chat: chat, allowed: allowed, at: g.now()}
	for len(g.order) > maxRetryEntries {
		delete(g.entries, g.order[0])
		g.order = g.order[1:]
	}
}

// allow reports whether a retry of id requested from chat by sender (both
// already expanded to their equivalent PN/LID forms) may be answered.
func (g *retryGuard) allow(id types.MessageID, chats, senders []string, retryCount int) bool {
	if retryCount > maxRetryCount {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.entries[id]
	if !ok || g.now().Sub(e.at) > retryEntryTTL {
		return false
	}
	chatOK := false
	for _, c := range chats {
		if c == e.chat {
			chatOK = true
		}
	}
	if !chatOK {
		return false
	}
	for _, s := range senders {
		if _, ok := e.allowed[s]; ok {
			return true
		}
	}
	return false
}

// forms returns j without device and, when known locally, its alternate
// (phone number <-> LID) form.
func (c *client) forms(ctx context.Context, j types.JID) []string {
	j = j.ToNonAD()
	out := []string{j.String()}
	if c.device.LIDs == nil {
		return out
	}
	switch j.Server {
	case types.HiddenUserServer:
		if pn, err := c.device.LIDs.GetPNForLID(ctx, j); err == nil && !pn.IsEmpty() {
			out = append(out, pn.ToNonAD().String())
		}
	case types.DefaultUserServer:
		if lid, err := c.device.LIDs.GetLIDForPN(ctx, j); err == nil && !lid.IsEmpty() {
			out = append(out, lid.ToNonAD().String())
		}
	}
	return out
}

// ownForms returns the user's own account JIDs (phone number and LID).
func (c *client) ownForms() []string {
	var out []string
	if c.device.ID != nil {
		out = append(out, c.device.ID.ToNonAD().String())
	}
	if !c.device.LID.IsEmpty() {
		out = append(out, c.device.LID.ToNonAD().String())
	}
	return out
}

// recordRetryAudience records the approved audience of a message about to
// be sent to `to`. For groups it uses whatsmeow's cached member list (the
// one the send itself uses); if it cannot be read, group retries are
// refused.
func (c *client) recordRetryAudience(ctx context.Context, id types.MessageID, to types.JID) {
	users := c.ownForms()
	if to.Server == types.GroupServer {
		// whatsmeow exposes its cached group member list only through
		// DangerousInternals; this read must see the same list the send uses.
		if data, err := c.cli.DangerousInternals().GetCachedGroupData(ctx, to); err == nil && data != nil { //nolint:staticcheck // SA1019: no public equivalent
			for _, m := range data.Members {
				users = append(users, c.forms(ctx, m)...)
			}
		}
	} else {
		users = append(users, c.forms(ctx, to)...)
	}
	c.retry.record(id, to.ToNonAD().String(), users)
}

// preRetry is installed as whatsmeow's PreRetryCallback.
func (c *client) preRetry(receipt *events.Receipt, id types.MessageID, retryCount int, _ *waE2E.Message) bool {
	ctx := c.ctx
	ok := c.retry.allow(id, c.forms(ctx, receipt.Chat), c.forms(ctx, receipt.Sender), retryCount)
	if !ok {
		c.log.Warn().Msg("refused a retry request from a device outside the approved audience")
	}
	return ok
}
