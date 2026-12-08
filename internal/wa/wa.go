// Package wa wraps whatsmeow behind a small interface. It never sends
// presence ("online") or read receipts, never generates link previews, and
// only sends a confirm.ConfirmedDraft.
package wa

import (
	"context"
	"errors"
	"time"

	"github.com/rs/zerolog"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// ErrNotPaired means no WhatsApp device session exists; run `warded setup`.
var ErrNotPaired = errors.New("wa: not paired with WhatsApp; run `warded setup` in a terminal")

// ErrInvalidDraft means the confirmed draft is expired or was tampered with.
var ErrInvalidDraft = errors.New("wa: confirmed draft is invalid or expired")

// ErrDeliveryUnknown wraps send errors that happen after the message may
// already have left (no server acknowledgement in time, cancellation while
// waiting). The message must be treated as possibly delivered: do not
// retry it automatically.
var ErrDeliveryUnknown = errors.New("wa: the message may have been delivered (no acknowledgement from WhatsApp)")

// Recipient describes a chat for the confirmation summary.
type Recipient struct {
	JID     string
	Name    string
	Phone   string // E.164 without '+', direct chats only
	IsGroup bool
	// IdentityChangedAt is when the contact's WhatsApp security code last
	// changed (direct chats; zero if never seen).
	IdentityChangedAt time.Time
	// NameFromAddressBook is true when Name comes from the user's own
	// address book (synced contact full or first name). Otherwise Name was
	// chosen by the contact (push or business name) or by the group.
	NameFromAddressBook bool
}

// Client is the WhatsApp connection used by warded.
type Client interface {
	// IsPaired reports whether a device session is stored.
	IsPaired() bool
	// Pair links a new device, calling onQR for each QR code to display.
	// Only `warded setup` calls this, from a real terminal.
	Pair(ctx context.Context, onQR func(code string)) error
	// Connect connects with the stored session and starts ingesting
	// incoming messages and history sync into the store.
	Connect(ctx context.Context) error
	// Connected reports the live connection state.
	Connected() bool
	// Resolve returns display info for a chat JID or a phone number.
	Resolve(ctx context.Context, chatOrPhone string) (Recipient, error)
	// Send sends a human-approved text message and returns its message ID.
	Send(ctx context.Context, d confirm.ConfirmedDraft) (string, error)
	// Logout unlinks the device on WhatsApp and deletes the local session.
	Logout(ctx context.Context) error
	// Close disconnects.
	Close()
}

// RetentionSetter is implemented by the Client returned by New. cutoff
// returns the oldest message time to keep (zero keeps everything); live and
// history-sync messages older than it are never stored or indexed. It is
// called once per history-sync blob and once per live message.
type RetentionSetter interface {
	SetRetention(cutoff func() time.Time)
}

// New builds a Client whose device session lives in st.DB (whatsmeow
// sqlstore, dialect "sqlite3") and which ingests messages into st.
// deviceName is shown in WhatsApp > Linked devices.
func New(ctx context.Context, st *store.Store, log zerolog.Logger, deviceName string) (Client, error) {
	return newClient(ctx, st, log, deviceName)
}
