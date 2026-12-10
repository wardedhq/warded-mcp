// Package confirm obtains a human's explicit approval before any message is
// sent. It fails closed: anything other than an explicit accept is a refusal,
// and a refusal is never retried on another channel.
//
// ConfirmedDraft can only be constructed inside this package, and the
// WhatsApp client's Send accepts nothing else, so there is no code path that
// sends without confirmation.
package confirm

import (
	"context"
	"errors"
	"time"

	"github.com/wardedhq/warded-mcp/internal/policy"
)

// Errors.
var (
	ErrDeclined  = errors.New("confirm: the user declined the message")
	ErrExpired   = errors.New("confirm: the confirmation request expired")
	ErrNoChannel = errors.New("confirm: no way to ask the user for confirmation is available; sending is refused")
)

// TTL bounds how long a confirmation may take.
const TTL = 3 * time.Minute

// Draft is a message awaiting confirmation. All fields are shown to the human.
type Draft struct {
	ChatJID  string
	ChatName string // display name, may be empty
	Phone    string // E.164 for direct chats, empty for groups
	Text     string
	// IdentityChangedAt is when the recipient's WhatsApp security code
	// (identity key) last changed, zero if unknown or never. A recent
	// change is flagged in the summary.
	IdentityChangedAt time.Time
	// NameFromAddressBook is true when ChatName is the name the user saved
	// for this contact in their own address book. Otherwise ChatName was
	// chosen by the contact (push or business name) or the group, and the
	// summary labels it as unverified.
	NameFromAddressBook bool
	// Authority is set when per-agent permissions gate the send: the
	// trusted lines on which agent asks and under which permission, shown
	// first. Nil (off mode) shows nothing more than before.
	Authority *Authority
}

// Authority describes, for a send gated by per-agent permissions, which
// agent asks and under which permission. warded writes it from the
// verified request and the permissions the user enrolled, never from the
// agent's text.
type Authority struct {
	Agent string    // the enrolled agent's name
	Until time.Time // the end of the agent's permission
	// Agreement and With are the title and the counterparty of the
	// agreement the permission is bound to ("" when unbound).
	Agreement, With string
	Expires         time.Time // when the signed request expires
	Now             time.Time // when the draft was made
}

// ConfirmedDraft is a Draft a human approved. Its fields are unexported and
// it can only be produced by (*Confirmer).Confirm.
type ConfirmedDraft struct {
	chatJID string
	text    string
	textSum [32]byte // sha256 of text, checked again at send time
	at      time.Time
	channel string
}

// ChatJID returns the approved recipient.
func (c ConfirmedDraft) ChatJID() string { return c.chatJID }

// Text returns the approved text.
func (c ConfirmedDraft) Text() string { return c.text }

// Channel names the channel that approved it (for the audit log).
func (c ConfirmedDraft) Channel() string { return c.channel }

// Valid reports whether the draft is non-zero, unexpired (TTL after approval)
// and its text still matches the approved hash.
func (c ConfirmedDraft) Valid() bool { return c.valid() }

// ElicitFunc asks the MCP client to show message to the human and returns
// true only for an explicit accept with the confirm box ticked. It is nil
// when the connected client does not support elicitation.
type ElicitFunc func(ctx context.Context, message string) (accepted bool, err error)

// DialogFunc shows a native OS dialog. It is swappable for tests.
type DialogFunc func(ctx context.Context, title, body, code string) (accepted bool, err error)

// Confirmer picks a channel according to the policy and asks the human.
type Confirmer struct {
	dialog DialogFunc
	now    func() time.Time
}

// New returns a Confirmer using the real OS dialog (ncruces/zenity).
func New() *Confirmer { return newConfirmer() }

// NewWithDialog returns a Confirmer with an injected dialog (tests).
func NewWithDialog(d DialogFunc, now func() time.Time) *Confirmer {
	return &Confirmer{dialog: d, now: now}
}

// Confirm asks the human to approve d over the channel selected by ch
// (auto: elicitation if elicit != nil, else OS dialog). It returns a
// ConfirmedDraft only on explicit approval within TTL.
func (c *Confirmer) Confirm(ctx context.Context, ch policy.ConfirmChannel, d Draft, elicit ElicitFunc) (ConfirmedDraft, error) {
	return c.confirm(ctx, ch, d, elicit)
}

// Summary renders the human-facing description of d (recipient, number, full
// text) shown in the native dialog. Trusted fields come first; the
// third-party chat name is flattened to one capped line labelled by its
// source; every line of the message is prefixed with "│ " so the text
// cannot fake the end of the message or a line written by warded; the
// recipient is repeated after the message.
func Summary(d Draft) string { return summary(d) }

// ElicitationMessage renders Summary(d) for an MCP elicitation: inside a
// fenced code block that the text cannot close, so a client that renders
// the message as Markdown or HTML still shows every character literally
// (no hidden comments, link targets or link definitions).
func ElicitationMessage(d Draft) string { return elicitationMessage(d) }

// ApproveWithDialog asks the human to approve an action described by title
// and body in a native OS dialog. A random code is shown only inside the
// dialog (never on stdout, never in a process argument), and only retyping
// it there counts as approval. It returns nil on approval, ErrDeclined,
// ErrExpired after TTL, or an error wrapping ErrNoChannel when no dialog
// can be shown. The CLI uses it so that a process driving the terminal
// (e.g. an agent through a pseudo-terminal) cannot approve on its own.
func (c *Confirmer) ApproveWithDialog(ctx context.Context, title, body string) error {
	return c.approveWithDialog(ctx, title, body)
}
