// Package policy holds the user's security policy. It lives in the
// encrypted database and is changed only through `warded policy` CLI
// commands, never through an MCP tool.
package policy

import (
	"context"
	"errors"
	"time"

	"github.com/wardedhq/warded-mcp/internal/store"
)

// ConfirmChannel selects how outgoing messages are confirmed by the human.
type ConfirmChannel string

const (
	// ConfirmAuto uses MCP elicitation when the client supports it, else an OS dialog.
	ConfirmAuto ConfirmChannel = "auto"
	// ConfirmElicitation uses MCP elicitation only.
	ConfirmElicitation ConfirmChannel = "elicitation"
	// ConfirmOSDialog uses a native OS dialog with a code to retype.
	ConfirmOSDialog ConfirmChannel = "os-dialog"
)

// Policy is the security policy. Zero value is NOT safe; use Default.
type Policy struct {
	// WriteEnabled must be true for any send. Default false (read-only).
	WriteEnabled bool `json:"write_enabled"`
	// ReadAll exposes every chat to the model. Default false.
	ReadAll bool `json:"read_all"`
	// ReadAllow lists chat JIDs the model may read when ReadAll is false.
	ReadAllow []string `json:"read_allow"`
	// WriteAllow lists chat JIDs the model may send to. Never "all".
	WriteAllow []string `json:"write_allow"`
	// Confirm selects the confirmation channel.
	Confirm ConfirmChannel `json:"confirm"`
	// MaxPerHour and MaxPerDay cap confirmed sends.
	MaxPerHour int `json:"max_per_hour"`
	MaxPerDay  int `json:"max_per_day"`
	// RetentionDays purges older messages; 0 keeps everything.
	RetentionDays int `json:"retention_days"`
	// Authority selects the per-agent permission checks (warded/0.7
	// resource delegations). Nil, the default, means off for sends and
	// reads and is never written, so the stored policy of an install that
	// never turned them on keeps the exact bytes of earlier versions.
	Authority *AuthorityModes `json:"authority,omitempty"`
}

// AuthorityMode is the per-agent permission check of one kind of tool.
type AuthorityMode string

const (
	// AuthorityOff (the default) does not check per-agent permissions.
	AuthorityOff AuthorityMode = "off"
	// AuthorityPreview checks every call as AuthorityRequire would and
	// records the decision, but never acts on it: the call runs under the
	// off-mode rules, and the AI app and the human see exactly what they
	// see when the mode is off. Builds without preview refuse a policy
	// that holds it.
	AuthorityPreview AuthorityMode = "preview"
	// AuthorityRequire refuses every call that does not carry a signed
	// request VALID under a permission of an enrolled agent.
	AuthorityRequire AuthorityMode = "require"
)

// AuthorityModes are the per-agent permission checks: Send gates
// send_message, Read gates list_chats, get_messages and search_messages.
// A mode written as absent (or "off") is off.
type AuthorityModes struct {
	Send AuthorityMode `json:"send,omitempty"`
	Read AuthorityMode `json:"read,omitempty"`
}

// SendMode returns the per-agent permission check of sends: exactly the
// mode the policy holds, or AuthorityOff when it holds none. Callers
// compare it with one mode (== AuthorityRequire, == AuthorityPreview),
// never with != AuthorityOff.
func (p Policy) SendMode() AuthorityMode {
	if p.Authority != nil {
		return orOff(p.Authority.Send)
	}
	return AuthorityOff
}

// ReadMode returns the per-agent permission check of reads, as SendMode
// does for sends.
func (p Policy) ReadMode() AuthorityMode {
	if p.Authority != nil {
		return orOff(p.Authority.Read)
	}
	return AuthorityOff
}

// orOff returns m, or AuthorityOff for a mode written as absent.
func orOff(m AuthorityMode) AuthorityMode {
	if m == "" {
		return AuthorityOff
	}
	return m
}

// WithAuthority returns a copy of p with the given per-agent permission
// checks (both off removes them from the stored policy).
func (p Policy) WithAuthority(send, read AuthorityMode) Policy {
	p.Authority = normalizeAuthority(&AuthorityModes{Send: send, Read: read})
	return p
}

// Errors returned by CheckSend.
var (
	ErrReadOnly    = errors.New("policy: sending is disabled (read-only mode); enable with `warded policy write on`")
	ErrNotAllowed  = errors.New("policy: recipient is not in the write allowlist; add with `warded policy allow-write <chat>`")
	ErrRateLimited = errors.New("policy: send limit reached; try later")
)

// Default returns the safe default: read-only, no chats exposed, auto
// confirmation, 10 sends/hour, 30/day.
func Default() Policy { return defaultPolicy() }

// Load reads the policy from the store, returning Default when none is saved.
// It does not check the policy's integrity: production code uses LoadSigned.
func Load(ctx context.Context, st *store.Store) (Policy, error) { return load(ctx, st) }

// Save validates and writes the policy without signing it (tests and
// pre-signing installs only; production code uses SaveSigned).
func Save(ctx context.Context, st *store.Store, p Policy) error { return save(ctx, st, p) }

// Validate rejects inconsistent or unsafe values.
func (p Policy) Validate() error { return p.validate() }

// CanRead reports whether the model may read chatJID.
func (p Policy) CanRead(chatJID string) bool { return p.canRead(chatJID) }

// CheckSend returns nil if a send to chatJID is allowed given the number of
// confirmed sends in the last hour and day.
func (p Policy) CheckSend(chatJID string, sentLastHour, sentLastDay int) error {
	return p.checkSend(chatJID, sentLastHour, sentLastDay)
}

// Window helpers for rate-limit queries.
const (
	Hour = time.Hour
	Day  = 24 * time.Hour
)
