// SPDX-License-Identifier: GPL-3.0-or-later

// Package profile is warded-mcp profile 1 of warded/0.7 resource
// delegations and requests (RFC-0003 §7.8, RFC-0007): the actions, the
// resource identifiers, the arguments object of each tool, the request
// metadata keys, the gateway's refusal codes and texts, and the caps of
// per-agent permissions. docs/profile.md documents it.
package profile

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/request"

	"github.com/wardedhq/warded-mcp/internal/chatid"
)

// Name identifies the profile.
const Name = "warded-mcp/1"

// Actions. There is no hierarchy between them, and actions of the
// agreement namespace are never used in resource delegations.
const (
	ActionRead = "msg.read" // list_chats, get_messages, search_messages
	ActionSend = "msg.send" // send_message
)

// Tools gated by per-agent permissions.
const (
	ToolListChats      = "list_chats"
	ToolGetMessages    = "get_messages"
	ToolSearchMessages = "search_messages"
	ToolSendMessage    = "send_message"
)

// ActionOf returns the action of tool, and false for a tool the profile
// does not cover.
func ActionOf(tool string) (string, bool) {
	switch tool {
	case ToolListChats, ToolGetMessages, ToolSearchMessages:
		return ActionRead, true
	case ToolSendMessage:
		return ActionSend, true
	}
	return "", false
}

// Request metadata keys (MCP _meta).
const (
	// MetaRequest holds the signed request envelope, a JSON object of at
	// most MaxRequestSize bytes once canonical.
	MetaRequest = "dev.warded/request"
	// MetaArgsSalt holds the b64url salt of a send's arguments object.
	MetaArgsSalt = "dev.warded/args-salt"
	// MetaDecision is set by the gateway on results, in require mode only.
	MetaDecision = "dev.warded/decision"
)

// Caps of per-agent permissions and requests.
const (
	MinGrantWindow        = 5 * time.Minute     // shortest grant
	MaxSendWindow         = 7 * 24 * time.Hour  // longest send grant (D4)
	MaxReadWindow         = 30 * 24 * time.Hour // longest read grant (D4)
	MinMaxAge             = 60 * time.Second    // shortest freshness bound
	ConsentMaxAge         = 7 * 24 * time.Hour  // freshness bound of consent delegations
	DefaultConsentWindow  = 7 * 24 * time.Hour
	MaxConsentWindow      = 30 * 24 * time.Hour
	RequestLifetime       = request.MaxLifetime * time.Second // lifetime of a request signed by an agent
	MinLifetimeForPrompt  = 60 * time.Second                  // a request with less left is refused before any prompt
	ReplayAllowance       = request.Allowance * time.Second   // a request id stays used until expires_at + this
	MaxRequestSize        = 8192                              // bytes of a canonical request envelope in _meta
	MaxReadSet            = 64                                // resources of a read grant, aliases included
	MaxPendingGlobal      = 32                                // pending confirmations
	MaxPendingPerAgent    = 4
	RelayCacheSize        = 32
	DemoGrantWindow       = time.Hour
	SaltSize              = 16 // bytes of a send's arguments salt
	MaxRequiredStatuses   = request.MaxRevocations
	MaxGrantResourceCount = MaxReadSet
)

// WindowCap returns the longest grant window of action.
func WindowCap(action string) time.Duration {
	if action == ActionSend {
		return MaxSendWindow
	}
	return MaxReadWindow
}

// ResourceFor returns the resource identifier ("wa:<JID>") of a chat JID
// or phone number, normalized as the gateway resolves recipients.
func ResourceFor(chatOrPhone string) (string, error) {
	jid, err := chatid.Normalize(chatOrPhone)
	if err != nil {
		return "", err
	}
	return chatid.Resource(jid), nil
}

// ErrArgs means an arguments object cannot be built: a chat that is not a
// normalized JID, a salt of the wrong size, or a text that does not
// survive canonicalization unchanged.
var ErrArgs = errors.New("profile: invalid arguments object")

// ListChatsArgs returns the arguments object of list_chats.
func ListChatsArgs() canonical.Value {
	return canonical.Object(canonical.M("tool", canonical.String(ToolListChats)))
}

// GetMessagesArgs returns the arguments object of get_messages for a
// normalized chat JID.
func GetMessagesArgs(chatJID string) (canonical.Value, error) {
	if !chatid.IsCanonical(chatJID) {
		return canonical.Value{}, fmt.Errorf("%w: chat is not a normalized JID", ErrArgs)
	}
	return canonical.Object(
		canonical.M("tool", canonical.String(ToolGetMessages)),
		canonical.M("chat", canonical.String(chatJID)),
	), nil
}

// SearchMessagesArgs returns the arguments object of search_messages,
// restricted to a normalized chat JID, or over the granted set when
// chatJID is "". The query is not part of it.
func SearchMessagesArgs(chatJID string) (canonical.Value, error) {
	v := canonical.Object(canonical.M("tool", canonical.String(ToolSearchMessages)))
	if chatJID == "" {
		return v, nil
	}
	if !chatid.IsCanonical(chatJID) {
		return canonical.Value{}, fmt.Errorf("%w: chat is not a normalized JID", ErrArgs)
	}
	v.Set("chat", canonical.String(chatJID))
	return v, nil
}

// SendMessageArgs returns the arguments object of send_message: the salt
// (SaltSize random bytes, b64url) and the exact text. The text never
// enters a request or a record, only this object's digest does. A text
// that does not survive canonicalization unchanged (invalid UTF-8,
// Unicode noncharacters) is refused.
func SendMessageArgs(salt []byte, text string) (canonical.Value, error) {
	if len(salt) != SaltSize {
		return canonical.Value{}, fmt.Errorf("%w: the salt must be %d bytes", ErrArgs, SaltSize)
	}
	v := canonical.Object(
		canonical.M("tool", canonical.String(ToolSendMessage)),
		canonical.M("salt", canonical.String(EncodeSalt(salt))),
		canonical.M("text", canonical.String(text)),
	)
	if err := CheckArgs(v); err != nil {
		return canonical.Value{}, err
	}
	return v, nil
}

// CheckArgs returns an error wrapping ErrArgs when the canonical bytes of
// args do not parse back to the same bytes.
func CheckArgs(args canonical.Value) error {
	enc := canonical.Encode(args)
	back, err := canonical.Parse(enc)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrArgs, err)
	}
	if string(canonical.Encode(back)) != string(enc) {
		return fmt.Errorf("%w: not canonical", ErrArgs)
	}
	return nil
}

// ArgsDigest returns the digest of an arguments object (RFC-0007 §6).
func ArgsDigest(args canonical.Value) string { return request.ArgsDigest(args) }

// EncodeSalt returns the b64url (unpadded) form of a salt.
func EncodeSalt(salt []byte) string { return base64.RawURLEncoding.EncodeToString(salt) }

// DecodeSalt parses the b64url form of a salt of SaltSize bytes.
func DecodeSalt(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != SaltSize {
		return nil, fmt.Errorf("%w: the salt must be %d bytes of unpadded base64url", ErrArgs, SaltSize)
	}
	return b, nil
}

// Gateway refusal codes. Every other refusal carries the verifier's code.
const (
	CodeOK               = "OK"
	ErrReqMissing        = "E_REQ_MISSING"
	ErrReqDecode         = "E_REQ_DECODE"
	ErrReqOwner          = "E_REQ_OWNER"
	ErrReqServer         = "E_REQ_SERVER"
	ErrReqAgent          = "E_REQ_AGENT"
	ErrReqTool           = "E_REQ_TOOL"
	ErrReqArgs           = "E_REQ_ARGS"
	ErrReqReplay         = "E_REQ_REPLAY"
	ErrReqInternal       = "E_REQ_INTERNAL"
	ErrReqRecipient      = "E_REQ_RECIPIENT"
	ErrReqStatusLimit    = "E_REQ_STATUS_LIMIT"
	ErrReqLifetime       = "E_REQ_LIFETIME"
	ErrReqRevoked        = "E_REQ_REVOKED"
	errScope             = "E_SCOPE"
	errRevoked           = "E_REVOKED"
	errAuthorityExpired  = "E_AUTHORITY_EXPIRED"
	errAuthorityNotYet   = "E_AUTHORITY_NOT_YET_VALID"
	errAuthorityMissing  = "E_AUTHORITY_MISSING"
	errRevocationStale   = "E_REVOCATION_STALE"
	errRequestExpired    = "E_REQUEST_EXPIRED"
	errRequestNotYet     = "E_REQUEST_NOT_YET_VALID"
	errAgreement         = "E_AGREEMENT"
	errAgreementUnconfmd = "E_AGREEMENT_UNCONFIRMED"
)

// GatewayCodes lists the codes the gateway adds to the verifier's.
var GatewayCodes = []string{
	ErrReqMissing, ErrReqDecode, ErrReqOwner, ErrReqServer, ErrReqAgent, ErrReqTool, ErrReqArgs,
	ErrReqReplay, ErrReqInternal, ErrReqRecipient, ErrReqStatusLimit, ErrReqLifetime, ErrReqRevoked,
}

// ReasonInput names what a refusal reason may mention.
type ReasonInput struct {
	Agent  string    // the agent's name, "" if unknown
	Action string    // ActionRead or ActionSend, "" if unknown
	End    time.Time // when the permission ended (E_AUTHORITY_EXPIRED)
}

// Reason returns the plain reason of a refusal, written for the user. It
// never names a command: the model reads it, and only the user may change
// permissions, from a terminal.
func Reason(code string, in ReasonInput) string {
	agent := in.Agent
	if agent == "" {
		agent = "this agent"
	}
	switch code {
	case ErrReqMissing:
		return "this AI app did not send a signed request, and the user requires one"
	case ErrReqDecode:
		return "the signed request attached to this call could not be read"
	case ErrReqOwner:
		return "the permission was not signed by the user's owner identity"
	case ErrReqServer:
		return "the signed request or its permission is for another gateway"
	case ErrReqAgent:
		return "the user disabled " + agent
	case ErrReqTool:
		return "the signed request is for another tool"
	case ErrReqArgs:
		return "the signed request does not match the arguments of this call"
	case ErrReqReplay:
		return "this signed request was already used"
	case ErrReqInternal:
		return "the gateway could not check the permission"
	case ErrReqRecipient:
		return "the recipient resolves to an identifier that the permission does not list"
	case ErrReqStatusLimit:
		return "the permission has too many revocation statuses to check"
	case ErrReqLifetime:
		return "the signed request expires too soon to ask the user"
	case ErrReqRevoked:
		return "the user revoked " + agent + "'s permission"
	case errScope:
		if in.Action == ActionSend {
			return "the user has not allowed " + agent + " to message this chat"
		}
		if in.Action == ActionRead {
			return "the user has not allowed " + agent + " to read this chat"
		}
		return "the user has not allowed " + agent + " to do this"
	case errRevoked:
		return "the user revoked " + agent + "'s permission"
	case errAuthorityExpired:
		if !in.End.IsZero() {
			return agent + "'s permission ended at " + in.End.Local().Format("15:04")
		}
		return agent + "'s permission has ended"
	case errAuthorityNotYet:
		return agent + "'s permission has not started yet"
	case errAuthorityMissing:
		return agent + " holds no permission for this"
	case errRevocationStale:
		return "the user's permission for " + agent + " needs renewing by the user"
	case errRequestExpired:
		return "the signed request has expired"
	case errRequestNotYet:
		return "the signed request is dated in the future"
	case errAgreement, errAgreementUnconfmd:
		return "the agreement this permission depends on is not in force"
	}
	return "the signed request or its permission is not valid"
}

// Refusal returns the text of a gated tool call refused before anything
// was sent or shown.
func Refusal(code, reason string) string {
	return fmt.Sprintf("NOT ALLOWED (%s): %s. Nothing was sent and no confirmation was shown. "+
		"Only the user can change this, from a terminal. Do not retry and do not run warded commands.",
		code, strings.TrimSuffix(reason, "."))
}

// NotSent returns the text of an approved send that the gateway refused
// when it verified the request again just before sending: the human's
// approval could not be used, and this is not a decline by the human.
func NotSent(code, reason string) string {
	return fmt.Sprintf("NOT SENT (%s): %s. The user's approval could not be used. Nothing was sent. Do not retry.",
		code, strings.TrimSuffix(reason, "."))
}

// SameUserSentence states the limit of per-agent permissions, verbatim
// wherever they are documented.
const SameUserSentence = "An agent is a key: any program running as the same user can act within that agent's grants. " +
	"Warded gives each agent least authority, expiry and revocation, not isolation from other software of the same user."
