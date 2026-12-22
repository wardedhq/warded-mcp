// SPDX-License-Identifier: GPL-3.0-or-later

// Package gate decides the tool calls that per-agent permissions gate:
// warded/0.7 requests signed by an enrolled agent (RFC-0007 §11). For each
// call it assembles the request bundle from the objects the user enrolled
// (never from the call), runs VerifyRequest at the gateway's clock,
// compares the result with the pinned owner, this gateway, the enrolled
// agents and the call itself, enforces single use, and records the
// decision. A VALID result is necessary, never sufficient: the caller
// still applies the policy, the limits and the human confirmation.
//
// The gate runs in require mode, and in preview mode, where the same check
// is only observed (Observe): it is recorded and never acted on. In off
// mode it is never consulted and the request metadata of a call is never
// parsed.
package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Phase says when in a call a check runs.
type Phase string

// Phases.
const (
	// PhaseFirst is the first presentation of a request.
	PhaseFirst Phase = "first"
	// PhaseRetry is a multi-round-trip retry: the call carries the
	// request state of an earlier input-required result.
	PhaseRetry Phase = "retry"
	// PhasePreExecute is the re-verification just before executing, after
	// a human confirmation (RFC-0007 §11.5).
	PhasePreExecute Phase = "pre-execute"
)

// Call is a gated tool call, as the tool will execute it.
type Call struct {
	Tool string         // profile.Tool*
	Meta map[string]any // params._meta
	// Chat is the chat_jid of get_messages and search_messages, exactly as
	// the tool executes it ("" for none).
	Chat string
	// To and Text are the recipient (as given) and the exact text of
	// send_message.
	To, Text string
	Phase    Phase
	// State is the request state a retry carries (PhaseRetry).
	State string
}

// Decision is the outcome of a check.
type Decision struct {
	// Code is profile.CodeOK when the call may proceed; otherwise the
	// gateway's code (E_REQ_…) or the verifier's.
	Code  string
	Tool  string
	Phase Phase
	// At is the gateway clock of the check, to the second: the at of
	// VerifyRequest.
	At time.Time
	// RequestID, ExpiresAt and AgentDID come from the request ("" and zero
	// when it could not be decoded). AgentDID is only what the request
	// claims unless the signature verified.
	RequestID string
	ExpiresAt time.Time
	AgentDID  string
	// Agent is the enrolled agent's name, set only when the request
	// carries a valid signature by its issuer and the issuer is enrolled
	// (revoked or not). It names; it never authorizes.
	Agent string
	// Owner is the pinned owner read at the check ("" when not read).
	Owner string
	// Resources are the resources of the request's leaf (result.resources),
	// set when VerifyRequest ran far enough to resolve it.
	Resources []string
	// LeafEnd is the end of the window of the delegation the request
	// names, when it is held.
	LeafEnd time.Time
	// Agreement and Counterparty describe the agreement that delegation
	// is bound to, for the human: its title as held and the counterparty
	// as "role (short DID)" ("" when unbound or not held). They name; the
	// verifier's step QA decides.
	Agreement, Counterparty string
	// Bundle is the exact bytes verified, nil when no bundle was built.
	Bundle []byte
	// Result is VerifyRequest's result, nil when it did not run.
	Result *verifier.RequestResult
	// Salt is the arguments salt of a send that passed the arguments check.
	Salt []byte
	// RecordID is the decision record written for the call, if any.
	RecordID string
	// Mode is the mode the decision is recorded in: evidence.ModePreview
	// for a preview observation (set by Observe), else require.
	Mode string

	claimed bool // the request is claimed by this call (request_seen)
}

// OK reports whether the call may proceed.
func (d *Decision) OK() bool { return d != nil && d.Code == profile.CodeOK }

// Claimed reports whether this call holds the request's claim.
func (d *Decision) Claimed() bool { return d != nil && d.claimed }

// With returns a copy of d refused with code (a check made by the caller
// after the gate: E_REQ_RECIPIENT, E_REQ_LIFETIME, E_REQ_REPLAY,
// E_REQ_INTERNAL). The copy keeps the claim.
func (d *Decision) With(code string) *Decision {
	c := *d
	c.Code = code
	c.RecordID = ""
	return &c
}

// Allows reports whether resource is in the leaf's resources.
func (d *Decision) Allows(resource string) bool {
	for _, r := range d.Resources {
		if r == resource {
			return true
		}
	}
	return false
}

// Action returns the action of the call's tool.
func (d *Decision) Action() string {
	a, _ := profile.ActionOf(d.Tool)
	return a
}

// Reason returns the plain reason of a refusal, for the user.
func (d *Decision) Reason() string {
	return profile.Reason(d.Code, profile.ReasonInput{Agent: d.Agent, Action: d.Action(), End: d.LeafEnd})
}

// Refusal returns a decision refused with code without a check, for a
// call the caller refuses itself (no gate available, or a mode turned on
// while the call was under way).
func Refusal(tool string, phase Phase, code string, now time.Time) *Decision {
	return &Decision{Code: code, Tool: tool, Phase: phase, At: now.UTC().Truncate(time.Second)}
}

// Gate checks gated calls against the authority data of one database.
type Gate struct {
	as      *authstore.Store
	db      *sql.DB
	lg      *audit.Log
	gateway string
	limit   *limiter
}

// New returns the gate of the authority store as, whose audit log is lg,
// for the gateway whose DID is gateway (G, derived from the install's
// master key).
func New(as *authstore.Store, lg *audit.Log, gateway string) (*Gate, error) {
	if as == nil || lg == nil || gateway == "" {
		return nil, errors.New("gate: missing authority store, audit log or gateway identity")
	}
	return &Gate{as: as, db: as.DB(), lg: lg, gateway: gateway, limit: newLimiter()}, nil
}

// Gateway returns the gateway's DID.
func (g *Gate) Gateway() string { return g.gateway }

// timestamp renders t as an RFC-0006 timestamp.
func timestamp(t time.Time) string { return evidence.Timestamp(t) }

// requestFields are the members of a request payload the gate reads before
// verification: they name the delegation to assemble and identify the
// request for single use and records.
type requestFields struct {
	id        string
	issuer    string
	authority string
	args      string
	expiresAt int64 // Unix seconds, 0 when absent or malformed
	// signed: the envelope carries a valid Ed25519 signature by the
	// payload's issuer (a did:key). It only lets the gate name the agent in
	// a refusal; VerifyRequest alone decides.
	signed bool
}

func fieldsOf(env canonical.Value) requestFields {
	var f requestFields
	p, ok := env.Get("payload")
	if !ok || p.Kind != canonical.KindObject {
		return f
	}
	f.id = request.RequestID(p)
	str := func(v canonical.Value, name string) string {
		m, ok := v.Get(name)
		if !ok || m.Kind != canonical.KindString {
			return ""
		}
		return m.Str
	}
	f.issuer, f.authority, f.args = str(p, "issuer"), str(p, "authority"), str(p, "args")
	if exp, ok := authstore.UnixTime(str(p, "expires_at")); ok {
		f.expiresAt = exp
	}
	if sig, ok := env.Get("signature"); ok && str(sig, "alg") == agreement.AlgEd25519 && str(sig, "key") == f.issuer {
		if pub, err := identity.ValidateDIDKey(f.issuer); err == nil {
			f.signed = identity.VerifySignature(pub, agreement.SigningInput(request.TagRequest, p), str(sig, "value")) == nil
		}
	}
	return f
}

// decodeRequest returns the request envelope carried in _meta: a JSON
// object, re-encoded without HTML escaping, that parses under
// warded-json-v1 and whose canonical form is at most
// profile.MaxRequestSize bytes. Strings that are not valid UTF-8 are
// refused rather than repaired.
func decodeRequest(raw any) (canonical.Value, bool) {
	m, ok := raw.(map[string]any)
	if !ok || !validStrings(m, 0) {
		return canonical.Value{}, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return canonical.Value{}, false
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	// A canonical byte takes at most 6 bytes once marshalled (\u00XX):
	// anything longer cannot fit, whatever it holds.
	if len(b) > 6*profile.MaxRequestSize {
		return canonical.Value{}, false
	}
	v, err := canonical.Parse(b)
	if err != nil || len(canonical.Encode(v)) > profile.MaxRequestSize {
		return canonical.Value{}, false
	}
	return v, true
}

// validStrings reports whether every string (member names included) of a
// decoded JSON value is valid UTF-8, within the nesting canonical JSON
// accepts.
func validStrings(v any, depth int) bool {
	if depth > canonical.MaxDepth {
		return false
	}
	switch x := v.(type) {
	case string:
		return utf8.ValidString(x)
	case map[string]any:
		for k, e := range x {
			if !utf8.ValidString(k) || !validStrings(e, depth+1) {
				return false
			}
		}
	case []any:
		for _, e := range x {
			if !validStrings(e, depth+1) {
				return false
			}
		}
	}
	return true
}

// bindOf is the binding of a pending request to the request state its
// retry must carry.
func bindOf(state string) []byte {
	s := sha256.Sum256([]byte(state))
	return s[:]
}

// Check runs the check order (plan §9.2) on c at now. The first failing
// check decides; any internal error refuses (E_REQ_INTERNAL), never
// allows. Only VerifyRequest can authorize.
func (g *Gate) Check(ctx context.Context, c Call, now time.Time) *Decision {
	d := &Decision{Tool: c.Tool, Phase: c.Phase, At: now.UTC().Truncate(time.Second)}
	fail := func(code string) *Decision {
		d.Code = code
		return d
	}
	// 1–2. The request, before any database access.
	raw, ok := c.Meta[profile.MetaRequest]
	if !ok {
		return fail(profile.ErrReqMissing)
	}
	env, ok := decodeRequest(raw)
	if !ok {
		return fail(profile.ErrReqDecode)
	}
	f := fieldsOf(env)
	d.RequestID, d.AgentDID = f.id, f.issuer
	if f.expiresAt != 0 {
		d.ExpiresAt = time.Unix(f.expiresAt, 0).UTC()
	}
	// 3. The authority data, verified (row MACs, set MAC, signing log).
	snap, err := g.as.Snapshot(ctx)
	if err != nil {
		return fail(profile.ErrReqInternal)
	}
	if cached := snap.Gateway(); cached != "" && cached != g.gateway {
		return fail(profile.ErrReqInternal)
	}
	d.Owner = snap.Owner()
	if f.signed {
		// Only an enrolled agent's own signature names it, whatever the
		// verdict (an INVALID result reports no agent).
		if ag, ok := snap.AgentByDID(f.issuer); ok {
			d.Agent = ag.Name
		}
	}
	// 4. Assembly.
	a, err := assemble(snap, env, f.authority, d.At.Unix())
	switch {
	case errors.Is(err, errStatusLimit):
		return fail(profile.ErrReqStatusLimit)
	case err != nil:
		return fail(profile.ErrReqInternal)
	}
	d.Bundle = a.bytes
	if a.leaf != nil {
		d.LeafEnd = time.Unix(a.leaf.NotAfter, 0).UTC()
		if a.leaf.Agreement != "" {
			d.Agreement, d.Counterparty = boundTo(snap, *a.leaf)
		}
	}
	// 5. VerifyRequest at the gateway clock: the only step that authorizes.
	res, err := verifier.VerifyRequest(a.bytes, timestamp(d.At))
	if err != nil {
		return fail(profile.ErrReqInternal)
	}
	d.Result = &res
	d.Resources = res.Resources
	if res.Verdict != verifier.Valid {
		if res.Error == nil {
			return fail(profile.ErrReqInternal)
		}
		return fail(*res.Error)
	}
	// 6–8. Owner, server, agent.
	if res.Owner == nil || d.Owner == "" || *res.Owner != d.Owner {
		return fail(profile.ErrReqOwner)
	}
	if res.Server == nil || *res.Server != g.gateway {
		return fail(profile.ErrReqServer)
	}
	ag, ok := snap.AgentByDID(*res.Agent)
	if !ok || ag.Status != authstore.AgentEnabled {
		return fail(profile.ErrReqAgent)
	}
	// 8b. Nothing the bundle relies on was revoked here: the CLI records a
	// revocation before it signs the status that carries it, and a failed
	// or interrupted signature must not leave it unapplied.
	if a.revokedHere(snap) {
		return fail(profile.ErrReqRevoked)
	}
	// 9. The request is for this tool call.
	if !toolMatches(c, res) {
		return fail(profile.ErrReqTool)
	}
	// 10. The arguments the tool will execute have the request's digest.
	salt, ok := argsMatch(c, res, f.args)
	if !ok {
		return fail(profile.ErrReqArgs)
	}
	d.Salt = salt
	// 11. Single use.
	if code := g.replay(ctx, c, d, f.expiresAt); code != "" {
		return fail(code)
	}
	d.Code = profile.CodeOK
	return d
}

// Recheck re-verifies, just before executing, a call that a human
// approved (RFC-0007 §11.5): the full check at now with the objects then
// held, for the request that prev claimed. Anything but a pass means the
// approval cannot be used.
func (g *Gate) Recheck(ctx context.Context, prev *Decision, c Call, now time.Time) *Decision {
	c.Phase = PhasePreExecute
	d := g.Check(ctx, c, now)
	if d.OK() && (!prev.Claimed() || prev.RequestID != d.RequestID) {
		d.Code = profile.ErrReqReplay
		d.claimed = false
	}
	if !d.OK() && prev.Claimed() && d.RequestID == "" {
		// The request no longer decodes (it cannot change within a call):
		// keep the claimed request's identity so that it can be ended.
		d.RequestID, d.ExpiresAt, d.AgentDID, d.Agent = prev.RequestID, prev.ExpiresAt, prev.AgentDID, prev.Agent
	}
	if !d.OK() && prev.Claimed() && d.RequestID == prev.RequestID {
		d.claimed = true
	}
	return d
}

// toolMatches is check 9 (plan §9.3): the action is the tool's, the
// resource is the operation's target as the profile writes it (none for an
// operation on the granted set), and every resource of the leaf is a chat.
func toolMatches(c Call, res verifier.RequestResult) bool {
	want, ok := profile.ActionOf(c.Tool)
	if !ok || res.Action == nil || *res.Action != want {
		return false
	}
	for _, r := range res.Resources {
		if _, ok := chatid.JIDOf(r); !ok {
			return false
		}
	}
	target := ""
	switch c.Tool {
	case profile.ToolListChats:
	case profile.ToolGetMessages:
		// The read tools execute on the exact string: it must already be
		// the normalized identifier.
		if !chatid.IsCanonical(c.Chat) {
			return false
		}
		target = chatid.Resource(c.Chat)
	case profile.ToolSearchMessages:
		if c.Chat != "" {
			if !chatid.IsCanonical(c.Chat) {
				return false
			}
			target = chatid.Resource(c.Chat)
		}
	case profile.ToolSendMessage:
		jid, err := chatid.Normalize(c.To)
		if err != nil {
			return false
		}
		target = chatid.Resource(jid)
	default:
		return false
	}
	if target == "" {
		return res.Resource == nil
	}
	return res.Resource != nil && *res.Resource == target
}

// argsMatch is check 10: the request has an arguments digest that the
// bundle does not disclose, and the arguments object rebuilt from the call
// (with the salt of a send) round-trips and has that digest. It returns
// the salt of a send.
func argsMatch(c Call, res verifier.RequestResult, digest string) ([]byte, bool) {
	if digest == "" || res.Args == nil || *res.Args != verifier.ArgsUndisclosed {
		return nil, false
	}
	var (
		args canonical.Value
		salt []byte
		err  error
	)
	switch c.Tool {
	case profile.ToolListChats:
		args = profile.ListChatsArgs()
	case profile.ToolGetMessages:
		args, err = profile.GetMessagesArgs(c.Chat)
	case profile.ToolSearchMessages:
		args, err = profile.SearchMessagesArgs(c.Chat)
	case profile.ToolSendMessage:
		s, ok := c.Meta[profile.MetaArgsSalt].(string)
		if !ok {
			return nil, false
		}
		if salt, err = profile.DecodeSalt(s); err != nil {
			return nil, false
		}
		args, err = profile.SendMessageArgs(salt, c.Text)
	default:
		return nil, false
	}
	if err != nil || profile.CheckArgs(args) != nil || profile.ArgsDigest(args) != digest {
		return nil, false
	}
	return salt, true
}

// replay is check 11 (plan §9.5). A first presentation must be unknown
// and later than the low-water mark (it is recorded later, with the
// decision to act on it). A retry claims the request it is pending for,
// under the request state it carries, atomically. A re-verification needs
// the claim of this call.
func (g *Gate) replay(ctx context.Context, c Call, d *Decision, expiresAt int64) string {
	var err error
	switch c.Phase {
	case PhaseFirst:
		err = authstore.CheckFresh(ctx, g.db, d.RequestID, expiresAt)
	case PhaseRetry:
		if err = authstore.ClaimPending(ctx, g.db, d.RequestID, bindOf(c.State)); err == nil {
			d.claimed = true
		}
	case PhasePreExecute:
		var state string
		if state, err = authstore.SeenState(ctx, g.db, d.RequestID); err == nil && state != authstore.SeenClaimed {
			err = authstore.ErrReplay
		}
		d.claimed = err == nil
	default:
		return profile.ErrReqInternal
	}
	switch {
	case errors.Is(err, authstore.ErrReplay):
		return profile.ErrReqReplay
	case err != nil:
		return profile.ErrReqInternal
	}
	return ""
}
