// SPDX-License-Identifier: GPL-3.0-or-later

// Package gatetest builds per-agent permission fixtures for the tests of
// the gate and of the MCP server: an authority store with a pinned owner,
// enrolled agents, delegations and statuses signed by the owner, and
// requests signed by the agents. Only tests import it; it never touches a
// real credential store.
package gatetest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// Fixture is the authority data of one test database.
type Fixture struct {
	T        testing.TB
	Store    *store.Store
	Audit    *audit.Log
	AS       *authstore.Store
	Master   []byte
	Gateway  string // G
	OwnerKey ed25519.PrivateKey
	Owner    string // the pinned owner DID

	agents map[string]*Agent
	n      uint64 // deterministic randomness counter
}

// Agent is an enrolled agent with its signing key.
type Agent struct {
	Name string
	DID  string
	Key  *agentkey.Agent
	priv ed25519.PrivateKey
}

// New enables the authority schema of st, pins a fresh owner key and
// caches the gateway identity derived from master.
func New(t testing.TB, st *store.Store, lg *audit.Log, master []byte) *Fixture {
	t.Helper()
	ctx := context.Background()
	if err := authstore.Enable(ctx, st); err != nil {
		t.Fatal(err)
	}
	as, err := authstore.New(st, lg, master)
	if err != nil {
		t.Fatal(err)
	}
	g, err := authstore.GatewayDID(master)
	if err != nil {
		t.Fatal(err)
	}
	f := &Fixture{T: t, Store: st, Audit: lg, AS: as, Master: bytes.Clone(master), Gateway: g, agents: map[string]*Agent{}}
	f.OwnerKey = f.NewKey()
	f.Owner = DIDOf(f.OwnerKey)
	f.Update("owner", func(tx *authstore.Tx) error {
		if err := tx.PutSetting(authstore.SettingOwner, []byte(f.Owner)); err != nil {
			return err
		}
		if err := tx.PutSetting(authstore.SettingOwnerMode, []byte(authstore.OwnerModeKey)); err != nil {
			return err
		}
		return tx.PutSetting(authstore.SettingGateway, []byte(g))
	})
	return f
}

// PinOwner pins owner (mode authstore.OwnerModeKey or OwnerModeDID) and
// makes key its signing key for Delegate, Renew and Status.
func (f *Fixture) PinOwner(owner, mode string, key ed25519.PrivateKey) {
	f.T.Helper()
	f.Owner, f.OwnerKey = owner, key
	f.Update("owner", func(tx *authstore.Tx) error {
		if err := tx.PutSetting(authstore.SettingOwner, []byte(owner)); err != nil {
			return err
		}
		return tx.PutSetting(authstore.SettingOwnerMode, []byte(mode))
	})
}

// Identity is a did:warded identity built for tests.
type Identity struct {
	DID    string
	Events []canonical.Value // envelopes, inception first
	Keys   []ed25519.PrivateKey
	// Rotation keys committed by the last event.
	next      ed25519.PrivateKey
	lastID    string
	lastNonce []byte
	seq       int64
}

// NewIdentity makes a did:warded identity with one inception whose op key
// is returned in Keys[0].
func (f *Fixture) NewIdentity() *Identity {
	op, rot := f.NewKey(), f.NewKey()
	nonce := make([]byte, 16)
	_, _ = f.Rand().Read(nonce)
	e := keylog.Event{Kind: keylog.KindInception, Sequence: 0, Nonce: nonce, Key: DIDOf(op),
		Next: keylog.Commit(nonce, 1, DIDOf(rot))}
	p := e.Value()
	return &Identity{DID: keylog.Identity(p), Events: []canonical.Value{keylog.Sign(p, op)}, Keys: []ed25519.PrivateKey{op},
		next: rot, lastID: keylog.EventID(p), lastNonce: nonce}
}

// Rotate appends a rotation to a new op key (returned last in Keys),
// declaring the given earlier op keys compromised.
func (f *Fixture) Rotate(id *Identity, compromised ...ed25519.PrivateKey) {
	op, rot := f.NewKey(), f.NewKey()
	nonce := make([]byte, 16)
	_, _ = f.Rand().Read(nonce)
	id.seq++
	e := keylog.Event{Kind: keylog.KindRotation, Identity: id.DID, Sequence: id.seq, Prev: id.lastID, Nonce: nonce,
		Key: DIDOf(op), Next: keylog.Commit(nonce, 1, DIDOf(rot))}
	for _, c := range compromised {
		e.Compromised = append(e.Compromised, DIDOf(c))
	}
	p := e.Value()
	id.Events = append(id.Events, keylog.Sign(p, id.next, op))
	id.Keys = append(id.Keys, op)
	id.next, id.lastID, id.lastNonce = rot, keylog.EventID(p), nonce
}

// HoldEvents stores the identity's key events.
func (f *Fixture) HoldEvents(id *Identity) {
	f.T.Helper()
	f.Update("key events", func(tx *authstore.Tx) error {
		for _, e := range id.Events {
			p, _ := e.Get("payload")
			if err := tx.PutKeyEvent(authstore.KeyEvent{ID: keylog.EventID(p), Identity: id.DID, Bytes: canonical.Encode(e)}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Reader is a deterministic byte source for keys and nonces.
type Reader struct{ f *Fixture }

func (r Reader) Read(p []byte) (int, error) {
	for i := 0; i < len(p); {
		r.f.n++
		var ctr [8]byte
		binary.BigEndian.PutUint64(ctr[:], r.f.n)
		sum := sha256.Sum256(append([]byte("gatetest\x00"+r.f.T.Name()+"\x00"), ctr[:]...))
		i += copy(p[i:], sum[:])
	}
	return len(p), nil
}

// Rand returns the fixture's deterministic random source.
func (f *Fixture) Rand() Reader { return Reader{f} }

// NewKey returns a fresh Ed25519 key.
func (f *Fixture) NewKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	_, _ = f.Rand().Read(seed)
	return ed25519.NewKeyFromSeed(seed)
}

// DIDOf returns the did:key of k.
func DIDOf(k ed25519.PrivateKey) string { return identity.EncodeDIDKey(k.Public().(ed25519.PublicKey)) }

// Update runs fn as one authority change.
func (f *Fixture) Update(detail string, fn func(*authstore.Tx) error) {
	f.T.Helper()
	if err := f.AS.Update(context.Background(), detail, fn); err != nil {
		f.T.Fatalf("authority update %q: %v", detail, err)
	}
}

// AddAgent enrolls a new agent whose requests name the gateway.
func (f *Fixture) AddAgent(name string) *Agent { return f.AddAgentFor(name, f.Gateway) }

// AddAgentFor enrolls a new agent whose requests name server.
func (f *Fixture) AddAgentFor(name, server string) *Agent {
	f.T.Helper()
	seed := make([]byte, ed25519.SeedSize)
	_, _ = f.Rand().Read(seed)
	key, err := agentkey.Create(keystore.NewMemorySecret(), name, f.Owner, server, bytes.NewReader(seed))
	if err != nil {
		f.T.Fatal(err)
	}
	a := &Agent{Name: name, DID: key.DID(), Key: key, priv: ed25519.NewKeyFromSeed(seed)}
	f.agents[name] = a
	f.Update("agent added: "+name, func(tx *authstore.Tx) error {
		return tx.PutAgent(authstore.Agent{Name: name, DID: a.DID, Account: "agent-key:" + name, Status: authstore.AgentEnabled,
			CreatedAt: time.Now().Unix()})
	})
	return a
}

// DisableAgent tombstones an agent locally (its delegations stay held).
func (f *Fixture) DisableAgent(name string) {
	a := f.agents[name]
	f.Update("agent revoked: "+name, func(tx *authstore.Tx) error {
		return tx.PutAgent(authstore.Agent{Name: name, DID: a.DID, Account: "agent-key:" + name, Status: authstore.AgentRevoked,
			CreatedAt: 1, RevokedAt: time.Now().Unix()})
	})
}

// Grant describes a delegation to sign and hold.
type Grant struct {
	Agent     string
	Action    string
	Chats     []string // normalized JIDs; the resources are "wa:<JID>"
	Resources []string // raw resources, added after the chats
	From, To  time.Time
	MaxAge    time.Duration      // 0: the whole window
	Check     string             // "" means "status"
	Servers   []string           // nil: the gateway
	Issuer    ed25519.PrivateKey // nil: the owner
	IssuerDID string             // "": the did:key of Issuer (a did:warded signs with its key Issuer)
	Origin    string             // "": signed here
	Agreement string             // a bound agreement version ("" unbound)
	Consent   bool               // a consent delegation (agreement.consent), not a resource one
	// Counterparty is the counterparty of a bound or consent delegation
	// ("": a fresh key); Role the role of a consent delegation ("":
	// "member").
	Counterparty, Role string
}

// Timestamp renders t as an RFC-0006 timestamp.
func Timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Delegate signs g and stores it; it returns the agent's leaf.
func (f *Fixture) Delegate(g Grant) agentkey.Leaf {
	f.T.Helper()
	a := f.agents[g.Agent]
	if a == nil {
		f.T.Fatalf("no agent %s", g.Agent)
	}
	issuer := g.Issuer
	if issuer == nil {
		issuer = f.OwnerKey
	}
	nonce := make([]byte, 16)
	_, _ = f.Rand().Read(nonce)
	check := g.Check
	if check == "" {
		check = authority.CheckStatus
	}
	maxAge := g.MaxAge
	if maxAge == 0 {
		maxAge = g.To.Sub(g.From)
	}
	issuerDID := g.IssuerDID
	switch {
	case issuerDID != "":
	case g.Issuer == nil:
		issuerDID = f.Owner
	default:
		issuerDID = DIDOf(issuer)
	}
	d := authority.Delegation{
		Issuer: issuerDID, Audience: a.DID, Nonce: nonce, Actions: []string{g.Action},
		NotBefore: Timestamp(g.From), NotAfter: Timestamp(g.To), Check: check,
	}
	if check == authority.CheckStatus {
		d.MaxAge = int64(maxAge / time.Second)
	}
	var resources []string
	for _, c := range g.Chats {
		resources = append(resources, chatid.Resource(c))
	}
	resources = append(resources, g.Resources...)
	kind := authstore.KindResource
	counterparty := g.Counterparty
	if counterparty == "" {
		counterparty = DIDOf(f.NewKey())
	}
	if g.Consent {
		kind = authstore.KindConsent
		d.Actions = []string{authority.ActionConsent}
		d.Roles = []string{cmp.Or(g.Role, "member")}
		d.Counterparties = []string{counterparty}
		d.Agreements = []string{cmp.Or(g.Agreement, "sha256:"+fmt.Sprintf("%064x", 7))}
	} else {
		d.Servers = g.Servers
		if d.Servers == nil {
			d.Servers = []string{f.Gateway}
		}
		d.Resources = resources
		if g.Agreement != "" {
			d.Agreements = []string{g.Agreement}
			d.Counterparties = []string{counterparty}
		}
	}
	p := d.Value()
	env := authority.SignDelegation(p, issuer)
	id := authority.DelegationID(p)
	origin := g.Origin
	if origin == "" {
		origin = authstore.OriginSigned
	}
	f.Update("delegation", func(tx *authstore.Tx) error {
		return tx.PutDelegation(authstore.Delegation{
			ID: id, Kind: kind, Origin: origin, Issuer: d.Issuer, Audience: a.DID, Agent: a.Name, Action: g.Action,
			Agreement: g.Agreement, NotBefore: g.From.Unix(), NotAfter: g.To.Unix(), IssuedAt: g.From.Unix(),
			Bytes: canonical.Encode(env),
		})
	})
	return agentkey.Leaf{ID: id, Action: g.Action, Resources: resources, NotBefore: g.From.Unix(), NotAfter: g.To.Unix(),
		IssuedAt: g.From.Unix(), Agreement: g.Agreement}
}

// HoldAgreement stores an agreement and consents to it (signed consent
// envelopes) as `warded agreement add` would, and returns its version id.
func (f *Fixture) HoldAgreement(agr canonical.Value, consents ...canonical.Value) string {
	f.T.Helper()
	v := agreement.VersionID(agr)
	title, _ := agr.Get("title")
	f.Update("agreement", func(tx *authstore.Tx) error {
		if err := tx.PutAgreement(authstore.Agreement{VersionID: v, Title: title.Str, Agreement: canonical.Encode(agr)}); err != nil {
			return err
		}
		for _, c := range consents {
			raw := canonical.Encode(c)
			sum := sha256.Sum256(raw)
			if err := tx.PutConsent(authstore.Consent{ID: "sha256:" + hex.EncodeToString(sum[:]), VersionID: v, Bytes: raw}); err != nil {
				return err
			}
		}
		return nil
	})
	return v
}

// SignConsent returns the consent of the agent name, signed with its key.
func (f *Fixture) SignConsent(name string, c agreement.Consent) canonical.Value {
	return f.agents[name].Key.SignConsent(c)
}

// Status signs a status of the owner (or of issuer) at at and stores it.
func (f *Fixture) Status(at time.Time, active, revoked []string, issuer ...ed25519.PrivateKey) string {
	f.T.Helper()
	k := f.OwnerKey
	if len(issuer) > 0 {
		k = issuer[0]
	}
	return f.StatusBy(DIDOf(k), k, at, active, revoked)
}

// StatusBy signs with k a status whose issuer is issuerDID (a did:key, or
// a did:warded whose key k is) at at, and stores it.
func (f *Fixture) StatusBy(issuerDID string, k ed25519.PrivateKey, at time.Time, active, revoked []string) string {
	f.T.Helper()
	if active == nil {
		active = []string{}
	}
	if revoked == nil {
		revoked = []string{}
	}
	s := authority.Status{Issuer: issuerDID, IssuedAt: Timestamp(at), Active: active, Revoked: revoked}
	p := s.Value()
	env := authority.SignStatus(p, k)
	id := authority.StatusID(p)
	f.Update("status", func(tx *authstore.Tx) error {
		return tx.PutStatus(authstore.Status{ID: id, Issuer: s.Issuer, IssuedAt: at.Unix(), Bytes: canonical.Encode(env)})
	})
	return id
}

// Renew signs a status at at listing every held delegation of the owner
// active, except revoked, which it lists revoked.
func (f *Fixture) Renew(at time.Time, revoked ...string) string {
	f.T.Helper()
	snap, err := f.AS.Snapshot(context.Background())
	if err != nil {
		f.T.Fatal(err)
	}
	var active []string
	for _, d := range snap.Delegations {
		if d.Issuer == f.Owner && !slices.Contains(revoked, d.ID) {
			active = append(active, d.ID)
		}
	}
	return f.StatusBy(f.Owner, f.OwnerKey, at, active, revoked)
}

// Call is a request to sign.
type Call struct {
	Agent    string
	Leaf     agentkey.Leaf
	Tool     string
	Chat     string // get_messages, search_messages
	To, Text string // send_message
	At       time.Time
	// Optional overrides of what the agent would sign.
	Resource  *string // nil: the profile's target
	Server    string  // "": the agent's gateway
	Lifetime  time.Duration
	NoArgs    bool
	ArgsOf    *canonical.Value // another arguments object
	Salt      []byte           // nil: a fresh salt
	Agreement string
}

// Request signs c as its agent and returns the request _meta of the call
// (the envelope as a JSON object, and the salt of a send) and the request
// id.
func (f *Fixture) Request(c Call) (map[string]any, string) {
	f.T.Helper()
	a := f.agents[c.Agent]
	if a == nil {
		f.T.Fatalf("no agent %s", c.Agent)
	}
	action, _ := profile.ActionOf(c.Tool)
	var (
		args     canonical.Value
		err      error
		target   string
		saltText string
	)
	switch c.Tool {
	case profile.ToolListChats:
		args = profile.ListChatsArgs()
	case profile.ToolGetMessages:
		args, err = profile.GetMessagesArgs(c.Chat)
		target = chatid.Resource(c.Chat)
	case profile.ToolSearchMessages:
		args, err = profile.SearchMessagesArgs(c.Chat)
		if c.Chat != "" {
			target = chatid.Resource(c.Chat)
		}
	case profile.ToolSendMessage:
		salt := c.Salt
		if salt == nil {
			salt = make([]byte, profile.SaltSize)
			_, _ = f.Rand().Read(salt)
		}
		saltText = profile.EncodeSalt(salt)
		args, err = profile.SendMessageArgs(salt, c.Text)
		jid, nerr := chatid.Normalize(c.To)
		if nerr != nil {
			f.T.Fatal(nerr)
		}
		target = chatid.Resource(jid)
	}
	if err != nil {
		f.T.Fatal(err)
	}
	if c.ArgsOf != nil {
		args = *c.ArgsOf
	}
	if c.Resource != nil {
		target = *c.Resource
	}
	server := c.Server
	if server == "" {
		server = a.Key.Gateway()
	}
	life := c.Lifetime
	if life == 0 {
		life = profile.RequestLifetime
	}
	nonce := make([]byte, 16)
	_, _ = f.Rand().Read(nonce)
	at := c.At.UTC().Truncate(time.Second)
	q := request.Request{
		Issuer: a.DID, Server: server, Action: action, Resource: target, Authority: c.Leaf.ID,
		Agreement: c.Agreement, Nonce: nonce, IssuedAt: Timestamp(at), ExpiresAt: Timestamp(at.Add(life)),
	}
	if !c.NoArgs {
		q.Args = profile.ArgsDigest(args)
	}
	p := q.Value()
	env := request.SignRequest(p, a.priv)
	meta := map[string]any{profile.MetaRequest: JSONOf(f.T, env)}
	if saltText != "" {
		meta[profile.MetaArgsSalt] = saltText
	}
	return meta, request.RequestID(p)
}

// JSONOf returns v as the plain JSON value an MCP server decodes.
func JSONOf(t testing.TB, v canonical.Value) any {
	t.Helper()
	var out any
	if err := json.Unmarshal(canonical.Encode(v), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Agent returns an enrolled agent.
func (f *Fixture) Agent(name string) *Agent { return f.agents[name] }

// Signed signs the request of a call with the agent's own signing code
// (agentkey), as the relay does: the lifetime and the server are the
// agent's. It returns the _meta of the call and the request id.
func (f *Fixture) Signed(c Call) (map[string]any, string) {
	f.T.Helper()
	a := f.agents[c.Agent]
	action, _ := profile.ActionOf(c.Tool)
	var (
		args     canonical.Value
		err      error
		target   string
		saltText string
	)
	switch c.Tool {
	case profile.ToolListChats:
		args = profile.ListChatsArgs()
	case profile.ToolGetMessages:
		args, err = profile.GetMessagesArgs(c.Chat)
		target = chatid.Resource(c.Chat)
	case profile.ToolSearchMessages:
		args, err = profile.SearchMessagesArgs(c.Chat)
		if c.Chat != "" {
			target = chatid.Resource(c.Chat)
		}
	case profile.ToolSendMessage:
		salt := make([]byte, profile.SaltSize)
		_, _ = f.Rand().Read(salt)
		saltText = profile.EncodeSalt(salt)
		args, err = profile.SendMessageArgs(salt, c.Text)
		jid, nerr := chatid.Normalize(c.To)
		if nerr != nil {
			f.T.Fatal(nerr)
		}
		target = chatid.Resource(jid)
	}
	if err != nil {
		f.T.Fatal(err)
	}
	sr, err := a.Key.SignRequest(agentkey.Call{Leaf: c.Leaf, Action: action, Resource: target, Args: args}, c.At, f.Rand())
	if err != nil {
		f.T.Fatal(err)
	}
	meta := map[string]any{profile.MetaRequest: JSONOf(f.T, sr.Envelope)}
	if saltText != "" {
		meta[profile.MetaArgsSalt] = saltText
	}
	return meta, sr.ID
}

// OpenStore opens a store and an audit log in a temporary directory, with
// fixed keys, and returns them with a master key.
func OpenStore(t testing.TB) (*store.Store, *audit.Log, []byte) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "warded.db"), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return st, lg, bytes.Repeat([]byte{3}, 32)
}
