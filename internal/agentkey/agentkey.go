// SPDX-License-Identifier: GPL-3.0-or-later

// Package agentkey holds the key of an AI agent enrolled with warded: the
// keychain item with its Ed25519 seed, the owner it acts for and the
// gateway it talks to (so that the relay never needs the master key), the
// encrypted file listing the permissions (leaves) the agent holds, and the
// signer of its requests.
//
// An agent key is held by the relay that fronts the agent's AI app. It is
// least authority, not isolation: any program running as the same user
// can use it within the agent's permissions.
package agentkey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/request"
)

// Item layout (version 1):
//
//	version(1) | seed(32) | len(u16) owner DID | len(u16) gateway DID
const itemVersion = 1

var (
	// ErrNoAgent means the keychain holds no key for the agent.
	ErrNoAgent = errors.New("agentkey: the agent does not exist or was revoked")
	// ErrExists means the keychain already holds a key for the agent.
	ErrExists = errors.New("agentkey: the agent already exists")
	// ErrCorrupt means the keychain item cannot be decoded.
	ErrCorrupt = errors.New("agentkey: the agent's key in the keychain is unreadable")
)

// Item is the decoded agent keychain item.
type Item struct {
	Seed    []byte
	Owner   string // the owner DID the agent acts for
	Gateway string // G, the server its requests name
}

// Encode returns the item bytes.
func (it Item) Encode() ([]byte, error) {
	if len(it.Seed) != ed25519.SeedSize || it.Owner == "" || it.Gateway == "" ||
		len(it.Owner) > 1<<15 || len(it.Gateway) > 1<<15 {
		return nil, errors.New("agentkey: invalid item")
	}
	b := []byte{itemVersion}
	b = append(b, it.Seed...)
	for _, s := range []string{it.Owner, it.Gateway} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
		b = append(b, s...)
	}
	return b, nil
}

// Decode parses item bytes.
func Decode(b []byte) (Item, error) {
	if len(b) < 1+ed25519.SeedSize || b[0] != itemVersion {
		return Item{}, ErrCorrupt
	}
	it := Item{Seed: bytes.Clone(b[1 : 1+ed25519.SeedSize])}
	rest := b[1+ed25519.SeedSize:]
	var strs [2]string
	for i := range strs {
		if len(rest) < 2 {
			return Item{}, ErrCorrupt
		}
		n := int(binary.BigEndian.Uint16(rest))
		if n == 0 || len(rest) < 2+n {
			return Item{}, ErrCorrupt
		}
		strs[i] = string(rest[2 : 2+n])
		rest = rest[2+n:]
	}
	if len(rest) != 0 {
		return Item{}, ErrCorrupt
	}
	it.Owner, it.Gateway = strs[0], strs[1]
	return it, nil
}

// Agent is a loaded agent key.
type Agent struct {
	name string
	item Item
	priv ed25519.PrivateKey
	did  string
}

func newAgent(name string, it Item) *Agent {
	priv := ed25519.NewKeyFromSeed(it.Seed)
	return &Agent{name: name, item: it, priv: priv, did: identity.EncodeDIDKey(priv.Public().(ed25519.PublicKey))}
}

// Create makes a key for the agent name from 32 bytes of r and stores it.
func Create(ss keystore.SecretStore, name, owner, gateway string, r io.Reader) (*Agent, error) {
	if !keystore.ValidAgentName(name) {
		return nil, fmt.Errorf("agentkey: invalid agent name %q", name)
	}
	switch _, err := ss.Load(); {
	case err == nil:
		return nil, ErrExists
	case !errors.Is(err, keystore.ErrNotFound):
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, fmt.Errorf("agentkey: random: %w", err)
	}
	it := Item{Seed: seed, Owner: owner, Gateway: gateway}
	b, err := it.Encode()
	if err != nil {
		return nil, err
	}
	// Create, not Store: an item put there meanwhile would keep its own
	// access control list.
	switch err := ss.Create(b); {
	case errors.Is(err, keystore.ErrExists):
		return nil, ErrExists
	case err != nil:
		return nil, fmt.Errorf("agentkey: save: %w", err)
	}
	return newAgent(name, it), nil
}

// Open loads the agent's key (ErrNoAgent when there is none).
func Open(ss keystore.SecretStore, name string) (*Agent, error) {
	raw, err := ss.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		return nil, ErrNoAgent
	}
	if err != nil {
		return nil, err
	}
	it, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	return newAgent(name, it), nil
}

// Delete deletes the agent's key from the keychain.
func Delete(ss keystore.SecretStore) error {
	if err := ss.Delete(); err != nil && !errors.Is(err, keystore.ErrNotFound) {
		return err
	}
	return nil
}

// Name returns the agent's name.
func (a *Agent) Name() string { return a.name }

// DID returns the agent's did:key.
func (a *Agent) DID() string { return a.did }

// Owner returns the owner DID the agent acts for.
func (a *Agent) Owner() string { return a.item.Owner }

// Gateway returns the gateway DID its requests name.
func (a *Agent) Gateway() string { return a.item.Gateway }

// DIDOfSeed returns the did:key of an Ed25519 seed.
func DIDOfSeed(seed []byte) string {
	return identity.EncodeDIDKey(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

// Call describes one tool call to sign a request for.
type Call struct {
	Leaf     Leaf            // the permission the request presents
	Action   string          // profile.ActionRead or profile.ActionSend
	Resource string          // "wa:<jid>", "" for a set operation
	Args     canonical.Value // the arguments object (profile)
}

// SignedRequest is a signed request envelope.
type SignedRequest struct {
	Envelope  canonical.Value
	ID        string // request_id
	ExpiresAt time.Time
}

// SignRequest signs a request for call at now, valid for
// profile.RequestLifetime, with a fresh nonce from r.
func (a *Agent) SignRequest(call Call, now time.Time, r io.Reader) (SignedRequest, error) {
	if err := profile.CheckArgs(call.Args); err != nil {
		return SignedRequest{}, err
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return SignedRequest{}, fmt.Errorf("agentkey: random: %w", err)
	}
	now = now.UTC().Truncate(time.Second)
	exp := now.Add(profile.RequestLifetime)
	q := request.Request{
		Issuer: a.did, Server: a.item.Gateway, Action: call.Action, Resource: call.Resource,
		Args: profile.ArgsDigest(call.Args), Authority: call.Leaf.ID, Agreement: call.Leaf.Agreement, Nonce: nonce,
		IssuedAt: timestamp(now), ExpiresAt: timestamp(exp),
	}
	p := q.Value()
	return SignedRequest{Envelope: request.SignRequest(p, a.priv), ID: request.RequestID(p), ExpiresAt: exp}, nil
}

// SignConsent signs a delegated consent (RFC-0004 §6.1) as the delegate:
// c.Authority names the consent delegation the agent holds. Only the
// command line calls it (`warded agent consent`), never the relay.
func (a *Agent) SignConsent(c agreement.Consent) canonical.Value {
	return agreement.Sign(c.Value(), a.priv)
}

func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
