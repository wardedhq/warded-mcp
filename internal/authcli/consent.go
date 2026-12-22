// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/verifier"
)

const consentUsage = "usage: warded agent consent NAME --agreement A [--for DUR] [--max-age DUR]"

type consentArgs struct {
	name, agreement string
	window, maxAge  time.Duration
}

func parseConsent(args []string) (consentArgs, error) {
	c := consentArgs{window: profile.DefaultConsentWindow}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--agreement", "--for", "--max-age":
			if i+1 >= len(args) || args[i+1] == "" {
				return c, usagef("%s needs a value; %s", a, consentUsage)
			}
			i++
			var err error
			switch a {
			case "--agreement":
				c.agreement = args[i]
			case "--for":
				c.window, err = ParseDuration(args[i])
			case "--max-age":
				c.maxAge, err = ParseDuration(args[i])
			}
			if err != nil {
				return c, err
			}
		default:
			if strings.HasPrefix(a, "-") || c.name != "" {
				return c, usagef(consentUsage)
			}
			c.name = a
		}
	}
	if c.name == "" || c.agreement == "" {
		return c, usagef(consentUsage)
	}
	if err := checkName(c.name); err != nil {
		return c, err
	}
	if c.window < profile.MinGrantWindow || c.window > profile.MaxConsentWindow {
		return c, usagef("--for must be between %s and %s", FormatDuration(profile.MinGrantWindow), FormatDuration(profile.MaxConsentWindow))
	}
	if c.maxAge == 0 {
		c.maxAge = min(profile.ConsentMaxAge, c.window)
	}
	if c.maxAge < profile.MinMaxAge || c.maxAge > min(profile.ConsentMaxAge, c.window) {
		return c, usagef("--max-age must be between %s and %s, and at most the --for duration", FormatDuration(profile.MinMaxAge),
			FormatDuration(profile.ConsentMaxAge))
	}
	return c, nil
}

// AgentConsent runs `warded agent consent NAME --agreement A`: the owner
// signs a consent delegation to the agent (accept agreement A, in the
// owner's roles, with its other participants), and the agent signs the
// owner's consent to A with it.
func (e *Env) AgentConsent(ctx context.Context, args []string) error {
	c, err := parseConsent(args)
	if err != nil {
		return err
	}
	release, err := e.lockOwner()
	if err != nil {
		return err
	}
	defer release()
	s, err := e.openSigner(ctx)
	if err != nil {
		return err
	}
	a, ok := s.snap.Agent(c.name)
	if !ok {
		return fmt.Errorf("no agent named %s: add it first with `warded agent add %s`", c.name, c.name)
	}
	if a.Status != authstore.AgentEnabled {
		return fmt.Errorf("agent %s was revoked", c.name)
	}
	h, err := findAgreement(s.snap, c.agreement)
	if err != nil {
		return err
	}
	owner := s.owner.Issuer()
	roles := h.rolesOf(owner)
	if len(roles) == 0 {
		return fmt.Errorf("your owner identity is not a participant of %s", h.title())
	}
	if len(h.rolesOf(a.DID)) > 0 {
		return fmt.Errorf("agent %s is itself a participant of %s: it cannot accept it for you", c.name, h.title())
	}
	ag, err := agentkey.Open(e.agentSecret(c.name), c.name)
	if errors.Is(err, agentkey.ErrNoAgent) {
		return fmt.Errorf("the key of agent %s is not in your keychain", c.name)
	}
	if err != nil {
		return err
	}
	if ag.DID() != a.DID {
		return fmt.Errorf("the key of agent %s in your keychain is not the one this database knows", c.name)
	}
	now := e.now()
	dead, err := deadConsents(s.snap, h.row.VersionID)
	if err != nil {
		return err
	}
	unlogged := 0 // the keychain item will track these ids too
	for _, p := range dead {
		if !slices.ContainsFunc(s.snap.Log, func(l authstore.LogEntry) bool { return l.ObjectID == p.Row.ID }) {
			unlogged++
		}
	}
	if err := s.owner.CheckCapacity(s.snap, now.Unix(), 1+unlogged); err != nil {
		return capacityErr(err)
	}
	end := now.Add(c.window)
	title := fmt.Sprintf("Let %s accept %s for you?", c.name, h.title())
	body := fmt.Sprintf("Until you revoke %s, anyone holding this agreement will see it as accepted by you (%s, as %s). "+
		"The agreement is with %s.", c.name, e.until(end), strings.Join(roles, ", "), e.withLabel(s.snap, h))
	if len(dead) > 0 {
		body += " This replaces an earlier acceptance, which does not count any more: the key that signed it was declared " +
			"compromised."
	}
	if err := e.Approve(ctx, title, body); err != nil {
		return err
	}
	// Revoked first (RFC-0003 §5.3): database, then keychain.
	if err := e.recordRevoked(ctx, s, dead, now); err != nil {
		return err
	}
	var revokedIDs []string
	for _, p := range dead {
		revokedIDs = append(revokedIDs, p.Row.ID)
	}
	nonce, err := agreement.NewNonce(e.Rand)
	if err != nil {
		return err
	}
	d := authority.Delegation{
		Issuer: owner, Audience: a.DID, Nonce: nonce, Actions: []string{authority.ActionConsent}, Roles: roles,
		Agreements: []string{h.row.VersionID}, Counterparties: nonNil(h.others(owner)), Delegate: 0,
		NotBefore: ownerkey.Timestamp(now), NotAfter: ownerkey.Timestamp(end), Check: authority.CheckStatus,
		MaxAge: int64(c.maxAge / time.Second),
	}
	signed, err := s.owner.SignDelegation(d, a.Name)
	if err != nil {
		return err
	}
	// One consent per role of the owner, each made through the delegation.
	var consents []authstore.Consent
	agrValue, err := canonical.Parse(h.row.Agreement)
	if err != nil {
		return err
	}
	for _, role := range roles {
		cv := agreement.NewConsent(agrValue, owner, role, ownerkey.Timestamp(now))
		cv.Authority = signed.ID
		raw := canonical.Encode(ag.SignConsent(cv))
		sum := sha256.Sum256(raw)
		consents = append(consents, authstore.Consent{ID: "sha256:" + hex.EncodeToString(sum[:]), VersionID: h.row.VersionID,
			Signer: ag.DID(), Bytes: raw})
	}
	active := append(s.owner.ActiveIDs(s.snap, now.Unix(), revokedIDs...), signed.ID)
	pending := s.owner.PendingRevoked(s.snap, now.Unix(), revokedIDs...)
	status, err := s.owner.SignStatus(authority.Status{Issuer: owner, IssuedAt: ownerkey.Timestamp(now), Active: active,
		Revoked: nonNil(append(revokedIDs, pending...))})
	if err != nil {
		return err
	}
	// Check before release: the rebuilt agreement must count the consent.
	check := *s.snap
	check.Delegations = append(append([]authstore.Delegation(nil), s.snap.Delegations...),
		ownerkey.DelegationRow(signed, authstore.OriginSigned, now.Unix()))
	check.Statuses = append(append([]authstore.Status(nil), s.snap.Statuses...),
		authstore.Status{ID: status.ID, Issuer: owner, IssuedAt: now.Unix(), Bytes: status.Bytes})
	check.Consents = append(append([]authstore.Consent(nil), s.snap.Consents...), consents...)
	b, err := gate.AgreementBundle(&check, h.row.VersionID, now.Unix())
	if err != nil {
		return err
	}
	res, err := verifier.Verify(canonical.Encode(b), ownerkey.Timestamp(now))
	if err != nil {
		return err
	}
	if res.Verdict == verifier.Invalid || res.VersionID == nil || slices.Contains(res.MissingConsents, owner) {
		return fmt.Errorf("internal error: the consent does not check (%s %s); nothing was released", res.Verdict, deref(res.Error))
	}
	err = e.commit(ctx, s, "agent consent: "+a.Name, []ownerkey.Signed{signed, status}, func(tx *authstore.Tx) error {
		if err := s.unchangedFor(tx, a.Name); err != nil {
			return err
		}
		for _, cr := range consents {
			if err := tx.PutConsent(cr); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	e.printf("%s accepted %s for you. The agreement is now %s.\n", c.name, h.title(), stateLine(res))
	e.notePending(pending)
	if c.maxAge < c.window {
		e.printf("This consent counts only while you keep it fresh: renewal due %s (`warded owner renew`).\n",
			now.Add(c.maxAge).In(e.loc()).Format("2006-01-02 15:04"))
	}
	e.println("For an agreement that must last, consent yourself instead.")
	return nil
}

// deadConsents returns the delegations of the owner through which agents
// accepted the agreement version versionID, and that do not count any more
// because their key was declared compromised. An agreement bundle holds one
// consent per participant (RFC-0004 C5), so a new consent of the owner
// replaces theirs: they are revoked, and gate.AgreementBundle then leaves
// them out.
func deadConsents(snap *authstore.Snapshot, versionID string) ([]perm, error) {
	judge := newKeyJudge(snap)
	var out []perm
	for _, c := range snap.Consents {
		if c.VersionID != versionID {
			continue
		}
		chain, err := gate.ConsentChain(snap, c)
		if err != nil {
			return nil, err
		}
		for _, d := range chain {
			if d.Issuer == judge.x && !snap.IsRevoked(d.ID) &&
				judge.code(authstore.LogDelegation, d.Bytes) == keylog.EKeyCompromised &&
				!slices.ContainsFunc(out, func(p perm) bool { return p.Row.ID == d.ID }) {
				out = append(out, perm{Row: d})
			}
		}
	}
	return out, nil
}
