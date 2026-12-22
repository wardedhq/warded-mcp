// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/verifier"
)

type grantArgs struct {
	name      string
	read      []string
	send      []string
	window    time.Duration
	maxAge    time.Duration
	group     bool
	refresh   bool
	agreement string
}

func parseGrant(args []string) (grantArgs, error) {
	const usage = "usage: warded agent grant NAME [--read CHAT]... [--send CHAT]... --for DUR [--group] [--max-age DUR] " +
		"[--agreement A] [--refresh]"
	var g grantArgs
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return g, usagef(usage)
	}
	g.name = args[0]
	if err := checkName(g.name); err != nil {
		return g, err
	}
	value := func(i int) (string, error) {
		if i+1 >= len(args) || args[i+1] == "" {
			return "", usagef("%s needs a value; %s", args[i], usage)
		}
		return args[i+1], nil
	}
	for i := 1; i < len(args); i++ {
		switch a := args[i]; a {
		case "--read", "--send", "--for", "--max-age", "--agreement":
			v, err := value(i)
			if err != nil {
				return g, err
			}
			i++
			switch a {
			case "--read":
				g.read = append(g.read, v)
			case "--send":
				g.send = append(g.send, v)
			case "--for":
				if g.window, err = ParseDuration(v); err != nil {
					return g, err
				}
			case "--max-age":
				if g.maxAge, err = ParseDuration(v); err != nil {
					return g, err
				}
			case "--agreement":
				g.agreement = v
			}
		case "--group":
			g.group = true
		case "--refresh":
			g.refresh = true
		default:
			return g, usagef(usage)
		}
	}
	if g.refresh {
		if len(g.read)+len(g.send) != 0 || g.window != 0 || g.maxAge != 0 || g.agreement != "" {
			return g, usagef("--refresh takes no other option")
		}
		return g, nil
	}
	if len(g.read)+len(g.send) == 0 {
		return g, usagef("name at least one chat with --read or --send; %s", usage)
	}
	if g.agreement != "" && (len(g.send) == 0 || len(g.read) != 0) {
		return g, usagef("--agreement binds a permission to send: use it with --send and without --read")
	}
	if g.window == 0 {
		return g, usagef("--for is required: say how long the permission lasts (for example --for 1h)")
	}
	if g.window < profile.MinGrantWindow {
		return g, usagef("--for must be at least %s", FormatDuration(profile.MinGrantWindow))
	}
	if len(g.send) > 0 && g.window > profile.MaxSendWindow {
		return g, usagef("a permission to send lasts at most %s (--for)", FormatDuration(profile.MaxSendWindow))
	}
	if g.window > profile.MaxReadWindow {
		return g, usagef("a permission to read lasts at most %s (--for)", FormatDuration(profile.MaxReadWindow))
	}
	if g.maxAge != 0 && (g.maxAge < profile.MinMaxAge || g.maxAge > g.window) {
		return g, usagef("--max-age must be between %s and the --for duration", FormatDuration(profile.MinMaxAge))
	}
	return g, nil
}

// resolveChat turns CHAT (an identifier, a phone number or the exact name
// of a known chat) into a normalized identifier.
func (e *Env) resolveChat(s string) (string, error) {
	if jid, err := chatid.Normalize(s); err == nil {
		return jid, nil
	}
	var found []string
	if e.FindChats != nil {
		found = e.FindChats(strings.TrimSpace(s))
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", usagef("%q is neither a chat ID, a phone number in international format, nor the exact name of a chat "+
			"(see `warded chats`)", s)
	default:
		return "", usagef("several chats are named %q: name one by its ID: %s", s, strings.Join(found, ", "))
	}
}

// resourcesOf returns the resources of chats: each chat and its aliases.
func (e *Env) resourcesOf(jids []string) []string {
	var out []string
	add := func(jid string) {
		if r := chatid.Resource(jid); !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	for _, j := range jids {
		add(j)
		if e.Aliases != nil {
			for _, a := range e.Aliases(j) {
				if chatid.IsCanonical(a) {
					add(a)
				}
			}
		}
	}
	return out
}

// newDelegation returns a resource delegation from the owner to the agent.
func (e *Env) newDelegation(owner, agentDID, g, action string, resources []string, from, to time.Time,
	maxAge time.Duration) (authority.Delegation, error) {
	nonce, err := agreement.NewNonce(e.Rand)
	if err != nil {
		return authority.Delegation{}, err
	}
	return authority.Delegation{
		Issuer: owner, Audience: agentDID, Nonce: nonce, Actions: []string{action}, Servers: []string{g},
		Resources: resources, Delegate: 0, NotBefore: ownerkey.Timestamp(from), NotAfter: ownerkey.Timestamp(to),
		Check: authority.CheckStatus, MaxAge: int64(maxAge / time.Second),
	}, nil
}

// AgentGrant runs `warded agent grant`.
func (e *Env) AgentGrant(ctx context.Context, args []string) error {
	g, err := parseGrant(args)
	if err != nil {
		return err
	}
	readJIDs, sendJIDs := []string{}, []string{}
	for _, c := range g.read {
		jid, err := e.resolveChat(c)
		if err != nil {
			return err
		}
		if !slices.Contains(readJIDs, jid) {
			readJIDs = append(readJIDs, jid)
		}
	}
	for _, c := range g.send {
		jid, err := e.resolveChat(c)
		if err != nil {
			return err
		}
		if chatid.IsGroup(jid) && !g.group {
			return usagef("%s is a group: every member would receive the agent's messages, and they have not agreed. "+
				"Add --group to allow it anyway.", e.chatLabel(chatid.Resource(jid)))
		}
		if !slices.Contains(sendJIDs, jid) {
			sendJIDs = append(sendJIDs, jid)
		}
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
	a, ok := s.snap.Agent(g.name)
	if !ok {
		return fmt.Errorf("no agent named %s: add it first with `warded agent add %s`", g.name, g.name)
	}
	if a.Status != authstore.AgentEnabled {
		return fmt.Errorf("agent %s was revoked", g.name)
	}
	if g.refresh {
		return e.refresh(ctx, s, a)
	}
	readRes, sendRes := e.resourcesOf(readJIDs), e.resourcesOf(sendJIDs)
	if len(readRes) > profile.MaxReadSet {
		return usagef("the read set has %d identifiers (aliases included); at most %d", len(readRes), profile.MaxReadSet)
	}
	if len(sendRes) > profile.MaxGrantResourceCount {
		return usagef("the send set has %d identifiers (aliases included); at most %d", len(sendRes), profile.MaxGrantResourceCount)
	}
	now := e.now()
	n := 0
	if len(readRes) > 0 {
		n++
	}
	if len(sendRes) > 0 {
		n++
	}
	// A permission bound to an agreement between the owner and one other
	// participant (D5): the agreement is held here, and the agent is not
	// one of its participants (RFC-0004 C13).
	var bound *heldAgreement
	var counterparty string
	if g.agreement != "" {
		h, err := findAgreement(s.snap, g.agreement)
		if err != nil {
			return err
		}
		others := h.others(s.owner.Issuer())
		if len(h.rolesOf(s.owner.Issuer())) == 0 || len(others) != 1 || len(h.participants) != 2 {
			return fmt.Errorf("a permission can be bound only to an agreement between you and one other participant; "+
				"%s has %d participants", h.title(), len(h.participants))
		}
		if len(h.rolesOf(a.DID)) > 0 {
			return fmt.Errorf("agent %s is a participant of %s: it cannot also act under it for you", a.Name, h.title())
		}
		bound, counterparty = &h, others[0]
	}
	if err := s.owner.CheckCapacity(s.snap, now.Unix(), n); err != nil {
		return capacityErr(err)
	}
	g0, err := e.gateway()
	if err != nil {
		return err
	}
	// Read semantics: the named chats are the complete read set; the read
	// permissions held so far are revoked by the same status.
	held := agentPerms(s.snap, a, now)
	var oldRead []perm
	if len(readRes) > 0 {
		for _, p := range held {
			if p.Row.Kind == authstore.KindResource && p.Row.Action == profile.ActionRead {
				oldRead = append(oldRead, p)
			}
		}
	}
	end := now.Add(g.window)
	maxAge := g.maxAge
	if maxAge == 0 {
		maxAge = g.window
	}
	// The dialog: names first, no DIDs.
	title := fmt.Sprintf("Allow %s %s?", g.name, strings.TrimSuffix(e.until(end), " today"))
	var what []string
	if len(readJIDs) > 0 {
		what = append(what, "read "+e.dialogChats(readJIDs))
	}
	if len(sendJIDs) > 0 {
		what = append(what, "send messages to "+e.dialogChats(sendJIDs))
	}
	body := fmt.Sprintf("%s may %s %s.", g.name, strings.Join(what, " and "), e.until(end))
	if bound != nil {
		body = fmt.Sprintf("%s may %s %s, while your agreement %s with %s is valid. "+
			"Ending or amending that agreement does not end this permission; revoking it does.",
			g.name, strings.Join(what, " and "), e.until(end), bound.title(), e.actorLabel(s.snap, *bound, counterparty))
	}
	if len(sendJIDs) > 0 {
		body += " Every message still needs your approval."
	}
	if dropped := droppedChats(oldRead, readRes); len(dropped) > 0 {
		body += "\n\nNo longer readable: " + strings.Join(e.chatLabels(dropped), ", ") + "."
	}
	if g.group && slices.ContainsFunc(sendJIDs, chatid.IsGroup) {
		body += "\n\nEvery member of the group will receive the agent's messages, and they have not agreed."
	}
	if err := e.Approve(ctx, title, body); err != nil {
		return err
	}
	// Revoked first (RFC-0003 §5.3): database, then keychain.
	if err := e.recordRevoked(ctx, s, oldRead, now); err != nil {
		return err
	}
	var objs []ownerkey.Signed
	for _, x := range []struct {
		action string
		res    []string
	}{{profile.ActionRead, readRes}, {profile.ActionSend, sendRes}} {
		if len(x.res) == 0 {
			continue
		}
		d, err := e.newDelegation(s.owner.Issuer(), a.DID, g0, x.action, x.res, now, end, maxAge)
		if err != nil {
			return err
		}
		if bound != nil && x.action == profile.ActionSend {
			d.Agreements, d.Counterparties = []string{bound.row.VersionID}, []string{counterparty}
		}
		signed, err := s.owner.SignDelegation(d, a.Name)
		if err != nil {
			return err
		}
		objs = append(objs, signed)
	}
	var revokedIDs []string
	for _, p := range oldRead {
		revokedIDs = append(revokedIDs, p.Row.ID)
	}
	active := s.owner.ActiveIDs(s.snap, now.Unix(), revokedIDs...)
	for _, o := range objs {
		active = append(active, o.ID)
	}
	// Revocations recorded here that no signed status carries yet (an
	// earlier command stopped after recording them) go in this status too.
	pending := s.owner.PendingRevoked(s.snap, now.Unix(), revokedIDs...)
	revokedIDs = append(revokedIDs, pending...)
	status, err := s.owner.SignStatus(authority.Status{Issuer: s.owner.Issuer(), IssuedAt: ownerkey.Timestamp(now),
		Active: active, Revoked: nonNil(revokedIDs)})
	if err != nil {
		return err
	}
	if err := checkNewPermissions(s, objs, status, now); err != nil {
		return err
	}
	err = e.commit(ctx, s, "agent grant: "+a.Name, append(objs, status), func(tx *authstore.Tx) error {
		return s.unchangedFor(tx, a.Name)
	})
	if err != nil {
		return err
	}
	if err := e.writeLeaves(ctx, s.as, a.Name); err != nil {
		e.printf("Note: the permission list of agent %s could not be written (%v).\n", a.Name, err)
	}
	var labels []string
	if len(readJIDs) > 0 {
		labels = append(labels, "read "+strings.Join(e.chatLabels(e.resourcesOf(readJIDs)), ", "))
	}
	if len(sendJIDs) > 0 {
		labels = append(labels, "send "+strings.Join(e.chatLabels(e.resourcesOf(sendJIDs)), ", "))
	}
	e.printf("Signed %d permission(s) for %s (Warded delegations): %s, %s.\n", len(objs), a.Name,
		strings.Join(labels, ", "), e.until(end))
	if bound != nil {
		e.printf("The permission to send is bound to the agreement %s with %s: each message is checked against it.\n",
			bound.title(), e.actorLabel(s.snap, *bound, counterparty))
	}
	if maxAge >= g.window {
		e.println("They stay fresh until they end and need no renewal.")
	} else {
		e.printf("They must be renewed at least every %s: run `warded owner renew` before then.\n", FormatDuration(maxAge))
	}
	if dropped := droppedChats(oldRead, readRes); len(dropped) > 0 {
		e.printf("No longer readable by %s: %s.\n", a.Name, strings.Join(e.chatLabels(dropped), ", "))
	}
	e.notePending(pending)
	return e.afterGrant(ctx, readJIDs, sendJIDs)
}

// dialogChats renders chats for the approval dialog: name and identifier.
func (e *Env) dialogChats(jids []string) string {
	var out []string
	for _, j := range jids {
		if l := e.chatLabel(chatid.Resource(j)); l != j {
			out = append(out, fmt.Sprintf("%s (%s)", l, j))
		} else {
			out = append(out, j)
		}
	}
	return strings.Join(out, ", ")
}

// droppedChats returns the resources of the old read permissions that the
// new read set no longer holds.
func droppedChats(old []perm, kept []string) []string {
	var out []string
	for _, p := range old {
		for _, r := range p.Resources {
			if !slices.Contains(kept, r) && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// recordRevoked persists revoked ids: database first (with the audit
// entry), then the keychain item.
func (e *Env) recordRevoked(ctx context.Context, s *signer, perms []perm, now time.Time) error {
	if len(perms) == 0 {
		return nil
	}
	var rows []authstore.Revoked
	for _, p := range perms {
		rows = append(rows, authstore.Revoked{ID: p.Row.ID, NotAfter: p.Row.NotAfter, RevokedAt: now.Unix()})
	}
	err := s.as.Update(ctx, "permissions replaced", func(tx *authstore.Tx) error {
		if err := s.unchanged(tx); err != nil { // since the dialog opened
			return err
		}
		for _, r := range rows {
			if err := tx.PutRevoked(r); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return explainTamper(err)
	}
	if err := s.owner.RecordRevoked(rows, now.Unix()); err != nil {
		return fmt.Errorf("record the revoked permissions in the keychain: %w", err)
	}
	snap, err := s.as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	s.snap = snap
	return nil
}

// afterGrant notes the allowlists and offers to turn the checks on.
func (e *Env) afterGrant(ctx context.Context, readJIDs, sendJIDs []string) error {
	p, version, err := policy.LoadSignedVersion(ctx, e.Store, e.Audit, e.PolicyKey)
	if err != nil {
		return nil // the grant is done; the policy is reported by its own commands
	}
	if len(sendJIDs) > 0 && !p.WriteEnabled {
		e.println("Note: sending is off in your policy, so sends are still refused (`warded policy write on`).")
	}
	for _, j := range sendJIDs {
		if !slices.Contains(p.WriteAllow, j) {
			e.printf("Note: %s is not on your write allowlist, so sends to it are still refused (`warded policy allow-write`).\n",
				e.chatLabel(chatid.Resource(j)))
		}
	}
	for _, j := range readJIDs {
		if !p.CanRead(j) {
			e.printf("Note: %s is not on your read allowlist, so reads of it are still refused (`warded policy allow-read`).\n",
				e.chatLabel(chatid.Resource(j)))
		}
	}
	// In preview, a note only: the offer below turns require on from off.
	for _, k := range []struct {
		granted bool
		mode    policy.AuthorityMode
		kind    string
	}{{len(sendJIDs) > 0, p.SendMode(), "send"}, {len(readJIDs) > 0, p.ReadMode(), "read"}} {
		if k.granted && k.mode == policy.AuthorityPreview {
			e.printf("Per-agent permissions are in preview for %ss: they are checked and recorded, not enforced "+
				"(`warded policy authority %s require` enforces them).\n", k.kind, k.kind)
		}
	}
	send := len(sendJIDs) > 0 && p.SendMode() == policy.AuthorityOff
	read := len(readJIDs) > 0 && p.ReadMode() == policy.AuthorityOff
	if !send && !read {
		return nil
	}
	kinds := map[bool]string{true: "sends", false: "reads"}[send]
	if send && read {
		kinds = "sends and reads"
	}
	e.printf("Per-agent permissions are off for %s, so they are not checked yet.\n", kinds)
	if e.OfferCode == nil {
		return nil
	}
	ok, err := e.OfferCode(fmt.Sprintf("To turn them on for %s now", kinds))
	if err != nil || !ok {
		return err
	}
	sendMode, readMode := p.SendMode(), p.ReadMode()
	if send {
		sendMode = policy.AuthorityRequire
	}
	if read {
		readMode = policy.AuthorityRequire
	}
	if err := policy.SaveSignedIf(ctx, e.Store, e.Audit, e.PolicyKey, p.WithAuthority(sendMode, readMode),
		"authority "+kinds+" require", version); err != nil {
		return fmt.Errorf("save policy: %w", err)
	}
	e.printf("Per-agent permissions are now required for %s.\n", kinds)
	return nil
}

// refresh signs again, with the same end, the permissions of the agent that
// need it: those whose chats have aliases that appeared since, and those
// whose key was declared compromised, which do not count any more. The
// latter may have been signed elsewhere, before `owner recover` took
// control of the identity here.
func (e *Env) refresh(ctx context.Context, s *signer, a authstore.Agent) error {
	now := e.now()
	g0, err := e.gateway()
	if err != nil {
		return err
	}
	type change struct {
		old   perm
		res   []string
		added []string
		dead  bool // its key was declared compromised
	}
	judge := newKeyJudge(s.snap)
	logged := map[string]bool{}
	for _, l := range s.snap.Log {
		logged[l.ObjectID] = true
	}
	var changes []change
	var consents []authstore.Delegation // dead ones: another command signs them
	dead, unlogged := 0, 0
	for _, p := range agentPerms(s.snap, a, now) {
		c := change{old: p, dead: judge.code(authstore.LogDelegation, p.Row.Bytes) == keylog.EKeyCompromised}
		if p.Row.Kind != authstore.KindResource {
			if c.dead {
				consents = append(consents, p.Row)
			}
			continue
		}
		// A permission signed elsewhere whose key counts is refreshed by its
		// signer; one that ends within a minute is not worth re-signing.
		if p.Row.Origin != authstore.OriginSigned && !c.dead || p.end().Sub(now) < profile.MinMaxAge {
			continue
		}
		c.res = e.resourcesOf(jidsOf(p.Resources))
		for _, r := range c.res {
			if !slices.Contains(p.Resources, r) {
				c.added = append(c.added, r)
			}
		}
		if len(c.added) == 0 && !c.dead {
			continue
		}
		if c.dead {
			dead++
		}
		if !logged[p.Row.ID] {
			unlogged++ // the keychain item will track the old id too
		}
		changes = append(changes, c)
	}
	noteConsents := func() {
		if len(consents) > 0 {
			e.printf("What lets %s accept agreements for you does not count any more either. Sign it again with:\n", a.Name)
			for _, c := range againCommands(s.snap, consents) {
				e.printf("  %s\n", c)
			}
		}
	}
	if len(changes) == 0 {
		e.printf("The permissions of %s already list every known identifier of their chats.\n", a.Name)
		noteConsents()
		return nil
	}
	if err := s.owner.CheckCapacity(s.snap, now.Unix(), len(changes)+unlogged); err != nil {
		return capacityErr(err)
	}
	var again, more []string
	for _, c := range changes {
		from := "" // a permission that has not started yet starts when it did
		if start := unixTime(c.old.Row.NotBefore); start.After(now) {
			from = "from " + e.clock(start) + " "
		}
		line := verb(c.old.Row.Action) + " " + strings.Join(e.chatLabels(c.old.Resources), ", ")
		if len(c.added) > 0 {
			add := line
			if from != "" {
				add += " (" + from + e.until(c.old.end()) + ")"
			}
			more = append(more, add+": + "+strings.Join(c.added, ", "))
		}
		if c.dead {
			if c.old.Row.Agreement != "" {
				line += ", under your agreement " + agreementLabel(s.snap, c.old.Row.Agreement)
			}
			again = append(again, line+", "+from+e.until(c.old.end()))
		}
	}
	title, body := fmt.Sprintf("Update the permissions of %s?", a.Name), ""
	if len(again) > 0 {
		title = fmt.Sprintf("Sign the permissions of %s again?", a.Name)
		body = fmt.Sprintf("These permissions of %s do not count any more: the key that signed them was declared "+
			"compromised. Sign them again (same end) only if %s should still have them:\n\n  %s", a.Name, a.Name,
			strings.Join(again, "\n  "))
	}
	if len(more) > 0 {
		if body != "" {
			body += "\n\n"
		}
		body += fmt.Sprintf("Add the new identifiers of these chats to the permissions of %s (same end):\n\n  %s",
			a.Name, strings.Join(more, "\n  "))
	}
	if err := e.Approve(ctx, title, body); err != nil {
		return err
	}
	var old []perm
	for _, c := range changes {
		old = append(old, c.old)
	}
	if err := e.recordRevoked(ctx, s, old, now); err != nil {
		return err
	}
	var objs []ownerkey.Signed
	var revoked []string
	for _, c := range changes {
		end := c.old.end()
		start := startOf(c.old.Row, now)
		maxAge := min(durSecs(c.old.MaxAge), end.Sub(start))
		maxAge = max(maxAge, profile.MinMaxAge)
		d, err := e.newDelegation(s.owner.Issuer(), a.DID, g0, c.old.Row.Action, c.res, start, end, maxAge)
		if err != nil {
			return err
		}
		// A bound permission stays bound to the same agreement.
		if old, ok := parseDelegation(c.old.Row.Bytes); ok && len(old.Agreements) > 0 {
			d.Agreements, d.Counterparties = old.Agreements, old.Counterparties
		}
		signed, err := s.owner.SignDelegation(d, a.Name)
		if err != nil {
			return err
		}
		objs = append(objs, signed)
		revoked = append(revoked, c.old.Row.ID)
	}
	active := s.owner.ActiveIDs(s.snap, now.Unix(), revoked...)
	for _, o := range objs {
		active = append(active, o.ID)
	}
	pending := s.owner.PendingRevoked(s.snap, now.Unix(), revoked...)
	status, err := s.owner.SignStatus(authority.Status{Issuer: s.owner.Issuer(), IssuedAt: ownerkey.Timestamp(now),
		Active: active, Revoked: append(revoked, pending...)})
	if err != nil {
		return err
	}
	if err := checkNewPermissions(s, objs, status, now); err != nil {
		return err
	}
	err = e.commit(ctx, s, "agent grant --refresh: "+a.Name, append(objs, status), func(tx *authstore.Tx) error {
		return s.unchangedFor(tx, a.Name)
	})
	if err != nil {
		return err
	}
	if err := e.writeLeaves(ctx, s.as, a.Name); err != nil {
		e.printf("Note: the permission list of agent %s could not be written (%v).\n", a.Name, err)
	}
	if dead > 0 {
		e.printf("Re-signed %d permission(s) of %s with your current key: they count again.\n", len(objs), a.Name)
	} else {
		e.printf("Re-signed %d permission(s) of %s with the new identifiers.\n", len(objs), a.Name)
	}
	noteConsents()
	e.notePending(pending)
	return nil
}

// startOf returns the start of a permission that signs d again at now: at
// once, but never before d itself starts.
func startOf(d authstore.Delegation, now time.Time) time.Time {
	if start := unixTime(d.NotBefore); start.After(now) {
		return start
	}
	return now
}

// checkNewPermissions runs CheckLink on delegations just signed (MD2):
// each must be VALID, and fresh with the status signed after them, or
// nothing is released.
func checkNewPermissions(s *signer, objs []ownerkey.Signed, status ownerkey.Signed, now time.Time) error {
	return checkSigned(objs, status, heldEnvelopes(s.snap, s.owner.Issuer()), now)
}

// checkSigned is checkNewPermissions with the key events events. A
// delegation that starts later must fail for that reason only.
func checkSigned(objs []ownerkey.Signed, status ownerkey.Signed, events [][]byte, now time.Time) error {
	for _, o := range objs {
		if o.Kind != authstore.LogDelegation {
			continue
		}
		res, err := verifier.CheckLink(o.Bytes, [][]byte{status.Bytes}, events, ownerkey.Timestamp(now))
		if at, _ := authstore.UnixTime(o.Delegation.NotBefore); err == nil && at > now.Unix() &&
			deref(res.Error) == "E_AUTHORITY_NOT_YET_VALID" {
			continue
		}
		if err != nil || res.Verdict != verifier.Valid || res.DelegationRevocation == nil || *res.DelegationRevocation != "fresh" {
			return fmt.Errorf("internal error: the new permission does not check (%s %s); nothing was released",
				res.Verdict, deref(res.Error))
		}
	}
	return nil
}

// notePending says that a status just signed also carries revocations
// recorded here earlier but never signed (ownerkey.PendingRevoked).
func (e *Env) notePending(pending []string) {
	if len(pending) > 0 {
		e.printf("The status signed also revokes %s that you revoked here before, whose revocation had not been "+
			"signed yet.\n", plural(len(pending), "permission", "permissions"))
	}
}

func durSecs(n int64) time.Duration { return time.Duration(n) * time.Second }

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// capacityErr explains a full owner item (ownerkey.FullError).
func capacityErr(err error) error {
	var full *ownerkey.FullError
	if !errors.As(err, &full) {
		return err
	}
	return capacityError{full}
}

// capacityError is the text of a full owner item; it unwraps to the
// ownerkey.FullError.
type capacityError struct{ full *ownerkey.FullError }

func (c capacityError) Error() string {
	return fmt.Sprintf("%d permissions have not ended yet (in force or revoked, on this computer or one whose owner "+
		"identity you reused), the most your owner identity can track; nothing was signed. The next one ends at %s: "+
		"try again then", c.capacity(), c.full.Next.UTC().Format("2006-01-02 15:04 UTC"))
}

func (c capacityError) capacity() int {
	if c.full.Capacity == 0 {
		return ownerkey.Capacity
	}
	return c.full.Capacity
}

func (c capacityError) Unwrap() error { return c.full }
