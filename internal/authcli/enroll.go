// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/verifier"
)

// readEnvelope reads a signed object from a file, in canonical form.
func readEnvelope(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := canonical.Canonicalize(data)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid Warded object (%v)", path, err)
	}
	return b, nil
}

// heldFor returns the held statuses of the owner (at most 32: the newest)
// and every key event held for the owner, as CheckLink takes them: the
// owner's keys are judged against all the key events held (RFC-0007
// §11.1). Above keylog.MaxEvents events, the most CheckLink takes, it
// returns an error, never a subset: a subset can leave out the newest
// rotation or compromise declaration, and the key that event retires
// would then pass as current.
func heldFor(snap *authstore.Snapshot) (statuses, events [][]byte, err error) {
	owner := snap.Owner()
	n := 0
	for _, k := range snap.KeyEvents {
		if k.Identity == owner {
			n++
		}
	}
	if n > keylog.MaxEvents {
		return nil, nil, fmt.Errorf("your owner identity has %d key events, more than %d: this version cannot check "+
			"permissions against them", n, keylog.MaxEvents)
	}
	var own []authstore.Status
	for _, s := range snap.Statuses {
		if s.Issuer == owner {
			own = append(own, s)
		}
	}
	slices.SortFunc(own, func(a, b authstore.Status) int { return cmp.Compare(b.IssuedAt, a.IssuedAt) })
	for i, s := range own {
		if i == 32 {
			break
		}
		statuses = append(statuses, s.Bytes)
	}
	for _, k := range snap.KeyEvents {
		if k.Identity == owner {
			events = append(events, k.Bytes)
		}
	}
	return statuses, events, nil
}

// sigKey returns the key that signed an envelope ("" if none).
func sigKey(raw []byte) string {
	v, err := canonical.Parse(raw)
	if err != nil {
		return ""
	}
	sig, ok := v.Get("signature")
	if !ok {
		return ""
	}
	return strMember(sig, "key")
}

// keyStateCodes are the codes of a key state judgement that is not ok.
var keyStateCodes = []string{keylog.EKELMissing, keylog.EKeyUnknown, keylog.EKeyCompromised, keylog.EKELDuplicity}

// keyCurrent reports whether key, which signed an object of issuer, is
// the issuer's current key at the check (RFC-0007 §11.1: not superseded,
// not sealed, not declared compromised). A did:key is always its own
// current key. For a did:warded, the check must have judged the issuer,
// with no key-state failure, and key_basis must not list the key: it
// lists only the ok judgements whose basis is not current.
func keyCurrent(res verifier.LinkResult, issuer, key string) bool {
	if !identity.IsDIDWarded(issuer) {
		return true
	}
	if res.Error != nil && slices.Contains(keyStateCodes, *res.Error) {
		return false
	}
	if !slices.ContainsFunc(res.Identities, func(r keylog.IdentityReport) bool { return r.Identity == issuer }) {
		return false
	}
	return !slices.ContainsFunc(res.KeyBasis, func(b keylog.KeyBasis) bool { return b.Actor == issuer && b.Key == key })
}

// statusTolerated lists the codes a held delegation may get from CheckLink
// with a status that is otherwise fine: the status revokes it, does not
// keep it fresh, or the delegation is outside its window.
var statusTolerated = []string{"E_REVOKED", "E_REVOCATION_STALE", "E_AUTHORITY_EXPIRED", "E_AUTHORITY_NOT_YET_VALID"}

// AgentEnroll runs `warded agent enroll NAME FILE [--group]` (DID-only mode).
func (e *Env) AgentEnroll(ctx context.Context, args []string) error {
	group := false
	var pos []string
	for _, a := range args {
		if a == "--group" {
			group = true
		} else {
			pos = append(pos, a)
		}
	}
	if len(pos) != 2 {
		return usagef("usage: warded agent enroll NAME FILE [--group]")
	}
	name, file := pos[0], pos[1]
	if err := checkName(name); err != nil {
		return err
	}
	raw, err := readEnvelope(file)
	if err != nil {
		return err
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	owner := snap.Owner()
	if owner == "" || snap.OwnerMode() != authstore.OwnerModeDID {
		return errors.New("enrolling permissions signed elsewhere needs an external owner " +
			"(`warded owner init --did DID`); with a key on this computer, use `warded agent grant`")
	}
	a, ok := snap.Agent(name)
	if !ok || a.Status != authstore.AgentEnabled {
		return fmt.Errorf("no enabled agent named %s", name)
	}
	g, err := e.gateway()
	if err != nil {
		return err
	}
	d, ok := parseDelegation(raw)
	if !ok || d.Type != authority.TypeDelegation || d.Spec != agreement.Spec {
		return fmt.Errorf("%s is not a %s delegation", file, agreement.Spec)
	}
	now := e.now()
	if err := checkEnrolled(d, owner, a.DID, g, group); err != nil {
		return err
	}
	bound, err := checkBound(snap, d, owner, a.DID)
	if err != nil {
		return err
	}
	from, _ := authstore.UnixTime(d.NotBefore)
	to, _ := authstore.UnixTime(d.NotAfter)
	if d.Actions[0] == profile.ActionRead {
		for _, p := range agentPerms(snap, a, now) {
			if p.Row.Action == profile.ActionRead {
				return fmt.Errorf("agent %s already holds a read permission (%s): revoke it first, so that the read set "+
					"stays the one you signed", name, shortID(p.Row.ID))
			}
		}
	}
	statuses, events, err := heldFor(snap)
	if err != nil {
		return fmt.Errorf("%w; nothing was enrolled", err)
	}
	res, err := verifier.CheckLink(raw, statuses, events, ownerkey.Timestamp(now))
	if err != nil {
		return err
	}
	if res.Verdict == verifier.Invalid {
		return fmt.Errorf("the permission does not check (%s); nothing was enrolled", deref(res.Error))
	}
	if !keyCurrent(res, owner, sigKey(raw)) {
		return errors.New("the permission is signed with a key of the owner that is no longer current; nothing was enrolled")
	}
	id := authority.DelegationID(mustPayload(raw))
	if _, held := snap.Delegation(id); held {
		e.println("This permission is already enrolled.")
		return nil
	}
	body := fmt.Sprintf("%s may %s %s %s. It was signed by your owner identity outside this computer.", name,
		map[string]string{profile.ActionRead: "read", profile.ActionSend: "send messages to"}[d.Actions[0]],
		e.dialogChats(jidsOf(d.Resources)), e.until(unixTime(to)))
	if bound != nil {
		body += fmt.Sprintf(" It is bound to your agreement %s with %s.", bound.title(),
			e.actorLabel(snap, *bound, d.Counterparties[0]))
	}
	if err := e.Approve(ctx, fmt.Sprintf("Enroll a permission for %s?", name), body); err != nil {
		return err
	}
	row := authstore.Delegation{ID: id, Kind: authstore.KindResource, Origin: authstore.OriginEnrolled, Issuer: d.Issuer,
		Audience: d.Audience, Agent: name, Action: d.Actions[0], NotBefore: from, NotAfter: to, IssuedAt: now.Unix(), Bytes: raw}
	if bound != nil {
		row.Agreement = bound.row.VersionID
	}
	if err := as.Update(ctx, "agent enroll: "+name, func(tx *authstore.Tx) error { return tx.PutDelegation(row) }); err != nil {
		return explainTamper(err)
	}
	if err := e.writeLeaves(ctx, as, name); err != nil {
		e.printf("Note: the permission list of agent %s could not be written (%v).\n", name, err)
	}
	e.printf("Enrolled permission %s for %s: %s %s, %s.\n", shortID(id), name, verb(d.Actions[0]),
		strings.Join(e.chatLabels(d.Resources), ", "), e.until(unixTime(to)))
	if res.DelegationRevocation == nil {
		e.println("It is not fresh yet: add a status from your owner listing it (`warded status add FILE`).")
	}
	return nil
}

func mustPayload(raw []byte) canonical.Value {
	p, _ := payloadOf(raw)
	return p
}

func jidsOf(resources []string) []string {
	var out []string
	for _, r := range resources {
		if j, ok := chatid.JIDOf(r); ok {
			out = append(out, j)
		}
	}
	return out
}

// checkBound applies the rules of a permission bound to an agreement
// (D5): a send permission, bound to one agreement held here, between the
// owner and its one counterparty, the agent not a participant. It
// returns the held agreement, nil for an unbound permission.
func checkBound(snap *authstore.Snapshot, d parsed, owner, agentDID string) (*heldAgreement, error) {
	if len(d.Agreements) == 0 && len(d.Counterparties) == 0 {
		return nil, nil
	}
	if len(d.Agreements) != 1 || len(d.Counterparties) != 1 || d.Actions[0] != profile.ActionSend {
		return nil, errors.New("a permission bound to an agreement must be a permission to send, bound to one agreement " +
			"with one counterparty")
	}
	h, err := findAgreement(snap, d.Agreements[0])
	if err != nil || h.row.VersionID != d.Agreements[0] {
		return nil, fmt.Errorf("the permission is bound to agreement %s, which is not held here: add it first "+
			"(`warded agreement add FILE`)", shortID(d.Agreements[0]))
	}
	others := h.others(owner)
	if len(h.rolesOf(owner)) == 0 || len(h.participants) != 2 || len(others) != 1 || others[0] != d.Counterparties[0] {
		return nil, fmt.Errorf("the permission's counterparty is not the other participant of %s, an agreement between "+
			"your owner identity and one other participant", h.title())
	}
	if len(h.rolesOf(agentDID)) > 0 {
		return nil, fmt.Errorf("the agent is a participant of %s: it cannot also act under it for you", h.title())
	}
	return &h, nil
}

// checkEnrolled applies the enrollment rules of a delegation signed elsewhere.
func checkEnrolled(d parsed, owner, agentDID, g string, group bool) error {
	switch {
	case d.Issuer != owner:
		return fmt.Errorf("the permission is not signed by this gateway's owner %s", owner)
	case d.Audience != agentDID:
		return errors.New("the permission is for another agent key")
	case d.Servers == nil:
		return errors.New("the permission is not a resource delegation")
	case d.Parent != "" || d.Delegate != 0:
		return errors.New("only a root permission that cannot be passed on (delegate 0) can be enrolled")
	case !slices.Contains(d.Servers, g):
		return fmt.Errorf("the permission does not name this gateway (%s) among its servers", g)
	case len(d.Actions) != 1 || (d.Actions[0] != profile.ActionRead && d.Actions[0] != profile.ActionSend):
		return fmt.Errorf("the permission must carry exactly one action, %s or %s", profile.ActionRead, profile.ActionSend)
	case len(d.Resources) == 0 || len(d.Resources) > profile.MaxReadSet:
		return fmt.Errorf("the permission must list 1 to %d chats", profile.MaxReadSet)
	case d.Check != authority.CheckStatus:
		return errors.New(`the permission must be checked against statuses (revocation check "status")`)
	}
	for _, r := range d.Resources {
		jid, ok := chatid.JIDOf(r)
		if !ok || !chatid.IsCanonical(jid) {
			return fmt.Errorf("%q is not a chat identifier warded accepts", r)
		}
		if d.Actions[0] == profile.ActionSend && chatid.IsGroup(jid) && !group {
			return fmt.Errorf("%s is a group: every member would receive the agent's messages, and they have not agreed. "+
				"Add --group to allow it anyway", jid)
		}
	}
	from, ok1 := authstore.UnixTime(d.NotBefore)
	to, ok2 := authstore.UnixTime(d.NotAfter)
	if !ok1 || !ok2 || to <= from {
		return errors.New("the permission has an invalid validity window")
	}
	window := time.Duration(to-from) * time.Second
	if window > profile.WindowCap(d.Actions[0]) {
		return fmt.Errorf("the permission lasts %s, more than the %s allowed for %s", FormatDuration(window),
			FormatDuration(profile.WindowCap(d.Actions[0])), d.Actions[0])
	}
	if d.MaxAge < int64(profile.MinMaxAge/time.Second) || d.MaxAge > to-from {
		return errors.New("the permission's max_age must be between 60 seconds and its window")
	}
	return nil
}

// StatusAdd runs `warded status add FILE` (DID-only mode).
func (e *Env) StatusAdd(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usagef("usage: warded status add FILE")
	}
	raw, err := readEnvelope(args[0])
	if err != nil {
		return err
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	owner := snap.Owner()
	if owner == "" || snap.OwnerMode() != authstore.OwnerModeDID {
		return errors.New("statuses signed elsewhere are only added for an external owner (`warded owner init --did DID`); " +
			"with a key on this computer, statuses are signed here")
	}
	p, ok := payloadOf(raw)
	if !ok || strMember(p, "type") != authority.TypeRevocationStatus || strMember(p, "spec") != agreement.Spec {
		return fmt.Errorf("%s is not a %s revocation status", args[0], agreement.Spec)
	}
	if strMember(p, "issuer") != owner {
		return fmt.Errorf("the status is not signed by this gateway's owner %s", owner)
	}
	issued, ok := authstore.UnixTime(strMember(p, "issued_at"))
	if !ok {
		return errors.New("the status has an invalid issued_at")
	}
	if issued > e.now().Unix() {
		return errors.New("the status is dated in the future; nothing was added")
	}
	active, revoked, ok := authstore.StatusLists(raw)
	if !ok {
		return errors.New("the status lists are invalid")
	}
	id := authority.StatusID(p)
	statuses, events, err := heldFor(snap)
	if err != nil {
		return fmt.Errorf("%w; nothing was added", err)
	}
	statuses = append([][]byte{raw}, statuses...)
	if len(statuses) > 32 {
		statuses = statuses[:32]
	}
	named, revokes := 0, map[string]int{}
	for _, d := range snap.Delegations {
		in := slices.Contains(active, d.ID)
		out := slices.Contains(revoked, d.ID)
		if (!in && !out) || d.Origin == authstore.OriginAgreement {
			continue
		}
		named++
		res, err := verifier.CheckLink(d.Bytes, statuses, events, ownerkey.Timestamp(e.now()))
		if err != nil {
			return err
		}
		if res.Verdict == verifier.Invalid && !slices.Contains(statusTolerated, deref(res.Error)) {
			return fmt.Errorf("the status does not check against permission %s (%s); nothing was added", shortID(d.ID), deref(res.Error))
		}
		if res.Verdict != verifier.Invalid && !keyCurrent(res, owner, sigKey(raw)) {
			return errors.New("the status is signed with a key of the owner that is no longer current; nothing was added")
		}
		if out {
			revokes[d.Agent]++
		}
	}
	if named == 0 {
		return errors.New("the status names none of the permissions held here; nothing was added")
	}
	if err := e.ConfirmCode("To add this status"); err != nil {
		return err
	}
	err = as.Update(ctx, "status add", func(tx *authstore.Tx) error {
		if err := tx.PutStatus(authstore.Status{ID: id, Issuer: owner, IssuedAt: issued, Bytes: raw}); err != nil {
			return err
		}
		if newKeyJudge(tx.Before).code(authstore.LogStatus, raw) != "" {
			return nil
		}
		// Recorded here too: the status stops counting if its key is
		// declared compromised later, the revocation does not.
		return putRevokedBy(tx, owner, raw)
	})
	if err != nil {
		return explainTamper(err)
	}
	var parts []string
	for agent, n := range revokes {
		parts = append(parts, fmt.Sprintf("%d permission(s) of %s", n, agent))
	}
	slices.Sort(parts)
	if len(parts) == 0 {
		e.printf("Added a status from %s: it keeps %d permission(s) fresh.\n", owner, len(active))
	} else {
		e.printf("Added a status from %s: revokes %s.\n", owner, strings.Join(parts, ", "))
	}
	for agent := range revokes {
		if agent != "" {
			if err := e.writeLeaves(ctx, as, agent); err != nil {
				e.printf("Note: the permission list of agent %s could not be written (%v).\n", agent, err)
			}
		}
	}
	return nil
}
