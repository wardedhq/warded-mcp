// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded/protocol/authority"
)

const revokeUsage = "usage: warded agent revoke NAME [--grants-only] [--status-out FILE]"

type revokeArgs struct {
	name       string
	grantsOnly bool
	statusOut  string
}

func parseRevoke(args []string) (revokeArgs, error) {
	var r revokeArgs
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--grants-only":
			r.grantsOnly = true
		case a == "--status-out":
			if i+1 >= len(args) || args[i+1] == "" {
				return r, usagef("--status-out needs a file; %s", revokeUsage)
			}
			i++
			r.statusOut = args[i]
		case strings.HasPrefix(a, "-") || r.name != "":
			return r, usagef(revokeUsage)
		default:
			r.name = a
		}
	}
	if r.name == "" {
		return r, usagef(revokeUsage)
	}
	return r, checkName(r.name)
}

// issued is a delegation issued to an agent.
type issued struct {
	id       string
	kind     string // authstore.KindResource or KindConsent; "" if no longer known
	notAfter int64
	ended    bool // its window is over
}

// maxStatusIDs is the most ids a status lists as revoked (RFC-0003 §5.1).
const maxStatusIDs = 256

// issuedTo returns every delegation issued to the agent (MD3): those the
// owner signing log shows were signed for its DID, and those enrolled for
// it, including those whose window is over, since a revocation also
// covers the past (RFC-0003 §8). Those in force come first, then those
// that ended, the most recent first. The kind of a delegation that ended
// more than a day ago is no longer known: its row was pruned.
func issuedTo(snap *authstore.Snapshot, a authstore.Agent, now int64) []issued {
	var out []issued
	add := func(id string, notAfter int64) {
		if slices.ContainsFunc(out, func(i issued) bool { return i.id == id }) {
			return
		}
		it := issued{id: id, notAfter: notAfter, ended: notAfter < now}
		if d, ok := snap.Delegation(id); ok {
			it.kind = d.Kind
		} else if !it.ended {
			it.kind = authstore.KindResource
		}
		out = append(out, it)
	}
	for _, e := range snap.Log {
		if e.Kind == authstore.LogDelegation && e.Audience == a.DID {
			add(e.ObjectID, e.NotAfter)
		}
	}
	for _, d := range snap.Delegations {
		if d.Audience == a.DID && d.Issuer == snap.Owner() && d.Origin != authstore.OriginAgreement {
			add(d.ID, d.NotAfter)
		}
	}
	slices.SortStableFunc(out, func(x, y issued) int {
		switch {
		case x.ended != y.ended:
			if x.ended {
				return 1
			}
			return -1
		case x.ended:
			return cmp.Compare(y.notAfter, x.notAfter)
		}
		return 0
	})
	return out
}

// affected is a held agreement that holds a consent made through one of
// an agent's consent delegations.
type affected struct {
	h    heldAgreement
	with string
}

// consentsThrough returns the held agreements with a consent whose
// delegation chain includes one of ids.
func (e *Env) consentsThrough(snap *authstore.Snapshot, ids []string) ([]affected, error) {
	var out []affected
	for _, row := range snap.Agreements {
		hit := false
		for _, c := range snap.Consents {
			if c.VersionID != row.VersionID {
				continue
			}
			chain, err := gate.ConsentChain(snap, c)
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(chain, func(d authstore.Delegation) bool { return slices.Contains(ids, d.ID) }) {
				hit = true
			}
		}
		if !hit {
			continue
		}
		h, err := parseHeld(row)
		if err != nil {
			return nil, err
		}
		out = append(out, affected{h: h, with: e.withLabel(snap, h)})
	}
	return out, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// selection is what `agent revoke` revokes: at most maxStatusIDs ids.
type selection struct {
	revoke     []string            // the ids of the status, those in force first
	rows       []authstore.Revoked // those of revoke that are in force
	consentIDs []string            // consent delegations revoked or, with --grants-only, kept in force
	// How many: ended ones revoked; ended ones left out, of unknown kind
	// (--grants-only); ended ones and ones in force left out for want of room.
	ended, unknown, over, overLive int
}

// selectRevocation returns what revoking agent a revokes, as of snap.
func selectRevocation(snap *authstore.Snapshot, a authstore.Agent, now int64, grantsOnly bool) selection {
	all := issuedTo(snap, a, now)
	// R: every delegation issued to the agent, at most maxStatusIDs; with
	// --grants-only, the permissions only, so an ended delegation whose
	// kind is no longer known is left out.
	var s selection
	add := func(it issued) {
		switch {
		case len(s.revoke) < maxStatusIDs:
		case it.ended:
			s.over++
			return
		default: // only with more than maxStatusIDs in force (enrolled)
			s.overLive++
			return
		}
		s.revoke = append(s.revoke, it.id)
		if it.ended {
			s.ended++
		}
	}
	// In force: the permissions, then the consent delegations; then those
	// that ended, the most recent first.
	for _, it := range all {
		if !it.ended && it.kind != authstore.KindConsent {
			add(it)
		}
	}
	for _, it := range all {
		if !it.ended && it.kind == authstore.KindConsent && !grantsOnly {
			add(it)
		}
	}
	for _, it := range all {
		switch {
		case !it.ended:
		case grantsOnly && it.kind == "":
			s.unknown++
		case grantsOnly && it.kind == authstore.KindConsent:
		default:
			add(it)
		}
	}
	// The consent delegations revoked, or, with --grants-only, those kept
	// in force.
	for _, it := range all {
		if it.kind == authstore.KindConsent && (grantsOnly && !it.ended || !grantsOnly && slices.Contains(s.revoke, it.id)) {
			s.consentIDs = append(s.consentIDs, it.id)
		}
	}
	// Those that ended need no record here: the gateway refuses them by
	// their window.
	for _, it := range all {
		if !it.ended && slices.Contains(s.revoke, it.id) {
			s.rows = append(s.rows, authstore.Revoked{ID: it.id, NotAfter: it.notAfter, RevokedAt: now})
		}
	}
	return s
}

// AgentRevoke runs `warded agent revoke NAME [--grants-only] [--status-out
// FILE]` (MD3): it disables the agent here at once, then signs one status
// revoking every permission and consent delegation issued to it, those
// that ended included, and deletes its key.
func (e *Env) AgentRevoke(ctx context.Context, args []string) error {
	r, err := parseRevoke(args)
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
	a, ok := snap.Agent(r.name)
	if !ok {
		return fmt.Errorf("no agent named %s", r.name)
	}
	now := e.now()
	sel := selectRevocation(snap, a, now.Unix(), r.grantsOnly)
	agreements, err := e.consentsThrough(snap, sel.consentIDs)
	if err != nil {
		return err
	}
	perms := agentPerms(snap, a, now)
	var live []perm
	liveConsents := 0
	for _, p := range perms {
		if p.Row.Kind == authstore.KindResource {
			live = append(live, p)
		} else {
			liveConsents++
		}
	}

	// What it does, before the code. A blocked owner signs nothing.
	if a.Status == authstore.AgentRevoked {
		if blocked(snap) != nil {
			e.printf("Agent %s is already disabled here.\n", r.name)
		} else {
			e.printf("Agent %s is already disabled here; this signs its revocation again.\n", r.name)
		}
	}
	unsigned := blocked(snap) != nil || isFork(e.databaseBehind(snap))
	if unsigned {
		e.printf("The key events of your owner identity fork, so no revocation can be signed: this disables %s on this "+
			"computer only. The copies that others hold are not revoked.\n", r.name)
	}
	if r.grantsOnly {
		e.printf("This revokes the permissions %s holds, now:\n", r.name)
	} else {
		e.printf("This revokes everything %s holds, now:\n", r.name)
	}
	if len(live) > 0 {
		end, _ := latestEnd(live)
		e.printf("  %s: %s (%s)\n", plural(len(live), "permission", "permissions"), strings.ReplaceAll(e.summary(live), "; ", ", "), e.until(end))
	} else {
		e.println("  no permission in force")
	}
	if liveConsents > 0 || len(agreements) > 0 {
		if r.grantsOnly {
			e.printf("  Not revoked (--grants-only): %s. Consents it made keep counting until the delegation "+
				"ends or goes stale (at most %s):\n", plural(max(liveConsents, 1), "consent delegation", "consent delegations"),
				FormatDuration(durSecs(maxConsentAge(snap, sel.consentIDs))))
			for _, x := range agreements {
				e.printf("    %s with %s\n", x.h.title(), x.with)
			}
		} else {
			lead := "which accepted for you:"
			if len(agreements) == 0 {
				lead = "not used yet"
			}
			e.printf("  %s, %s\n", plural(max(liveConsents, 1), "consent delegation", "consent delegations"), lead)
			for _, x := range agreements {
				if unsigned {
					e.printf("    %s with %s: no signed revocation tells them.\n", x.h.title(), x.with)
					continue
				}
				e.printf("    %s with %s: it will no longer count as accepted by you, for anyone who receives this "+
					"revocation (including for the past).\n", x.h.title(), x.with)
			}
		}
	}
	if sel.ended > 0 && !unsigned {
		them := "them"
		if sel.ended == 1 {
			them = "it"
		}
		e.printf("  and %s that already ended: the revocation also covers the past, so what was signed under %s "+
			"no longer verifies\n", plural(sel.ended, "delegation", "delegations"), them)
	}
	if sel.overLive > 0 {
		e.printf("  Not revoked: %s in force (a status lists at most %d ids). %s is disabled here; "+
			"elsewhere they stay valid until they end.\n", plural(sel.overLive, "delegation", "delegations"), maxStatusIDs, r.name)
	}
	if sel.over > 0 {
		e.printf("  Not revoked: %s that ended earlier (a status lists at most %d ids).\n",
			plural(sel.over, "delegation", "delegations"), maxStatusIDs)
	}
	if sel.unknown > 0 {
		e.printf("  Not revoked (--grants-only): %s that ended more than a day ago, which may be consent delegations.\n",
			plural(sel.unknown, "delegation", "delegations"))
	}
	e.printf("%s will be disabled here at once and its key deleted: its relay will not start again.\n", r.name)
	if err := e.ConfirmCode("To revoke"); err != nil {
		return err
	}

	// 1. The local tombstone, at once: the agent disabled and the ids
	// recorded as revoked (database first, then the keychain: RFC-0003
	// §5.3). The gate refuses the agent from now on.
	//
	// What is revoked is chosen again in the transaction: this command holds
	// no lock while it waits for the code, and the agent may have got
	// another permission since the list above.
	now = e.now()
	listed := len(sel.revoke) + sel.over + sel.overLive
	err = as.Update(ctx, "agent revoked: "+r.name, func(tx *authstore.Tx) error {
		snap = tx.Before
		if a, ok = snap.Agent(r.name); !ok {
			return fmt.Errorf("no agent named %s any more; nothing was changed", r.name)
		}
		sel = selectRevocation(snap, a, now.Unix(), r.grantsOnly)
		if a.Status != authstore.AgentRevoked {
			a.Status, a.RevokedAt = authstore.AgentRevoked, now.Unix()
		}
		if err := tx.PutAgent(a); err != nil {
			return err
		}
		for _, row := range sel.rows {
			if err := tx.PutRevoked(row); err != nil {
				return err
			}
		}
		return tx.Audit(audit.KindAgentRevoked, fmt.Sprintf("agent=%s revoked=%d grants_only=%t", r.name, len(sel.rows), r.grantsOnly))
	})
	if err != nil {
		return explainTamper(err)
	}
	if n := len(sel.revoke) + sel.over + sel.overLive - listed; n > 0 {
		e.printf("%s got %s while this command waited for the code: revoked too.\n", r.name,
			plural(n, "more permission or consent delegation", "more permissions or consent delegations"))
	}
	// 2. The signature (local key only); the key is deleted whatever
	// happens to it.
	signErr := e.signRevocation(ctx, as, snap.OwnerMode(), r, a, sel.revoke, sel.rows)
	deleteErr := e.deleteAgentKey(r.name)
	if signErr != nil {
		return signErr
	}
	if deleteErr != nil {
		return deleteErr
	}
	if snap.OwnerMode() == authstore.OwnerModeDID && len(sel.revoke) > 0 {
		e.printf("Your owner identity is external (%s): this computer cannot sign the revocation. %s is disabled here "+
			"and its key is deleted, so this gateway refuses it now. To revoke it everywhere, sign a status revoking these ids "+
			"with your own tool, and add it here with `warded status add FILE`:\n", snap.Owner(), r.name)
		e.printf("  %s\n", strings.Join(sel.revoke, "  "))
	} else if snap.OwnerMode() == authstore.OwnerModeDID {
		e.printf("%s is disabled here and its key is deleted. It held no permission in force: there is nothing to "+
			"revoke elsewhere.\n", r.name)
	}
	return nil
}

// maxConsentAge returns the longest max_age of the consent delegations.
func maxConsentAge(snap *authstore.Snapshot, ids []string) int64 {
	var out int64
	for _, id := range ids {
		if d, ok := snap.Delegation(id); ok {
			if p, ok := parseDelegation(d.Bytes); ok {
				out = max(out, p.MaxAge)
			}
		}
	}
	return out
}

// signRevocation signs R = {active: [], revoked: ids}, writes it to the
// status file, and runs the end-of-command renewal (active ids only). It
// does nothing for an external owner. For a did:warded owner held here,
// the preflight W1–W6 runs first; one whose key events fork signs nothing,
// and the revocation counts here only.
func (e *Env) signRevocation(ctx context.Context, as *authstore.Store, mode string, r revokeArgs, a authstore.Agent,
	revoke []string, rows []authstore.Revoked) error {
	if mode != authstore.OwnerModeKey && mode != authstore.OwnerModeWarded {
		return nil
	}
	// Not before: the agent must be disabled here at once, whatever another
	// command is doing. An owner ceremony under way then sees what was
	// revoked when it prepares what it signs.
	if e.DataDir != "" {
		release, err := LockOwner(e.DataDir)
		if err != nil {
			return fmt.Errorf("%s is disabled here, but its revocation is not signed yet: %w. Once that command is "+
				"finished, run `warded agent revoke %s` again, which signs it", r.name, err, r.name)
		}
		defer release()
	}
	if mode == authstore.OwnerModeWarded {
		snap, err := as.Snapshot(ctx)
		if err != nil {
			return explainTamper(err)
		}
		held := snap
		if snap, err = e.resolveCeremony(ctx, as, snap); err != nil { // W1
			if isFork(err) {
				e.recordUnsigned(held, rows)
			}
			return fmt.Errorf("%s is disabled here, but its revocation cannot be signed: %w", r.name, err)
		}
		_, _, err = e.signerFor(ctx, as, snap) // W2–W6
		if now, serr := as.Snapshot(ctx); serr == nil && blocked(now) != nil {
			// Held before, or stored just now: the agent is revoked here, and
			// nothing is signed with the identity.
			e.blockedRevocation(now, r, rows)
			return nil
		}
		if err != nil {
			if isFork(err) { // shown by the keychain or owner-kel.json only
				e.recordUnsigned(held, rows)
			}
			return fmt.Errorf("%s is disabled here, but its revocation cannot be signed: %w", r.name, err)
		}
	}
	if snap, err := as.Snapshot(ctx); err == nil {
		if _, ok := pendingMigration(snap); ok {
			e.println("Note: an interrupted `warded owner migrate --revoke-old` had revoked the permissions of your other " +
				"agents here too. They stay revoked: grant them again with `warded agent grant NAME`.")
		}
	}
	behind := func() error {
		return fmt.Errorf("refusing to sign: this database's owner signing log is older than the one recorded in your "+
			"keychain (it was probably restored from a backup). Signing now could make a permission you revoked count "+
			"again. %s is disabled here. Restore the latest database, or see docs/authority.md#recovery", r.name)
	}
	now := e.now()
	o, err := ownerkey.Open(e.ownerSecret())
	if err != nil {
		return fmt.Errorf("%s is disabled here, but the owner identity cannot be loaded to sign its revocation (%w); "+
			"see docs/authority.md#recovery", r.name, err)
	}
	if snap, err := as.Snapshot(ctx); err == nil {
		rows = ownRows(snap, rows)
	}
	if err := o.RecordRevoked(rows, now.Unix()); err != nil {
		return fmt.Errorf("%s is disabled here, but the keychain could not record the revoked permissions: %w", r.name, err)
	}
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	if o.Issuer() != snap.Owner() {
		return fmt.Errorf("the owner identity in your keychain (%s) is not this gateway's owner (%s)", o.Issuer(), snap.Owner())
	}
	if err := o.Sync(snap, now.Unix()); err != nil {
		if errors.Is(err, ownerkey.ErrLogBehind) {
			return behind()
		}
		return fmt.Errorf("check the owner signing log: %w", err)
	}
	s := &signer{as: as, snap: snap, owner: o}
	var objs []ownerkey.Signed
	var revocation ownerkey.Signed
	if len(revoke) > 0 {
		if revocation, err = o.SignStatus(authority.Status{Issuer: o.Issuer(), IssuedAt: ownerkey.Timestamp(now), Active: []string{},
			Revoked: revoke}); err != nil {
			return err
		}
		objs = append(objs, revocation)
	}
	// The renewal carries the revocations recorded here earlier but never
	// signed; R carries this agent's.
	renew, err := o.SignStatus(o.RenewStatus(snap, now, revoke...))
	if err != nil {
		return err
	}
	objs = append(objs, renew)
	if err := e.commit(ctx, s, "agent revoke: "+r.name, objs, nil); err != nil {
		if errors.Is(err, errLogBehind) {
			return behind()
		}
		return err
	}
	if len(revoke) == 0 {
		if r.grantsOnly {
			e.printf("Revoked %s: it held no permission in force. Its key is deleted; its relay cannot start again.\n", r.name)
			e.println("Consent delegations were not revoked (--grants-only): consents made through them keep counting " +
				"until they end or go stale; they are no longer renewed.")
			return nil
		}
		e.printf("Revoked %s: it held nothing in force. Its key is deleted; its relay cannot start again.\n", r.name)
		return nil
	}
	path := r.statusOut
	if path == "" {
		dir := filepath.Join(filepath.Dir(e.DataDir), "statuses")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		path = filepath.Join(dir, fmt.Sprintf("revocation-%s-%s.json", r.name, now.Format("20060102T150405Z")))
	}
	// rows are the ids of R in force; the others had ended.
	resources, consents, ended := 0, 0, len(revoke)-len(rows)
	for _, row := range rows {
		if d, ok := snap.Delegation(row.ID); ok && d.Kind == authstore.KindConsent {
			consents++
		} else {
			resources++
		}
	}
	var parts []string
	if resources > 0 || consents == 0 && ended == 0 {
		parts = append(parts, plural(resources, "permission", "permissions"))
	}
	if consents > 0 {
		parts = append(parts, plural(consents, "consent delegation", "consent delegations"))
	}
	if ended > 0 {
		parts = append(parts, plural(ended, "delegation", "delegations")+" that had already ended")
	}
	what := strings.Join(parts, ", ")
	e.printf("Revoked %s: %s. Its key is deleted; its relay cannot start again.\n", r.name, what)
	if err := writeNew(path, revocation.Bytes); err != nil {
		e.printf("The revocation status could not be written (%v). It is stored here; `warded owner log export` copies it.\n", err)
	} else {
		e.printf("Revocation status: %s\n", path)
	}
	with := e.holders(snap, revoke)
	e.printf("Give that file to everyone who holds these permissions or the agreements above%s.\n", with)
	if consents > 0 {
		e.printf("Not reached by this command: copies held by others until they get the status (at most %s for the "+
			"consent delegations, by their freshness limit).\n", FormatDuration(durSecs(maxConsentAge(snap, revoke))))
	} else {
		e.println("Not reached by this command: copies held by others until they get the status.")
	}
	if r.grantsOnly {
		e.println("Consent delegations were not revoked (--grants-only): consents made through them keep counting until they " +
			"end or go stale; they are no longer renewed.")
	}
	return nil
}

// holders names the other participants of the agreements a consent
// delegation among ids accepted: " (contact (did:key:z6Mk…ab))".
func (e *Env) holders(snap *authstore.Snapshot, ids []string) string {
	affected, err := e.consentsThrough(snap, ids)
	if err != nil || len(affected) == 0 {
		return ""
	}
	var names []string
	for _, x := range affected {
		if !slices.Contains(names, x.with) {
			names = append(names, x.with)
		}
	}
	return " (" + strings.Join(names, "; ") + ")"
}

// deleteAgentKey deletes the agent's key and its leaves file.
func (e *Env) deleteAgentKey(name string) error {
	if err := agentkey.Delete(e.agentSecret(name)); err != nil {
		return fmt.Errorf("%s is disabled here, but its key could not be deleted from your keychain: %w", name, err)
	}
	if err := agentkey.RemoveLeaves(agentkey.LeavesPath(e.DataDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s is disabled here, but its permission list could not be deleted: %w", name, err)
	}
	return nil
}
