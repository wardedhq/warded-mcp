// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/untrusted"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/verifier"
)

// maxShown caps third-party text printed by the commands.
const maxShown = 64

// display makes third-party text (an agreement's title, a role, a chat
// name) safe to print on one line: invisible, bidirectional and control
// characters removed, white space collapsed, capped.
func display(s string) string {
	s = strings.Join(strings.FieldsFunc(untrusted.Sanitize(s), unicode.IsSpace), " ")
	if utf8.RuneCountInString(s) > maxShown {
		s = string([]rune(s)[:maxShown]) + "…"
	}
	return s
}

// heldAgreement is a stored agreement version, parsed.
type heldAgreement struct {
	row          authstore.Agreement
	version      int64
	participants []agreement.Participant
}

func parseHeld(row authstore.Agreement) (heldAgreement, error) {
	v, err := canonical.Parse(row.Agreement)
	if err != nil {
		return heldAgreement{}, fmt.Errorf("the stored agreement %s cannot be read: %w", shortID(row.VersionID), err)
	}
	h := heldAgreement{row: row, version: intMember(v, "version")}
	if ps, ok := v.Get("participants"); ok {
		for _, p := range ps.Elems {
			h.participants = append(h.participants, agreement.Participant{Actor: strMember(p, "actor"), Role: strMember(p, "role")})
		}
	}
	return h, nil
}

// title is the agreement's title, safe to print.
func (h heldAgreement) title() string { return fmt.Sprintf("%q", display(h.row.Title)) }

// rolesOf returns the roles of actor in the agreement.
func (h heldAgreement) rolesOf(actor string) []string {
	var out []string
	for _, p := range h.participants {
		if p.Actor == actor && !slices.Contains(out, p.Role) {
			out = append(out, p.Role)
		}
	}
	return out
}

// others returns the actors of the agreement other than owner.
func (h heldAgreement) others(owner string) []string {
	var out []string
	for _, p := range h.participants {
		if p.Actor != owner && !slices.Contains(out, p.Actor) {
			out = append(out, p.Actor)
		}
	}
	return out
}

// findAgreement resolves a reference to a held agreement: a version id, a
// unique prefix of one (at least 8 hexadecimal digits), or a unique exact
// title.
func findAgreement(snap *authstore.Snapshot, ref string) (heldAgreement, error) {
	var byID, byTitle []authstore.Agreement
	for _, a := range snap.Agreements {
		if a.VersionID == ref || (len(ref) >= len("sha256:")+8 && strings.HasPrefix(ref, "sha256:") && strings.HasPrefix(a.VersionID, ref)) {
			byID = append(byID, a)
		}
		if a.Title == ref {
			byTitle = append(byTitle, a)
		}
	}
	switch {
	case len(byID) == 1:
		return parseHeld(byID[0])
	case len(byID) > 1:
		return heldAgreement{}, usagef("%q matches several agreements: give more of the version id (`warded agreement list`)", ref)
	case len(byTitle) == 1:
		return parseHeld(byTitle[0])
	case len(byTitle) > 1:
		return heldAgreement{}, usagef("several agreements are titled %q: name one by its version id (`warded agreement list`)", ref)
	}
	return heldAgreement{}, fmt.Errorf("no agreement %q is held here (`warded agreement list`)", display(ref))
}

// actorLabel renders a participant for humans: "you" for the owner, an
// agent's name, or the role with a short DID.
func (e *Env) actorLabel(snap *authstore.Snapshot, h heldAgreement, actor string) string {
	if actor == snap.Owner() {
		return "you"
	}
	if a, ok := snap.AgentByDID(actor); ok {
		return "agent " + a.Name
	}
	var roles []string
	for _, r := range h.rolesOf(actor) {
		roles = append(roles, display(r))
	}
	return fmt.Sprintf("%s (%s)", strings.Join(roles, ", "), shortDID(actor))
}

// withLabel renders the participants other than the owner.
func (e *Env) withLabel(snap *authstore.Snapshot, h heldAgreement) string {
	var out []string
	for _, a := range h.others(snap.Owner()) {
		out = append(out, e.actorLabel(snap, h, a))
	}
	if len(out) == 0 {
		return "no one else"
	}
	return strings.Join(out, ", ")
}

// agreementState verifies the held agreement at now, as a relying party
// would from `agreement bundle`.
func (e *Env) agreementState(snap *authstore.Snapshot, versionID string) (verifier.Result, error) {
	now := e.now()
	b, err := gate.AgreementBundle(snap, versionID, now.Unix())
	if err != nil {
		return verifier.Result{}, err
	}
	return verifier.Verify(canonical.Encode(b), ownerkey.Timestamp(now))
}

// stateLine renders a verification result in a few words.
func stateLine(r verifier.Result) string {
	s := string(r.Verdict)
	if r.State != nil {
		s += ", " + *r.State
	}
	if r.Window != nil && *r.Window != verifier.WithinValidity {
		s += ", " + *r.Window
	}
	if r.Error != nil {
		s += " (" + *r.Error + ")"
	}
	return s
}

// Agreement runs `warded agreement SUBCOMMAND`.
func (e *Env) Agreement(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("usage: warded agreement add FILE | list | remove A | bundle A --out FILE")
	}
	switch args[0] {
	case "add":
		return e.AgreementAdd(ctx, args[1:])
	case "list":
		return e.AgreementList(ctx, args[1:])
	case "remove":
		return e.AgreementRemove(ctx, args[1:])
	case "bundle":
		return e.AgreementBundleCmd(ctx, args[1:])
	}
	return usagef("unknown agreement subcommand %q", args[0])
}

// bundleParts are the objects of an RFC-0004 bundle, parsed for storage.
type bundleParts struct {
	agreement   canonical.Value
	title       string
	version     int64
	versionID   string
	consents    []authstore.Consent
	delegations []authstore.Delegation
	statuses    []authstore.Status
	events      []authstore.KeyEvent
}

func elems(v canonical.Value, name string) []canonical.Value {
	a, ok := v.Get(name)
	if !ok || a.Kind != canonical.KindArray {
		return nil
	}
	return a.Elems
}

// splitBundle parses a verified RFC-0004 bundle into the rows stored.
func splitBundle(b canonical.Value, versionID string, now int64) (bundleParts, error) {
	agr, ok := b.Get("agreement")
	if !ok || agr.Kind != canonical.KindObject {
		return bundleParts{}, errors.New("the bundle holds no agreement")
	}
	p := bundleParts{agreement: agr, title: strMember(agr, "title"), version: intMember(agr, "version"), versionID: versionID}
	for _, c := range elems(b, "consents") {
		raw := canonical.Encode(c)
		sum := sha256.Sum256(raw)
		payload, _ := c.Get("payload")
		p.consents = append(p.consents, authstore.Consent{ID: "sha256:" + hex.EncodeToString(sum[:]),
			VersionID: strMember(payload, "version_id"), Signer: sigKey(raw), Bytes: raw})
	}
	for _, d := range elems(b, "delegations") {
		raw := canonical.Encode(d)
		pd, ok := parseDelegation(raw)
		if !ok {
			return bundleParts{}, errors.New("a delegation of the bundle cannot be read")
		}
		payload, _ := d.Get("payload")
		row := authstore.Delegation{ID: authority.DelegationID(payload), Kind: authstore.KindConsent,
			Origin: authstore.OriginAgreement, Issuer: pd.Issuer, Audience: pd.Audience, IssuedAt: now, Bytes: raw}
		if len(pd.Servers) > 0 || len(pd.Resources) > 0 {
			row.Kind = authstore.KindResource
		}
		if len(pd.Actions) == 1 {
			row.Action = pd.Actions[0]
		}
		if len(pd.Agreements) == 1 {
			row.Agreement = pd.Agreements[0]
		}
		row.NotBefore, _ = authstore.UnixTime(pd.NotBefore)
		row.NotAfter, _ = authstore.UnixTime(pd.NotAfter)
		p.delegations = append(p.delegations, row)
	}
	for _, s := range elems(b, "revocations") {
		raw := canonical.Encode(s)
		payload, _ := s.Get("payload")
		at, _ := authstore.UnixTime(strMember(payload, "issued_at"))
		p.statuses = append(p.statuses, authstore.Status{ID: authority.StatusID(payload), Issuer: strMember(payload, "issuer"),
			IssuedAt: at, Bytes: raw})
	}
	for _, k := range elems(b, "key_events") {
		payload, ok := k.Get("payload")
		id, idOK := keylog.EventIdentity(k)
		if !ok || !idOK {
			return bundleParts{}, errors.New("a key event of the bundle cannot be read")
		}
		p.events = append(p.events, authstore.KeyEvent{ID: keylog.EventID(payload), Identity: id, Bytes: canonical.Encode(k)})
	}
	return p, nil
}

// AgreementAdd runs `warded agreement add FILE`: it stores a Warded
// agreement (an RFC-0004 bundle) that your owner identity takes part in.
func (e *Env) AgreementAdd(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usagef("usage: warded agreement add FILE")
	}
	raw, err := readEnvelope(args[0])
	if err != nil {
		return err
	}
	b, err := canonical.Parse(raw)
	if err != nil || strMember(b, "type") != agreement.TypeBundle {
		return fmt.Errorf("%s is not a Warded agreement bundle (%s)", args[0], agreement.TypeBundle)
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
	if owner == "" {
		return errors.New("no owner identity is set up yet: run `warded owner init` (or `warded agent add NAME`) first")
	}
	now := e.now()
	res, err := verifier.Verify(raw, ownerkey.Timestamp(now))
	if err != nil {
		return err
	}
	if res.Verdict == verifier.Invalid {
		return fmt.Errorf("the agreement does not verify (%s); nothing was added", deref(res.Error))
	}
	if res.VersionID == nil {
		return fmt.Errorf("the agreement cannot be read by this version (%s); nothing was added", deref(res.Error))
	}
	if l := elems(b, "lineage"); len(l) > 0 {
		return errors.New("amended agreements (version 2 and later) are not supported in this version; nothing was added")
	}
	p, err := splitBundle(b, *res.VersionID, now.Unix())
	if err != nil {
		return err
	}
	if p.version != 1 {
		return errors.New("amended agreements (version 2 and later) are not supported in this version; nothing was added")
	}
	h := heldAgreement{row: authstore.Agreement{VersionID: p.versionID, Title: p.title}, version: p.version}
	if ps, ok := p.agreement.Get("participants"); ok {
		for _, x := range ps.Elems {
			h.participants = append(h.participants, agreement.Participant{Actor: strMember(x, "actor"), Role: strMember(x, "role")})
		}
	}
	if len(h.rolesOf(owner)) == 0 {
		return fmt.Errorf("your owner identity (%s) is not a participant of this agreement; nothing was added", owner)
	}
	if _, err := findAgreement(snap, p.versionID); err == nil {
		e.printf("The agreement %s is already held.\n", h.title())
		return nil
	}
	e.printf("Agreement %s, version %d (%s)\n", h.title(), p.version, shortID(p.versionID))
	for _, x := range h.participants {
		e.printf("  %s: %s\n", display(x.Role), e.actorLabel(snap, h, x.Actor))
	}
	e.printf("State now: %s\n", stateLine(res))
	// The owner's own key events go through the policy of `owner kel
	// import`; those of the other participants are only evidence.
	var own []authstore.KeyEvent
	p.events = slices.DeleteFunc(p.events, func(k authstore.KeyEvent) bool {
		if k.Identity == owner {
			own = append(own, k)
		}
		return k.Identity == owner
	})
	imp, err := e.planBundleKEL(ctx, as, snap, own)
	if err != nil {
		return err
	}
	if err := e.ConfirmCode("To add it"); err != nil {
		return err
	}
	if imp != nil {
		if err := e.approveKEL(ctx, imp, "The agreement carries key events of your owner that are not held here. "); err != nil {
			return err
		}
	}
	held := func(id string, ids []string) bool { return slices.Contains(ids, id) }
	var heldD, heldS, heldK, heldC []string
	for _, d := range snap.Delegations {
		heldD = append(heldD, d.ID)
	}
	for _, s := range snap.Statuses {
		heldS = append(heldS, s.ID)
	}
	for _, k := range snap.KeyEvents {
		heldK = append(heldK, k.ID)
	}
	for _, c := range snap.Consents {
		heldC = append(heldC, c.ID)
	}
	err = as.Update(ctx, "agreement added", func(tx *authstore.Tx) error {
		if err := tx.PutAgreement(authstore.Agreement{VersionID: p.versionID, Title: p.title,
			Agreement: canonical.Encode(p.agreement), AddedAt: now.Unix()}); err != nil {
			return err
		}
		for _, c := range p.consents {
			if !held(c.ID, heldC) {
				if err := tx.PutConsent(c); err != nil {
					return err
				}
			}
		}
		// Objects already held keep their row (a delegation signed here
		// stays one signed here).
		for _, d := range p.delegations {
			if !held(d.ID, heldD) {
				if err := tx.PutDelegation(d); err != nil {
					return err
				}
			}
		}
		for _, s := range p.statuses {
			if !held(s.ID, heldS) {
				if err := tx.PutStatus(s); err != nil {
					return err
				}
			}
		}
		for _, k := range p.events {
			if !held(k.ID, heldK) {
				if err := tx.PutKeyEvent(k); err != nil {
					return err
				}
			}
		}
		if imp != nil {
			return imp.put(tx)
		}
		return nil
	})
	if err != nil {
		return explainTamper(err)
	}
	e.printf("Added the agreement %s with %s.\n", h.title(), e.withLabel(snap, h))
	if imp != nil {
		e.printImported(imp)
	}
	return nil
}

// AgreementList runs `warded agreement list`.
func (e *Env) AgreementList(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return usagef("agreement list takes no arguments")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	if len(snap.Agreements) == 0 {
		e.println("No agreements. Add one with `warded agreement add FILE`.")
		return nil
	}
	now := e.now()
	for _, row := range snap.Agreements {
		h, err := parseHeld(row)
		if err != nil {
			return err
		}
		res, err := e.agreementState(snap, row.VersionID)
		if err != nil {
			return err
		}
		e.printf("%s  version %d  %s\n", h.title(), h.version, row.VersionID)
		tw := tabwriter.NewWriter(e.Out, 0, 0, 2, ' ', 0)
		for _, p := range h.participants {
			fmt.Fprintf(tw, "  %s:\t%s\t%s\n", display(p.Role), e.actorLabel(snap, h, p.Actor), e.consentOf(snap, row.VersionID, p.Actor, now.Unix()))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		e.printf("  state now: %s\n", stateLine(res))
	}
	return nil
}

// consentOf describes the consent of actor to a held agreement version.
// Several can be held (a new one replaces one that stopped counting): the
// one described is one that counts, else one that is not revoked, else a
// revoked one; among those, the newest, as in gate.AgreementBundle.
func (e *Env) consentOf(snap *authstore.Snapshot, versionID, actor string, now int64) string {
	type held struct {
		rank     int // 0 counts, 1 does not, 2 revoked
		signedAt int64
		id, text string
	}
	judges, revoked := map[string]keyJudge{}, revokedIDs(snap)
	judge := func(x string) keyJudge {
		if _, ok := judges[x]; !ok {
			judges[x] = newKeyJudgeOf(snap, x)
		}
		return judges[x]
	}
	var best *held
	for _, c := range snap.Consents {
		if c.VersionID != versionID {
			continue
		}
		p, ok := payloadOf(c.Bytes)
		if !ok || strMember(p, "participant") != actor {
			continue
		}
		h := held{id: c.ID}
		h.signedAt, _ = authstore.UnixTime(strMember(p, "signed_at"))
		h.rank, h.text = e.consentText(snap, c, actor, strMember(p, "authority"), judge, revoked, now)
		if best == nil || cmp.Or(cmp.Compare(h.rank, best.rank), cmp.Compare(best.signedAt, h.signedAt),
			cmp.Compare(best.id, h.id)) < 0 {
			best = &h
		}
	}
	if best == nil {
		return "no consent held"
	}
	return best.text
}

// consentText describes, for consentOf, the consent c of actor: signed by
// actor itself, or made through the delegation via. judge returns the judge
// of the keys of an identity.
func (e *Env) consentText(snap *authstore.Snapshot, c authstore.Consent, actor, via string, judge func(string) keyJudge,
	revoked map[string]bool, now int64) (rank int, text string) {
	if via == "" {
		if code := judge(actor).consentCode(c.Bytes); code != "" {
			return 1, "consented: " + consentNotCounting(code, actor == snap.Owner())
		}
		return 0, "consented"
	}
	chain, err := gate.ConsentChain(snap, c)
	if err != nil || len(chain) == 0 {
		return 0, "consented through a delegation not held here"
	}
	leaf := chain[0]
	who := shortDID(leaf.Audience)
	if a, ok := snap.AgentByDID(leaf.Audience); ok {
		who = "agent " + a.Name
	}
	if revoked[leaf.ID] {
		return 2, "consent by " + who + ": revoked"
	}
	if code := judge(leaf.Issuer).code(authstore.LogDelegation, leaf.Bytes); code != "" {
		return 1, "consent by " + who + ": " + consentNotCounting(code, leaf.Issuer == snap.Owner())
	}
	end := e.ends(unixTime(leaf.NotAfter))
	if leaf.NotAfter < now {
		return 1, "consent by " + who + ", ended " + e.clock(unixTime(leaf.NotAfter))
	}
	return 0, "consent by " + who + ", " + end
}

// consentNotCounting says why a consent does not count, with the code of the
// key behind it: a key of the owner, or of another participant.
func consentNotCounting(code string, owner bool) string {
	switch {
	case !owner && code == keylog.EKELDuplicity:
		return "DOES NOT COUNT ANY MORE: the key events of its signer fork"
	case !owner && code == keylog.EKELMissing:
		return "DOES NOT COUNT: the key events of its signer are missing here"
	case code == keylog.EKeyCompromised || code == keylog.EKELDuplicity:
		return "DOES NOT COUNT ANY MORE: " + notCounting(code, 1)
	}
	return "DOES NOT COUNT: " + notCounting(code, 1)
}

// AgreementRemove runs `warded agreement remove A`.
func (e *Env) AgreementRemove(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usagef("usage: warded agreement remove A")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	h, err := findAgreement(snap, args[0])
	if err != nil {
		return err
	}
	v := h.row.VersionID
	now := e.now().Unix()
	revoked := revokedIDs(snap)
	for _, d := range snap.Delegations {
		// A grant bound to it (a consent delegation that accepted it
		// is not one: it stays, and the consent goes with the agreement).
		if d.Agreement == v && d.Kind == authstore.KindResource && d.Origin != authstore.OriginAgreement &&
			d.NotAfter >= now && !revoked[d.ID] {
			who := d.Agent
			if who == "" {
				who = shortDID(d.Audience)
			}
			return fmt.Errorf("a permission of %s (%s) is bound to %s: revoke it first (`warded agent revoke %s`)",
				who, shortID(d.ID), h.title(), who)
		}
	}
	e.printf("This removes the agreement %s with %s from this computer.\n", h.title(), e.withLabel(snap, h))
	if err := e.ConfirmCode("To remove it"); err != nil {
		return err
	}
	err = as.Update(ctx, "agreement removed", func(tx *authstore.Tx) error {
		if err := tx.DeleteAgreement(v); err != nil {
			return err
		}
		for _, c := range tx.Before.Consents {
			if c.VersionID == v {
				if err := tx.DeleteConsent(c.ID); err != nil {
					return err
				}
			}
		}
		// Delegations carried by this agreement only.
		for _, d := range tx.Before.Delegations {
			if d.Origin == authstore.OriginAgreement && d.Agreement == v {
				if err := tx.DeleteDelegation(d.ID); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return explainTamper(err)
	}
	e.printf("Removed the agreement %s.\n", h.title())
	return nil
}

// AgreementBundleCmd runs `warded agreement bundle A --out FILE`: the
// agreement rebuilt from what is held, with fresh statuses, for the other
// participants and anyone who relies on it.
func (e *Env) AgreementBundleCmd(ctx context.Context, args []string) error {
	if len(args) != 3 || args[1] != "--out" || args[2] == "" {
		return usagef("usage: warded agreement bundle A --out FILE")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	// The bundle carries the owner's key events (W1).
	snap, release, err := e.releasable(ctx, as, snap)
	if err != nil {
		return err
	}
	defer release()
	h, err := findAgreement(snap, args[0])
	if err != nil {
		return err
	}
	now := e.now()
	b, err := gate.AgreementBundle(snap, h.row.VersionID, now.Unix())
	if err != nil {
		return err
	}
	raw := canonical.Encode(b)
	res, err := verifier.Verify(raw, ownerkey.Timestamp(now))
	if err != nil {
		return err
	}
	if err := writeNew(args[2], raw); err != nil {
		return err
	}
	e.printf("Wrote the agreement %s to %s (state now: %s).\n", h.title(), args[2], stateLine(res))
	return nil
}

// writeNew writes data to a new file of mode 0600 (never over an existing
// one).
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
