// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// A fork of the owner's identity: someone else signed another rotation of a
// state that this computer left too, or left it with recovery codes used
// twice. No rule picks a branch, so the identity is lost (RFC-0002 §6.4).
//
// Any command that finds one in a file shows it in full, and offers to store
// the other rotations with the key events held here, as evidence. Once
// they are held, the owner is blocked: nothing is signed with its identity
// any more (W4), whatever becomes of the file; the owner item in the keychain
// records it too (ownerkey.Item.Forked), for a database and files restored from
// before. When the human declines,
// nothing is stored, and the command only warns.

// heldFork returns the key events of the did:warded owner held here when
// those of the database fork, nil otherwise.
func heldFork(snap *authstore.Snapshot) *ownerkey.KEL {
	if snap.OwnerMode() != authstore.OwnerModeWarded {
		return nil
	}
	k, err := ownerkey.HeldKEL(snap, snap.Owner())
	if err != nil || k.Report.Fork == nil {
		return nil
	}
	return k
}

// blocked returns why nothing can be signed with the did:warded owner held
// here when the key events of the database fork, and the way out; nil
// otherwise.
func blocked(snap *authstore.Snapshot) error {
	k := heldFork(snap)
	if k == nil {
		return nil
	}
	_, pending := snap.PendingRotation()
	return &ownerkey.KELError{Code: k.Code(), Report: k.Report, Source: ownerkey.KELHeld, Pending: pending}
}

// isFork reports whether err is about key events that fork, those that only
// the keychain remembers included.
func isFork(err error) bool {
	var ke *ownerkey.KELError
	return errors.As(err, &ke) && (ke.Report.Fork != nil || ke.Code == keylog.EKELDuplicity)
}

// foundFork is the end of a command that found that k, the key events held
// for the owner of snap merged with others, forks: it shows every branch and
// offers to store what is not held yet. The caller holds the owner lock and
// ran W1. It returns the error of the command, and whether the evidence is
// held now.
func (e *Env) foundFork(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, k *ownerkey.KEL) (stored bool,
	err error) {
	for _, l := range kelReportLines(k) {
		e.println(l)
	}
	here := snap.OwnerMode() == authstore.OwnerModeWarded
	ke := &ownerkey.KELError{Code: k.Code(), Report: k.Report, Source: ownerkey.KELMerged}
	if !here {
		ke.Source = e.deadSource(k.X, ownerkey.KELExternal)
	}
	imp, err := planKELImport(k.X, heldEvents(snap, k.X), k.Bytes)
	if err != nil { // too many events, or a gap too
		e.printf("The other rotations cannot be stored: %v.\n", err)
		return false, ke
	}
	if k.Omitted > 0 {
		e.printf("The other branch is too long to be held whole: %s of it are left out, and what is stored is enough to prove "+
			"the fork. Keep the file that shows it all.\n", plural(k.Omitted, "event", "events"))
	}
	if len(imp.add) > 0 {
		imp.here = here
		if err := e.approveKEL(ctx, imp, ""); err != nil {
			e.printf("The other rotations were not stored as evidence (%v).\n", err)
			return false, ke
		}
		if err := e.holdFork(ctx, as, imp); err != nil {
			return false, err
		}
	}
	if !here {
		return true, ke
	}
	if snap, err = as.Snapshot(ctx); err != nil {
		return true, explainTamper(err)
	}
	return true, blocked(snap)
}

// deadSource returns KELKept when the keychain holds a key of x, an identity
// that cannot be used any more, and source otherwise: that key stands in the
// way of a new identity.
func (e *Env) deadSource(x string, source ownerkey.KELSource) ownerkey.KELSource {
	if it, err := ownerkey.OpenItem(e.ownerSecret()); err == nil && it.IdentityDID() == x {
		return ownerkey.KELKept
	}
	return source
}

// holdFork stores the fork of imp, once approved. For an owner held here,
// the events are entries of the signing log too, whose head the keychain
// records, with the fork itself: a database restored from before them is then an
// older one, and the identity stays blocked. The log is written to owner-kel.json, which a reset keeps, so that the
// identity is not used again after it.
func (e *Env) holdFork(ctx context.Context, as *authstore.Store, imp *kelImport) error {
	err := as.Update(ctx, "owner key events imported (a fork, as evidence)", func(tx *authstore.Tx) error {
		if err := imp.put(tx); err != nil || !imp.here {
			return err
		}
		var head []byte
		for _, ev := range imp.add {
			sum := sha256.Sum256(ev.Bytes)
			l, err := tx.AppendLog(authstore.LogEntry{Kind: authstore.LogKeyEvent, ObjectID: ev.ID, ObjectSHA256: sum[:],
				At: e.now().Unix()})
			if err != nil {
				return err
			}
			head = l.Head
		}
		// The owner signed nothing: an interrupted `owner migrate
		// --revoke-old` can still be finished.
		if m, ok := pendingMigration(tx.Before); ok {
			m.Head = hex.EncodeToString(head)
			b, err := json.Marshal(m)
			if err != nil {
				return err
			}
			return tx.PutSetting(authstore.SettingPendingMigration, b)
		}
		return nil
	})
	if err != nil {
		return explainTamper(err)
	}
	if err := e.fault("fork:stored"); err != nil {
		return err
	}
	e.printImported(imp)
	if !imp.here {
		return nil
	}
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	e.recordFork(snap)
	if o, err := ownerkey.Open(e.ownerSecret()); err == nil && o.Issuer() == imp.owner {
		// Not needed to block the owner: a keychain that is newer than this
		// database stays so.
		if err := o.Sync(snap, e.now().Unix()); err != nil && !errors.Is(err, ownerkey.ErrLogBehind) {
			e.printf("Note: the keychain could not record the new signing-log head (%v).\n", err)
		}
	}
	e.keepForkFile(snap)
	e.println("This computer signs nothing with this identity any more. What still works:")
	for _, l := range blockedHelp {
		e.println("  " + l)
	}
	return nil
}

// blockedHelp is what a blocked owner can still do.
var blockedHelp = []string{
	"`warded owner migrate --from-warded` moves to a new identity, and signs again the permissions of your agents",
	"  that counted on this computer (its dialog lists them);",
	"`warded agent revoke NAME` disables an agent here at once (its revocation is not signed);",
	"`warded owner kel export --out FILE` writes the fork, for the people who hold permissions or agreements of",
	"  this identity: whoever has it accepts nothing signed with a key introduced at the fork or after it, or",
	"  declared compromised on any branch.",
}

// recordFork makes the owner item record the fork held for the owner of snap.
// W1 calls it too: a crash, or a locked keychain, can have left it out.
func (e *Env) recordFork(snap *authstore.Snapshot) {
	o, err := ownerkey.Open(e.ownerSecret())
	if err == nil && o.Issuer() == snap.Owner() {
		err = o.RecordFork()
	}
	if err != nil && !errors.Is(err, ownerkey.ErrNoOwner) {
		e.printf("Note: the keychain could not record that your identity is blocked (%v); the next owner command does.\n", err)
	}
}

// keepForkFile writes the forked key events held for the owner of snap to
// owner-kel.json, unless the file has others.
func (e *Env) keepForkFile(snap *authstore.Snapshot) {
	k := heldFork(snap)
	if k == nil || e.DataDir == "" || !KELFileLacks(e.DataDir, k.X, envelopes(k)) {
		return
	}
	if e.checkKELFile(k) != nil {
		return
	}
	if err := e.replaceKELFile(k); err != nil {
		e.printf("Warning: %s could not be written (%v): only this computer's database holds the evidence of the fork. "+
			"Run `warded owner kel export --out FILE` to keep a copy.\n", KELPath(e.DataDir), err)
	}
}

// signerFor is wardedOwner for a command that can ask the human: when
// owner-kel.json shows a fork that the database does not hold, it offers
// to store it.
func (e *Env) signerFor(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) (*ownerkey.Owner,
	*ownerkey.KEL, error) {
	o, k, err := e.wardedOwner(snap)
	if err == nil || !isFork(err) || heldFork(snap) != nil {
		return o, k, err
	}
	if _, ferr := e.fileFork(ctx, as, snap); ferr != nil {
		return nil, nil, ferr
	}
	return nil, nil, err
}

// fileForkAgain is fileFork for a command that goes on with the fork held: it
// returns the authority data as fileFork left it.
func (e *Env) fileForkAgain(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) (*authstore.Snapshot, error) {
	stored, err := e.fileFork(ctx, as, snap)
	if err != nil && (!stored || !isFork(err)) {
		return nil, err
	}
	if !stored {
		return snap, nil
	}
	if snap, err = as.Snapshot(ctx); err != nil {
		return nil, explainTamper(err)
	}
	return snap, nil
}

// fileFork is foundFork for the fork that owner-kel.json shows, if it does
// and the database does not hold it: otherwise it returns false, nil.
func (e *Env) fileFork(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) (stored bool, err error) {
	x := snap.Owner()
	k, err := mergeKEL(x, heldEnvelopes(snap, x), envelopes(readKELFile(e.DataDir, x)))
	if err != nil || k.Report.Fork == nil || len(k.Events) == len(snap.KeyEventsOf(x)) {
		return false, nil
	}
	e.printf("%s holds another rotation of your identity than this database.\n", KELPath(e.DataDir))
	stored, err = e.foundFork(ctx, as, snap, k)
	var ke *ownerkey.KELError
	if !stored && errors.As(err, &ke) {
		ke.Source = ownerkey.KELFileFork
		_, ke.Pending = snap.PendingRotation()
	}
	return stored, err
}

// importForkHere is `owner kel import` for an owner held here: its key events
// come from this computer, so nothing is imported but the evidence of a
// fork.
func (e *Env) importForkHere(ctx context.Context, as *authstore.Store, data []byte) error {
	release, err := e.lockOwner()
	if err != nil {
		return err
	}
	defer release()
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	if snap, err = e.resolveCeremony(ctx, as, snap); err != nil { // W1
		return err
	}
	x := snap.Owner()
	if snap.OwnerMode() != authstore.OwnerModeWarded || !identity.IsDIDWarded(x) {
		return errKELChanged
	}
	_, tooMany := planKELImport(x, heldEvents(snap, x), data)
	if tooMany != nil && !errors.Is(tooMany, errKELTooMany) {
		return tooMany
	}
	file, err := ownerkey.ParseKELFile(data)
	if err != nil {
		return err
	}
	k, err := mergeKEL(x, heldEnvelopes(snap, x), envelopes(readKELFile(e.DataDir, x)), file)
	if err != nil {
		return err
	}
	if k.Report.Fork == nil {
		return cmp.Or(tooMany, errKELImportWarded)
	}
	if len(k.Events) == len(snap.KeyEventsOf(x)) {
		for _, l := range kelReportLines(k) {
			e.println(l)
		}
		if k.Omitted > 0 {
			e.println("The fork that the file shows is already held; nothing was imported.")
		} else {
			e.println("Every key event of the file is already held; nothing was imported.")
		}
		e.keepForkFile(snap)
		return nil
	}
	stored, err := e.foundFork(ctx, as, snap, k)
	if stored && isFork(err) { // what the human asked for
		return nil
	}
	return err
}

// branchJudge returns the judge of the statements of the owner whose item is
// it, on the branch of the fork that this computer made: the key events up to
// the one the item records. ok is false when they are not known.
func branchJudge(snap *authstore.Snapshot, it ownerkey.Item) (j keyJudge, ok bool) {
	x := it.IdentityDID()
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil || !it.EventIn(k) {
		return keyJudge{}, false
	}
	byID := map[string]ownerkey.Event{}
	var id string
	for _, ev := range k.Events {
		byID[ev.ID] = ev
		if ev.ID == it.EventID() {
			id = ev.ID
		}
	}
	var branch [][]byte
	for ev, found := byID[id]; found; ev, found = byID[ev.Prev] {
		branch = append(branch, ev.Bytes)
	}
	if k, err = ownerkey.NewKEL(x, branch); err != nil || k.Check() != nil {
		return keyJudge{}, false
	}
	return keyJudge{x: x, warded: true, k: k}, true
}

// declaredUnsealed reports whether a key event of k, whatever its branch,
// declares compromised the key that signed the delegation envelope b, and none
// seals that delegation. When nothing tells which branch is this computer's,
// such a permission may have been signed by whoever had the key.
func declaredUnsealed(k *ownerkey.KEL, b []byte) bool {
	s, ok := ownerkey.ParseStatement(authstore.LogDelegation, b)
	if !ok || k == nil {
		return true
	}
	seal := s.Seal()
	return slices.Contains(k.Report.Compromised, s.Key) &&
		!slices.ContainsFunc(k.Events, func(ev ownerkey.Event) bool { return slices.Contains(ev.Seals, seal) })
}

// usableLog reports whether k can be kept and given away: it is VALID, or it
// only forks. Anything else (a gap, an event that does not verify) helps
// nobody.
func usableLog(k *ownerkey.KEL) bool {
	return k.Result.Verdict == keylog.Valid || k.Result.Verdict != keylog.Invalid && k.Code() == keylog.EKELDuplicity
}

// blockedRevocation says what became of the agent of r, just disabled, when
// the owner is blocked: nothing can be signed, so rows are revoked here only.
func (e *Env) blockedRevocation(snap *authstore.Snapshot, r revokeArgs, rows []authstore.Revoked) {
	e.recordUnsigned(snap, rows)
	e.printf("%s is disabled here, so this gateway refuses it now, for good. Its revocation is not signed: the key events "+
		"of your owner identity fork, and nothing is signed with it any more.\n", r.name)
	if r.statusOut != "" {
		e.printf("%s was not written.\n", r.statusOut)
	}
	if len(rows) == 0 {
		e.println("It held nothing in force.")
		return
	}
	e.println("Elsewhere, whoever has both rotations (`warded owner kel export --out FILE` writes them) accepts nothing " +
		"signed with a key introduced at the fork or after it, or declared compromised on any branch. The rest counts until it ends or goes stale. Revoked here:")
	for _, row := range rows {
		e.printf("  %s (ends %s)\n", row.ID, ownerkey.Timestamp(unixTime(row.NotAfter)))
	}
	e.println("`warded owner migrate --from-warded` does not sign them again.")
}

// recordUnsigned makes the owner item record the owner's own rows, just revoked
// in the database, as it does before a signature, when the key events fork and
// nothing is signed: with a database restored from before, the move must not
// sign them again.
func (e *Env) recordUnsigned(snap *authstore.Snapshot, rows []authstore.Revoked) {
	own := ownRows(snap, rows)
	if len(own) == 0 {
		return
	}
	o, err := ownerkey.Open(e.ownerSecret())
	if err == nil && o.Issuer() != snap.Owner() {
		err = ownerkey.ErrNoOwner
	}
	if err == nil {
		err = o.RecordRevoked(own, e.now().Unix())
	}
	switch {
	case errors.Is(err, ownerkey.ErrNoOwner):
		e.println("The key of your owner identity is not in your keychain: only this computer's database holds the " +
			"revocation, and an older one, restored, would not have it.")
	case err != nil:
		e.printf("Note: the keychain could not record the revocation (%v): only this computer's database holds it.\n", err)
	}
}

// ownRows returns the rows of the owner's own delegations: only those count
// against its keychain item (after `owner migrate`, an agent may also hold the
// old owner's).
func ownRows(snap *authstore.Snapshot, rows []authstore.Revoked) []authstore.Revoked {
	return slices.DeleteFunc(slices.Clone(rows), func(row authstore.Revoked) bool {
		d, ok := snap.Delegation(row.ID)
		return ok && d.Issuer != snap.Owner()
	})
}

// blockedLines explains a blocked owner in `warded status`.
func (e *Env) blockedLines(snap *authstore.Snapshot, err error) []string {
	out := []string{fmt.Sprintf("your owner identity is BLOCKED: %v", err),
		"until you move, no permission can be granted, renewed or revoked with a signature; agents keep only the " +
			"permissions signed with a key that is older than the fork and that no branch declares compromised, until they " +
			"end or go stale; `warded agent revoke NAME` still disables an agent here at once"}
	if k := heldFork(snap); k != nil && e.DataDir != "" && KELFileLacks(e.DataDir, k.X, envelopes(k)) {
		out = append(out, fmt.Sprintf("%s lacks key events that show the fork: run `warded owner kel export --out FILE`",
			KELPath(e.DataDir)))
	}
	return out
}
