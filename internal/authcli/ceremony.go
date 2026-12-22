// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/ownerkey/recovery"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// The owner ceremonies of a did:warded owner held here (design §4.6,
// §4.7). Crash safety comes from their order, not from cleanup: the next
// key is written to the candidate item first, a rotation's payload is
// stored (pending_rotation) before any recovery code signs it, and the
// commit records the key event in the signing log in one transaction; W1
// (resolveCeremony) finishes or discards whatever a crash left.

// errV1Left: a did:key owner item left by an earlier install.
var errV1Left = errors.New("your keychain holds a did:key owner from an earlier install: reuse it with " +
	"`warded owner init`, then `warded owner migrate`, or remove it with `warded reset --forget-owner`")

// errCeremonyRaced: what a ceremony read before its dialogs changed while
// they were open. Nothing is prepared: what is prepared must be finished or
// abandoned, and this could never be finished.
var errCeremonyRaced = errors.New("another command changed your owner identity or its signing log while the dialogs " +
	"were open; nothing was signed and nothing was changed. The recovery codes just shown are void: destroy them, and " +
	"run the command again")

// codesVoid adds, to the error of a ceremony that stops after it showed new
// recovery codes and before anything counts, what becomes of the codes.
func codesVoid(err error) error {
	if errors.Is(err, errCeremonyRaced) {
		return err
	}
	return fmt.Errorf("%w. The recovery codes just shown are void: destroy them", err)
}

// notCurrentError is ownerkey.ErrKeyNotCurrent with what to do about it
// where `owner recover` alone is not the answer.
type notCurrentError struct{ msg string }

func (e notCurrentError) Error() string { return e.msg }

// Is makes errors.Is(err, ownerkey.ErrKeyNotCurrent) true.
func (e notCurrentError) Is(target error) bool { return target == ownerkey.ErrKeyNotCurrent }

// scratch is where a candidate owner saves its signing-log head when it
// commits: the candidate item in the keychain keeps the head it was
// written with, so that W1 can tell a committed candidate (its key event
// is logged after that head) from one that never was; promotion then
// moves the head forward (Sync).
func scratch() keystore.SecretStore { return keystore.NewMemorySecret() }

// ownerSnapshot opens the authority data of an install with an owner.
func (e *Env) ownerSnapshot(ctx context.Context) (*authstore.Store, *authstore.Snapshot, error) {
	as, err := e.authStore()
	if err != nil {
		return nil, nil, err
	}
	snap, enabled, err := e.snapshot(ctx, as)
	if err != nil {
		return nil, nil, err
	}
	if !enabled || snap.Owner() == "" {
		return nil, nil, errors.New("no owner identity is set up yet: run `warded owner init --warded` first")
	}
	return as, snap, nil
}

func checkKELRoom(k *ownerkey.KEL) error {
	if len(k.Events) >= ownerkey.MaxOwnerEvents {
		return fmt.Errorf("%w (%d); nothing was signed. Move to a new identity with `warded owner migrate --from-warded`",
			ownerkey.ErrKELFull, len(k.Events))
	}
	if len(k.Bytes) >= ownerkey.MaxKELBytes {
		return fmt.Errorf("%w: they take %s, the most a request can carry; nothing was signed. Move to a new identity "+
			"with `warded owner migrate --from-warded`", ownerkey.ErrKELFull, sizeText(len(k.Bytes)))
	}
	return nil
}

// kelBytesWith is the byte budget of a rotation (I16): the log with the new
// event, signed by the codes and the new key, must fit. It returns its size.
func kelBytesWith(k *ownerkey.KEL, payload canonical.Value, codes []recovery.Secret, st *ownerkey.State) (int, error) {
	keys := make([]string, 0, len(codes)+1)
	for _, c := range codes {
		keys = append(keys, c.DIDKey())
	}
	n := k.SizeWith(payload, append(keys, st.Key()))
	if n > ownerkey.MaxKELBytes {
		return n, fmt.Errorf("%w: with this rotation they would take %s, more than a request can carry (%d KiB); nothing "+
			"was signed. Let some permissions end first (fewer seals), or move to a new identity with `warded owner "+
			"migrate --from-warded`", ownerkey.ErrKELFull, sizeText(n), ownerkey.MaxKELBytes>>10)
	}
	return n, nil
}

// checkKELBytes is kelBytesWith, with a warning when the log grows large.
func (e *Env) checkKELBytes(k *ownerkey.KEL, payload canonical.Value, codes []recovery.Secret, st *ownerkey.State) error {
	n, err := kelBytesWith(k, payload, codes, st)
	if err != nil {
		return err
	}
	if n > ownerkey.WarnKELBytes {
		e.printf("Warning: the key events of your owner identity will take %s; every request carries them (at most %d KiB).\n",
			sizeText(n), ownerkey.MaxKELBytes>>10)
	}
	return nil
}

// ownerInitWarded runs `warded owner init --warded`: it creates a
// did:warded owner (I1–I8), or reuses one kept in the keychain after a
// reset (U1–U4).
func (e *Env) ownerInitWarded(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, g string, replace bool,
	c counts, kelFile string) error {
	n, m, err := c.resolve(3, 2)
	if err != nil {
		return err
	}
	old, mode := snap.Owner(), snap.OwnerMode()
	switch {
	case old != "" && mode == authstore.OwnerModeKey:
		return fmt.Errorf("this gateway's owner %s has its key on this computer: move it to a rotatable identity with "+
			"`warded owner migrate`", old)
	case old != "" && mode == authstore.OwnerModeWarded && blocked(snap) != nil:
		return blocked(snap)
	case old != "" && mode == authstore.OwnerModeWarded:
		return fmt.Errorf("this gateway's owner %s is already a did:warded identity held here", old)
	}
	it, err := ownerkey.OpenItem(e.ownerSecret())
	switch {
	case errors.Is(err, ownerkey.ErrNoOwner):
	case err != nil:
		return fmt.Errorf("read the keychain: %w", err)
	case it.IdentityDID() != "":
		return e.reuseWarded(ctx, as, snap, g, replace, it, kelFile)
	default:
		return errV1Left
	}
	if kelFile != "" {
		return usagef("--kel reuses an identity kept in your keychain, and there is none")
	}
	if len(snap.Log) != 0 {
		return errors.New("this database holds the signing log of another owner identity; see docs/authority.md#recovery")
	}
	if err := e.secretsAvailable(); err != nil {
		return err
	}
	e.warnCounts(n, m)
	if replace && old != "" {
		body := fmt.Sprintf("Make a rotatable identity created on this computer the owner of this gateway, instead of "+
			"%s? The permissions %s signed stop counting here, and existing agents need new permissions.", old, old)
		if err := e.Approve(ctx, "warded: replace the owner?", body); err != nil {
			return err
		}
	} else if err := e.ConfirmCode("To create your owner identity"); err != nil {
		return err
	}
	if err := agentkey.EnsureDir(e.DataDir); err != nil {
		return err
	}
	st, err := ownerkey.NewState(e.Rand, n, m, nil)
	if err != nil {
		return err
	}
	defer st.Clear()
	nonce, err := ownerkey.Nonce(e.Rand)
	if err != nil {
		return err
	}
	payload := ownerkey.InceptionPayload(st, nonce)
	x := keylog.Identity(payload)
	if err := e.showCodes(ctx, x, 0, st); err != nil {
		return err
	}
	inception := ownerkey.SignInception(payload, st.Seed)
	if _, err := ownerkey.SelfCheck(x, nil, inception, 0, nil); err != nil {
		return err
	}
	item, err := ownerkey.NewItemV2(x, st.Seed, authstore.ZeroHead, 0, nil)
	if err != nil {
		return err
	}
	if err := ownerkey.WriteItem(e.nextSecret(), item); err != nil {
		return codesVoid(fmt.Errorf("save the new owner key: %w; nothing was changed", err))
	}
	if err := e.fault("init:candidate"); err != nil {
		return err
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return err
	}
	s := &signer{as: as, snap: snap, owner: ownerkey.Load(scratch(), item)}
	err = e.commit(ctx, s, "owner created", []ownerkey.Signed{inception}, func(tx *authstore.Tx) error {
		if tx.Before.Owner() != old || tx.Before.OwnerMode() != mode {
			return errCeremonyRaced
		}
		if err := pinRows(x, authstore.OwnerModeWarded, g)(tx); err != nil {
			return err
		}
		return dropOwnerDelegations(tx, old)
	})
	if err != nil {
		return err
	}
	if err := e.fault("init:committed"); err != nil {
		return err
	}
	fileErr, err := e.promoteAfter(ctx, as, x, item)
	if err != nil {
		return err
	}
	e.printf("Created your owner identity %s.\n", x)
	e.printf("Its key stays in your keychain and is used only by terminal commands; %d of your %d recovery codes, "+
		"kept by you, rotate or recover it.\n", m, n)
	e.printf("This gateway's identity is %s.\n", g)
	if fileErr != nil {
		return e.kelNotWritten(fileErr)
	}
	e.printf("Key events: %s. Copy it, and `warded owner log export`, off this computer.\n", KELPath(e.DataDir))
	return nil
}

// promoteAfter promotes the candidate item cand of a ceremony just
// committed, then writes owner-kel.json. fileErr is a failure of that last
// write only: this computer signs with the new key, but the database holds
// the only copy of its key event, so the caller must not tell the human to
// destroy any recovery code, and ends with kelNotWritten.
//
// The order matters. The commit is on the disk (authstore.Store.Update)
// before Promote destroys the previous key, and the key event leaves the
// database only after that: W1 discards a candidate that the database does
// not know, which must not be the key of an event already given away.
func (e *Env) promoteAfter(ctx context.Context, as *authstore.Store, x string, cand ownerkey.Item) (fileErr, err error) {
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return nil, explainTamper(err)
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return nil, err
	}
	o, err := ownerkey.Promote(e.ownerSecret(), e.nextSecret(), cand, k.Tip())
	if err != nil {
		return nil, fmt.Errorf("the ceremony is recorded, but the keychain could not be updated (%w); the next owner "+
			"command finishes it. Keep every recovery code until then", err)
	}
	if err := o.Sync(snap, e.now().Unix()); err != nil {
		e.printf("Note: the keychain could not record the signing-log head (%v); the next owner command does.\n", err)
	}
	if err := e.fault("promoted"); err != nil {
		return nil, err
	}
	return e.writeKEL(snap, x), nil
}

// reuseWarded pins the did:warded identity of a kept item (U1–U4). Its key
// events come from owner-kel.json, from --kel, and from this database,
// merged: an older file cannot hide a rotation that another one shows.
func (e *Env) reuseWarded(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, g string, replace bool,
	it ownerkey.Item, kelFile string) error {
	x, old, mode := it.IdentityDID(), snap.Owner(), snap.OwnerMode()
	own := KELPath(e.DataDir)
	sources := [][][]byte{heldEnvelopes(snap, x), envelopes(readKELFile(e.DataDir, x))}
	if it.Forked { // whatever the files show
		if k, err := mergeKEL(x, sources...); err == nil && k.Report.Fork != nil {
			return e.refuseKEL(k, k.Check(), ownerkey.KELKept, "")
		}
		return ownerkey.Load(e.ownerSecret(), it).RecordedFork(snap)
	}
	from := own
	if kelFile != "" || len(sources[0]) == 0 && len(sources[1]) == 0 {
		if kelFile != "" {
			from = kelFile
		}
		data, err := os.ReadFile(from)
		if err != nil {
			return fmt.Errorf("your keychain holds the owner identity %s from an earlier install, and its key events "+
				"cannot be read (%v): give your latest %s with --kel FILE; nothing was changed", x, err, KELFile)
		}
		envs, err := ownerkey.ParseKELFile(data)
		if err != nil {
			return fmt.Errorf("%s: %w; nothing was changed", from, err)
		}
		sources = append(sources, envs)
	}
	k, err := mergeKEL(x, sources...)
	if err != nil {
		return err
	}
	if err := k.Check(); err != nil { // U1, U2
		if k.Report.Fork != nil && old == x { // an external owner, whose key is kept here all the same
			_, err := e.foundFork(ctx, as, snap, k)
			return err
		}
		return e.refuseKEL(k, err, ownerkey.KELKept, from)
	}
	switch { // U3
	case !it.EventIn(k):
		return notCurrentError{fmt.Sprintf("the key events of %s given here are older than your keychain: they end at "+
			"state %d (%s) and lack the event of state %d, which your keychain records with your key. Give your latest %s "+
			"with --kel FILE. If no copy of it is left, this identity cannot go on: `warded reset --forget-owner`, then "+
			"create a new one. Nothing was changed", x, k.Tip().Sequence, from, it.Sequence, KELFile)}
	case k.Current() != ownerkey.KeyOf(it):
		return notCurrentError{fmt.Sprintf("the key in your keychain is not the current key of %s (the keychain was "+
			"restored from a backup, or the identity was rotated elsewhere); nothing was changed. Take control of it "+
			"again with your recovery codes: `warded owner recover --kel %s`", x, from)}
	}
	o := ownerkey.Load(e.ownerSecret(), it)
	if len(snap.Log) != 0 && !logChainsFrom(snap, o) {
		return errors.New("this database holds the signing log of another owner identity; see docs/authority.md#recovery")
	}
	e.printf("An owner identity from an earlier install is in your keychain (%s, state %d, %d revoked permissions).\n",
		x, k.Tip().Sequence, len(it.Revoked))
	e.println("Reuse it? Its revoked permissions stay revoked.")
	if replace && old != "" {
		body := fmt.Sprintf("Make %s, kept in your keychain, the owner of this gateway instead of %s? The permissions %s "+
			"signed stop counting here.", x, old, old)
		if err := e.Approve(ctx, "warded: replace the owner?", body); err != nil {
			return err
		}
	} else if err := e.ConfirmCode("To reuse it"); err != nil {
		return err
	}
	if len(snap.Log) == 0 {
		o.Adopt()
	} else if err := o.Sync(snap, e.now().Unix()); err != nil {
		return errLogBehindWarded
	}
	if err := o.RecordEvent(k.Tip()); err != nil {
		return err
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return err
	}
	objs := missingEvents(snap, x, k)
	s := &signer{as: as, snap: snap, owner: o}
	err = e.commit(ctx, s, "owner created (reused from the keychain)", objs, func(tx *authstore.Tx) error {
		if tx.Before.Owner() != old || tx.Before.OwnerMode() != mode {
			return errors.New("the owner changed during the command; nothing was changed")
		}
		if err := pinRows(x, authstore.OwnerModeWarded, g)(tx); err != nil {
			return err
		}
		return dropOwnerDelegations(tx, old)
	})
	if err != nil {
		return err
	}
	e.printf("Reusing your owner identity %s. Its key stays in your keychain and is used only by terminal commands.\n", x)
	e.printf("This gateway's identity is %s.\n", g)
	if snap, err = as.Snapshot(ctx); err != nil {
		return explainTamper(err)
	}
	if err := e.writeKEL(snap, x); err != nil {
		return e.kelNotWritten(err)
	}
	return nil
}

// refuseKEL explains a merged key event log that no owner can sign under:
// a fork is shown in full, with every branch.
func (e *Env) refuseKEL(k *ownerkey.KEL, err error, source ownerkey.KELSource, from string) error {
	var ke *ownerkey.KELError
	if !errors.As(err, &ke) {
		return err
	}
	ke.Source = source
	if k.Result.Verdict != keylog.Valid {
		for _, l := range kelReportLines(k) {
			e.println(l)
		}
	}
	if from != "" && k.Report.Fork == nil {
		return fmt.Errorf("%s: %w", from, ke)
	}
	return ke
}

// missingEvents returns the events of k that the signing log does not
// record yet, as key_event objects in sequence order (U4, RC5).
func missingEvents(snap *authstore.Snapshot, x string, k *ownerkey.KEL) []ownerkey.Signed {
	logged := map[string]bool{}
	for _, l := range snap.Log {
		if l.Kind == authstore.LogKeyEvent {
			logged[l.ObjectID] = true
		}
	}
	var out []ownerkey.Signed
	for _, ev := range k.Events {
		if !logged[ev.ID] {
			out = append(out, ownerkey.Signed{Kind: authstore.LogKeyEvent, ID: ev.ID, Bytes: ev.Bytes, Identity: x})
		}
	}
	return out
}

// rotateOpts are the options of `owner rotate`.
type rotateOpts struct {
	counts
	soft, keepKey, compromised, abandon bool
	log                                 string
}

func (o rotateOpts) any() bool {
	return o.soft || o.keepKey || o.compromised || o.log != "" || o.codesSet || o.thresholdSet
}

func parseRotate(args []string) (rotateOpts, error) {
	var o rotateOpts
	usage := usagef("usage: warded owner rotate [--soft | --keep-key | --compromised [--log FILE]] [--codes N] " +
		"[--threshold M] | --abandon")
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--soft":
			o.soft = true
		case "--keep-key":
			o.keepKey = true
		case "--compromised":
			o.compromised = true
		case "--abandon":
			o.abandon = true
		case "--log":
			if i+1 >= len(args) {
				return o, usagef("--log needs a file written by `warded owner log export`")
			}
			i++
			o.log = args[i]
		case "--codes", "--threshold":
			n, err := parseCount(args, i)
			if err != nil {
				return o, err
			}
			if args[i] == "--codes" {
				o.n, o.codesSet = n, true
			} else {
				o.m, o.thresholdSet = n, true
			}
			i++
		default:
			return o, usage
		}
	}
	variants := 0
	for _, v := range []bool{o.soft, o.keepKey, o.compromised} {
		if v {
			variants++
		}
	}
	switch {
	case variants > 1:
		return o, usagef("--soft, --keep-key and --compromised exclude each other")
	case o.log != "" && !o.compromised:
		return o, usagef("--log goes with --compromised")
	case o.abandon && o.any():
		return o, usagef("--abandon takes no other option")
	}
	return o, nil
}

// OwnerRotate runs `warded owner rotate`.
func (e *Env) OwnerRotate(ctx context.Context, args []string) error {
	o, err := parseRotate(args)
	if err != nil {
		return err
	}
	release, err := e.lockOwner()
	if err != nil {
		return err
	}
	defer release()
	as, snap, err := e.ownerSnapshot(ctx)
	if err != nil {
		return err
	}
	switch snap.OwnerMode() {
	case authstore.OwnerModeKey:
		return fmt.Errorf("your owner %s is a did:key, which cannot be rotated: move it to a rotatable identity with "+
			"`warded owner migrate`", snap.Owner())
	case authstore.OwnerModeDID:
		return fmt.Errorf("this computer holds no key for your owner %s: rotate it with your own tool and import its key "+
			"events with `warded owner kel import FILE`, or take control of it here with `warded owner recover`", snap.Owner())
	}
	if snap, err = e.resolveCeremony(ctx, as, snap); err != nil {
		return err
	}
	pb, pending := snap.PendingRotation()
	if err := blocked(snap); err != nil && !o.abandon {
		return err
	}
	switch {
	case o.abandon && !pending:
		return errors.New("no rotation is prepared: there is nothing to abandon")
	case o.abandon:
		return e.abandonRotation(ctx, as, snap, pb)
	case pending && o.any():
		return usagef("a rotation is already prepared: run `warded owner rotate` with no option to finish it, or " +
			"`warded owner rotate --abandon`")
	case pending:
		return e.finishRotation(ctx, as, snap, pb)
	}
	owner, k, err := e.signerFor(ctx, as, snap)
	if err != nil {
		return err
	}
	return e.rotate(ctx, as, snap, owner, k, o)
}

// rotationPlan builds the payload of a rotation from the authority data of
// snap, and returns it with the statements it seals. The nonce, the next
// state and the declared keys are fixed before the first call, so that a
// plan built again after the dialogs differs only by what changed here
// meanwhile (a permission revoked: it must not be sealed).
type rotationPlan func(snap *authstore.Snapshot) (canonical.Value, []ownerkey.Statement, error)

// rotate is R2–R5 of a new rotation of the owner held here.
func (e *Env) rotate(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, owner *ownerkey.Owner,
	k *ownerkey.KEL, o rotateOpts) error {
	x, tip := k.X, k.Tip()
	n, m, err := o.resolve(len(tip.Digests), int(tip.Threshold))
	if err != nil {
		return err
	}
	if err := checkKELRoom(k); err != nil { // R2
		return err
	}
	if err := e.secretsAvailable(); err != nil {
		return err
	}
	now := e.now()
	var declared, remainder []string
	if !o.soft && !o.keepKey {
		declared, remainder = k.Declarable()
	}
	var cp *logCopy
	if o.log != "" {
		if cp, err = readLogCopy(o.log, x, k, snap.Log, true); err != nil {
			return err
		}
	}
	// selectSeals is the seal selection of this rotation: with
	// --compromised, only what an off-host copy confirms.
	selectSeals := func(snap *authstore.Snapshot) ([]string, []ownerkey.Statement, error) {
		if len(declared) == 0 {
			return nil, nil, nil
		}
		src := ownerkey.LogStatements(snap)
		if o.compromised {
			src = nil
			if cp != nil {
				src = cp.confirmed
			}
		}
		return ownerkey.SelectSeals(x, declared, src, heldDelegations(snap, x), revokedHere(snap, owner, cp), now.Unix())
	}
	variant := "hard"
	switch {
	case o.soft:
		variant = "soft"
		e.println("Your current key may survive in a keychain backup (Time Machine includes the login keychain); with " +
			"a soft rotation it keeps signing statements that count elsewhere.")
		if err := e.ConfirmCode("To rotate without declaring your current key"); err != nil {
			return err
		}
	case o.keepKey:
		variant = "keep-key"
	case o.compromised:
		_, sealed, err := selectSeals(snap)
		if err != nil {
			return err
		}
		e.printDeclared(snap, x, declared, cp, sealed, revokedHere(snap, owner, cp), now.Unix())
		e.println("If a program that used your key is still on this computer, it will copy the new key too: run " +
			"`warded owner recover` on a clean computer instead.")
		if err := e.ConfirmCode("To declare the keys of your owner identity compromised"); err != nil {
			return err
		}
	}
	e.warnCounts(n, m)
	codes, err := e.enterCodes(ctx, k) // R3
	if err != nil {
		return err
	}
	defer recovery.Clear(codes)
	var st *ownerkey.State
	if o.keepKey {
		st, err = owner.KeepKeyState(e.Rand, n, m)
	} else {
		st, err = ownerkey.NewState(e.Rand, n, m, nil)
	}
	if err != nil {
		return err
	}
	defer st.Clear()
	nonce, err := ownerkey.Nonce(e.Rand)
	if err != nil {
		return err
	}
	plan := func(snap *authstore.Snapshot) (canonical.Value, []ownerkey.Statement, error) {
		seals, sealed, err := selectSeals(snap)
		if err != nil {
			return canonical.Value{}, nil, err
		}
		payload := ownerkey.RotationPayload(x, tip, st, nonce, declared, seals)
		_, err = kelBytesWith(k, payload, codes, st)
		return payload, sealed, err
	}
	payload, _, err := plan(snap)
	if err != nil {
		return err
	}
	if err := e.checkKELBytes(k, payload, codes, st); err != nil { // R4 (I16)
		return err
	}
	if err := e.showCodes(ctx, x, tip.Sequence+1, st); err != nil {
		return err
	}
	it := owner.Item()
	cand, err := ownerkey.NewItemV2(x, st.Seed, it.LogHead, it.LogLen, it.Revoked)
	if err != nil {
		return err
	}
	return e.prepareAndCommit(ctx, as, snap, k, cand, plan, codes, variant, remainder, nil)
}

// revokedHere says which permissions are revoked as far as this computer
// knows: by the database, by the owner item o (nil: none), or by a
// confirmed status of the copy cp (nil: none) of the signing log. Sealing
// one would make it count again.
func revokedHere(snap *authstore.Snapshot, o *ownerkey.Owner, cp *logCopy) func(string) bool {
	return func(id string) bool {
		if snap.IsRevoked(id) || o != nil && o.IsRevoked(id) {
			return true
		}
		if cp == nil {
			return false
		}
		_, ok := cp.revoked[id]
		return ok
	}
}

// prepareAndCommit is R5 to R11: the candidate item cand, then the prepared
// payload (and prep's rows, in the same transaction), then the signature.
//
// The dialogs before it lasted minutes. The transaction that prepares the
// payload checks that the owner, the key events and the signing log are
// still those the ceremony started from (seen, k), and builds the payload
// from what it reads itself. A payload stored any other way could never be
// finished: only `owner rotate --abandon` would unblock the owner.
func (e *Env) prepareAndCommit(ctx context.Context, as *authstore.Store, seen *authstore.Snapshot, k *ownerkey.KEL,
	cand ownerkey.Item, plan rotationPlan, codes []recovery.Secret, variant string, remainder []string,
	prep func(*authstore.Tx) error) error {
	x := k.X
	if err := ownerkey.WriteItem(e.nextSecret(), cand); err != nil {
		return codesVoid(fmt.Errorf("save the next owner key: %w; nothing was changed", err))
	}
	if err := e.fault("rotate:candidate"); err != nil {
		return err
	}
	var pb []byte
	var sealed []ownerkey.Statement
	err := as.Update(ctx, "owner rotation prepared", func(tx *authstore.Tx) error {
		if _, ok := tx.Before.PendingRotation(); ok {
			return errCeremonyRaced
		}
		head, n := tx.Before.LogHead()
		if tx.Before.Owner() != seen.Owner() || tx.Before.OwnerMode() != seen.OwnerMode() ||
			!bytes.Equal(head, cand.LogHead) || uint32(n) != cand.LogLen ||
			slices.ContainsFunc(tx.Before.KeyEventsOf(x), func(ev authstore.KeyEvent) bool { return !hasEvent(k, ev.ID) }) {
			return errCeremonyRaced
		}
		payload, s, err := plan(tx.Before)
		if err != nil {
			return err
		}
		pb, sealed = canonical.Encode(payload), s
		tx.Detail = "owner rotation prepared " + keylog.EventID(payload)
		if prep != nil {
			if err := prep(tx); err != nil {
				return err
			}
		}
		return tx.PutSetting(authstore.SettingPendingRotation, pb)
	})
	if err != nil {
		// Nothing is prepared and nothing was signed: drop the candidate.
		if derr := deleteItem(e.nextSecret()); derr != nil {
			e.printf("Note: the next owner key could not be deleted (%v); the next owner command does.\n", derr)
		}
		return codesVoid(explainTamper(err))
	}
	if err := e.fault("rotate:prepared"); err != nil {
		return err
	}
	return e.commitRotation(ctx, as, x, pb, codes, variant, sealed, remainder)
}

// errNotFinishable: a prepared rotation that the state here cannot record.
func errNotFinishable(why string) error {
	return fmt.Errorf("%s, so the prepared rotation cannot be finished; nothing was signed. Discard it with `warded "+
		"owner rotate --abandon`, then run `warded owner rotate` again", why)
}

// checkPrepared checks, before a recovery code signs the prepared rotation
// ev, that it can be recorded here: it continues the current state of the
// owner k, and the signing log of snap is still the one the candidate cand
// was written with. A signature that cannot be recorded is lost, and the
// next rotation of the same state would fork the identity.
func checkPrepared(snap *authstore.Snapshot, k *ownerkey.KEL, ev ownerkey.Event, cand ownerkey.Item) error {
	if err := k.Check(); err != nil {
		return err
	}
	tip := k.Tip()
	if ev.Prev != tip.ID || ev.Sequence != tip.Sequence+1 {
		return errNotFinishable(fmt.Sprintf("your identity is at state %d here, and the rotation does not continue it",
			tip.Sequence))
	}
	if ownerkey.KeyOf(cand) != ev.Key || cand.IdentityDID() != k.X {
		return errNotFinishable("the next owner key in your keychain is not the key of the prepared rotation")
	}
	if head, n := snap.LogHead(); !bytes.Equal(head, cand.LogHead) || uint32(n) != cand.LogLen {
		return errNotFinishable("the owner signing log changed since the rotation was prepared")
	}
	return nil
}

// openCandidate reads the candidate item of the prepared rotation.
func (e *Env) openCandidate() (ownerkey.Item, error) {
	it, err := ownerkey.OpenItem(e.nextSecret())
	if err != nil {
		return ownerkey.Item{}, fmt.Errorf("the next owner key cannot be read (%v); nothing was signed. Run `warded "+
			"owner rotate` to finish or discard the prepared rotation", err)
	}
	return it, nil
}

// commitRotation is R6–R11: it signs the prepared payload pb, and only it,
// with the codes and the candidate's key.
func (e *Env) commitRotation(ctx context.Context, as *authstore.Store, x string, pb []byte, codes []recovery.Secret,
	variant string, sealed []ownerkey.Statement, remainder []string) error {
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	it, err := e.openCandidate()
	if err != nil {
		return err
	}
	if p, ok := snap.PendingRotation(); !ok || !bytes.Equal(p, pb) || snap.Owner() != x {
		return errors.New("the prepared rotation changed while the command ran; nothing was signed. Run the command again")
	}
	ev, err := ownerkey.PayloadEvent(pb)
	if err != nil {
		return err
	}
	before, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return err
	}
	if err := checkPrepared(snap, before, ev, it); err != nil {
		return err
	}
	keepKey := ev.Key == before.Current()
	var at = e.now()
	if !keepKey {
		if at, err = e.renewalTime(snap, x); err != nil { // R10
			return err
		}
	}
	payload, err := canonical.Parse(pb)
	if err != nil {
		return err
	}
	signed := ownerkey.SignRotation(x, payload, codes, it.Seed)                           // R6
	k2, err := ownerkey.SelfCheck(x, heldEnvelopes(snap, x), signed, ev.Sequence, sealed) // R7
	if err != nil {
		return err
	}
	cand := ownerkey.Load(scratch(), it)
	cand.UseKEL(k2)
	objs := append(missingEvents(snap, x, before), signed)
	if !keepKey {
		renewal, err := cand.SignStatus(cand.RenewStatus(snap, at))
		if err != nil {
			return err
		}
		objs = append(objs, renewal)
	}
	detail := fmt.Sprintf("owner rotated %d %s", ev.Sequence, variant)
	if variant == "recover" {
		detail = "owner recovered"
	}
	s := &signer{as: as, snap: snap, owner: cand}
	err = e.commit(ctx, s, detail, objs, func(tx *authstore.Tx) error { // R8
		if p, ok := tx.Before.PendingRotation(); !ok || !bytes.Equal(p, pb) {
			return errors.New("the prepared rotation changed while it was signed; nothing was recorded")
		}
		return dropPrepared(tx)
	})
	if err != nil {
		return err
	}
	if err := e.fault("rotate:committed"); err != nil {
		return err
	}
	fileErr, err := e.promoteAfter(ctx, as, x, it) // R9, R11
	if err != nil {
		return err
	}
	e.printRotated(ctx, as, x, ev, variant, remainder, fileErr == nil)
	if fileErr != nil {
		return e.kelNotWritten(fileErr)
	}
	return nil
}

// printRotated is the output of R11. saved: owner-kel.json holds the new
// state, so the codes of the earlier ones can be destroyed.
func (e *Env) printRotated(ctx context.Context, as *authstore.Store, x string, ev ownerkey.Event, variant string,
	remainder []string, saved bool) {
	if variant == "recover" {
		e.printf("Took control of %s again: state %d (event %s).\n", x, ev.Sequence, shortID(ev.ID))
	} else {
		e.printf("Rotated %s to state %d (event %s).\n", x, ev.Sequence, shortID(ev.ID))
	}
	if variant == "keep-key" {
		e.println("The key in your keychain stays the current key; only the recovery codes changed.")
	}
	if len(ev.Compromised) > 0 {
		e.printf("Keys declared compromised: %s.\n", strings.Join(ev.Compromised, ", "))
	}
	if len(ev.Seals) > 0 {
		e.printf("Sealed: %s of those keys, which keep counting.\n", plural(len(ev.Seals), "statement", "statements"))
	}
	if snap, err := as.Snapshot(ctx); err == nil && len(ev.Compromised) > 0 {
		e.printStopped(snap)
	}
	if len(remainder) > 0 {
		e.printf("%s are not declared yet (at most %d per rotation): run `warded owner rotate` again to declare them.\n",
			plural(len(remainder), "earlier key", "earlier keys"), keylog.MaxCompromised)
	}
	e.printf("Recovery: %d of %d new codes, kept by you.\n", ev.Threshold, len(ev.Digests))
	if !saved {
		return
	}
	e.printf("Key events: %s\n", KELPath(e.DataDir))
	e.printf("Destroy every recovery code of state %d now, used or not; send %s and `warded agreement bundle` for each "+
		"agreement to the people who hold them; copy `warded owner log export` off this computer.\n", ev.Sequence-1, KELFile)
}

// finishRotation resumes a prepared rotation at R6 with the codes of the
// current state.
func (e *Env) finishRotation(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, pb []byte) error {
	x := snap.Owner()
	err := e.databaseBehind(snap)
	if isFork(err) {
		if _, ferr := e.fileFork(ctx, as, snap); ferr != nil {
			return ferr
		}
	}
	if err != nil {
		return fmt.Errorf("the rotation prepared in this database must not be finished: it may have been finished since, "+
			"and signing it, or another one, from an older state could fork your identity. %w. `warded owner rotate "+
			"--abandon` drops it from this database", err)
	}
	ev, err := ownerkey.PayloadEvent(pb)
	if err != nil {
		return err
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return err
	}
	cand, err := e.openCandidate()
	if err != nil {
		return err
	}
	if err := checkPrepared(snap, k, ev, cand); err != nil {
		return err
	}
	tip := k.Tip()
	e.printf("A rotation of %s is prepared: event %s, %s declared, %s, next %d of %d codes.\n", shortDID(x),
		shortID(ev.ID), plural(len(ev.Compromised), "key", "keys"), plural(len(ev.Seals), "seal", "seals"),
		ev.Threshold, len(ev.Digests))
	e.println("Finish it with the recovery codes of the current state.")
	if err := e.secretsAvailable(); err != nil {
		return err
	}
	codes, err := e.enterCodes(ctx, k)
	if err != nil {
		return err
	}
	defer recovery.Clear(codes)
	variant := "soft"
	it, ierr := ownerkey.OpenItem(e.ownerSecret())
	switch {
	case ierr != nil || ownerkey.KeyOf(it) != tip.Key || it.IdentityDID() != x:
		variant = "recover"
	case ev.Key == tip.Key:
		variant = "keep-key"
	case len(ev.Compromised) > 0:
		variant = "hard"
	}
	var sealed []ownerkey.Statement
	for _, s := range ownerkey.LogStatements(snap) {
		if slices.Contains(ev.Seals, s.Seal()) {
			sealed = append(sealed, s)
		}
	}
	return e.commitRotation(ctx, as, x, pb, codes, variant, sealed, nil)
}

// abandonRotation runs `warded owner rotate --abandon`. On a database known
// to be older than the keychain, it drops the stored payload only: the
// rotation may have been finished since, and nothing else is judged by it.
func (e *Env) abandonRotation(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, pb []byte) error {
	id := "(unreadable)"
	if ev, err := ownerkey.PayloadEvent(pb); err == nil {
		id = ev.ID
	}
	behind := e.databaseBehind(snap)
	forked := blocked(snap) != nil
	switch {
	case behind != nil:
		e.println("This database is older than what your keychain or " + KELFile + " records: the rotation it holds may " +
			"have been finished since, and the recovery codes it showed may be the ones that count. Only this " +
			"database's copy of it is dropped. Keep every recovery code.")
	case forked:
		e.println("The key events of your identity fork, so the prepared rotation cannot be finished.")
	default:
		e.println("If any recovery code already signed this rotation in a process that may have survived (for example a " +
			"crash dump), finish it instead with `warded owner rotate`: a second rotation from the same state is a fork that " +
			"freezes your identity.")
	}
	if err := e.ConfirmCode("To discard the prepared rotation"); err != nil {
		return err
	}
	drop := dropRotation
	if behind != nil {
		drop = dropPrepared
	}
	err := as.Update(ctx, "owner rotation abandoned "+id, drop)
	if err != nil {
		return explainTamper(err)
	}
	if behind != nil {
		e.printf("Dropped the prepared rotation from this database. Nothing can be signed on it yet: %v.\n", behind)
		return nil
	}
	if err := deleteItem(e.nextSecret()); err != nil {
		e.printf("Note: the next owner key could not be deleted (%v); the next owner command does.\n", err)
	}
	if forked {
		e.println("Discarded the prepared rotation.")
	} else {
		e.println("Discarded the prepared rotation: the recovery codes it showed are void; your current codes still count.")
	}
	if _, ok := snap.Setting(authstore.SettingRecoverMode); ok {
		e.printf("%s is an external owner again, as before the recovery.\n", snap.Owner())
		if forked {
			e.println("Make a new identity the owner of this gateway: `warded owner init --warded --replace`.")
		}
	} else if forked {
		e.println("Now move to a new identity: `warded owner migrate --from-warded`.")
	}
	return nil
}

// recoverOpts are the options of `owner recover`.
type recoverOpts struct {
	counts
	kel, log string
}

func parseRecover(args []string) (recoverOpts, error) {
	var o recoverOpts
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--kel", "--log":
			if i+1 >= len(args) {
				return o, usagef("%s needs a file", args[i])
			}
			if args[i] == "--kel" {
				o.kel = args[i+1]
			} else {
				o.log = args[i+1]
			}
			i++
		case "--codes", "--threshold":
			n, err := parseCount(args, i)
			if err != nil {
				return o, err
			}
			if args[i] == "--codes" {
				o.n, o.codesSet = n, true
			} else {
				o.m, o.thresholdSet = n, true
			}
			i++
		default:
			return o, usagef("usage: warded owner recover [--kel FILE] [--log FILE] [--codes N] [--threshold M]")
		}
	}
	return o, nil
}

// OwnerRecover runs `warded owner recover`: it takes control of a
// did:warded owner again with its recovery codes (RC1–RC5), on this
// computer after the key was lost, or on a new one.
func (e *Env) OwnerRecover(ctx context.Context, args []string) error {
	o, err := parseRecover(args)
	if err != nil {
		return err
	}
	release, err := e.lockOwner()
	if err != nil {
		return err
	}
	defer release()
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	if snap, err = e.resolveCeremony(ctx, as, snap); err != nil {
		return err
	}
	if err := blocked(snap); err != nil {
		e.keepForkFile(snap)
		return err
	}
	if pb, ok := snap.PendingRotation(); ok {
		if o.kel != "" || o.log != "" || o.codesSet || o.thresholdSet {
			return usagef("a rotation is already prepared: run `warded owner recover` with no option to finish it, or " +
				"`warded owner rotate --abandon`")
		}
		return e.finishRotation(ctx, as, snap, pb)
	}
	x, mode := snap.Owner(), snap.OwnerMode()
	var file [][]byte
	if o.kel != "" {
		data, err := os.ReadFile(o.kel)
		if err != nil {
			return err
		}
		if file, err = ownerkey.ParseKELFile(data); err != nil {
			return fmt.Errorf("%s: %w; nothing was changed", o.kel, err)
		}
	}
	switch {
	case x == "" && o.kel == "":
		return usagef("no owner is set up here: give its key events with --kel FILE (your latest %s)", KELFile)
	case x == "":
		vals := make([]canonical.Value, 0, len(file))
		for _, b := range file {
			v, err := canonical.Parse(b)
			if err != nil {
				return err
			}
			vals = append(vals, v)
		}
		res := keylog.VerifyKeyEvents(canonical.Encode(keylog.Log(vals...)))
		if len(res.Identities) != 1 {
			return fmt.Errorf("%w: %s holds the key events of %d identities, not one; nothing was changed",
				ownerkey.ErrOwnerKEL, o.kel, len(res.Identities))
		}
		x = res.Identities[0].Identity
	case mode == authstore.OwnerModeKey || !strings.HasPrefix(x, "did:warded:"):
		return fmt.Errorf("your owner %s has no recovery codes: they belong to a did:warded identity; see "+
			"docs/authority.md#recovery", x)
	}
	// RC1. owner-kel.json counts too: it may show a rotation that neither
	// this database (restored from a backup) nor FILE holds, and a second
	// rotation of the same state would fork the identity.
	k, err := mergeKEL(x, heldEnvelopes(snap, x), envelopes(readKELFile(e.DataDir, x)), file)
	if err != nil {
		return err
	}
	if err := k.Check(); err != nil {
		if k.Report.Fork != nil && snap.Owner() != "" {
			_, err := e.foundFork(ctx, as, snap, k)
			return err
		}
		source := ownerkey.KELMerged
		if snap.Owner() == "" {
			source = e.deadSource(x, ownerkey.KELGiven)
		}
		return e.refuseKEL(k, err, source, "")
	}
	replaced, err := e.replacedItem(snap, k) // RC3
	if err != nil {
		return err
	}
	if err := checkKELRoom(k); err != nil {
		return err
	}
	tip := k.Tip()
	n, m, err := o.resolve(len(tip.Digests), int(tip.Threshold))
	if err != nil {
		return err
	}
	if err := e.secretsAvailable(); err != nil {
		return err
	}
	var cp *logCopy
	if o.log != "" {
		if cp, err = readLogCopy(o.log, x, k, snap.Log, len(snap.Log) > 0); err != nil {
			return err
		}
	}
	g, err := e.gateway()
	if err != nil {
		return err
	}
	switch { // RC2
	case snap.Owner() == "":
		body := fmt.Sprintf("Pin %s (from %s) as the owner of this gateway, and take control of it with your recovery "+
			"codes?", x, o.kel)
		if err := e.Approve(ctx, "warded: take control of an identity?", body); err != nil {
			return err
		}
	case replaced != nil:
		body := fmt.Sprintf("Replace the key of %s in your keychain, which is not its current key, with a new key, using "+
			"your recovery codes? Every earlier key of the identity is declared compromised.", x)
		if err := e.Approve(ctx, "warded: take control again?", body); err != nil {
			return err
		}
	}
	e.warnCounts(n, m)
	codes, err := e.enterCodes(ctx, k) // R3
	if err != nil {
		return err
	}
	defer recovery.Clear(codes)
	st, err := ownerkey.NewState(e.Rand, n, m, nil)
	if err != nil {
		return err
	}
	defer st.Clear()
	nonce, err := ownerkey.Nonce(e.Rand)
	if err != nil {
		return err
	}
	declared, remainder := k.Declarable()
	now := e.now().Unix()
	plan := func(snap *authstore.Snapshot) (canonical.Value, []ownerkey.Statement, error) {
		var seals []string
		var sealed []ownerkey.Statement
		if cp != nil {
			var err error
			if seals, sealed, err = ownerkey.SelectSeals(x, declared, cp.confirmed, heldDelegations(snap, x),
				revokedHere(snap, replaced, cp), now); err != nil {
				return canonical.Value{}, nil, err
			}
		}
		payload := ownerkey.RotationPayload(x, tip, st, nonce, declared, seals)
		_, err := kelBytesWith(k, payload, codes, st)
		return payload, sealed, err
	}
	payload, _, err := plan(snap)
	if err != nil {
		return err
	}
	if err := e.checkKELBytes(k, payload, codes, st); err != nil {
		return err
	}
	if err := e.showCodes(ctx, x, tip.Sequence+1, st); err != nil {
		return err
	}
	// What the replaced item revoked stays revoked.
	var kept []ownerkey.RevokedID
	if replaced != nil {
		kept = replaced.Item().Revoked
	}
	head, ln := snap.LogHead()
	cand, err := ownerkey.NewItemV2(x, st.Seed, head, uint32(ln), kept)
	if err != nil {
		return err
	}
	// The agents folder also tells `warded reset` that this install uses
	// per-agent permissions.
	if err := agentkey.EnsureDir(e.DataDir); err != nil {
		return err
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return err
	}
	prep := func(tx *authstore.Tx) error {
		if mode := tx.Before.OwnerMode(); tx.Before.Owner() != "" && mode != authstore.OwnerModeWarded {
			if err := tx.PutSetting(authstore.SettingRecoverMode, []byte(mode)); err != nil {
				return err
			}
		}
		if err := pinRows(x, authstore.OwnerModeWarded, g)(tx); err != nil {
			return err
		}
		held := map[string]bool{}
		for _, ke := range tx.Before.KeyEventsOf(x) {
			held[ke.ID] = true
		}
		for _, ev := range k.Events {
			if !held[ev.ID] {
				if err := tx.PutKeyEvent(authstore.KeyEvent{ID: ev.ID, Identity: x, Bytes: ev.Bytes}); err != nil {
					return err
				}
			}
		}
		for _, r := range revokedElsewhere(tx.Before, x, replaced, cp, now) {
			if err := tx.PutRevoked(r); err != nil {
				return err
			}
		}
		return nil
	}
	owner := snap.Owner()
	err = e.prepareAndCommit(ctx, as, snap, k, cand, plan, codes, "recover", remainder, prep)
	if err != nil && !errors.Is(err, errKELNotWritten) {
		return err
	}
	if owner == "" {
		e.printf("This gateway's identity is %s. Permissions granted by an earlier install name that install's gateway, "+
			"not this one: add your agents again here.\n", g)
	}
	return err
}

// replacedItem is RC3: what `owner recover` does with the owner item of the
// keychain. It returns the owner item to replace, whose key is an earlier
// key of the identity of k (nil: there is no item), or why the identity
// must not be recovered here.
func (e *Env) replacedItem(snap *authstore.Snapshot, k *ownerkey.KEL) (*ownerkey.Owner, error) {
	x := k.X
	ss := e.ownerSecret()
	it, err := ownerkey.OpenItem(ss)
	switch {
	case errors.Is(err, ownerkey.ErrNoOwner):
		return nil, nil
	case err != nil && !errors.Is(err, ownerkey.ErrCorrupt):
		return nil, fmt.Errorf("read the keychain: %w", err)
	case err != nil || it.IdentityDID() != x:
		return nil, errors.New("your keychain holds another owner identity for this data directory: remove it with " +
			"`warded reset --forget-owner` first; nothing was changed")
	}
	o, key := ownerkey.Load(ss, it), ownerkey.KeyOf(it)
	if err := o.RecordedFork(snap); err != nil {
		return nil, err
	}
	switch {
	case !it.EventIn(k):
		// They miss a rotation made with this keychain.
		return nil, notCurrentError{fmt.Sprintf("the key events known here are older than your keychain: they end at "+
			"state %d and lack the event of state %d, which your keychain records with your key (this computer's files "+
			"were probably restored from a backup). Another rotation from that state would fork your identity, so nothing was signed. Give your latest "+
			"%s with --kel FILE. If no copy of it is left, this identity cannot go on: `warded reset --forget-owner`, then "+
			"create a new one", k.Tip().Sequence, it.Sequence, KELFile)}
	case key != k.Current():
		return o, nil
	}
	current := fmt.Sprintf("your keychain holds the current key of %s (state %d): there is nothing to recover", x,
		k.Tip().Sequence)
	switch {
	case snap.Owner() == "":
		return nil, fmt.Errorf("%s. Use it here with `warded owner init --warded --kel FILE`", current)
	case snap.OwnerMode() != authstore.OwnerModeWarded:
		return nil, fmt.Errorf("%s. Sign with it here with `warded owner init --warded --replace`", current)
	case len(snap.KeyEventsOf(x)) < len(k.Events) || o.CheckLog(snap) != nil:
		// The way out needs the latest key events in owner-kel.json: --kel may
		// have brought them. k has those of the file too, and checks.
		if KELFileLacks(e.DataDir, x, envelopes(k)) {
			if err := e.replaceKELFile(k); err != nil {
				return nil, fmt.Errorf("%s, but this database is older than it, and %s could not be written (%w): make it "+
					"writable, then run this command again", current, KELPath(e.DataDir), err)
			}
			e.printf("%s holds the latest key events of your identity now (state %d): %s\n", KELFile, k.Tip().Sequence,
				KELPath(e.DataDir))
		}
		return nil, fmt.Errorf("%s, but this database is older than it (probably restored from a backup), so nothing can "+
			"be signed on it. Restore the latest database, or start again with the same identity: `warded reset`, then "+
			"`warded owner init --warded`", current)
	}
	return nil, fmt.Errorf("%s. If someone else may have used it, run `warded owner rotate --compromised`", current)
}

// revokedElsewhere returns the permissions of x, not ended, that the
// replaced owner item o or a confirmed status of the copy cp revokes and
// that this database does not record as revoked yet. Recording them makes
// the renewal of the recovery revoke them again: the statuses that did are
// signed with keys that it declares compromised.
func revokedElsewhere(snap *authstore.Snapshot, x string, o *ownerkey.Owner, cp *logCopy, now int64) []authstore.Revoked {
	ends := map[string]int64{}
	if o != nil {
		for id, s := range heldDelegations(snap, x) {
			if o.IsRevoked(id) {
				ends[id] = s.NotAfter
			}
		}
	}
	if cp != nil {
		maps.Copy(ends, cp.revoked)
		for _, s := range cp.confirmed {
			if s.Kind == authstore.LogDelegation && o != nil && o.IsRevoked(s.ID) {
				ends[s.ID] = s.NotAfter
			}
		}
	}
	var out []authstore.Revoked
	for _, id := range slices.Sorted(maps.Keys(ends)) {
		if ends[id] >= now && !snap.IsRevoked(id) {
			out = append(out, authstore.Revoked{ID: id, NotAfter: ends[id], RevokedAt: now})
		}
	}
	return out
}

// kelReportLines describes a key event log that is not VALID.
func kelReportLines(k *ownerkey.KEL) []string {
	out := []string{fmt.Sprintf("The key events of %s are %s (%s).", k.X, k.Result.Verdict, k.Code())}
	r := k.Report
	if r.Fork != nil {
		out = append(out, fmt.Sprintf("They fork at sequence %d: someone holds enough recovery codes of an earlier "+
			"state.", *r.Fork))
		imp := &kelImport{owner: k.X, res: k.Result, report: r, events: map[string]kelEvent{}}
		for _, ev := range k.Events {
			imp.events[ev.ID] = readKELEvent(ev.Envelope)
		}
		out = append(out, imp.forkLines()...)
	}
	if k.State != nil && k.State.HasGap() {
		out = append(out, "Some events are missing: import the missing events first.")
	}
	return out
}

// errForkNotStored: `owner migrate --from-warded` found in owner-kel.json a
// fork whose evidence the human declined to store.
var errForkNotStored = fmt.Errorf("%w: %s shows another rotation of your identity, and the move would replace that file. "+
	"Nothing was signed and nothing was changed. Run `warded owner migrate --from-warded` again and approve storing the "+
	"other rotation as evidence", ownerkey.ErrOwnerKEL, KELFile)

// migrateOpts are the options of `owner migrate`.
type migrateOpts struct {
	counts
	revokeOld, fromWarded bool
}

func parseMigrate(args []string) (migrateOpts, error) {
	var o migrateOpts
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--revoke-old":
			o.revokeOld = true
		case "--from-warded":
			o.fromWarded = true
		case "--codes", "--threshold":
			n, err := parseCount(args, i)
			if err != nil {
				return o, err
			}
			if args[i] == "--codes" {
				o.n, o.codesSet = n, true
			} else {
				o.m, o.thresholdSet = n, true
			}
			i++
		default:
			return o, usagef("usage: warded owner migrate [--revoke-old] [--from-warded] [--codes N] [--threshold M]")
		}
	}
	return o, nil
}

// migrationMarker is the value of authstore.SettingPendingMigration (JSON).
type migrationMarker struct {
	// Head is the signing-log head (hex) when it was written. The marker
	// is void once the old owner signed anything more: the human went on
	// without the move.
	Head string   `json:"head"`
	IDs  []string `json:"ids"` // the permissions to sign again
}

// pendingMigration returns the marker of an interrupted `owner migrate
// --revoke-old` that still applies.
func pendingMigration(snap *authstore.Snapshot) (migrationMarker, bool) {
	b, ok := snap.Setting(authstore.SettingPendingMigration)
	if !ok {
		return migrationMarker{}, false
	}
	var m migrationMarker
	if err := json.Unmarshal([]byte(b), &m); err != nil {
		return migrationMarker{}, false
	}
	head, _ := snap.LogHead()
	return m, m.Head == hex.EncodeToString(head)
}

// RevocationPath returns where the revocation status of a replaced owner is
// written: file, in the statuses folder beside the data directory.
func RevocationPath(dataDir, file string) string {
	return filepath.Join(filepath.Dir(dataDir), "statuses", filepath.Base(file))
}

// WriteRevocation writes the revocation status of a replaced owner to path
// (RevocationPath).
func WriteRevocation(path string, status []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, status)
}

// releaseRevocation writes the revocation status of the owner that `owner
// migrate --revoke-old` replaced, if it is not written yet, and says who
// needs it. On a failure to write it, the next owner command tries again. It
// returns the authority data as it left it.
func (e *Env) releaseRevocation(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) (*authstore.Snapshot, error) {
	b, ok := snap.Setting(authstore.SettingPendingRevocation)
	if !ok {
		return snap, nil
	}
	var p authstore.PendingRevocation
	_ = json.Unmarshal([]byte(b), &p)
	i := slices.IndexFunc(snap.Statuses, func(s authstore.Status) bool { return s.ID == p.Status })
	if i >= 0 { // else everything it revokes ended long ago (PruneExpired)
		path := RevocationPath(e.DataDir, p.File)
		if err := WriteRevocation(path, snap.Statuses[i].Bytes); err != nil {
			e.printf("The revocation status of the old owner could not be written (%v). It is stored here: the next owner "+
				"command writes it.\n", err)
			return snap, nil
		}
		e.printf("Revocation status of the old owner: %s; give it to everyone who holds its permissions.\n", path)
	}
	err := as.Update(ctx, "revocation status of the old owner written", func(tx *authstore.Tx) error {
		return tx.DeleteSetting(authstore.SettingPendingRevocation)
	})
	if err != nil {
		return nil, explainTamper(err)
	}
	if snap, err = as.Snapshot(ctx); err != nil {
		return nil, explainTamper(err)
	}
	return snap, nil
}

// interruptedMigration says what to do about an interrupted `owner migrate
// --revoke-old`, "" when there is none.
func interruptedMigration(snap *authstore.Snapshot) string {
	m, ok := pendingMigration(snap)
	if !ok {
		return ""
	}
	return fmt.Sprintf("`warded owner migrate --revoke-old` was interrupted after it revoked your owner's permissions "+
		"here: run it again, which finishes the move and signs %s again under the new owner. If your present owner signs "+
		"anything else first, they stay revoked, and you must grant them again yourself",
		plural(len(m.IDs), "permission", "permissions"))
}

// moveLine describes a permission in the dialog of `owner migrate`.
func (e *Env) moveLine(d authstore.Delegation) string {
	var res []string
	if p, ok := parseDelegation(d.Bytes); ok {
		res = p.Resources
	}
	p := perm{Row: d, Resources: res}
	from := ""
	if start := unixTime(d.NotBefore); start.After(e.now()) {
		from = "from " + e.clock(start) + " "
	}
	return fmt.Sprintf("%s: %s, %s%s", d.Agent, e.summary([]perm{p}), from, e.until(p.end()))
}

// OwnerMigrate runs `warded owner migrate`: it moves this gateway's state
// from a did:key owner held here (or, --from-warded, from a did:warded
// owner that is forked or frozen) to a new did:warded owner (MG1–MG10).
// There is no protocol link between the two identities.
func (e *Env) OwnerMigrate(ctx context.Context, args []string) error {
	o, err := parseMigrate(args)
	if err != nil {
		return err
	}
	n, m, err := o.resolve(3, 2)
	if err != nil {
		return err
	}
	release, err := e.lockOwner()
	if err != nil {
		return err
	}
	defer release()
	as, snap, err := e.ownerSnapshot(ctx)
	if err != nil {
		return err
	}
	if snap, err = e.resolveCeremony(ctx, as, snap); err != nil {
		return err
	}
	if _, ok := snap.PendingRotation(); ok {
		if snap.OwnerMode() == authstore.OwnerModeWarded && heldFork(snap) == nil {
			// Finishing the rotation is no way out of a fork.
			if _, err := e.fileFork(ctx, as, snap); err != nil {
				return err
			}
		}
		if err := blocked(snap); err != nil {
			return err
		}
		return ownerkey.ErrRotationPending
	}
	old, mode := snap.Owner(), snap.OwnerMode()
	switch {
	case !o.fromWarded && mode != authstore.OwnerModeKey:
		return fmt.Errorf("`owner migrate` moves a did:key owner held here, and %s is not one; for a did:warded owner "+
			"held here that is forked or frozen, use `warded owner migrate --from-warded`", old)
	case o.fromWarded && mode != authstore.OwnerModeWarded:
		return fmt.Errorf("`owner migrate --from-warded` moves a did:warded owner held here, and %s is not one", old)
	}
	if o.fromWarded && heldFork(snap) == nil {
		// The move rewrites owner-kel.json for the new owner: the fork that the
		// file shows, if any, would be lost with it.
		// So nothing goes on, nor signs, without it.
		again, err := e.fileForkAgain(ctx, as, snap)
		if isFork(err) {
			return errForkNotStored
		}
		if err != nil {
			return err
		}
		snap = again
	}
	forked := heldFork(snap) != nil
	now := e.now()
	oldOwner, err := ownerkey.Open(e.ownerSecret()) // MG1 (W1–W3)
	switch {
	case errors.Is(err, ownerkey.ErrNoOwner) && forked:
		// A blocked owner signs nothing: the move does not need its key.
		oldOwner = nil
		e.println("The key of your blocked owner identity is not in your keychain: the move does not need it.")
	case errors.Is(err, ownerkey.ErrNoOwner):
		return fmt.Errorf("the key of this gateway's owner %s is not in your keychain; see docs/authority.md#recovery", old)
	case err != nil:
		return fmt.Errorf("load the owner identity: %w", err)
	case oldOwner.Issuer() != old || oldOwner.Warded() != o.fromWarded:
		return ownerkey.ErrOwnerItem
	default:
		forked = forked || oldOwner.Item().Forked
		err = oldOwner.Sync(snap, now.Unix())
	}
	if err != nil && oldOwner != nil {
		switch {
		case errors.Is(err, ownerkey.ErrLogBehind) && forked:
			return fmt.Errorf("%w. Without the latest database, start over with a new identity: `warded reset "+
				"--forget-owner`, then `warded owner init --warded`", errLogBehind)
		case errors.Is(err, ownerkey.ErrLogBehind) && o.fromWarded:
			return e.logBehind(snap, oldOwner.Item())
		case errors.Is(err, ownerkey.ErrLogBehind):
			return errLogBehind
		}
		return err
	}
	canSign := true
	if o.fromWarded {
		k, err := ownerkey.HeldKEL(snap, old)
		canSign = err == nil && !forked && oldOwner != nil && k.Check() == nil && k.Current() == oldOwner.KeyDID()
	}
	// A move with --revoke-old that stopped between MG5 and MG8 left the
	// permissions revoked here and signed by nobody: finish it.
	marker, resumed := pendingMigration(snap)
	if resumed {
		o.revokeOld = true
		e.printf("An earlier `warded owner migrate --revoke-old` stopped after it revoked the old owner's permissions "+
			"here: this finishes it, and signs again the %s that it was moving.\n",
			plural(len(marker.IDs), "permission", "permissions"))
	}
	// MG2. A permission whose key was declared compromised does not count,
	// and anyone who had that key may have made it: it is not moved. One
	// signed on this computer's branch of a fork is moved, listed in the
	// dialog; so is one that only the other branch stops: whoever made that
	// branch chose what it declares, and what this computer sealed after the
	// fork does not count any more. What this computer's own branch stops is
	// not moved. When the key is lost, nothing tells which branch that is: a
	// permission of a key that either one declares compromised is not moved.
	judge := newKeyJudge(snap)
	var branch keyJudge
	onBranch := false
	if forked && oldOwner != nil {
		branch, onBranch = branchJudge(snap, oldOwner.Item())
	}
	revoked := revokedIDs(snap)
	var reissue, doubtful, dead, bound, consents []authstore.Delegation
	for _, d := range snap.Delegations {
		if d.Issuer != old || d.NotAfter < now.Unix() ||
			(revoked[d.ID] || oldOwner != nil && oldOwner.IsRevoked(d.ID)) && (!resumed || !slices.Contains(marker.IDs, d.ID)) {
			continue
		}
		switch a, ok := snap.AgentByDID(d.Audience); {
		case d.Kind == authstore.KindConsent:
			consents = append(consents, d)
		case d.Agreement != "" || d.Origin == authstore.OriginAgreement:
			bound = append(bound, d)
		case ok && a.Status == authstore.AgentEnabled:
			d.Agent = a.Name
			switch code := judge.code(authstore.LogDelegation, d.Bytes); {
			case code == "":
				reissue = append(reissue, d)
			case onBranch && branch.code(authstore.LogDelegation, d.Bytes) == "",
				!onBranch && code == keylog.EKELDuplicity && !declaredUnsealed(judge.k, d.Bytes):
				reissue, doubtful = append(reissue, d), append(doubtful, d)
			default:
				dead = append(dead, d)
			}
		}
	}
	whyDead := "the key that signed them was declared compromised"
	if forked {
		whyDead += ", or is not one that this computer made"
	}
	if len(reissue) > ownerkey.CapacityV2 {
		return fmt.Errorf("%d permissions in force would move, more than the %d a did:warded owner tracks; revoke some "+
			"first; nothing was changed", len(reissue), ownerkey.CapacityV2)
	}
	var revokeIDs []string
	if o.revokeOld && canSign {
		for _, l := range ownerkey.Unexpired(snap, now.Unix()) {
			if d, ok := snap.Delegation(l.ObjectID); (!ok || d.Issuer == old) && !slices.Contains(revokeIDs, l.ObjectID) {
				revokeIDs = append(revokeIDs, l.ObjectID)
			}
		}
		slices.Sort(revokeIDs)
	}
	// With --revoke-old, the permissions bound to agreements and the consent
	// delegations are revoked too (MG5), and the agreements accepted through
	// the latter with them.
	isRevoked := func(d authstore.Delegation) bool { return slices.Contains(revokeIDs, d.ID) }
	boundStay, consentsStay := slices.DeleteFunc(slices.Clone(bound), isRevoked), slices.DeleteFunc(slices.Clone(consents), isRevoked)
	boundGone, consentsGone := len(bound)-len(boundStay), len(consents)-len(consentsStay)
	lost, err := e.consentsThrough(snap, revokeIDs)
	if err != nil {
		return err
	}
	if err := e.secretsAvailable(); err != nil {
		return err
	}
	e.println("Before moving, consider `warded evidence export`: an evidence pack names one owner.")
	body := fmt.Sprintf("Move the owner of this gateway from %s to a new did:warded identity created on this computer?\n\n"+
		"- %s in force are signed again by the new identity, with the same chats, actions and end;\n"+
		"- %s bound to an agreement stay signed by the old owner: they stop counting here, as the agreement names it;\n"+
		"- %s stay: they lapse at most 7 days after their last renewal, as the old owner can no longer renew them;\n"+
		"- agreements that name the old owner are unchanged%s;\n"+
		"- the old owner key will be deleted from this computer.", old,
		plural(len(reissue), "permission", "permissions"), plural(len(boundStay), "permission", "permissions"),
		plural(len(consentsStay), "consent delegation", "consent delegations"),
		map[bool]string{true: ", except those listed below"}[len(lost) > 0])
	switch {
	case o.revokeOld && canSign:
		body += fmt.Sprintf("\n- the old owner signs a status revoking every permission it issued that has not ended (%d).",
			len(revokeIDs))
		if boundGone+consentsGone > 0 {
			body += fmt.Sprintf(" That includes %s bound to an agreement and %s: they do not stay.",
				plural(boundGone, "permission", "permissions"), plural(consentsGone, "consent delegation", "consent delegations"))
		}
		if len(lost) > 0 {
			body += "\n\nWARNING: these agreements, which an agent accepted for you, become INVALID (E_REVOKED), for the past " +
				"too, for anyone who gets that status:"
			for _, a := range lost {
				body += fmt.Sprintf("\n  %s with %s", a.h.title(), a.with)
			}
		}
	case o.revokeOld && forked:
		body += "\n- the key events of the old owner fork: no revocation can be signed with it."
	case o.revokeOld:
		body += "\n- the old owner's key is not current any more: no revocation can be signed with it."
	}
	if len(dead) > 0 {
		body += "\n\nNOT moved, because they do not count any more (" + whyDead + "):"
		for _, d := range dead {
			body += "\n  " + e.moveLine(d)
		}
	}
	if len(doubtful) > 0 {
		body += "\n\nWARNING: the key events of the old owner fork, so whoever caused the fork may have signed permissions " +
			"too. These count on a branch of the fork only, and the new identity will sign them again. Approve only if " +
			"you granted every one of them:"
		for _, d := range doubtful {
			body += "\n  " + e.moveLine(d)
		}
	}
	if err := e.Approve(ctx, "warded: move your owner identity?", body); err != nil { // MG3
		return err
	}
	e.warnCounts(n, m)
	st, err := ownerkey.NewState(e.Rand, n, m, nil) // MG4
	if err != nil {
		return err
	}
	defer st.Clear()
	nonce, err := ownerkey.Nonce(e.Rand)
	if err != nil {
		return err
	}
	payload := ownerkey.InceptionPayload(st, nonce)
	y := keylog.Identity(payload)
	if err := e.showCodes(ctx, y, 0, st); err != nil {
		return err
	}
	inception := ownerkey.SignInception(payload, st.Seed)
	if _, err := ownerkey.SelfCheck(y, nil, inception, 0, nil); err != nil {
		return err
	}
	// The dialogs lasted minutes: the inventory must still hold.
	ready, err := as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	if ready.Seq != snap.Seq {
		return errCeremonyRaced
	}
	// What is signed is dated now, not before the dialogs: a status is only
	// fresh for max_age. What ended meanwhile is not signed again.
	now = e.now()
	inForce := len(reissue)
	reissue = slices.DeleteFunc(reissue, func(d authstore.Delegation) bool { return d.NotAfter <= now.Unix() })
	ended := inForce - len(reissue)
	head, ln := snap.LogHead()                                             // the old owner's (Sync)
	candItem, err := ownerkey.NewItemV2(y, st.Seed, head, uint32(ln), nil) // MG7
	if err != nil {
		return err
	}
	cand := ownerkey.Load(scratch(), candItem)
	objs := []ownerkey.Signed{inception}
	var newIDs []string
	for _, d := range reissue { // MG6
		nn, err := ownerkey.Nonce(e.Rand)
		if err != nil {
			return err
		}
		nd, err := ownerkey.Reissue(d.Bytes, y, nn, ownerkey.Timestamp(startOf(d, now)))
		if err != nil {
			return codesVoid(fmt.Errorf("permission %s cannot be signed again: %w; nothing was changed", shortID(d.ID), err))
		}
		signed, err := cand.SignDelegation(nd, d.Agent)
		if err != nil {
			return err
		}
		objs, newIDs = append(objs, signed), append(newIDs, signed.ID)
	}
	renewal, err := cand.SignStatus(authority.Status{Issuer: y, IssuedAt: ownerkey.Timestamp(now), Active: nonNil(newIDs),
		Revoked: []string{}})
	if err != nil {
		return err
	}
	objs = append(objs, renewal)
	if err := checkSigned(objs, renewal, [][]byte{inception.Bytes}, now); err != nil {
		return codesVoid(err)
	}
	if err := ownerkey.WriteItem(e.nextSecret(), candItem); err != nil {
		return codesVoid(fmt.Errorf("save the new owner key: %w; nothing was changed", err))
	}
	if err := e.fault("migrate:candidate"); err != nil {
		return err
	}
	// stopped is the end of an error after MG5: something was changed.
	stopped := func(err error) error { return err }
	var revocation ownerkey.Signed
	if len(revokeIDs) > 0 { // MG5: the revoked rows first
		var rows []authstore.Revoked
		for _, l := range ownerkey.Unexpired(snap, now.Unix()) {
			if slices.Contains(revokeIDs, l.ObjectID) && !slices.ContainsFunc(rows, func(r authstore.Revoked) bool { return r.ID == l.ObjectID }) {
				rows = append(rows, authstore.Revoked{ID: l.ObjectID, NotAfter: l.NotAfter, RevokedAt: now.Unix()})
			}
		}
		mark := migrationMarker{Head: hex.EncodeToString(head), IDs: []string{}}
		for _, d := range reissue {
			mark.IDs = append(mark.IDs, d.ID)
		}
		mb, err := json.Marshal(mark)
		if err != nil {
			return err
		}
		err = as.Update(ctx, "owner migrate: permissions of the old owner revoked", func(tx *authstore.Tx) error {
			if tx.Before.Seq != ready.Seq {
				return errCeremonyRaced
			}
			for _, r := range rows {
				if !tx.Before.IsRevoked(r.ID) {
					if err := tx.PutRevoked(r); err != nil {
						return err
					}
				}
			}
			return tx.PutSetting(authstore.SettingPendingMigration, mb)
		})
		if err != nil {
			if derr := deleteItem(e.nextSecret()); derr != nil {
				e.printf("Note: the new owner key could not be deleted (%v); the next owner command does.\n", derr)
			}
			return codesVoid(explainTamper(err))
		}
		if err := e.fault("migrate:revoked"); err != nil {
			return err
		}
		stopped = func(err error) error {
			return fmt.Errorf("%w. The old owner's permissions are revoked here already, and the new owner has not signed "+
				"them: run `warded owner migrate --revoke-old` again, which finishes the move. The recovery codes just "+
				"shown are void: destroy them", err)
		}
		if err := oldOwner.RecordRevoked(rows, now.Unix()); err != nil {
			return stopped(fmt.Errorf("record the revoked permissions in the keychain: %w", err))
		}
		if revocation, err = oldOwner.SignStatus(authority.Status{Issuer: old, IssuedAt: ownerkey.Timestamp(now),
			Active: []string{}, Revoked: revokeIDs}); err != nil {
			return stopped(err)
		}
		objs = append([]ownerkey.Signed{revocation}, objs...)
		if ready, err = as.Snapshot(ctx); err != nil {
			return stopped(explainTamper(err))
		}
	}
	g, err := e.gateway()
	if err != nil {
		return stopped(err)
	}
	s := &signer{as: as, snap: ready, owner: cand}
	err = e.commit(ctx, s, "owner migrated "+old+" "+y, objs, func(tx *authstore.Tx) error { // MG8
		if tx.Before.Seq != ready.Seq {
			return errors.New("another command changed the permissions meanwhile; the owner was not moved")
		}
		for _, d := range reissue {
			if a, ok := tx.Before.Agent(d.Agent); !ok || a.Status != authstore.AgentEnabled {
				return fmt.Errorf("agent %s was revoked meanwhile; the owner was not moved", d.Agent)
			}
		}
		if _, ok := tx.Before.Setting(authstore.SettingPendingMigration); ok {
			if err := tx.DeleteSetting(authstore.SettingPendingMigration); err != nil {
				return err
			}
		}
		if len(revokeIDs) > 0 {
			rb, err := json.Marshal(authstore.PendingRevocation{Status: revocation.ID,
				File: "revocation-old-owner-" + now.Format("20060102T150405Z") + ".json"})
			if err != nil {
				return err
			}
			if err := tx.PutSetting(authstore.SettingPendingRevocation, rb); err != nil {
				return err
			}
		}
		return pinRows(y, authstore.OwnerModeWarded, g)(tx)
	})
	if err != nil {
		return stopped(err)
	}
	if err := e.fault("migrate:committed"); err != nil {
		return err
	}
	// Nothing else gives the revocation out: an interruption after this
	// point must not lose it (W1 writes it after one before).
	if len(revokeIDs) > 0 {
		snap, err := as.Snapshot(ctx)
		if err != nil {
			return explainTamper(err)
		}
		if _, err := e.releaseRevocation(ctx, as, snap); err != nil {
			return err
		}
	}
	// The leaves files come from the database, which holds the re-issued
	// grants now: they are rewritten before the keychain is updated, so
	// that a crash after it leaves no agent with the old grants (a crash
	// before it is promoted by W1, which rewrites them too).
	agents := map[string]bool{}
	for _, d := range reissue {
		agents[d.Agent] = true
	}
	for _, name := range slices.Sorted(maps.Keys(agents)) {
		if err := e.writeLeaves(ctx, as, name); err != nil {
			e.printf("Note: the permission list of agent %s could not be written (%v).\n", name, err)
		}
	}
	fileErr, err := e.promoteAfter(ctx, as, y, candItem) // MG9, MG10
	if err != nil {
		return err
	}
	e.printf("Moved the owner of this gateway from %s to %s.\n", old, y)
	if len(newIDs) > 0 {
		e.printf("Signed again: %s; the agents keep working.\n", plural(len(newIDs), "permission", "permissions"))
	} else {
		e.println("Signed again: no permission. Your agents can do nothing until you grant them new ones: `warded agent " +
			"grant NAME`.")
	}
	if len(dead) > 0 {
		e.printf("Not moved: %s that did not count any more (%s). Check each agent before you grant them again with `warded "+
			"agent grant NAME`:\n", plural(len(dead), "permission", "permissions"), whyDead)
		for _, d := range dead {
			e.printf("  %s\n", e.moveLine(d))
		}
	}
	if ended > 0 {
		e.printf("Not moved: %s that ended while the dialogs were open.\n", plural(ended, "permission", "permissions"))
	}
	if len(boundStay) > 0 {
		e.printf("Stay signed by the old owner and stop counting here: %s bound to agreements (make the agreements "+
			"again with the new owner).\n", plural(len(boundStay), "permission", "permissions"))
	}
	if len(consentsStay) > 0 {
		e.printf("Stay: %s, which lapse within 7 days.\n", plural(len(consentsStay), "consent delegation", "consent delegations"))
	}
	if boundGone+consentsGone > 0 {
		e.printf("Revoked and not signed again: %s bound to agreements, %s.\n", plural(boundGone, "permission", "permissions"),
			plural(consentsGone, "consent delegation", "consent delegations"))
	}
	for _, a := range lost {
		e.printf("The agreement %s with %s is INVALID (E_REVOKED) for anyone who gets the revocation status: make it "+
			"again with the new owner.\n", a.h.title(), a.with)
	}
	if fileErr != nil {
		return e.kelNotWritten(fileErr)
	}
	e.printf("Key events of the new owner: %s. Send it, and `warded agreement bundle` for each new agreement, to the "+
		"people who hold your permissions; copy `warded owner log export` off this computer.\n", KELPath(e.DataDir))
	return nil
}
