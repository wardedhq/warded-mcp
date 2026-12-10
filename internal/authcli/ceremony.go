// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"context"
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
	"github.com/wardedhq/warded/protocol/verifier"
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

// checkKELBytes is the byte budget of a rotation (I16): the log with the
// new event, signed by the codes and the new key, must fit.
func (e *Env) checkKELBytes(k *ownerkey.KEL, payload canonical.Value, codes []recovery.Secret, st *ownerkey.State) error {
	keys := make([]string, 0, len(codes)+1)
	for _, c := range codes {
		keys = append(keys, c.DIDKey())
	}
	n := k.SizeWith(payload, append(keys, st.Key()))
	if n > ownerkey.MaxKELBytes {
		return fmt.Errorf("%w: with this rotation they would take %s, more than a request can carry (%d KiB); nothing "+
			"was signed. Let some permissions end first (fewer seals), or move to a new identity with `warded owner "+
			"migrate --from-warded`", ownerkey.ErrKELFull, sizeText(n), ownerkey.MaxKELBytes>>10)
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
	next := e.nextSecret()
	if err := ownerkey.WriteItem(next, item); err != nil {
		return fmt.Errorf("save the new owner key: %w; nothing was changed", err)
	}
	if err := e.fault("init:candidate"); err != nil {
		return err
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return err
	}
	s := &signer{as: as, snap: snap, owner: ownerkey.Load(scratch(), item)}
	err = e.commit(ctx, s, "owner created", []ownerkey.Signed{inception}, func(tx *authstore.Tx) error {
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
	if err := e.promoteAfter(ctx, as, x); err != nil {
		return err
	}
	e.printf("Created your owner identity %s.\n", x)
	e.printf("Its key stays in your keychain and is used only by terminal commands; %d of your %d recovery codes, "+
		"kept by you, rotate or recover it.\n", m, n)
	e.printf("Key events: %s. Copy it, and `warded owner log export`, off this computer.\n", KELPath(e.DataDir))
	e.printf("This gateway's identity is %s.\n", g)
	return nil
}

// promoteAfter promotes the candidate of a ceremony just committed, and
// rewrites owner-kel.json.
func (e *Env) promoteAfter(ctx context.Context, as *authstore.Store, x string) error {
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	o, err := ownerkey.Promote(e.ownerSecret(), e.nextSecret())
	if err != nil {
		return fmt.Errorf("the ceremony is recorded, but the keychain could not be updated (%w); the next owner "+
			"command finishes it", err)
	}
	if err := o.Sync(snap, e.now().Unix()); err != nil {
		e.printf("Note: the keychain could not record the signing-log head (%v); the next owner command does.\n", err)
	}
	if err := e.fault("promoted"); err != nil {
		return err
	}
	if err := e.writeKEL(snap, x); err != nil {
		e.printf("Note: %v.\n", err)
	}
	return nil
}

// reuseWarded pins the did:warded identity of a kept item (U1–U4).
func (e *Env) reuseWarded(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, g string, replace bool,
	it ownerkey.Item, kelFile string) error {
	x, old := it.IdentityDID(), snap.Owner()
	path := kelFile
	if path == "" {
		path = KELPath(e.DataDir)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("your keychain holds the owner identity %s from an earlier install, and its key events "+
			"cannot be read (%v): give your latest %s with --kel FILE; nothing was changed", x, err, KELFile)
	}
	envs, err := ownerkey.ParseKELFile(data)
	if err != nil {
		return fmt.Errorf("%s: %w; nothing was changed", path, err)
	}
	k, err := ownerkey.NewKEL(x, envs)
	if err != nil {
		return err
	}
	if err := k.Check(); err != nil { // U1, U2
		return fmt.Errorf("%s: %w", path, err)
	}
	if k.Current() != ownerkey.KeyOf(it) { // U3
		return ownerkey.ErrKeyNotCurrent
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
		return errLogBehind
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return err
	}
	objs := missingEvents(snap, x, k)
	s := &signer{as: as, snap: snap, owner: o}
	err = e.commit(ctx, s, "owner created (reused from the keychain)", objs, func(tx *authstore.Tx) error {
		if err := pinRows(x, authstore.OwnerModeWarded, g)(tx); err != nil {
			return err
		}
		return dropOwnerDelegations(tx, old)
	})
	if err != nil {
		return err
	}
	if snap, err = as.Snapshot(ctx); err == nil {
		if err := e.writeKEL(snap, x); err != nil {
			e.printf("Note: %v.\n", err)
		}
	}
	e.printf("Reusing your owner identity %s. Its key stays in your keychain and is used only by terminal commands.\n", x)
	e.printf("This gateway's identity is %s.\n", g)
	return nil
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
	switch {
	case o.abandon && !pending:
		return errors.New("no rotation is prepared: there is nothing to abandon")
	case o.abandon:
		return e.abandonRotation(ctx, as, pb)
	case pending && o.any():
		return usagef("a rotation is already prepared: run `warded owner rotate` with no option to finish it, or " +
			"`warded owner rotate --abandon`")
	case pending:
		return e.finishRotation(ctx, as, snap, pb)
	}
	owner, k, err := e.wardedOwner(snap)
	if err != nil {
		return err
	}
	return e.rotate(ctx, as, snap, owner, k, o)
}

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
		if o.log != "" {
			if cp, err = readLogCopy(o.log, x, k, snap.Log, true); err != nil {
				return err
			}
		}
		e.printDeclared(snap, x, declared, cp, now.Unix())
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
	var seals []string
	var sealed []ownerkey.Statement
	if len(declared) > 0 {
		src := ownerkey.LogStatements(snap)
		if o.compromised {
			src = nil
			if cp != nil {
				src = cp.confirmed
			}
		}
		revokedHere := func(id string) bool { return snap.IsRevoked(id) || owner.IsRevoked(id) }
		if seals, sealed, err = ownerkey.SelectSeals(x, declared, src, heldDelegations(snap, x), revokedHere,
			now.Unix()); err != nil {
			return err
		}
	}
	payload := ownerkey.RotationPayload(x, tip, st, nonce, declared, seals)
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
	return e.prepareAndCommit(ctx, as, x, cand, payload, codes, variant, sealed, remainder, nil)
}

// printDeclared lists the statements of the keys a rotation declares,
// confirmed or not by an off-host copy of the signing log.
func (e *Env) printDeclared(snap *authstore.Snapshot, x string, declared []string, cp *logCopy, now int64) {
	list := declaredStatements(snap, x, declared, now)
	e.printf("This rotation declares %s compromised:\n", plural(len(declared), "key", "keys"))
	for _, k := range declared {
		e.printf("  %s\n", k)
	}
	if len(list) == 0 {
		e.println("No statement of those keys in this computer's signing log still matters.")
		return
	}
	e.println("Statements of those keys in this computer's signing log:")
	for _, s := range list {
		mark := "NOT confirmed by a copy of the log: it stops counting"
		if cp != nil && cp.ids[s.ID] {
			mark = "confirmed: it keeps counting (sealed)"
		}
		e.printf("  %s: %s\n", statementLine(s), mark)
	}
}

// prepareAndCommit is R5 to R11: the candidate item, then the prepared
// payload (and prep's rows, in the same transaction), then the signature.
func (e *Env) prepareAndCommit(ctx context.Context, as *authstore.Store, x string, cand ownerkey.Item,
	payload canonical.Value, codes []recovery.Secret, variant string, sealed []ownerkey.Statement, remainder []string,
	prep func(*authstore.Tx) error) error {
	pb := canonical.Encode(payload)
	id := keylog.EventID(payload)
	if err := ownerkey.WriteItem(e.nextSecret(), cand); err != nil {
		return fmt.Errorf("save the next owner key: %w; nothing was changed", err)
	}
	if err := e.fault("rotate:candidate"); err != nil {
		return err
	}
	err := as.Update(ctx, "owner rotation prepared "+id, func(tx *authstore.Tx) error {
		if _, ok := tx.Before.PendingRotation(); ok {
			return ownerkey.ErrRotationPending
		}
		if prep != nil {
			if err := prep(tx); err != nil {
				return err
			}
		}
		return tx.PutSetting(authstore.SettingPendingRotation, pb)
	})
	if err != nil {
		return explainTamper(err)
	}
	if err := e.fault("rotate:prepared"); err != nil {
		return err
	}
	return e.commitRotation(ctx, as, x, pb, codes, variant, sealed, remainder)
}

// commitRotation is R6–R11: it signs the prepared payload pb, and only it,
// with the codes and the candidate's key.
func (e *Env) commitRotation(ctx context.Context, as *authstore.Store, x string, pb []byte, codes []recovery.Secret,
	variant string, sealed []ownerkey.Statement, remainder []string) error {
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	next := e.nextSecret()
	it, err := ownerkey.OpenItem(next)
	if err != nil {
		return fmt.Errorf("the next owner key cannot be read (%v); nothing was signed. Run `warded owner rotate` to "+
			"finish or discard the prepared rotation", err)
	}
	ev, err := ownerkey.PayloadEvent(pb)
	if err != nil {
		return err
	}
	if ownerkey.KeyOf(it) != ev.Key || it.IdentityDID() != x {
		return errors.New("the next owner key in your keychain is not the key of the prepared rotation; nothing was " +
			"signed. Discard the rotation with `warded owner rotate --abandon`")
	}
	before, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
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
		return tx.DeleteSetting(authstore.SettingPendingRotation)
	})
	if err != nil {
		return err
	}
	if err := e.fault("rotate:committed"); err != nil {
		return err
	}
	if err := e.promoteAfter(ctx, as, x); err != nil { // R9, R11
		return err
	}
	e.printRotated(ctx, as, x, ev, variant, remainder)
	return nil
}

// printRotated is the output of R11.
func (e *Env) printRotated(ctx context.Context, as *authstore.Store, x string, ev ownerkey.Event, variant string,
	remainder []string) {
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
		if k, err := ownerkey.HeldKEL(snap, x); err == nil && k.State != nil {
			var stops []string
			for _, s := range declaredStatements(snap, x, ev.Compromised, e.now().Unix()) {
				if k.State.KeyState(x, s.Key, s.Seal).Code != "" {
					stops = append(stops, statementLine(s))
				}
			}
			if len(stops) > 0 {
				e.println("These statements stop counting:")
				for _, l := range stops {
					e.printf("  %s\n", l)
				}
				e.println("Check each agent, then sign its permissions again: warded agent grant NAME --refresh")
			}
		}
	}
	if len(remainder) > 0 {
		e.printf("%s are not declared yet (at most %d per rotation): run `warded owner rotate` again to declare them.\n",
			plural(len(remainder), "earlier key", "earlier keys"), keylog.MaxCompromised)
	}
	e.printf("Recovery: %d of %d new codes, kept by you.\n", ev.Threshold, len(ev.Digests))
	e.printf("Key events: %s\n", KELPath(e.DataDir))
	e.printf("Destroy every recovery code of state %d now, used or not; send %s and `warded agreement bundle` for each "+
		"agreement to the people who hold them; copy `warded owner log export` off this computer.\n", ev.Sequence-1, KELFile)
}

// finishRotation resumes a prepared rotation at R6 with the codes of the
// current state.
func (e *Env) finishRotation(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, pb []byte) error {
	x := snap.Owner()
	ev, err := ownerkey.PayloadEvent(pb)
	if err != nil {
		return err
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return err
	}
	if err := k.Check(); err != nil {
		return err
	}
	tip := k.Tip()
	if ev.Prev != tip.ID || ev.Sequence != tip.Sequence+1 {
		return errors.New("the prepared rotation does not follow the current state of your identity: discard it with " +
			"`warded owner rotate --abandon`")
	}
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

// abandonRotation runs `warded owner rotate --abandon`.
func (e *Env) abandonRotation(ctx context.Context, as *authstore.Store, pb []byte) error {
	id := "(unreadable)"
	if ev, err := ownerkey.PayloadEvent(pb); err == nil {
		id = ev.ID
	}
	e.println("If any recovery code already signed this rotation in a process that may have survived (for example a " +
		"crash dump), finish it instead with `warded owner rotate`: a second rotation from the same state is a fork that " +
		"freezes your identity.")
	if err := e.ConfirmCode("To discard the prepared rotation"); err != nil {
		return err
	}
	err := as.Update(ctx, "owner rotation abandoned "+id, func(tx *authstore.Tx) error {
		return tx.DeleteSetting(authstore.SettingPendingRotation)
	})
	if err != nil {
		return explainTamper(err)
	}
	if err := deleteItem(e.nextSecret()); err != nil {
		e.printf("Note: the next owner key could not be deleted (%v); the next owner command does.\n", err)
	}
	e.println("Discarded the prepared rotation: the recovery codes it showed are void; your current codes still count.")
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
	envs := heldEnvelopes(snap, x)
	for _, b := range file {
		if !slices.ContainsFunc(envs, func(h []byte) bool { return bytes.Equal(h, b) }) {
			envs = append(envs, b)
		}
	}
	k, err := ownerkey.NewKEL(x, envs) // RC1
	if err != nil {
		return err
	}
	if k.Result.Verdict != keylog.Valid {
		for _, l := range kelReportLines(k) {
			e.println(l)
		}
	}
	if err := k.Check(); err != nil {
		return err
	}
	it, ierr := ownerkey.OpenItem(e.ownerSecret()) // RC3
	replacing := false
	switch {
	case errors.Is(ierr, ownerkey.ErrNoOwner):
	case ierr == nil && it.IdentityDID() == x && ownerkey.KeyOf(it) != k.Current():
		replacing = true
	case ierr == nil && it.IdentityDID() == x:
		return fmt.Errorf("your keychain holds the current key of %s: there is nothing to recover. If someone else may "+
			"have used it, run `warded owner rotate --compromised`", x)
	case ierr != nil && !errors.Is(ierr, ownerkey.ErrCorrupt):
		return fmt.Errorf("read the keychain: %w", ierr)
	default:
		return errors.New("your keychain holds another owner identity for this data directory: remove it with " +
			"`warded reset --forget-owner` first; nothing was changed")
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
	case replacing:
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
	var seals []string
	var sealed []ownerkey.Statement
	if cp != nil {
		if seals, sealed, err = ownerkey.SelectSeals(x, declared, cp.confirmed, heldDelegations(snap, x), snap.IsRevoked,
			e.now().Unix()); err != nil {
			return err
		}
	}
	payload := ownerkey.RotationPayload(x, tip, st, nonce, declared, seals)
	if err := e.checkKELBytes(k, payload, codes, st); err != nil {
		return err
	}
	if err := e.showCodes(ctx, x, tip.Sequence+1, st); err != nil {
		return err
	}
	head, ln := snap.LogHead()
	cand, err := ownerkey.NewItemV2(x, st.Seed, head, uint32(ln), nil)
	if err != nil {
		return err
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return err
	}
	held := map[string]bool{}
	for _, ke := range snap.KeyEventsOf(x) {
		held[ke.ID] = true
	}
	owner := snap.Owner()
	prep := func(tx *authstore.Tx) error {
		if tx.Before.Owner() != owner {
			return errors.New("the owner changed during the command; nothing was changed")
		}
		if err := pinRows(x, authstore.OwnerModeWarded, g)(tx); err != nil {
			return err
		}
		for _, ev := range k.Events {
			if !held[ev.ID] {
				if err := tx.PutKeyEvent(authstore.KeyEvent{ID: ev.ID, Identity: x, Bytes: ev.Bytes}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := e.prepareAndCommit(ctx, as, x, cand, payload, codes, "recover", sealed, remainder, prep); err != nil {
		return err
	}
	if owner == "" {
		e.printf("This gateway's identity is %s. Permissions granted by an earlier install name that install's gateway, "+
			"not this one: add your agents again here.\n", g)
	}
	return nil
}

// kelReportLines describes a key event log that is not VALID.
func kelReportLines(k *ownerkey.KEL) []string {
	out := []string{fmt.Sprintf("The key events of %s are %s (%s).", k.X, k.Result.Verdict, k.Code())}
	r := k.Report
	if r.Fork != nil {
		out = append(out, fmt.Sprintf("They fork at sequence %d: someone holds enough recovery codes of an earlier "+
			"state.", *r.Fork))
	}
	if k.State != nil && k.State.HasGap() {
		out = append(out, "Some events are missing: import the missing events first.")
	}
	return out
}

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
	as, snap, err := e.ownerSnapshot(ctx)
	if err != nil {
		return err
	}
	if snap, err = e.resolveCeremony(ctx, as, snap); err != nil {
		return err
	}
	if _, ok := snap.PendingRotation(); ok {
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
	oldOwner, err := ownerkey.Open(e.ownerSecret()) // MG1 (W1–W3)
	if errors.Is(err, ownerkey.ErrNoOwner) {
		return fmt.Errorf("the key of this gateway's owner %s is not in your keychain; see docs/authority.md#recovery", old)
	}
	if err != nil {
		return fmt.Errorf("load the owner identity: %w", err)
	}
	if oldOwner.Issuer() != old || oldOwner.Warded() != o.fromWarded {
		return ownerkey.ErrOwnerItem
	}
	now := e.now()
	if err := oldOwner.Sync(snap, now.Unix()); err != nil {
		if errors.Is(err, ownerkey.ErrLogBehind) {
			return errLogBehind
		}
		return err
	}
	canSign := true
	if o.fromWarded {
		k, err := ownerkey.HeldKEL(snap, old)
		canSign = err == nil && k.Check() == nil && k.Current() == oldOwner.KeyDID()
	}
	var reissue, bound, consents []authstore.Delegation // MG2
	for _, d := range snap.Delegations {
		if d.Issuer != old || d.NotAfter < now.Unix() || snap.IsRevoked(d.ID) || oldOwner.IsRevoked(d.ID) {
			continue
		}
		switch a, ok := snap.AgentByDID(d.Audience); {
		case d.Kind == authstore.KindConsent:
			consents = append(consents, d)
		case d.Agreement != "" || d.Origin == authstore.OriginAgreement:
			bound = append(bound, d)
		case ok && a.Status == authstore.AgentEnabled && d.Origin == authstore.OriginSigned:
			reissue = append(reissue, d)
		}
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
	if err := e.secretsAvailable(); err != nil {
		return err
	}
	e.println("Before moving, consider `warded evidence export`: an evidence pack names one owner.")
	body := fmt.Sprintf("Move the owner of this gateway from %s to a new did:warded identity created on this computer?\n\n"+
		"- %s in force are signed again by the new identity, with the same chats, actions and end;\n"+
		"- %s bound to an agreement stay signed by the old owner: they stop counting here, as the agreement names it;\n"+
		"- %s stay: they lapse at most 7 days after their last renewal, as the old owner can no longer renew them;\n"+
		"- agreements that name the old owner are unchanged;\n"+
		"- the old owner key will be deleted from this computer.", old,
		plural(len(reissue), "permission", "permissions"), plural(len(bound), "permission", "permissions"),
		plural(len(consents), "consent delegation", "consent delegations"))
	switch {
	case o.revokeOld && canSign:
		body += fmt.Sprintf("\n- the old owner signs a status revoking every permission it issued that has not ended (%d).",
			len(revokeIDs))
	case o.revokeOld:
		body += "\n- the old owner's key is not current any more: no revocation can be signed with it."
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
	var objs []ownerkey.Signed
	var revocation ownerkey.Signed
	if len(revokeIDs) > 0 { // MG5: the revoked rows first
		var rows []authstore.Revoked
		for _, l := range ownerkey.Unexpired(snap, now.Unix()) {
			if slices.Contains(revokeIDs, l.ObjectID) && !slices.ContainsFunc(rows, func(r authstore.Revoked) bool { return r.ID == l.ObjectID }) {
				rows = append(rows, authstore.Revoked{ID: l.ObjectID, NotAfter: l.NotAfter, RevokedAt: now.Unix()})
			}
		}
		err := as.Update(ctx, "owner migrate: permissions of the old owner revoked", func(tx *authstore.Tx) error {
			for _, r := range rows {
				if !tx.Before.IsRevoked(r.ID) {
					if err := tx.PutRevoked(r); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return explainTamper(err)
		}
		if err := oldOwner.RecordRevoked(rows, now.Unix()); err != nil {
			return fmt.Errorf("record the revoked permissions in the keychain: %w", err)
		}
		if revocation, err = oldOwner.SignStatus(authority.Status{Issuer: old, IssuedAt: ownerkey.Timestamp(now),
			Active: []string{}, Revoked: revokeIDs}); err != nil {
			return err
		}
		objs = append(objs, revocation)
	}
	oldItem := oldOwner.Item()
	candItem, err := ownerkey.NewItemV2(y, st.Seed, oldItem.LogHead, oldItem.LogLen, nil) // MG7
	if err != nil {
		return err
	}
	next := e.nextSecret()
	cand := ownerkey.Load(scratch(), candItem)
	objs = append(objs, inception)
	var newIDs []string
	for _, d := range reissue { // MG6
		nn, err := ownerkey.Nonce(e.Rand)
		if err != nil {
			return err
		}
		nd, err := ownerkey.Reissue(d.Bytes, y, nn, ownerkey.Timestamp(now))
		if err != nil {
			return fmt.Errorf("permission %s cannot be signed again: %w; nothing was changed", shortID(d.ID), err)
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
	for _, s := range objs {
		if s.Kind != authstore.LogDelegation {
			continue
		}
		res, err := verifier.CheckLink(s.Bytes, [][]byte{renewal.Bytes}, [][]byte{inception.Bytes}, ownerkey.Timestamp(now))
		if err != nil || res.Verdict != verifier.Valid || res.DelegationRevocation == nil || *res.DelegationRevocation != "fresh" {
			return fmt.Errorf("internal error: a permission signed again does not check (%s %s); nothing was released",
				res.Verdict, deref(res.Error))
		}
	}
	if err := ownerkey.WriteItem(next, candItem); err != nil {
		return fmt.Errorf("save the new owner key: %w; nothing was changed", err)
	}
	if err := e.fault("migrate:candidate"); err != nil {
		return err
	}
	g, err := e.gateway()
	if err != nil {
		return err
	}
	snap, err = as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	s := &signer{as: as, snap: snap, owner: cand}
	if err := e.commit(ctx, s, "owner migrated "+old+" "+y, objs, pinRows(y, authstore.OwnerModeWarded, g)); err != nil { // MG8
		return err
	}
	if err := e.fault("migrate:committed"); err != nil {
		return err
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
	if err := e.promoteAfter(ctx, as, y); err != nil { // MG9, MG10
		return err
	}
	e.printf("Moved the owner of this gateway from %s to %s.\n", old, y)
	e.printf("Signed again: %s; the agents keep working.\n", plural(len(newIDs), "permission", "permissions"))
	if len(bound) > 0 {
		e.printf("Stay signed by the old owner and stop counting here: %s bound to agreements (make the agreements "+
			"again with the new owner).\n", plural(len(bound), "permission", "permissions"))
	}
	if len(consents) > 0 {
		e.printf("Stay: %s, which lapse within 7 days.\n", plural(len(consents), "consent delegation", "consent delegations"))
	}
	if len(revokeIDs) > 0 {
		dir := filepath.Join(filepath.Dir(e.DataDir), "statuses")
		path := filepath.Join(dir, "revocation-old-owner-"+now.Format("20060102T150405Z")+".json")
		err := os.MkdirAll(dir, 0o700)
		if err == nil {
			err = writeNew(path, revocation.Bytes)
		}
		if err != nil {
			e.printf("The revocation status could not be written (%v). It is stored here; `warded owner log export` copies it.\n", err)
		} else {
			e.printf("Revocation status of the old owner: %s; give it to everyone who holds its permissions.\n", path)
		}
	}
	e.printf("Key events of the new owner: %s. Send it, and `warded agreement bundle` for each new agreement, to the "+
		"people who hold your permissions; copy `warded owner log export` off this computer.\n", KELPath(e.DataDir))
	return nil
}
