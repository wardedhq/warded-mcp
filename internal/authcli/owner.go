// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded/protocol/identity"
)

// errLogBehind is shown when the database's signing log is behind the
// keychain's.
var errLogBehind = errors.New("refusing to sign: this database's owner signing log is older than the one recorded " +
	"in your keychain (it was probably restored from a backup). Signing now could make a permission you revoked " +
	"count again. Restore the latest database, or see docs/authority.md#recovery")

// errLogBehindWarded is errLogBehind for a did:warded owner held here, which
// can also go on without that database: its key events are in
// owner-kel.json, and what it revoked is in its keychain item.
var errLogBehindWarded = fmt.Errorf("%w. Without the latest database, `warded reset` then `warded owner init "+
	"--warded` starts again with the same identity", errLogBehind)

// signer is an owner identity checked against the database, ready to sign.
type signer struct {
	as    *authstore.Store
	snap  *authstore.Snapshot
	owner *ownerkey.Owner
}

// errChanged: a command that does not take the owner lock (`agent revoke`
// disables the agent at once) changed the permissions while this one waited
// for an answer.
var errChanged = fmt.Errorf("the permissions or the agents changed while this command waited for you: %w", ownerkey.ErrRaced)

// unchanged refuses, in the transaction that records what s signed, when
// the authority data is not what it was signed from: a permission revoked
// while a dialog was open would be listed as active, or an agent revoked
// meanwhile would get new ones.
func (s *signer) unchanged(tx *authstore.Tx) error {
	if tx.Before.Seq != s.snap.Seq {
		return errChanged
	}
	return nil
}

// unchangedFor is unchanged for a command that signs for the agent name.
func (s *signer) unchangedFor(tx *authstore.Tx, name string) error {
	if a, ok := tx.Before.Agent(name); !ok || a.Status != authstore.AgentEnabled {
		return errChanged
	}
	return s.unchanged(tx)
}

// openSigner loads the owner key of a local-key install and checks it
// against the database's signing log (moving the keychain head forward
// after a crash). It refuses when the database is behind.
func (e *Env) openSigner(ctx context.Context) (*signer, error) {
	as, err := e.authStore()
	if err != nil {
		return nil, err
	}
	snap, enabled, err := e.snapshot(ctx, as)
	if err != nil {
		return nil, err
	}
	if !enabled || snap.Owner() == "" {
		return nil, errors.New("no owner identity is set up yet: run `warded owner init` (or `warded agent add NAME`) first")
	}
	if snap, err = e.resolveCeremony(ctx, as, snap); err != nil { // W1
		return nil, err
	}
	if note := interruptedMigration(snap); note != "" {
		e.printf("Note: %s.\n", note)
	}
	if snap.OwnerMode() == authstore.OwnerModeWarded {
		o, _, err := e.signerFor(ctx, as, snap) // W2–W6
		if err != nil {
			return nil, err
		}
		return &signer{as: as, snap: snap, owner: o}, nil
	}
	if snap.OwnerMode() != authstore.OwnerModeKey {
		return nil, fmt.Errorf("your owner identity is external (%s): this computer cannot sign for it. "+
			"Sign permissions with your own tool and add them with `warded agent enroll`", snap.Owner())
	}
	o, err := ownerkey.Open(e.ownerSecret())
	if errors.Is(err, ownerkey.ErrNoOwner) {
		return nil, fmt.Errorf("the key of this gateway's owner identity (%s) is not in your keychain; "+
			"see docs/authority.md#recovery", snap.Owner())
	}
	if err != nil {
		return nil, fmt.Errorf("load the owner identity: %w", err)
	}
	if o.Issuer() != snap.Owner() {
		return nil, fmt.Errorf("the owner identity in your keychain (%s) is not this gateway's owner (%s)", o.Issuer(), snap.Owner())
	}
	if err := o.Sync(snap, e.now().Unix()); err != nil {
		if errors.Is(err, ownerkey.ErrLogBehind) {
			return nil, errLogBehind
		}
		return nil, fmt.Errorf("check the owner signing log: %w", err)
	}
	return &signer{as: as, snap: snap, owner: o}, nil
}

// commit records signed objects (and rows) and reports a keychain head
// that could not be saved, which is safe.
func (e *Env) commit(ctx context.Context, s *signer, detail string, objs []ownerkey.Signed, rows func(*authstore.Tx) error) error {
	headErr, err := s.owner.Commit(ctx, s.as, detail, e.now().Unix(), objs, rows)
	switch {
	case errors.Is(err, ownerkey.ErrLogBehind) && s.owner.Warded():
		return errLogBehindWarded
	case errors.Is(err, ownerkey.ErrLogBehind):
		return errLogBehind
	case err != nil:
		return explainTamper(err)
	case headErr != nil:
		e.printf("Note: the keychain could not record the new signing-log head (%v); the next owner command does.\n", headErr)
	}
	return nil
}

func pinRows(owner, mode, gateway string) func(*authstore.Tx) error {
	return func(tx *authstore.Tx) error {
		for k, v := range map[string]string{authstore.SettingOwner: owner, authstore.SettingOwnerMode: mode,
			authstore.SettingGateway: gateway} {
			if err := tx.PutSetting(k, []byte(v)); err != nil {
				return err
			}
		}
		return nil
	}
}

// initOpts are the options of `owner init`.
type initOpts struct {
	counts
	did, kel        string
	replace, warded bool
}

func parseInit(args []string) (initOpts, error) {
	var o initOpts
	usage := usagef("usage: warded owner init [--did DID | --warded [--codes N] [--threshold M] [--kel FILE]] [--replace]")
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--did", "--kel":
			if i+1 >= len(args) {
				return o, usagef("%s needs a value", args[i])
			}
			if args[i] == "--did" {
				o.did = args[i+1]
			} else {
				o.kel = args[i+1]
			}
			i++
		case "--replace":
			o.replace = true
		case "--warded":
			o.warded = true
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
	switch {
	case o.did != "" && o.warded:
		return o, usagef("--did pins an identity held elsewhere; --warded creates one here: choose one")
	case !o.warded && (o.codesSet || o.thresholdSet || o.kel != ""):
		return o, usagef("--codes, --threshold and --kel go with --warded")
	case o.did != "":
		if _, err := identity.ValidateDIDKey(o.did); err != nil && !identity.IsDIDWarded(o.did) {
			return o, usagef("%q is neither a did:key nor a did:warded identity", o.did)
		}
	}
	if o.warded {
		if _, _, err := o.resolve(3, 2); err != nil {
			return o, err
		}
	}
	return o, nil
}

// OwnerInit runs `warded owner init [--did DID | --warded ...] [--replace]`.
func (e *Env) OwnerInit(ctx context.Context, args []string) error {
	o, err := parseInit(args)
	if err != nil {
		return err
	}
	did, replace := o.did, o.replace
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
	if snap, err = e.resolveCeremony(ctx, as, snap); err != nil { // W1
		return err
	}
	old := snap.Owner()
	if old != "" && !replace {
		return fmt.Errorf("this gateway already has an owner (%s); add --replace to change it", old)
	}
	g, err := e.gateway()
	if err != nil {
		return err
	}
	if _, ok := snap.PendingRotation(); ok {
		return ownerkey.ErrRotationPending
	}
	if did != "" {
		return e.pinDID(ctx, as, snap, did, g)
	}
	if o.warded {
		return e.ownerInitWarded(ctx, as, snap, g, replace, o.counts, o.kel)
	}
	_, err = e.ensureLocalOwner(ctx, as, snap, g, replace, "")
	return err
}

// pinDID pins an external owner (DID-only mode).
func (e *Env) pinDID(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, did, g string) error {
	old := snap.Owner()
	if old == did {
		// Its key can be missing here for good (a recovery that was
		// abandoned, a lost keychain) while it is held elsewhere.
		it, err := ownerkey.OpenItem(e.ownerSecret())
		if snap.OwnerMode() == authstore.OwnerModeWarded &&
			(errors.Is(err, ownerkey.ErrNoOwner) || err == nil && it.IdentityDID() != did) {
			return e.pinHeldElsewhere(ctx, as, did)
		}
		e.printf("%s is already the owner of this gateway.\n", did)
		return nil
	}
	if snap.OwnerMode() == authstore.OwnerModeWarded {
		if err := e.keepKeyEvents(ctx, as, snap); err != nil {
			return err
		}
	}
	body := fmt.Sprintf("Pin %s as the owner of this gateway? Permissions signed by that identity will be accepted here.", did)
	if old != "" {
		body += fmt.Sprintf("\n\nThis replaces the current owner %s: the permissions it signed stop counting here, "+
			"and existing agents need new permissions.", old)
	}
	if err := e.Approve(ctx, "warded: pin an owner?", body); err != nil {
		return err
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return err
	}
	err := as.Update(ctx, "owner pinned (external)", func(tx *authstore.Tx) error {
		if err := pinRows(did, authstore.OwnerModeDID, g)(tx); err != nil {
			return err
		}
		return dropOwnerDelegations(tx, old)
	})
	if err != nil {
		return explainTamper(err)
	}
	e.printf("Pinned %s as the owner of this gateway. No key for it is on this computer:\n", did)
	e.println("permissions are signed with your own tool and added with `warded agent enroll NAME FILE`.")
	e.printf("This gateway's identity is %s.\n", g)
	if identity.IsDIDWarded(did) {
		e.println("Next, import its key events: warded owner kel import FILE")
	}
	if old != "" {
		e.println("Existing agents need new permissions from the new owner.")
	}
	return nil
}

// pinHeldElsewhere makes the did:warded owner did, whose key is not in this
// keychain, an external owner. Its permissions stay.
func (e *Env) pinHeldElsewhere(ctx context.Context, as *authstore.Store, did string) error {
	body := fmt.Sprintf("Use %s, your owner, as an identity whose key is held elsewhere? This computer has no key for it. "+
		"The permissions it signed keep counting here; new ones are signed with your own tool.", did)
	if err := e.Approve(ctx, "warded: pin an owner?", body); err != nil {
		return err
	}
	err := as.Update(ctx, "owner pinned (external)", func(tx *authstore.Tx) error {
		if _, ok := tx.Before.PendingRotation(); ok || tx.Before.Owner() != did {
			return errors.New("the owner changed during the command; nothing was changed")
		}
		return tx.PutSetting(authstore.SettingOwnerMode, []byte(authstore.OwnerModeDID))
	})
	if err != nil {
		return explainTamper(err)
	}
	e.printf("%s is now an external owner of this gateway. Permissions are signed with your own tool and added with "+
		"`warded agent enroll NAME FILE`; its key events, with `warded owner kel import FILE`.\n", did)
	return nil
}

// keepKeyEvents makes sure that owner-kel.json holds the key events of the
// owner held here, before another owner replaces it: no command rewrites the
// file for an earlier owner, whose key and recovery codes are of no use
// without its last event.
// When the file shows a fork instead, storing it as evidence is offered first.
func (e *Env) keepKeyEvents(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) error {
	x := snap.Owner()
	if !KELFileLacks(e.DataDir, x, heldEnvelopes(snap, x)) {
		return nil
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err == nil {
		err = e.checkKELFile(k)
	}
	if isFork(err) {
		if snap, err = e.fileForkAgain(ctx, as, snap); err != nil {
			return fmt.Errorf("the owner was not changed: %w", err)
		}
		if k, err = ownerkey.HeldKEL(snap, x); err == nil {
			err = e.checkKELFile(k)
		}
	}
	if err == nil {
		err = e.repairKEL(k)
	}
	if err != nil {
		return fmt.Errorf("only this computer's database holds the latest key events of %s, and %s could not be written "+
			"(%w). Without them, neither its key nor its recovery codes can be used again; nothing was changed", x,
			KELPath(e.DataDir), err)
	}
	return nil
}

// dropOwnerDelegations removes the delegations a replaced owner issued.
func dropOwnerDelegations(tx *authstore.Tx, owner string) error {
	if owner == "" {
		return nil
	}
	for _, d := range tx.Before.Delegations {
		if d.Issuer == owner && d.Origin != authstore.OriginAgreement {
			if err := tx.DeleteDelegation(d.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// ensureLocalOwner creates (or reuses) the local owner identity and pins
// it. lead, when set, is the terminal-code prompt of the calling command
// (agent add), which then covers the owner creation too.
func (e *Env) ensureLocalOwner(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, g string,
	replace bool, lead string) (*ownerkey.Owner, error) {
	old := snap.Owner()
	ss := e.ownerSecret()
	existing, err := ownerkey.Open(ss)
	switch {
	case err == nil && existing.Warded():
		return nil, fmt.Errorf("your keychain holds the did:warded owner %s from an earlier install: reuse it with "+
			"`warded owner init --warded`, or remove it with `warded reset --forget-owner`", existing.Issuer())
	case err == nil && existing.Issuer() == old && snap.OwnerMode() == authstore.OwnerModeKey:
		e.printf("%s is already the owner of this gateway.\n", old)
		return existing, nil
	case err != nil && !errors.Is(err, ownerkey.ErrNoOwner):
		return nil, fmt.Errorf("read the keychain: %w", err)
	}
	if old != "" && snap.OwnerMode() == authstore.OwnerModeKey {
		return nil, fmt.Errorf("this gateway's owner %s has its key in the keychain of an earlier setup; "+
			"replacing it is not supported in this version (see docs/authority.md#recovery)", old)
	}
	if len(snap.Log) != 0 && (existing == nil || !logChainsFrom(snap, existing)) {
		return nil, errors.New("this database holds the signing log of another owner identity; " +
			"see docs/authority.md#recovery")
	}
	if replace && old != "" {
		body := fmt.Sprintf("Make a key on this computer the owner of this gateway, instead of %s? "+
			"The permissions %s signed stop counting here, and existing agents need new permissions.", old, old)
		if err := e.Approve(ctx, "warded: replace the owner?", body); err != nil {
			return nil, err
		}
	}
	o := existing
	if o != nil {
		e.printf("An owner identity from an earlier install is in your keychain (%s, %d revoked permissions).\n",
			o.Issuer(), len(o.Item().Revoked))
		e.println("Reuse it? Its revoked permissions stay revoked.")
		if !replace || old == "" {
			reuse := "To reuse it"
			if lead != "" {
				reuse = lead + " with it"
			}
			if err := e.ConfirmCode(reuse); err != nil {
				return nil, err
			}
		}
		if len(snap.Log) == 0 {
			o.Adopt()
		} else if err := o.Sync(snap, e.now().Unix()); err != nil {
			return nil, errLogBehind
		}
	} else {
		if lead == "" {
			lead = "To create your owner identity"
		}
		if !replace || old == "" {
			if err := e.ConfirmCode(lead); err != nil {
				return nil, err
			}
		}
		if err := agentkey.EnsureDir(e.DataDir); err != nil {
			return nil, err
		}
		if o, err = ownerkey.Create(ss, e.Rand); err != nil {
			return nil, fmt.Errorf("create the owner identity: %w", err)
		}
	}
	if err := authstore.Enable(ctx, e.Store); err != nil {
		return nil, err
	}
	s := &signer{as: as, snap: snap, owner: o}
	err = e.commit(ctx, s, "owner pinned (key in the keychain)", nil, func(tx *authstore.Tx) error {
		if err := pinRows(o.Issuer(), authstore.OwnerModeKey, g)(tx); err != nil {
			return err
		}
		return dropOwnerDelegations(tx, old)
	})
	if err != nil {
		return nil, err
	}
	if existing != nil {
		e.printf("Reusing your owner identity %s. Its key stays in your keychain and is used only by terminal commands.\n", o.Issuer())
	} else {
		e.printf("Created your owner identity %s. Its key stays in your keychain and is used only by terminal commands.\n", o.Issuer())
	}
	e.printf("This gateway's identity is %s.\n", g)
	return o, nil
}

// logChainsFrom reports whether the database log continues the keychain's.
func logChainsFrom(snap *authstore.Snapshot, o *ownerkey.Owner) bool {
	return o.CheckLog(snap) == nil
}

// OwnerShow runs `warded owner show` (database only, never the key).
func (e *Env) OwnerShow(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return usagef("owner show takes no arguments")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	if snap.Owner() == "" {
		e.println("No owner identity is set up. Create one with `warded owner init` (or `warded agent add NAME`).")
		return nil
	}
	g, err := e.gateway()
	if err != nil {
		return err
	}
	where := "key in your keychain; terminal commands only"
	capacity := ownerkey.Capacity
	switch snap.OwnerMode() {
	case authstore.OwnerModeDID:
		where = "external identity; this computer holds no key for it"
	case authstore.OwnerModeWarded:
		where, capacity = "rotatable; its key in your keychain; terminal commands only", ownerkey.CapacityV2
	}
	now := e.now()
	e.printf("Owner:                 %s (%s)\n", snap.Owner(), where)
	e.printf("Gateway:               %s\n", g)
	if c := snap.Gateway(); c != "" && c != g {
		e.printf("WARNING:               the stored gateway identity %s does not match this install's\n", c)
	}
	if snap.OwnerMode() == authstore.OwnerModeWarded {
		e.wardedShow(snap)
	}
	e.printf("Signing log:           %d entries\n", len(snap.Log))
	unexpired := 0
	for _, l := range ownerkey.Unexpired(snap, now.Unix()) {
		if d, ok := snap.Delegation(l.ObjectID); !ok || d.Issuer == snap.Owner() {
			unexpired++
		}
	}
	e.printf("Unexpired permissions: %d of %d\n", unexpired, capacity)
	if due, agent, ok := renewalDue(snap, now); ok && heldFork(snap) != nil {
		e.printf("Next renewal due:      none possible; a permission of %s goes stale at %s\n", agent,
			due.In(e.loc()).Format("2006-01-02 15:04"))
	} else if ok {
		e.printf("Next renewal due:      %s (permission of %s)\n", due.In(e.loc()).Format("2006-01-02 15:04"), agent)
	} else {
		e.println("Next renewal due:      none (permissions stay fresh until they end)")
	}
	return nil
}

// OwnerRenew runs `warded owner renew`.
func (e *Env) OwnerRenew(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return usagef("owner renew takes no arguments")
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
	now := e.now()
	st := s.owner.RenewStatus(s.snap, now)
	body := fmt.Sprintf("Re-sign the status that keeps %d active permission(s) fresh? It lists only permissions you "+
		"granted and did not revoke.", len(st.Active))
	if len(st.Revoked) > 0 {
		body += fmt.Sprintf(" It also revokes %s that you revoked here, whose revocation has not been signed yet.",
			plural(len(st.Revoked), "permission", "permissions"))
	}
	if err := e.Approve(ctx, "warded: renew permissions?", body); err != nil {
		return err
	}
	signed, err := s.owner.SignStatus(st)
	if err != nil {
		return err
	}
	if err := e.commit(ctx, s, "owner renew", []ownerkey.Signed{signed}, s.unchanged); err != nil {
		return err
	}
	if len(st.Revoked) > 0 {
		e.printf("Signed a status listing %d active permissions and %d revoked.\n", len(st.Active), len(st.Revoked))
		return nil
	}
	e.printf("Signed a status listing %d active permissions.\n", len(st.Active))
	return nil
}

// logLine is one line of `owner log export`.
type logLine struct {
	Seq          int64           `json:"seq"`
	Kind         string          `json:"kind"`
	ObjectID     string          `json:"object_id"`
	Audience     string          `json:"audience,omitempty"`
	Agent        string          `json:"agent,omitempty"`
	NotAfter     string          `json:"not_after,omitempty"`
	ObjectSHA256 string          `json:"object_sha256"`
	Prev         string          `json:"prev"`
	Head         string          `json:"head"`
	At           string          `json:"at"`
	Object       json.RawMessage `json:"object"`
}

// OwnerLogExport runs `warded owner log export --out FILE`.
func (e *Env) OwnerLogExport(ctx context.Context, args []string) error {
	if len(args) != 2 || args[0] != "--out" || args[1] == "" {
		return usagef("usage: warded owner log export --out FILE")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	objects := map[string][]byte{}
	for _, d := range snap.Delegations {
		objects[d.ID] = d.Bytes
	}
	for _, s := range snap.Statuses {
		objects[s.ID] = s.Bytes
	}
	var b strings.Builder
	for _, l := range snap.Log {
		line := logLine{Seq: l.Seq, Kind: l.Kind, ObjectID: l.ObjectID, Audience: l.Audience, Agent: l.Agent,
			ObjectSHA256: fmt.Sprintf("%x", l.ObjectSHA256), Prev: fmt.Sprintf("%x", l.Prev), Head: fmt.Sprintf("%x", l.Head),
			At: ownerkey.Timestamp(unixTime(l.At)), Object: json.RawMessage("null")}
		if l.NotAfter != 0 {
			line.NotAfter = ownerkey.Timestamp(unixTime(l.NotAfter))
		}
		if o, ok := objects[l.ObjectID]; ok {
			line.Object = o
		}
		j, err := json.Marshal(line)
		if err != nil {
			return err
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", args[1], err)
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	e.printf("Wrote %d signing-log entries to %s.\n", len(snap.Log), args[1])
	e.println("The file names the chats in your permissions (phone numbers, group IDs). Keep it off this computer, somewhere private.")
	return nil
}

// forkDialogLines is the most lines of a fork's report the approval dialog
// shows; the terminal shows them all.
const forkDialogLines = 24

// OwnerKELImport runs `warded owner kel import FILE` (DID-only mode,
// did:warded owner; for one held here, only a fork is imported, see
// importForkHere). The file's key events are merged with those held for
// the owner and verified together (planKELImport). What is new is stored
// after approval in a system dialog; a fork is shown in full first.
func (e *Env) OwnerKELImport(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usagef("usage: warded owner kel import FILE")
	}
	data, err := os.ReadFile(args[0])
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
	if owner == "" || !identity.IsDIDWarded(owner) {
		return errors.New("key events are only needed for a did:warded owner: pin one first with `warded owner init --did DID`")
	}
	if snap.OwnerMode() == authstore.OwnerModeWarded {
		return e.importForkHere(ctx, as, data)
	}
	if snap.OwnerMode() != authstore.OwnerModeDID {
		return fmt.Errorf("key events are imported only for an external owner (DID-only mode), and %s is not one "+
			"here; nothing was imported", owner)
	}
	imp, err := planKELImport(owner, heldEvents(snap, owner), data)
	if err != nil {
		return err
	}
	e.printFork(imp)
	if len(imp.add) == 0 {
		if imp.inFile == 1 {
			e.println("The key event of the file is already held; nothing was imported.")
		} else {
			e.printf("The %d key events of the file are already held; nothing was imported.\n", imp.inFile)
		}
		e.printKELState(imp)
		return nil
	}
	if err := e.approveKEL(ctx, imp, ""); err != nil {
		return err
	}
	detail := "owner key events imported"
	if imp.report.Fork != nil {
		detail = "owner key events imported (a fork, as evidence)"
	}
	if err := as.Update(ctx, detail, imp.put); err != nil {
		return explainTamper(err)
	}
	e.printImported(imp)
	return nil
}

// printFork shows every branch of the fork of imp, if it has one.
func (e *Env) printFork(imp *kelImport) {
	if fork := imp.forkLines(); len(fork) > 0 {
		e.println("WARNING: the key events of your owner fork: two rotations or more were signed from the same state.")
		for _, l := range fork {
			e.println(l)
		}
	}
}

// approveKEL asks, in a system dialog, for approval of the import imp of
// key events of the owner. from says where they come from ("": a file that
// the human named).
func (e *Env) approveKEL(ctx context.Context, imp *kelImport, from string) error {
	fork := imp.forkLines()
	title := "warded: import key events?"
	body := fmt.Sprintf("%sImport %s of %s? They decide which keys count for your owner.", from,
		plural(len(imp.add), "key event", "key events"), imp.owner)
	if len(fork) > 0 {
		title = "warded: import key events that fork?"
		shown := fork
		if len(shown) > forkDialogLines {
			shown = append(slices.Clone(fork[:forkDialogLines-1]),
				fmt.Sprintf("… and %d more lines, shown in the terminal.", len(fork)-forkDialogLines+1))
		}
		body += "\n\nWARNING: two rotations or more were signed from the same state: someone holds enough recovery " +
			"codes (rotation keys) of an earlier state of this identity.\n" + strings.Join(shown, "\n")
	}
	switch {
	case len(fork) > 0 && imp.here:
		body += "\n\nAfter the import, this computer signs nothing with this identity any more, for good: no permission, " +
			"renewal, revocation or rotation. Permissions signed with a key introduced at the fork or after it, or " +
			"declared compromised on any branch, stop counting here at once: calls that need them are refused. Then move to a new identity (`warded owner migrate " +
			"--from-warded`), which signs the permissions of your agents again, after a dialog that lists them. Decline to import nothing: this computer goes " +
			"on as before, but nobody who has both rotations accepts what it signs."
	case len(fork) > 0:
		body += "\n\nAfter the import, every check of your owner's keys sees both branches (" + imp.res.Verdict + ", " +
			resultCode(imp.res) + "): keys introduced at the fork or after it do not count, and no key of the " +
			"identity is current any more, so no new permission or status it signs can be added here. Approve only " +
			"to keep these events as evidence of the fork; decline to import nothing."
	default:
		body += "\n\nAfter the import: " + imp.state() + "."
	}
	return e.Approve(ctx, title, body)
}

// put stores the new events of imp in the transaction tx.
func (k *kelImport) put(tx *authstore.Tx) error {
	// The check of imp holds only for the events it was made with.
	now := heldEvents(tx.Before, k.owner)
	if tx.Before.Owner() != k.owner || !slices.EqualFunc(now, k.held, func(a, b authstore.KeyEvent) bool {
		return a.ID == b.ID && bytes.Equal(a.Bytes, b.Bytes)
	}) {
		return errKELChanged
	}
	for _, r := range k.add {
		if err := tx.PutKeyEvent(r); err != nil {
			return err
		}
	}
	// A revocation is for good here, even if these events declare
	// compromised the key that signed the status.
	judge := newKeyJudge(tx.Before)
	for _, s := range tx.Before.Statuses {
		if s.Issuer != k.owner || judge.code(authstore.LogStatus, s.Bytes) != "" {
			continue
		}
		if err := putRevokedBy(tx, k.owner, s.Bytes); err != nil {
			return err
		}
	}
	return nil
}

// putRevokedBy records as revoked the delegations of owner held here that
// the status revokes. Call it only with a status that counts.
func putRevokedBy(tx *authstore.Tx, owner string, status []byte) error {
	st, ok := ownerkey.ParseStatement(authstore.LogStatus, status)
	if !ok || !st.Verify() {
		return nil
	}
	for _, id := range st.Revoked {
		d, held := tx.Before.Delegation(id)
		if !held || d.Issuer != owner || tx.Before.IsRevoked(id) {
			continue
		}
		at, _ := authstore.UnixTime(strMember(st.Payload, "issued_at"))
		if err := tx.PutRevoked(authstore.Revoked{ID: id, NotAfter: d.NotAfter, RevokedAt: at}); err != nil {
			return err
		}
	}
	return nil
}

// printImported says what the import imp stored, and the state it leaves.
func (e *Env) printImported(imp *kelImport) {
	verdict := imp.res.Verdict
	if code := resultCode(imp.res); code != "" {
		verdict += ", " + code
	}
	e.printf("Imported %s of %s (verdict %s).\n", plural(len(imp.add), "key event", "key events"), imp.owner, verdict)
	e.printKELState(imp)
}

// printKELState prints the owner's key state after an import.
func (e *Env) printKELState(imp *kelImport) {
	r := imp.report
	if r.Fork != nil {
		e.printf("The key events fork at sequence %d: keys introduced at the fork or after it do not count, and no key "+
			"is current.\n", *r.Fork)
		e.printf("Last event before the fork: %s, sequence %d", *r.Tip, derefInt(r.Sequence))
	} else {
		e.printf("Current event: %s, sequence %d", *r.Tip, derefInt(r.Sequence))
	}
	if r.Terminal != nil && *r.Terminal {
		e.printf(", ABANDONED (terminal)")
	}
	if len(r.Compromised) > 0 {
		e.printf(", keys declared compromised: %s", strings.Join(r.Compromised, ", "))
	}
	e.println()
}

func deref(s *string) string {
	if s == nil {
		return "unknown"
	}
	return *s
}

func derefInt(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}
