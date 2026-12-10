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

// signer is an owner identity checked against the database, ready to sign.
type signer struct {
	as    *authstore.Store
	snap  *authstore.Snapshot
	owner *ownerkey.Owner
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
	if o.DID() != snap.Owner() {
		return nil, fmt.Errorf("the owner identity in your keychain (%s) is not this gateway's owner (%s)", o.DID(), snap.Owner())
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

// OwnerInit runs `warded owner init [--did DID] [--replace]`.
func (e *Env) OwnerInit(ctx context.Context, args []string) error {
	var did string
	replace := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--did":
			if i+1 >= len(args) {
				return usagef("--did needs a DID")
			}
			i++
			did = args[i]
		case "--replace":
			replace = true
		default:
			return usagef("usage: warded owner init [--did DID] [--replace]")
		}
	}
	if did != "" {
		if _, err := identity.ValidateDIDKey(did); err != nil && !identity.IsDIDWarded(did) {
			return usagef("%q is neither a did:key nor a did:warded identity", did)
		}
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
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
	if did != "" {
		return e.pinDID(ctx, as, snap, did, g)
	}
	_, err = e.ensureLocalOwner(ctx, as, snap, g, replace, "")
	return err
}

// pinDID pins an external owner (DID-only mode).
func (e *Env) pinDID(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, did, g string) error {
	old := snap.Owner()
	if old == did {
		e.printf("%s is already the owner of this gateway.\n", did)
		return nil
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
	case err == nil && existing.DID() == old && snap.OwnerMode() == authstore.OwnerModeKey:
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
			o.DID(), len(o.Item().Revoked))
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
		if err := pinRows(o.DID(), authstore.OwnerModeKey, g)(tx); err != nil {
			return err
		}
		return dropOwnerDelegations(tx, old)
	})
	if err != nil {
		return nil, err
	}
	if existing != nil {
		e.printf("Reusing your owner identity %s. Its key stays in your keychain and is used only by terminal commands.\n", o.DID())
	} else {
		e.printf("Created your owner identity %s. Its key stays in your keychain and is used only by terminal commands.\n", o.DID())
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
	if snap.OwnerMode() == authstore.OwnerModeDID {
		where = "external identity; this computer holds no key for it"
	}
	now := e.now()
	e.printf("Owner:                 %s (%s)\n", snap.Owner(), where)
	e.printf("Gateway:               %s\n", g)
	if c := snap.Gateway(); c != "" && c != g {
		e.printf("WARNING:               the stored gateway identity %s does not match this install's\n", c)
	}
	e.printf("Signing log:           %d entries\n", len(snap.Log))
	e.printf("Unexpired permissions: %d of %d\n", len(ownerkey.Unexpired(snap, now.Unix())), ownerkey.Capacity)
	if due, agent, ok := renewalDue(snap, now); ok {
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
	if err := e.commit(ctx, s, "owner renew", []ownerkey.Signed{signed}, nil); err != nil {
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
// did:warded owner). The file's key events are merged with those held for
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
	if snap.OwnerMode() != authstore.OwnerModeDID {
		return fmt.Errorf("key events are imported only for an external owner (DID-only mode), and %s is not one "+
			"here; nothing was imported", owner)
	}
	imp, err := planKELImport(owner, heldEvents(snap, owner), data)
	if err != nil {
		return err
	}
	fork := imp.forkLines()
	if len(fork) > 0 {
		e.println("WARNING: the key events of your owner fork: two rotations or more were signed from the same state.")
		for _, l := range fork {
			e.println(l)
		}
	}
	if len(imp.add) == 0 {
		if imp.inFile == 1 {
			e.println("The key event of the file is already held; nothing was imported.")
		} else {
			e.printf("The %d key events of the file are already held; nothing was imported.\n", imp.inFile)
		}
		e.printKELState(imp)
		return nil
	}
	title := "warded: import key events?"
	body := fmt.Sprintf("Import %s of %s? They decide which keys count for your owner.",
		plural(len(imp.add), "key event", "key events"), owner)
	if len(fork) > 0 {
		title = "warded: import key events that fork?"
		shown := fork
		if len(shown) > forkDialogLines {
			shown = append(slices.Clone(fork[:forkDialogLines-1]),
				fmt.Sprintf("… and %d more lines, shown in the terminal.", len(fork)-forkDialogLines+1))
		}
		body += "\n\nWARNING: two rotations or more were signed from the same state: someone holds enough recovery " +
			"codes (rotation keys) of an earlier state of this identity.\n" + strings.Join(shown, "\n") +
			"\n\nAfter the import, every check of your owner's keys sees both branches (" + imp.res.Verdict + ", " +
			resultCode(imp.res) + "): keys introduced at the fork or after it do not count, and no key of the " +
			"identity is current any more, so no new permission or status it signs can be added here. Approve only " +
			"to keep these events as evidence of the fork; decline to import nothing."
	} else {
		body += "\n\nAfter the import: " + imp.state() + "."
	}
	if err := e.Approve(ctx, title, body); err != nil {
		return err
	}
	detail := "owner key events imported"
	if len(fork) > 0 {
		detail = "owner key events imported (a fork, as evidence)"
	}
	err = as.Update(ctx, detail, func(tx *authstore.Tx) error {
		// The check above holds only for the events it was made with.
		now := heldEvents(tx.Before, owner)
		if tx.Before.Owner() != owner || !slices.EqualFunc(now, imp.held, func(a, b authstore.KeyEvent) bool {
			return a.ID == b.ID && bytes.Equal(a.Bytes, b.Bytes)
		}) {
			return errKELChanged
		}
		for _, r := range imp.add {
			if err := tx.PutKeyEvent(r); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return explainTamper(err)
	}
	verdict := imp.res.Verdict
	if code := resultCode(imp.res); code != "" {
		verdict += ", " + code
	}
	e.printf("Imported %s of %s (verdict %s).\n", plural(len(imp.add), "key event", "key events"), owner, verdict)
	e.printKELState(imp)
	return nil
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
