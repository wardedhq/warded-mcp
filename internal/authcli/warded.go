// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/ownerkey/recovery"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// A did:warded owner held here (owner mode "warded"): created with
// `owner init --warded`, recovered with `owner recover` or migrated from a
// did:key owner with `owner migrate`. Its op key is in the keychain; its
// rotation keys are recovery codes that are shown, and typed, only in
// system dialogs (Secrets), never in the terminal.

// Secrets shows recovery codes and reads them back, in system dialogs
// (package confirm). A secret never goes to the terminal, a file, an
// argument or the environment.
type Secrets interface {
	// Available returns nil when codes can be shown and typed, or why not.
	Available() error
	// Show shows a secret, and returns nil once the human confirmed that
	// it is written down.
	Show(ctx context.Context, title, body, secret string) error
	// Enter returns a secret typed by the human, in a field that hides it.
	Enter(ctx context.Context, title, body string) (string, error)
}

// ErrNoDialog: no system dialog can show or read a recovery code.
var ErrNoDialog = errors.New("recovery codes are shown and typed only in system dialogs, never in the terminal, and " +
	"no dialog can be shown here; nothing was changed. Run the command from your desktop session (on Linux: with a " +
	"display and zenity, qarma or matedialog installed in /usr/bin)")

// maxLogCopy is the largest `owner log export` file read (L1).
const maxLogCopy = 64 << 20

func (e *Env) nextSecret() keystore.SecretStore {
	return e.Secret(keystore.OwnerNextAccountFor(e.DataDir, e.PlatformDefault))
}

// fault is the crash-injection seam of the ceremonies (tests only).
func (e *Env) fault(step string) error {
	if e.Fault == nil {
		return nil
	}
	return e.Fault(step)
}

func (e *Env) secretsAvailable() error {
	if e.Secrets == nil {
		return ErrNoDialog
	}
	if err := e.Secrets.Available(); err != nil {
		return fmt.Errorf("%w (%v)", ErrNoDialog, err)
	}
	return nil
}

func deleteItem(ss keystore.SecretStore) error {
	if err := ss.Delete(); err != nil && !errors.Is(err, keystore.ErrNotFound) {
		return err
	}
	return nil
}

// heldEnvelopes returns the key event envelopes held for x.
func heldEnvelopes(snap *authstore.Snapshot, x string) [][]byte {
	var out [][]byte
	for _, k := range snap.KeyEventsOf(x) {
		out = append(out, k.Bytes)
	}
	return out
}

// resolveCeremony is W1: it finishes or discards an owner ceremony that a
// crash interrupted (resolveCandidate), then writes the revocation status
// that an interrupted `owner migrate --revoke-old` left unwritten. It also
// completes what a crash left out of a stored fork (recordFork).
func (e *Env) resolveCeremony(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) (*authstore.Snapshot, error) {
	snap, err := e.resolveCandidate(ctx, as, snap)
	if err != nil {
		return nil, err
	}
	if heldFork(snap) != nil {
		e.recordFork(snap)
	}
	return e.releaseRevocation(ctx, as, snap)
}

// resolveCandidate finishes or discards an owner ceremony that a crash
// interrupted (design §4.6.2). C is "the candidate item exists" and
// P "a rotation is prepared":
//   - C and P: prepared, not committed; left for `owner rotate` (resume
//     or --abandon); signing commands then refuse (W6);
//   - C, not P, committed (the pinned owner is the candidate's identity,
//     and the candidate's key is the tip's, committed after the candidate
//     was written): promote it;
//   - C, not P, otherwise: this database records nothing signed with it;
//     delete it;
//   - P, not C: the next key was lost, the payload can never be signed;
//     delete P.
//
// A database known to be older than the keychain or owner-kel.json proves
// nothing in the last two cases: both are left, and the command says that
// the database is behind.
func (e *Env) resolveCandidate(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) (*authstore.Snapshot, error) {
	next := e.nextSecret()
	cand, cerr := ownerkey.OpenItem(next)
	hasC := !errors.Is(cerr, ownerkey.ErrNoOwner)
	if cerr != nil && hasC && !errors.Is(cerr, ownerkey.ErrCorrupt) {
		return nil, fmt.Errorf("read the keychain: %w", cerr)
	}
	payload, hasP := snap.PendingRotation()
	switch {
	case !hasC && !hasP:
		return snap, nil
	case hasC && hasP && cerr == nil:
		return snap, nil
	case hasC && !hasP && cerr == nil && committed(snap, cand):
		return snap, e.promote(ctx, as, snap, cand)
	case e.databaseBehind(snap) != nil:
		return snap, nil
	case hasP:
		id := "(unreadable)"
		if ev, err := ownerkey.PayloadEvent(payload); err == nil {
			id = ev.ID
		}
		err := as.Update(ctx, "owner rotation abandoned "+id+" (next key lost)", dropRotation)
		if err != nil {
			return nil, explainTamper(err)
		}
		if hasC {
			if err := deleteItem(next); err != nil {
				return nil, fmt.Errorf("delete the unreadable next owner key: %w", err)
			}
		}
		e.println("A prepared rotation of your owner identity was discarded: its next key was lost from your keychain " +
			"before the rotation was recorded. Nothing was signed with it, and the recovery codes it showed are void; " +
			"your current codes still count.")
		if _, ok := snap.Setting(authstore.SettingRecoverMode); ok {
			e.println("Your owner is external again: start again with `warded owner recover`.")
		} else {
			e.println("Start again with `warded owner rotate`.")
		}
		return as.Snapshot(ctx)
	}
	if err := deleteItem(next); err != nil {
		return nil, fmt.Errorf("delete the unfinished owner key: %w", err)
	}
	e.println("An interrupted owner ceremony that this database does not record was discarded, with the key it had made. " +
		"The recovery codes it showed are void: destroy them. Your earlier codes, if any, still count.")
	return snap, nil
}

// dropRotation discards the prepared rotation. If `owner recover` prepared
// it for an owner whose key is held elsewhere, the owner is external again:
// no key of it came to this computer.
func dropRotation(tx *authstore.Tx) error {
	if mode, ok := tx.Before.Setting(authstore.SettingRecoverMode); ok {
		if err := tx.PutSetting(authstore.SettingOwnerMode, []byte(mode)); err != nil {
			return err
		}
	}
	return dropPrepared(tx)
}

// dropPrepared deletes what the preparation of a rotation stored.
func dropPrepared(tx *authstore.Tx) error {
	if _, ok := tx.Before.Setting(authstore.SettingRecoverMode); ok {
		if err := tx.DeleteSetting(authstore.SettingRecoverMode); err != nil {
			return err
		}
	}
	return tx.DeleteSetting(authstore.SettingPendingRotation)
}

// committed reports whether the candidate item cand was committed: the
// pinned owner is its identity, and the tip of the owner's key events has
// its key and was logged after the candidate was written.
func committed(snap *authstore.Snapshot, cand ownerkey.Item) bool {
	x := cand.IdentityDID()
	if x == "" || snap.Owner() != x || snap.OwnerMode() != authstore.OwnerModeWarded {
		return false
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return false
	}
	tip := k.Tip()
	if tip.Key == "" || tip.Key != ownerkey.KeyOf(cand) {
		return false
	}
	for _, l := range snap.Log {
		if l.Kind == authstore.LogKeyEvent && l.ObjectID == tip.ID {
			return l.Seq > int64(cand.LogLen)
		}
	}
	return false
}

// promote is R9 (and I8, MG9) after a crash: the candidate cand, just read
// and found committed, becomes the owner item, which destroys the previous
// key; then the files that follow the owner are rewritten.
func (e *Env) promote(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot, cand ownerkey.Item) error {
	k, err := ownerkey.HeldKEL(snap, cand.IdentityDID())
	if err != nil {
		return fmt.Errorf("finish the owner ceremony: %w", err)
	}
	o, err := ownerkey.Promote(e.ownerSecret(), e.nextSecret(), cand, k.Tip())
	if err != nil {
		return fmt.Errorf("finish the owner ceremony: %w", err)
	}
	if err := o.Sync(snap, e.now().Unix()); err != nil {
		e.printf("Note: the keychain could not record the signing-log head (%v); the next owner command does.\n", err)
	}
	e.printf("Finished an owner ceremony that was interrupted after it was recorded: the key in your keychain is the "+
		"current key of %s, and the recovery codes the ceremony showed are the ones that count.\n", o.Issuer())
	err = e.checkKELFile(k)
	if err == nil {
		err = e.repairKEL(k)
	}
	if err != nil {
		e.printf("Warning: %v.\n", e.kelNotWritten(err))
	}
	for _, a := range snap.Agents {
		if a.Status == authstore.AgentEnabled {
			if err := e.writeLeaves(ctx, as, a.Name); err != nil {
				e.printf("Note: the permission list of agent %s could not be written (%v).\n", a.Name, err)
			}
		}
	}
	return nil
}

// wardedOwner loads the did:warded owner held here and runs the preflight
// W2–W6 of a signing command.
func (e *Env) wardedOwner(snap *authstore.Snapshot) (*ownerkey.Owner, *ownerkey.KEL, error) {
	if err := blocked(snap); err != nil { // before anything that has another way out
		e.keepForkFile(snap)
		return nil, nil, err
	}
	if _, ok := snap.PendingRotation(); ok {
		// Finishing what an older database has prepared is no way out.
		if err := e.databaseBehind(snap); err != nil {
			return nil, nil, err
		}
		return nil, nil, ownerkey.ErrRotationPending
	}
	o, err := ownerkey.Open(e.ownerSecret())
	switch {
	case errors.Is(err, ownerkey.ErrNoOwner):
		return nil, nil, fmt.Errorf("the key of your owner identity (%s) is not in your keychain; nothing was signed. "+
			"Take control again with your recovery codes: `warded owner recover`", snap.Owner())
	case errors.Is(err, ownerkey.ErrCorrupt):
		return nil, nil, ownerkey.ErrOwnerItem
	case err != nil:
		return nil, nil, fmt.Errorf("load the owner identity: %w", err)
	}
	k, err := ownerkey.CheckWarded(snap, o, e.now().Unix())
	switch {
	case errors.Is(err, ownerkey.ErrLogBehind):
		return nil, nil, e.logBehind(snap, o.Item())
	case errors.Is(err, ownerkey.ErrKeyNotCurrent):
		// `owner recover` is not the way out of an older database.
		if behind := e.databaseBehind(snap); behind != nil {
			return nil, nil, behind
		}
		return nil, nil, err
	case err != nil:
		return nil, nil, err
	}
	if err := e.checkKELFile(k); err != nil {
		return nil, nil, err
	}
	// owner-kel.json is rewritten after every ceremony; a crash right after
	// the keychain was updated, or a failed write, can leave it behind.
	if err := e.repairKEL(k); err != nil {
		e.printf("Note: %s could not be written (%v): keep every recovery code, the earlier ones too, until it is.\n",
			KELPath(e.DataDir), err)
	}
	return o, k, nil
}

// counts is the code count and threshold of a new state (I1).
type counts struct {
	n, m         int
	codesSet     bool
	thresholdSet bool
}

// parseCount reads the value of --codes or --threshold.
func parseCount(args []string, i int) (int, error) {
	if i+1 >= len(args) {
		return 0, usagef("%s needs a number", args[i])
	}
	n, err := strconv.Atoi(args[i+1])
	if err != nil {
		return 0, usagef("%s needs a number, not %q", args[i], args[i+1])
	}
	return n, nil
}

// resolve returns n and m, from the options or the defaults.
func (c counts) resolve(defN, defM int) (int, int, error) {
	n, m := defN, defM
	if c.codesSet {
		n = c.n
		if !c.thresholdSet {
			m = min(defM, n)
		}
	}
	if c.thresholdSet {
		m = c.m
	}
	switch {
	case n < 1 || n > ownerkey.MaxCodes:
		return 0, 0, usagef("--codes must be 1 to %d", ownerkey.MaxCodes)
	case m < 1 || m > n:
		return 0, 0, usagef("--threshold must be 1 to the number of codes (%d)", n)
	case n == 1 && c.codesSet && !c.thresholdSet:
		return 0, 0, usagef("one recovery code: confirm with --threshold 1 (there is no recovery if it is lost)")
	}
	return n, m, nil
}

func (e *Env) warnCounts(n, m int) {
	switch {
	case n == 1:
		e.println("Warning: one recovery code: there is no recovery if it is lost.")
	case m == n:
		e.printf("Warning: all %d codes are needed: losing one code freezes the identity.\n", n)
	}
}

// enterCodes asks, in dialogs, for m recovery codes of the tip of k (K1–K5)
// and returns them: n + 2 attempts at most.
func (e *Env) enterCodes(ctx context.Context, k *ownerkey.KEL) ([]recovery.Secret, error) {
	tip := k.Tip()
	m, n := int(tip.Threshold), len(tip.Digests)
	var got []recovery.Secret
	seen := map[string]bool{}
	for attempt := 0; len(got) < m; attempt++ {
		if attempt >= n+2 {
			recovery.Clear(got)
			return nil, ownerkey.ErrTooFewCodes
		}
		body := fmt.Sprintf("Type recovery code %d of the %d needed for %s (state %d).\n\nIt is checked on this "+
			"computer and never shown or stored.", len(got)+1, m, shortDID(k.X), tip.Sequence)
		text, err := e.Secrets.Enter(ctx, "warded: recovery code", body)
		if err != nil {
			recovery.Clear(got)
			return nil, fmt.Errorf("no recovery code was typed (%v); nothing was signed", err)
		}
		s, err := recovery.Parse(text)
		if err != nil {
			e.println(recovery.ErrCodeSyntax.Error() + ".")
			continue
		}
		key, err := k.CodeKey(s)
		if err != nil {
			e.printf("This code does not belong to the current state (sequence %d) of your identity as this computer "+
				"knows it. If you rotated since, on this or another computer, this computer's key events are out of "+
				"date: use `warded owner recover --kel FILE` with your latest %s.\n", tip.Sequence, KELFile)
			continue
		}
		if seen[key] {
			e.println("This recovery code was already typed: type another one.")
			continue
		}
		seen[key] = true
		got = append(got, s)
	}
	return got, nil
}

// showCodes shows each new code of st in a dialog, then has it typed back
// in full (3 attempts per code). x and seq name the state in the labels.
func (e *Env) showCodes(ctx context.Context, x string, seq int64, st *ownerkey.State) error {
	n := len(st.Codes)
	for i, c := range st.Codes {
		label := recovery.Label(i+1, n, x, seq, c.DIDKey())
		body := label + fmt.Sprintf("\n\nWrite this recovery code down and keep it away from this computer. %d of "+
			"these %d codes are needed to rotate or recover your owner identity. These codes count only after warded "+
			"says the ceremony is done.", st.M, n)
		if err := e.Secrets.Show(ctx, "warded: new recovery code", body, c.String()); err != nil {
			return fmt.Errorf("the new recovery codes were not shown (%v); nothing was changed", err)
		}
		for try := 0; ; try++ {
			if try == 3 {
				return ownerkey.ErrTypeBack
			}
			text, err := e.Secrets.Enter(ctx, "warded: type the recovery code back",
				label+"\n\nType the code you wrote down, in full, to check it.")
			if err != nil {
				return fmt.Errorf("the new recovery codes were not checked (%v); nothing was changed", err)
			}
			if s, err := recovery.Parse(text); err == nil && s.Equal(c) {
				break
			}
			e.printf("The code typed back is not recovery code %d: check what you wrote and type it again.\n", i+1)
		}
	}
	return nil
}

// renewalTime returns a time strictly later than every held status of x
// (the freshest status is then the renewal), waiting up to a second.
func (e *Env) renewalTime(snap *authstore.Snapshot, x string) (time.Time, error) {
	var last int64
	for _, s := range snap.Statuses {
		if s.Issuer == x {
			last = max(last, s.IssuedAt)
		}
	}
	now := e.now()
	if now.Unix() == last {
		time.Sleep(time.Second - time.Duration(e.Now().Nanosecond()))
		now = e.now()
	}
	if now.Unix() > last {
		return now, nil
	}
	return time.Time{}, fmt.Errorf("the renewal must be dated after the last status of %s (%s), and this computer's "+
		"clock is not past it; the rotation stays prepared: run the command again in a moment", shortDID(x),
		ownerkey.Timestamp(unixTime(last)))
}

// logCopy is what an off-host copy of the owner signing log confirms
// (L1–L6).
type logCopy struct {
	confirmed []ownerkey.Statement
	ids       map[string]bool // ids of the confirmed statements
	// revoked is what the confirmed statuses revoke among the permissions
	// that the copy lists, with the end of each (Unix seconds).
	revoked map[string]int64
}

// readLogCopy checks an `owner log export` file (L1–L6) against the key
// events k of x. sameInstall: the copy must be a prefix of local (L3);
// otherwise its key events must be events of k.
func readLogCopy(path, x string, k *ownerkey.KEL, local []authstore.LogEntry, sameInstall bool) (*logCopy, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w (%s): %s; nothing was changed", ownerkey.ErrLogCopy, path, fmt.Sprintf(format, a...))
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxLogCopy {
		return nil, bad("larger than %d MiB", maxLogCopy>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []logLine
	for i, raw := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var l logLine
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, bad("line %d is not an `owner log export` line", i+1)
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return nil, bad("it holds no entry")
	}
	prev := authstore.ZeroHead
	if lines[0].Kind == authstore.LogAdopt {
		if prev, err = hex.DecodeString(lines[0].Prev); err != nil || len(prev) != 32 {
			return nil, bad("entry 1 does not chain")
		}
	}
	heads := make([][]byte, len(lines))
	for i, l := range lines {
		sum, err1 := hex.DecodeString(l.ObjectSHA256)
		at, ok := authstore.UnixTime(l.At)
		var notAfter int64
		ok2 := true
		if l.NotAfter != "" {
			notAfter, ok2 = authstore.UnixTime(l.NotAfter)
		}
		if l.Seq != int64(i+1) || err1 != nil || !ok || !ok2 || l.Prev != hex.EncodeToString(prev) {
			return nil, bad("entry %d does not chain", i+1)
		}
		h := authstore.LogHead(prev, authstore.LogEntry{Seq: l.Seq, Kind: l.Kind, ObjectID: l.ObjectID,
			Audience: l.Audience, Agent: l.Agent, NotAfter: notAfter, ObjectSHA256: sum, At: at})
		if hex.EncodeToString(h) != l.Head {
			return nil, bad("the head of entry %d does not match", i+1)
		}
		heads[i], prev = h, h
	}
	if sameInstall {
		for i := range lines {
			if i >= len(local) || local[i].Seq != lines[i].Seq || !bytes.Equal(local[i].Head, heads[i]) {
				return nil, fmt.Errorf("%w: this computer's log does not extend your copy (tampered?); recover from a "+
					"clean computer with `warded owner recover`; nothing was changed", ownerkey.ErrLogCopy)
			}
		}
	} else {
		ids := map[string]bool{}
		for _, ev := range k.Events {
			ids[ev.ID] = true
		}
		for i, l := range lines {
			if l.Kind == authstore.LogKeyEvent && !ids[l.ObjectID] {
				return nil, bad("entry %d names a key event that is not among the key events given", i+1)
			}
		}
	}
	out := &logCopy{ids: map[string]bool{}, revoked: map[string]int64{}}
	ends := map[string]int64{} // of every permission of the copy, its object kept or not
	for _, l := range lines {
		if l.Kind == authstore.LogDelegation && l.NotAfter != "" {
			ends[l.ObjectID], _ = authstore.UnixTime(l.NotAfter)
		}
	}
	for i, l := range lines {
		if l.Kind != authstore.LogDelegation && l.Kind != authstore.LogStatus || len(l.Object) == 0 ||
			string(l.Object) == "null" {
			continue
		}
		v, err := canonical.Parse(l.Object)
		if err != nil {
			continue
		}
		b := canonical.Encode(v)
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != lines[i].ObjectSHA256 { // L4
			continue
		}
		s, ok := ownerkey.ParseStatement(l.Kind, b)
		if !ok || s.ID != l.ObjectID || s.Issuer != x || k.State == nil || !k.State.InChain(x, s.Key) || !s.Verify() { // L5
			continue
		}
		out.confirmed = append(out.confirmed, s)
		out.ids[s.ID] = true
		for _, id := range s.Revoked {
			if end, ok := ends[id]; ok {
				out.revoked[id] = end
			}
		}
	}
	return out, nil
}

// releasable returns the authority data that a command writing key events
// of the owner to a file reads, for an owner held here: as of the owner lock
// (hold it until release), and after W1. A key event leaves this computer
// only once its key is in the keychain, so an interrupted ceremony is
// finished first, or nothing is written.
func (e *Env) releasable(ctx context.Context, as *authstore.Store, snap *authstore.Snapshot) (_ *authstore.Snapshot,
	release func(), err error) {
	if snap.OwnerMode() != authstore.OwnerModeWarded {
		return snap, func() {}, nil
	}
	release, err = e.lockOwner()
	if err != nil {
		return nil, nil, err
	}
	if snap, _, err = e.snapshot(ctx, as); err == nil {
		snap, err = e.resolveCeremony(ctx, as, snap)
	}
	if err != nil {
		release()
		return nil, nil, err
	}
	return snap, release, nil
}

// OwnerKELExport runs `warded owner kel export --out FILE`.
func (e *Env) OwnerKELExport(ctx context.Context, args []string) error {
	if len(args) != 2 || args[0] != "--out" || args[1] == "" {
		return usagef("usage: warded owner kel export --out FILE")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	snap, release, err := e.releasable(ctx, as, snap)
	if err != nil {
		return err
	}
	defer release()
	x := snap.Owner()
	if mode := snap.OwnerMode(); x == "" || !strings.HasPrefix(x, "did:warded:") ||
		mode != authstore.OwnerModeWarded && mode != authstore.OwnerModeDID {
		return errors.New("only a did:warded owner has key events: none to export")
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return err
	}
	if !usableLog(k) {
		return fmt.Errorf("the key events of %s do not verify (%s %s); nothing was written", x, k.Result.Verdict, k.Code())
	}
	if snap.OwnerMode() == authstore.OwnerModeWarded {
		err := e.databaseBehind(snap)
		if isFork(err) { // the fork is what the human may want to give away
			if snap, err = e.fileForkAgain(ctx, as, snap); err != nil {
				return fmt.Errorf("nothing was written: %w", err)
			}
			if k, err = ownerkey.HeldKEL(snap, x); err != nil {
				return err
			}
			err = e.databaseBehind(snap)
		}
		if errors.Is(err, errLogBehind) {
			// Nothing is signed here: a database that only lacks later
			// statements, or key events that owner-kel.json has, still
			// gives the latest key events, which a reset needs in that file.
			if latest := e.latestKEL(k); latest != nil {
				k, err = latest, nil
			}
		}
		if err != nil {
			return fmt.Errorf("this database does not hold the latest key events of your identity; nothing was "+
				"written: %w", err)
		}
		if err := e.repairKEL(k); err != nil {
			e.printf("Warning: %s could not be written (%v). Keep the file this command writes, off this computer.\n",
				KELPath(e.DataDir), err)
		}
	}
	f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", args[1], err)
	}
	if _, err := f.Write(k.Bytes); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if k.Report.Fork != nil {
		e.printf("Wrote %s of %s to %s. They fork at sequence %d: the file is the evidence that no key of this identity is "+
			"current. Give it to the people who hold permissions or agreements of it.\n",
			plural(len(k.Events), "key event", "key events"), x, args[1], *k.Report.Fork)
	} else {
		e.printf("Wrote %s of %s to %s (current event %s, sequence %d).\n", plural(len(k.Events), "key event", "key events"),
			x, args[1], deref(k.Report.Tip), derefInt(k.Report.Sequence))
	}
	e.println("Anyone can check it:")
	e.printf("  warded-verify keys %s\n", args[1])
	e.printf("  node interop/ts-verifier/src/cli.ts keys %s\n", args[1])
	return nil
}

// errKELImportWarded is `owner kel import` for an owner held here.
var errKELImportWarded = errors.New("this computer signs for your identity, and its key events come from here; " +
	"nothing was imported (only the evidence of a fork is, and this file shows none). If the identity was rotated " +
	"elsewhere, take control again here with " +
	"`warded owner recover --kel FILE`, or stop signing here with `warded reset --forget-owner` and " +
	"`warded owner init --did`")

// wardedShow prints the `owner show` lines of a did:warded owner held here
// (database and files only, never the key).
func (e *Env) wardedShow(snap *authstore.Snapshot) {
	x := snap.Owner()
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil || k.Report.Tip == nil {
		e.println("Key events:            none held (run `warded owner recover`)")
		return
	}
	tip := k.Tip()
	if k.Report.Fork != nil {
		e.printf("State:                 BLOCKED: %v\n", blocked(snap))
		e.println("Current key:           none (the key events fork)")
	} else {
		e.printf("Current key:           %s (sequence %d)\n", shortDID(tip.Key), tip.Sequence)
		e.printf("Recovery:              %d of %d codes, not on this computer\n", tip.Threshold, len(tip.Digests))
	}
	if len(k.Report.Compromised) > 0 {
		short := make([]string, len(k.Report.Compromised))
		for i, c := range k.Report.Compromised {
			short[i] = shortDID(c)
		}
		e.printf("Keys declared:         %s\n", strings.Join(short, ", "))
	}
	e.printf("Key events:            %d of %d (%s)\n", len(k.Events), ownerkey.MaxOwnerEvents, sizeText(len(k.Bytes)))
	if k.Report.Fork != nil {
		for _, l := range kelReportLines(k) {
			e.println("  " + l)
		}
		e.println("What still works:")
		for _, l := range blockedHelp {
			e.println("  " + l)
		}
	} else if code := k.Code(); k.Result.Verdict != keylog.Valid {
		e.printf("WARNING:               the key events do not check (%s %s); nothing can be signed\n", k.Result.Verdict, code)
	}
	for _, l := range snap.Log {
		if l.Kind == authstore.LogKeyEvent && l.ObjectID == tip.ID && tip.Sequence > 0 && k.Report.Fork == nil {
			e.printf("Last rotation:         %s\n", unixTime(l.At).In(e.loc()).Format("2006-01-02 15:04"))
		}
	}
	if p, ok := snap.PendingRotation(); ok {
		id := "(unreadable)"
		if ev, err := ownerkey.PayloadEvent(p); err == nil {
			id = shortID(ev.ID)
		}
		if k.Report.Fork != nil {
			e.printf("Pending rotation:      %s: it cannot be finished; discard it with `warded owner rotate --abandon`\n", id)
		} else {
			e.printf("Pending rotation:      %s: finish it with `warded owner rotate`, or discard it with "+
				"`warded owner rotate --abandon`\n", id)
		}
	}
	e.printf("Key event log:         %s\n", KELPath(e.DataDir))
}

func sizeText(n int) string {
	if n < 1024 {
		return fmt.Sprintf("%d bytes", n)
	}
	return fmt.Sprintf("%d KiB", (n+1023)/1024)
}

// wardedWarnings returns the `warded status` warnings about the revocation
// that an earlier owner left unwritten, whoever is the owner now, and those of
// a did:warded owner held here.
func (e *Env) wardedWarnings(snap *authstore.Snapshot) []string {
	var out []string
	if _, ok := snap.Setting(authstore.SettingPendingRevocation); ok {
		w := "the status by which your previous owner revoked its permissions was not written to a file yet: " +
			"run `warded owner renew`, which writes it"
		if snap.OwnerMode() == authstore.OwnerModeDID {
			w += " (and then stops, as your present owner is external)"
		}
		out = append(out, w)
	}
	if snap.OwnerMode() != authstore.OwnerModeWarded {
		return out
	}
	if err := blocked(snap); err != nil {
		return append(out, e.blockedLines(snap, err)...)
	}
	x := snap.Owner()
	if _, ok := snap.PendingRotation(); ok {
		out = append(out, "a rotation of your owner identity is prepared and not finished: run `warded owner rotate` "+
			"to finish it, or `warded owner rotate --abandon`")
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return append(out, err.Error())
	}
	if err := k.Check(); err != nil {
		return append(out, err.Error())
	}
	if len(k.Events) >= ownerkey.WarnOwnerEvents {
		out = append(out, fmt.Sprintf("your owner identity has %d key events of the %d this version keeps",
			len(k.Events), ownerkey.MaxOwnerEvents))
	}
	if len(k.Bytes) > ownerkey.WarnKELBytes {
		out = append(out, fmt.Sprintf("the key events of your owner identity take %s, which every request carries "+
			"(at most %d KiB)", sizeText(len(k.Bytes)), ownerkey.MaxKELBytes>>10))
	}
	return append(out, e.wardedStateWarnings(snap, k)...)
}

// wardedStateWarnings compares the database with what this computer keeps
// beside it: the owner item and owner-kel.json. The order matters: an older
// database also shows a key that is not its current one, and `owner
// recover` is not the way out of that.
func (e *Env) wardedStateWarnings(snap *authstore.Snapshot, k *ownerkey.KEL) []string {
	if e.Secret == nil {
		return nil
	}
	_, pending := snap.PendingRotation()
	ss := e.ownerSecret()
	it, err := ownerkey.OpenItem(ss)
	switch {
	case errors.Is(err, ownerkey.ErrNoOwner):
		if pending {
			return nil // a recovery under way
		}
		return []string{"the key of your owner identity is not in your keychain: run `warded owner recover`"}
	case errors.Is(err, ownerkey.ErrCorrupt) || err == nil && it.IdentityDID() != snap.Owner():
		return []string{ownerkey.ErrOwnerItem.Error()}
	case err != nil:
		return nil
	}
	if err := e.databaseBehind(snap); err != nil {
		return []string{err.Error()}
	}
	if !pending && ownerkey.KeyOf(it) != k.Current() {
		return []string{ownerkey.ErrKeyNotCurrent.Error()}
	}
	if e.DataDir != "" && KELFileLacks(e.DataDir, k.X, envelopes(k)) {
		return []string{fmt.Sprintf("%s lacks key events of your owner identity: run `warded owner kel export --out "+
			"FILE`, and keep every recovery code until then", KELPath(e.DataDir))}
	}
	return nil
}
