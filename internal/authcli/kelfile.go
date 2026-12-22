// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// The key events of a did:warded owner held here are in the database and,
// copied after every ceremony, in owner-kel.json. The copy outlives the
// database (a reset, a restored backup), and nobody can continue the
// identity without its latest events. So it is never replaced by a log
// that lacks events it holds, and when it holds events that the database
// lacks, the database is an older one: nothing is signed on it.

// KELFile is the name of the file, in the data directory, that holds the
// key events of a did:warded owner held here. It holds no secret.
const KELFile = "owner-kel.json"

// KELPath returns the path of the owner's key event log file.
func KELPath(dataDir string) string { return filepath.Join(dataDir, KELFile) }

// mergeKEL returns the key event log of x made of the events of the
// sources (envelopes), merged by event id (RFC-0002 §5.9).
func mergeKEL(x string, sources ...[][]byte) (*ownerkey.KEL, error) {
	var all []canonical.Value
	for _, src := range sources {
		for _, b := range src {
			v, err := canonical.Parse(b)
			if err != nil {
				return nil, fmt.Errorf("a key event of %s cannot be read: %w", x, err)
			}
			all = append(all, v)
		}
	}
	var envs [][]byte
	for _, v := range keylog.Merge(all) {
		envs = append(envs, canonical.Encode(v))
	}
	return ownerkey.NewKEL(x, envs)
}

// envelopes returns the envelopes of the events of k.
func envelopes(k *ownerkey.KEL) [][]byte {
	if k == nil {
		return nil
	}
	out := make([][]byte, len(k.Events))
	for i, ev := range k.Events {
		out[i] = ev.Bytes
	}
	return out
}

func hasEvent(k *ownerkey.KEL, id string) bool {
	return k != nil && slices.ContainsFunc(k.Events, func(ev ownerkey.Event) bool { return ev.ID == id })
}

// readKELFile returns the key events of x in the owner-kel.json of dataDir:
// a log of x alone, with no gap and with every event checked (it may
// fork). It returns nil for anything else (no file, a damaged one, one of
// another identity), which says nothing about x.
func readKELFile(dataDir, x string) *ownerkey.KEL {
	if dataDir == "" {
		return nil
	}
	data, err := os.ReadFile(KELPath(dataDir))
	if err != nil {
		return nil
	}
	envs, err := ownerkey.ParseKELFile(data)
	if err != nil {
		return nil
	}
	k, err := ownerkey.NewKEL(x, envs)
	if err != nil || k.Result.Verdict == keylog.Invalid || k.Code() != "" && k.Code() != keylog.EKELDuplicity ||
		len(k.Result.Identities) != 1 || k.Result.Identities[0].Identity != x {
		return nil
	}
	return k
}

// KELFileLacks reports whether the owner-kel.json of dataDir lacks one of
// the key events envs of x, the ones of the database. `warded reset`
// refuses then: the database it would delete may hold the only copy. Events
// that do not verify together are no use to anyone, and are not missed; a
// fork is evidence, and is.
func KELFileLacks(dataDir, x string, envs [][]byte) bool {
	k, err := ownerkey.NewKEL(x, envs)
	if err != nil || !usableLog(k) {
		return false
	}
	f := readKELFile(dataDir, x)
	return slices.ContainsFunc(k.Events, func(ev ownerkey.Event) bool { return !hasEvent(f, ev.ID) })
}

// ReplacedOwnerUsable reports whether the owner item in ss holds the current
// key of x, a did:warded owner of this install that another one replaced, as
// far as its key events envs (those of the database) and owner-kel.json tell:
// `owner init --warded` can then make it the owner again. It returns an error
// when the item cannot be read, which says nothing about x.
func ReplacedOwnerUsable(ss keystore.SecretStore, dataDir, x string, envs [][]byte) (bool, error) {
	it, err := ownerkey.OpenItem(ss)
	if errors.Is(err, ownerkey.ErrNoOwner) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer clear(it.Seed)
	if it.IdentityDID() != x {
		return false, nil
	}
	k, err := mergeKEL(x, envs, envelopes(readKELFile(dataDir, x)))
	return err == nil && k.Check() == nil && it.EventIn(k) && k.Current() == ownerkey.KeyOf(it), nil
}

// checkKELFile refuses to go on when owner-kel.json holds key events of the
// owner that k, those of the database, lacks. The database is then older
// than the file (restored from a backup), or the identity was rotated on
// another computer whose file was copied here: a statement signed now, or
// another rotation of a state already left, would not count.
func (e *Env) checkKELFile(k *ownerkey.KEL) error {
	f := readKELFile(e.DataDir, k.X)
	if f == nil {
		return nil
	}
	unknown := 0
	for _, ev := range f.Events {
		if !hasEvent(k, ev.ID) {
			unknown++
		}
	}
	if unknown == 0 {
		return nil
	}
	m, err := mergeKEL(k.X, envelopes(k), envelopes(f))
	if err != nil || m.Result.Verdict == keylog.Invalid {
		return nil // cannot happen: every event of each was checked
	}
	if m.Report.Fork != nil {
		return &ownerkey.KELError{Code: m.Code(), Report: m.Report, Source: ownerkey.KELFileFork}
	}
	return fmt.Errorf("%s holds %s of your identity that this database lacks: the database was restored from a "+
		"backup, or the identity was rotated on another computer. Nothing was signed, and the file was left as it is. "+
		"Restore the latest database, or take control again with your recovery codes: `warded owner recover`",
		KELPath(e.DataDir), plural(unknown, "key event", "key events"))
}

// repairKEL makes owner-kel.json hold k, the key events of the owner (a
// fork held as evidence included). Call
// checkKELFile first. When the file lacked the current state, the command
// that made that state could not say that the earlier recovery codes are
// to be destroyed: repairKEL says it.
func (e *Env) repairKEL(k *ownerkey.KEL) error {
	path := KELPath(e.DataDir)
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, k.Bytes) {
		return nil
	}
	lacked := !hasEvent(readKELFile(e.DataDir, k.X), k.Tip().ID)
	if err := writeFileAtomic(path, k.Bytes); err != nil {
		return err
	}
	if k.Report.Fork != nil {
		e.printf("%s holds the evidence of the fork now: %s\n", KELFile, path)
		return nil
	}
	if lacked {
		e.printf("%s lacked the current state of your owner identity (state %d); it is up to date now: %s\n", KELFile,
			k.Tip().Sequence, path)
		if k.Tip().Sequence > 0 {
			e.println("The recovery codes of earlier states do not count any more: destroy them, used or not.")
		}
	}
	return nil
}

// writeKEL writes the key events held for x to owner-kel.json after a
// ceremony, when they verify VALID.
func (e *Env) writeKEL(snap *authstore.Snapshot, x string) error {
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return err
	}
	if k.Result.Verdict != keylog.Valid {
		return fmt.Errorf("the key events of %s do not verify (%s %s)", x, k.Result.Verdict, k.Code())
	}
	return writeFileAtomic(KELPath(e.DataDir), k.Bytes)
}

// errKELNotWritten: a ceremony is done, but its key event could not be
// written to owner-kel.json.
var errKELNotWritten = errors.New("the ceremony is done and recorded")

// kelNotWritten returns errKELNotWritten with the cause and what to do.
func (e *Env) kelNotWritten(err error) error {
	return fmt.Errorf("%w, but %s could not be written (%v): for now only this computer's database holds the new key "+
		"event. Keep every recovery code, the earlier ones too, until `warded owner kel export --out FILE` has written "+
		"it", errKELNotWritten, KELPath(e.DataDir), err)
}

// writeFileAtomic replaces the file at path (mode 0600) with data: a crash
// leaves the previous file or the new one, never a part of it.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes a rename in dir last through a power loss, where the
// system can (not on Windows, nor on file systems without such a sync).
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && !errors.Is(err, errors.ErrUnsupported) && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return nil
}

// databaseBehind returns why the database is known to be older than what
// this computer keeps beside it, or nil: the owner item in the keychain
// records a key event that the database lacks (a rotation that kept the key
// included), or has its current key with a newer signing-log head, or
// owner-kel.json holds key events that the database lacks. Such a database cannot tell what became of a ceremony, so
// nothing is finished or discarded on its word. (An item with an earlier
// key of the identity proves nothing: `owner recover` replaces it.)
func (e *Env) databaseBehind(snap *authstore.Snapshot) error {
	x := snap.Owner()
	if x == "" || snap.OwnerMode() != authstore.OwnerModeWarded {
		return nil
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		return nil // the command reports it
	}
	ss := e.ownerSecret()
	if it, err := ownerkey.OpenItem(ss); err == nil && it.IdentityDID() == x {
		if !it.EventIn(k) || ownerkey.KeyOf(it) == k.Current() && ownerkey.Load(ss, it).CheckLog(snap) != nil {
			return errLogBehindWarded
		}
	}
	return e.checkKELFile(k)
}
