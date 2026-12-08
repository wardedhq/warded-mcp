package policy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// The database is encrypted with an unauthenticated mode (AES-XTS), so its
// content can be rolled back sector by sector by anyone able to write the
// file. The stored policy is therefore authenticated: its MAC (under a key
// derived from the master key) covers the policy JSON and the sequence
// number of the policy.changed audit entry written in the same transaction,
// and loading checks that this entry is the newest policy.changed entry of
// the HMAC-chained audit log. Putting back an older policy (or deleting it)
// is detected and fails closed. Rolling back the whole file, audit log
// included, is not detected (no external anchor; see THREAT_MODEL.md).

// macSettingKey stores "<seq>:<hex mac>".
const macSettingKey = "policy.mac"

// SignedMarker ends the detail of every policy.changed audit entry written
// by SaveSigned. Once the newest policy.changed entry carries it, an
// unsigned or mismatching stored policy is refused.
const SignedMarker = "sig=v1"

// ErrTampered means the stored policy does not match its MAC or is not the
// one recorded by the newest policy change in the audit log.
var ErrTampered = errors.New("policy: the stored policy failed its integrity check (it may have been rolled back or tampered with)")

func policyMAC(key, raw []byte, seq int64) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("warded/policy/v1\x00"))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(seq))
	m.Write(b[:])
	m.Write(raw)
	return m.Sum(nil)
}

func signedEntry(ctx context.Context, lg *audit.Log) (audit.Entry, bool, error) {
	last, ok, err := lg.Last(ctx, audit.KindPolicyChanged)
	if err != nil {
		return audit.Entry{}, false, err
	}
	return last, ok && strings.HasSuffix(last.Detail, SignedMarker), nil
}

// ErrChanged is returned by SaveSignedIf when the stored policy is no longer
// the version the change was computed from (another change was saved
// meanwhile, e.g. while an approval dialog was open). Nothing is written.
var ErrChanged = errors.New("policy: the policy was changed by another command while this change was waiting; " +
	"nothing was changed, run the command again")

// LoadSigned reads the policy and verifies it against its MAC and the audit
// log. Before the first signed change (an install upgraded from a version
// without signing) it behaves like Load; call EnsureSigned to migrate.
func LoadSigned(ctx context.Context, st *store.Store, lg *audit.Log, key []byte) (Policy, error) {
	p, _, err := loadSignedVersion(ctx, st, lg, key)
	return p, err
}

// LoadSignedVersion is LoadSigned that also returns the version of the
// loaded policy: the sequence number of the policy.changed audit entry it
// was saved with (0 before any change). Pass it to SaveSignedIf.
func LoadSignedVersion(ctx context.Context, st *store.Store, lg *audit.Log, key []byte) (Policy, int64, error) {
	return loadSignedVersion(ctx, st, lg, key)
}

func loadSignedVersion(ctx context.Context, st *store.Store, lg *audit.Log, key []byte) (Policy, int64, error) {
	if st == nil || lg == nil || len(key) == 0 {
		return Policy{}, 0, errors.New("policy: missing store, audit log or key")
	}
	last, signed, err := signedEntry(ctx, lg)
	if err != nil {
		return Policy{}, 0, fmt.Errorf("policy: load: %w", err)
	}
	if !signed {
		p, err := load(ctx, st)
		return p, last.Seq, err
	}
	p, err := loadVerified(ctx, st, key, last)
	return p, last.Seq, err
}

func loadVerified(ctx context.Context, st *store.Store, key []byte, last audit.Entry) (Policy, error) {
	raw, err := st.GetSetting(ctx, settingKey)
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrTampered
	}
	if err != nil {
		return Policy{}, fmt.Errorf("policy: load: %w", err)
	}
	stored, err := st.GetSetting(ctx, macSettingKey)
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrTampered
	}
	if err != nil {
		return Policy{}, fmt.Errorf("policy: load: %w", err)
	}
	seqStr, macHex, ok := strings.Cut(string(stored), ":")
	seq, serr := strconv.ParseInt(seqStr, 10, 64)
	mac, herr := hex.DecodeString(macHex)
	if !ok || serr != nil || herr != nil || seq != last.Seq || !hmac.Equal(mac, policyMAC(key, raw, seq)) {
		return Policy{}, ErrTampered
	}
	return decode(raw)
}

// SaveSigned validates p and, in one transaction, appends a policy.changed
// audit entry (detail plus SignedMarker) and stores p with a MAC bound to
// that entry. Either both are written or neither is.
func SaveSigned(ctx context.Context, st *store.Store, lg *audit.Log, key []byte, p Policy, detail string) error {
	return saveSigned(ctx, st, lg, key, p, detail, nil)
}

// SaveSignedIf is SaveSigned, but only if the stored policy is still at
// version (from LoadSignedVersion); the check runs inside the write
// transaction. It returns ErrChanged, writing nothing, otherwise. Use it
// for a change computed from a policy loaded earlier, so that a change
// saved in between (a revocation) is never silently undone.
func SaveSignedIf(ctx context.Context, st *store.Store, lg *audit.Log, key []byte, p Policy, detail string, version int64) error {
	return saveSigned(ctx, st, lg, key, p, detail, &version)
}

func saveSigned(ctx context.Context, st *store.Store, lg *audit.Log, key []byte, p Policy, detail string, version *int64) error {
	if st == nil || lg == nil || len(key) == 0 {
		return errors.New("policy: missing store, audit log or key")
	}
	p = p.normalize()
	if err := p.validate(); err != nil {
		return err
	}
	raw, err := encodePolicy(p)
	if err != nil {
		return err
	}
	tx, err := st.DB.BeginTx(ctx, nil) // _txlock=immediate
	if err != nil {
		return fmt.Errorf("policy: save: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if version != nil {
		var cur int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM warded_audit WHERE kind = ?`,
			audit.KindPolicyChanged).Scan(&cur); err != nil {
			return fmt.Errorf("policy: save: %w", err)
		}
		if cur != *version {
			return ErrChanged
		}
	}
	detail = strings.TrimSpace(detail + " " + SignedMarker)
	e, err := lg.AppendTx(ctx, tx, audit.KindPolicyChanged, detail)
	if err != nil {
		return fmt.Errorf("policy: save: %w", err)
	}
	mac := strconv.FormatInt(e.Seq, 10) + ":" + hex.EncodeToString(policyMAC(key, raw, e.Seq))
	for _, kv := range [][2][]byte{{[]byte(settingKey), raw}, {[]byte(macSettingKey), []byte(mac)}} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO warded_settings (key, value) VALUES (?, ?)
ON CONFLICT (key) DO UPDATE SET value = excluded.value`, string(kv[0]), kv[1]); err != nil {
			return fmt.Errorf("policy: save: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("policy: save: %w", err)
	}
	return nil
}

// EnsureSigned signs the stored (or default) policy once, for installs
// created before policies were signed. It is a no-op afterwards.
func EnsureSigned(ctx context.Context, st *store.Store, lg *audit.Log, key []byte) error {
	if lg == nil {
		return errors.New("policy: nil audit log")
	}
	_, signed, err := signedEntry(ctx, lg)
	if err != nil || signed {
		return err
	}
	p, err := load(ctx, st)
	if err != nil {
		return err
	}
	return SaveSigned(ctx, st, lg, key, p, "sign stored policy")
}
