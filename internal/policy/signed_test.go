package policy

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/audit"
)

// Regression: a stored policy rolled back to an older (wider) version, or
// rewritten without the key, must be refused rather than applied.
func TestSignedPolicyDetectsRollback(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{9}, 32)

	// Legacy install: unsigned policy, then migration.
	legacy := Default()
	legacy.ReadAllow = []string{"15550000001@s.whatsapp.net"}
	if err := Save(ctx, st, legacy); err != nil {
		t.Fatal(err)
	}
	if p, err := LoadSigned(ctx, st, lg, key); err != nil || len(p.ReadAllow) != 1 {
		t.Fatalf("legacy load: %+v %v", p, err)
	}
	if err := EnsureSigned(ctx, st, lg, key); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSigned(ctx, st, lg, key); err != nil {
		t.Fatal(err)
	}
	if n, _ := lg.Count(ctx); n != 1 {
		t.Fatalf("EnsureSigned not idempotent: %d entries", n)
	}

	wide := Default()
	wide.WriteEnabled = true
	wide.WriteAllow = []string{"15550000002@s.whatsapp.net"}
	if err := SaveSigned(ctx, st, lg, key, wide, "write on"); err != nil {
		t.Fatal(err)
	}
	oldRaw, _ := st.GetSetting(ctx, settingKey)
	oldMAC, _ := st.GetSetting(ctx, macSettingKey)

	narrow := Default()
	if err := SaveSigned(ctx, st, lg, key, narrow, "write off"); err != nil {
		t.Fatal(err)
	}
	if p, err := LoadSigned(ctx, st, lg, key); err != nil || p.WriteEnabled {
		t.Fatalf("load after narrowing: %+v %v", p, err)
	}
	if last, _, _ := lg.Last(ctx, audit.KindPolicyChanged); last.Detail != "write off "+SignedMarker {
		t.Fatalf("audit detail = %q", last.Detail)
	}

	// Roll back the policy (and its old, genuine MAC) as a sector restore would.
	if err := st.PutSetting(ctx, settingKey, oldRaw); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSetting(ctx, macSettingKey, oldMAC); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigned(ctx, st, lg, key); !errors.Is(err, ErrTampered) {
		t.Fatalf("rolled-back policy accepted: %v", err)
	}
	// Unsigned overwrite and deletion are refused too.
	if err := Save(ctx, st, wide); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigned(ctx, st, lg, key); !errors.Is(err, ErrTampered) {
		t.Fatalf("unsigned policy accepted: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `DELETE FROM warded_settings`); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigned(ctx, st, lg, key); !errors.Is(err, ErrTampered) {
		t.Fatalf("deleted policy accepted: %v", err)
	}
	// A wrong key never verifies.
	if err := SaveSigned(ctx, st, lg, key, narrow, "restore"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigned(ctx, st, lg, bytes.Repeat([]byte{1}, 32)); !errors.Is(err, ErrTampered) {
		t.Fatalf("wrong key accepted: %v", err)
	}
	if err := lg.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

// Regression: a change computed from a policy loaded before a long
// approval wait overwrote a revocation saved meanwhile.
func TestSaveSignedIfRefusesStaleVersion(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{9}, 32)
	if err := EnsureSigned(ctx, st, lg, key); err != nil {
		t.Fatal(err)
	}
	start := Default()
	start.WriteEnabled = true
	start.WriteAllow = []string{"15550000002@s.whatsapp.net"}
	if err := SaveSigned(ctx, st, lg, key, start, "setup"); err != nil {
		t.Fatal(err)
	}

	// Command 1 loads, then waits for its dialog.
	before, v1, err := LoadSignedVersion(ctx, st, lg, key)
	if err != nil || v1 == 0 {
		t.Fatalf("load: v=%d err=%v", v1, err)
	}
	// Command 2 revokes writing meanwhile.
	_, v2, _ := LoadSignedVersion(ctx, st, lg, key)
	revoked := before
	revoked.WriteEnabled = false
	revoked.WriteAllow = nil
	if err := SaveSignedIf(ctx, st, lg, key, revoked, "write off", v2); err != nil {
		t.Fatal(err)
	}
	// Command 1 is approved and tries to save its stale snapshot.
	stale := before
	stale.ReadAllow = []string{"15550000001@s.whatsapp.net"}
	if err := SaveSignedIf(ctx, st, lg, key, stale, "allow-read", v1); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale save: err = %v, want ErrChanged", err)
	}
	got, v3, err := LoadSignedVersion(ctx, st, lg, key)
	if err != nil || got.WriteEnabled || len(got.WriteAllow) != 0 || len(got.ReadAllow) != 0 {
		t.Fatalf("revocation undone: %+v %v", got, err)
	}
	if v3 <= v1 {
		t.Fatalf("version did not advance: %d -> %d", v1, v3)
	}
	// Recomputed from the fresh version, it succeeds.
	fresh := got
	fresh.ReadAllow = []string{"15550000001@s.whatsapp.net"}
	if err := SaveSignedIf(ctx, st, lg, key, fresh, "allow-read", v3); err != nil {
		t.Fatal(err)
	}
}
