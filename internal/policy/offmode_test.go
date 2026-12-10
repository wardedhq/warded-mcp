// SPDX-License-Identifier: GPL-3.0-or-later

package policy

// Off-mode identity (M5): with no per-agent authority configured, the
// stored policy bytes and their MAC are identical to the build before M5,
// so an older build keeps reading them. The golden under testdata/offmode
// was generated on the tree before any M5 production change; regenerate it
// only with WARDED_UPDATE_OFFMODE=1.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/audit"
)

func TestOffModePolicyBytes(t *testing.T) {
	ctx := context.Background()
	wide := Default()
	wide.WriteEnabled = true
	wide.ReadAllow = []string{"15550000001@s.whatsapp.net", " 120363000000000001@g.us ", "15550000001@s.whatsapp.net", "123456789012345@lid"}
	wide.WriteAllow = []string{"15550000001@s.whatsapp.net"}
	wide.Confirm = ConfirmOSDialog
	wide.MaxPerHour, wide.MaxPerDay, wide.RetentionDays = 5, 20, 90
	readAll := Default()
	readAll.ReadAll = true
	readAll.Confirm = ConfirmElicitation

	var b strings.Builder
	for _, tc := range []struct {
		name string
		p    Policy
	}{{"default", Default()}, {"allowlists and limits", wide}, {"read all", readAll}} {
		raw, err := encodePolicy(tc.p.normalize())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "== %s\n-> encoded\n%s\n", tc.name, raw)

		st := openStore(t)
		if err := Save(ctx, st, tc.p); err != nil {
			t.Fatal(err)
		}
		stored, err := st.GetSetting(ctx, settingKey)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "-> stored by Save\n%s\n", stored)

		st = openStore(t)
		lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
		if err != nil {
			t.Fatal(err)
		}
		key := bytes.Repeat([]byte{9}, 32)
		if err := EnsureSigned(ctx, st, lg, key); err != nil {
			t.Fatal(err)
		}
		if err := SaveSigned(ctx, st, lg, key, tc.p, "test change"); err != nil {
			t.Fatal(err)
		}
		stored, err = st.GetSetting(ctx, settingKey)
		if err != nil {
			t.Fatal(err)
		}
		mac, err := st.GetSetting(ctx, macSettingKey)
		if err != nil {
			t.Fatal(err)
		}
		last, _, err := lg.Last(ctx, audit.KindPolicyChanged)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "-> stored by SaveSigned\n%s\n%s = %s\naudit: %d %s %q\n", stored, macSettingKey, mac, last.Seq, last.Kind, last.Detail)
		loaded, err := LoadSigned(ctx, st, lg, key)
		if err != nil {
			t.Fatal(err)
		}
		again, err := encodePolicy(loaded)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "-> loaded and re-encoded\n%s\n", again)
	}
	checkOffModeGolden(t, "policy.golden", []byte(b.String()))
}

// checkOffModeGolden compares got with testdata/offmode/name, or writes it
// when WARDED_UPDATE_OFFMODE=1.
func checkOffModeGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "offmode", name)
	if os.Getenv("WARDED_UPDATE_OFFMODE") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the off-mode golden: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("off-mode output differs from %s (the build before M5):\n--- want\n%s\n--- got\n%s", path, want, got)
	}
}
