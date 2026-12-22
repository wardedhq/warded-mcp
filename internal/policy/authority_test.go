// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/audit"
)

func TestAuthorityModesEncoding(t *testing.T) {
	def, err := encodePolicy(Default().normalize())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []*AuthorityModes{nil, {}, {Send: AuthorityOff}, {Send: AuthorityOff, Read: AuthorityOff}, {Read: ""}} {
		p := Default()
		p.Authority = a
		raw, err := encodePolicy(p.normalize())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, def) {
			t.Errorf("modes %+v: policy bytes %s differ from the default %s", a, raw, def)
		}
		if p.SendMode() != AuthorityOff || p.ReadMode() != AuthorityOff {
			t.Errorf("modes %+v not off", a)
		}
	}
	p := Default().WithAuthority(AuthorityRequire, AuthorityOff)
	raw, err := encodePolicy(p.normalize())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(raw), `,"retention_days":0,"authority":{"send":"require"}}`) {
		t.Fatalf("encoded %s", raw)
	}
	back, err := decode(raw)
	if err != nil || back.SendMode() != AuthorityRequire || back.ReadMode() != AuthorityOff {
		t.Fatalf("decode: %+v %v", back.Authority, err)
	}
	if q := p.WithAuthority(AuthorityOff, AuthorityOff); q.Authority != nil || p.Authority == nil {
		t.Fatal("WithAuthority(off, off) must clear the modes without changing the original")
	}
	both := Default().WithAuthority(AuthorityRequire, AuthorityRequire)
	if both.SendMode() != AuthorityRequire || both.ReadMode() != AuthorityRequire {
		t.Fatal("both modes")
	}
	// Preview is a third value of each kind, written as such and read
	// back exactly.
	for _, tc := range []struct {
		send, read AuthorityMode
		tail       string
	}{
		{AuthorityPreview, AuthorityOff, `"authority":{"send":"preview"}}`},
		{AuthorityOff, AuthorityPreview, `"authority":{"read":"preview"}}`},
		{AuthorityPreview, AuthorityRequire, `"authority":{"send":"preview","read":"require"}}`},
		{AuthorityRequire, AuthorityPreview, `"authority":{"send":"require","read":"preview"}}`},
		{AuthorityPreview, AuthorityPreview, `"authority":{"send":"preview","read":"preview"}}`},
	} {
		p := Default().WithAuthority(tc.send, tc.read)
		raw, err := encodePolicy(p.normalize())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(string(raw), `,"retention_days":0,`+tc.tail) {
			t.Fatalf("encoded %s, want the suffix %s", raw, tc.tail)
		}
		back, err := decode(raw)
		if err != nil || back.SendMode() != tc.send || back.ReadMode() != tc.read {
			t.Fatalf("decode %s: %+v %v", raw, back.Authority, err)
		}
	}
	// normalize never writes through the caller's pointer.
	shared := &AuthorityModes{Send: AuthorityOff, Read: AuthorityRequire}
	q := Default()
	q.Authority = shared
	_ = q.normalize()
	if shared.Send != AuthorityOff {
		t.Fatal("normalize changed the caller's modes")
	}
}

func TestAuthorityModesRejected(t *testing.T) {
	base := `{"write_enabled":false,"read_all":false,"read_allow":[],"write_allow":[],"confirm":"auto","max_per_hour":10,"max_per_day":30,"retention_days":0,`
	for _, tail := range []string{
		`"authority":{"send":"maybe"}}`,
		`"authority":{"send":"REQUIRE"}}`,
		`"authority":{"read":"PREVIEW"}}`,
		`"authority":{"send":"require","x":"off"}}`,
		`"authority":{"send":"require","preview":true}}`,
		`"authority":"require"}`,
		`"authority":{"send":true}}`,
	} {
		if _, err := decode([]byte(base + tail)); err == nil {
			t.Errorf("decoded %s", tail)
		}
	}
	for _, tail := range []string{`"authority":{"send":"off","read":"off"}}`, `"authority":{}}`, `"authority":null}`} {
		p, err := decode([]byte(base + tail))
		if err != nil || p.Authority != nil {
			t.Errorf("%s: %+v %v", tail, p.Authority, err)
		}
	}
	p := Default()
	p.Authority = &AuthorityModes{Send: "on"}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "invalid per-agent permission mode") {
		t.Fatalf("invalid mode validated: %v", err)
	}
}

// m5Validate is the check of the per-agent permission modes in builds
// before preview (warded-mcp M5), kept here as it was: the decoder refuses
// unknown members, and validate accepts only off and require.
func m5Validate(raw []byte) error {
	var p struct {
		WriteEnabled  bool     `json:"write_enabled"`
		ReadAll       bool     `json:"read_all"`
		ReadAllow     []string `json:"read_allow"`
		WriteAllow    []string `json:"write_allow"`
		Confirm       string   `json:"confirm"`
		MaxPerHour    int      `json:"max_per_hour"`
		MaxPerDay     int      `json:"max_per_day"`
		RetentionDays int      `json:"retention_days"`
		Authority     *struct {
			Send string `json:"send,omitempty"`
			Read string `json:"read,omitempty"`
		} `json:"authority,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return err
	}
	if a := p.Authority; a != nil {
		for _, m := range []string{a.Send, a.Read} {
			switch m {
			case "", "off", "require":
			default:
				return fmt.Errorf("policy: invalid per-agent permission mode %q (want off or require)", m)
			}
		}
	}
	return nil
}

// TestPreviewFailsClosedInM5: a policy that holds preview is refused by
// the checks of builds before preview, for either kind, rather than read
// as off or as require; every policy without preview still passes them.
func TestPreviewFailsClosedInM5(t *testing.T) {
	for _, p := range []Policy{
		Default().WithAuthority(AuthorityPreview, AuthorityOff),
		Default().WithAuthority(AuthorityOff, AuthorityPreview),
		Default().WithAuthority(AuthorityRequire, AuthorityPreview),
		Default().WithAuthority(AuthorityPreview, AuthorityRequire),
	} {
		raw, err := encodePolicy(p.normalize())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decode(raw); err != nil {
			t.Fatalf("this build refuses %s: %v", raw, err)
		}
		if err := m5Validate(raw); err == nil || !strings.Contains(err.Error(), `invalid per-agent permission mode "preview"`) {
			t.Errorf("an M5 build accepts %s: %v", raw, err)
		}
	}
	for _, p := range []Policy{
		Default(),
		Default().WithAuthority(AuthorityRequire, AuthorityOff),
		Default().WithAuthority(AuthorityRequire, AuthorityRequire),
	} {
		raw, err := encodePolicy(p.normalize())
		if err != nil {
			t.Fatal(err)
		}
		if err := m5Validate(raw); err != nil {
			t.Errorf("an M5 build refuses %s: %v", raw, err)
		}
	}
}

// TestAuthorityModesSigned checks that the modes are covered by the policy
// MAC like every other field.
func TestAuthorityModesSigned(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{9}, 32)
	if err := SaveSigned(ctx, st, lg, key, Default().WithAuthority(AuthorityRequire, AuthorityRequire), "authority"); err != nil {
		t.Fatal(err)
	}
	p, err := LoadSigned(ctx, st, lg, key)
	if err != nil || p.SendMode() != AuthorityRequire || p.ReadMode() != AuthorityRequire {
		t.Fatalf("load: %+v %v", p.Authority, err)
	}
	raw, err := st.GetSetting(ctx, settingKey)
	if err != nil {
		t.Fatal(err)
	}
	off := bytes.Replace(raw, []byte(`"require"`), []byte(`"off"`), 1)
	if err := st.PutSetting(ctx, settingKey, off); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigned(ctx, st, lg, key); err == nil {
		t.Fatal("a mode turned off behind the MAC was accepted")
	}

	// Preview is covered the same way: neither require nor off can be
	// swapped in for it, nor it for them, behind the MAC.
	if err := SaveSigned(ctx, st, lg, key, Default().WithAuthority(AuthorityPreview, AuthorityRequire), "authority"); err != nil {
		t.Fatal(err)
	}
	p, err = LoadSigned(ctx, st, lg, key)
	if err != nil || p.SendMode() != AuthorityPreview || p.ReadMode() != AuthorityRequire {
		t.Fatalf("load: %+v %v", p.Authority, err)
	}
	raw, err = st.GetSetting(ctx, settingKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, swap := range [][2]string{{`"preview"`, `"require"`}, {`"preview"`, `"off"`}, {`"require"`, `"preview"`}} {
		changed := bytes.Replace(raw, []byte(swap[0]), []byte(swap[1]), 1)
		if bytes.Equal(changed, raw) {
			t.Fatalf("%s not in %s", swap[0], raw)
		}
		if err := st.PutSetting(ctx, settingKey, changed); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSigned(ctx, st, lg, key); err == nil {
			t.Fatalf("%s changed to %s behind the MAC was accepted", swap[0], swap[1])
		}
	}
}
