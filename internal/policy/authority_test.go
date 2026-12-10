// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"bytes"
	"context"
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
		`"authority":{"read":"preview"}}`,
		`"authority":{"send":"require","x":"off"}}`,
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
	if err := p.Validate(); err == nil {
		t.Fatal("invalid mode validated")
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
}
