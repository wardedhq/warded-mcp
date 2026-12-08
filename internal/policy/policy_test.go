package policy

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/store"
)

const (
	userA  = "15550000001@s.whatsapp.net"
	userB  = "15550000002@s.whatsapp.net"
	groupA = "120363000000000001@g.us"
	groupB = "15550000001-1600000000@g.us"
	lidA   = "100000000000001@lid"
)

func TestDefault(t *testing.T) {
	p := Default()
	if p.WriteEnabled || p.ReadAll || len(p.ReadAllow) != 0 || len(p.WriteAllow) != 0 ||
		p.Confirm != ConfirmAuto || p.MaxPerHour != 10 || p.MaxPerDay != 30 || p.RetentionDays != 0 {
		t.Fatalf("unexpected default %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("default invalid: %v", err)
	}
}

func TestIsChatJID(t *testing.T) {
	tests := []struct {
		jid string
		ok  bool
	}{
		{userA, true},
		{groupA, true},
		{groupB, true},
		{lidA, true},
		{"", false},
		{"@s.whatsapp.net", false},
		{"15550000001", false},
		{"status@broadcast", false},
		{"15550000001@broadcast", false},
		{"120363000000000001@newsletter", false},
		{"15550000001:2@s.whatsapp.net", false},
		{"15550000001.0:2@s.whatsapp.net", false},
		{"abc@s.whatsapp.net", false},
		{"15550000001@S.WHATSAPP.NET", false},
		{"15550000001@s.whatsapp.net ", false},
		{"1-2-3@g.us", false},
		{"-1@g.us", false},
		{"1-@g.us", false},
		{"15550000001@c.us", false},
		{"15550000001@s.whatsapp.net@g.us", false},
	}
	for _, tt := range tests {
		if got := IsChatJID(tt.jid); got != tt.ok {
			t.Errorf("IsChatJID(%q)=%v want %v", tt.jid, got, tt.ok)
		}
	}
}

func TestValidate(t *testing.T) {
	mod := func(f func(*Policy)) Policy { p := Default(); f(&p); return p }
	tests := []struct {
		name string
		p    Policy
		ok   bool
	}{
		{"default", Default(), true},
		{"elicitation", mod(func(p *Policy) { p.Confirm = ConfirmElicitation }), true},
		{"os-dialog", mod(func(p *Policy) { p.Confirm = ConfirmOSDialog }), true},
		{"bad confirm", mod(func(p *Policy) { p.Confirm = "none" }), false},
		{"empty confirm", mod(func(p *Policy) { p.Confirm = "" }), false},
		{"hour 0", mod(func(p *Policy) { p.MaxPerHour = 0 }), false},
		{"hour 1", mod(func(p *Policy) { p.MaxPerHour = 1 }), true},
		{"hour 60", mod(func(p *Policy) { p.MaxPerHour, p.MaxPerDay = 60, 60 }), true},
		{"hour 61", mod(func(p *Policy) { p.MaxPerHour, p.MaxPerDay = 61, 100 }), false},
		{"day < hour", mod(func(p *Policy) { p.MaxPerHour, p.MaxPerDay = 10, 9 }), false},
		{"day 500", mod(func(p *Policy) { p.MaxPerDay = 500 }), true},
		{"day 501", mod(func(p *Policy) { p.MaxPerDay = 501 }), false},
		{"retention -1", mod(func(p *Policy) { p.RetentionDays = -1 }), false},
		{"retention 3650", mod(func(p *Policy) { p.RetentionDays = 3650 }), true},
		{"retention 3651", mod(func(p *Policy) { p.RetentionDays = 3651 }), false},
		{"valid allowlists", mod(func(p *Policy) {
			p.ReadAllow = []string{userA, groupA, lidA}
			p.WriteAllow = []string{groupB}
		}), true},
		{"status in read", mod(func(p *Policy) { p.ReadAllow = []string{"status@broadcast"} }), false},
		{"broadcast in write", mod(func(p *Policy) { p.WriteAllow = []string{"15550000001@broadcast"} }), false},
		{"newsletter in write", mod(func(p *Policy) { p.WriteAllow = []string{"1@newsletter"} }), false},
		{"empty in read", mod(func(p *Policy) { p.ReadAllow = []string{""} }), false},
		{"all in write", mod(func(p *Policy) { p.WriteAllow = []string{"all"} }), false},
		{"zero value", Policy{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.p.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("err=%v want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestCanRead(t *testing.T) {
	p := Default()
	p.ReadAllow = []string{userA, groupA}
	all := Default()
	all.ReadAll = true
	tests := []struct {
		name string
		p    Policy
		jid  string
		want bool
	}{
		{"default denies", Default(), userA, false},
		{"allowlisted user", p, userA, true},
		{"allowlisted group", p, groupA, true},
		{"not allowlisted", p, userB, false},
		{"read all", all, userB, true},
		{"read all lid", all, lidA, true},
		{"status never", all, "status@broadcast", false},
		{"broadcast never", all, "15550000001@broadcast", false},
		{"newsletter never", all, "1@newsletter", false},
		{"empty never", all, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.p.CanRead(tt.jid); got != tt.want {
				t.Fatalf("got %v want %v", got, tt.want)
			}
		})
	}
	// Even a hand-crafted policy listing status@broadcast cannot read it.
	bad := Default()
	bad.ReadAllow = []string{"status@broadcast"}
	if bad.CanRead("status@broadcast") {
		t.Fatal("status@broadcast must never be readable")
	}
}

func TestCheckSend(t *testing.T) {
	w := Default()
	w.WriteEnabled = true
	w.WriteAllow = []string{userA}
	ro := Default()
	ro.WriteAllow = []string{userA}
	tests := []struct {
		name      string
		p         Policy
		jid       string
		hour, day int
		wantErr   error
	}{
		{"read-only first", ro, userA, 0, 0, ErrReadOnly},
		{"read-only beats not allowed", Default(), userB, 99, 99, ErrReadOnly},
		{"not allowed", w, userB, 0, 0, ErrNotAllowed},
		{"not allowed beats rate", w, userB, 99, 99, ErrNotAllowed},
		{"allowed", w, userA, 9, 29, nil},
		{"hour limit", w, userA, 10, 10, ErrRateLimited},
		{"day limit", w, userA, 0, 30, ErrRateLimited},
		{"zero policy fails closed", Policy{WriteEnabled: true, WriteAllow: []string{userA}}, userA, 0, 0, ErrRateLimited},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.p.CheckSend(tt.jid, tt.hour, tt.day)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
				t.Fatalf("got %v want %v", err, tt.wantErr)
			}
		})
	}
}

func TestDecode(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		ok   bool
		want func(Policy) bool
	}{
		{"full", `{"write_enabled":true,"read_all":false,"read_allow":["` + userA + `"],"write_allow":["` + userA + `"],"confirm":"os-dialog","max_per_hour":5,"max_per_day":20,"retention_days":30}`,
			true, func(p Policy) bool { return p.WriteEnabled && p.Confirm == ConfirmOSDialog && p.MaxPerHour == 5 }},
		{"partial keeps safe defaults", `{"read_all":true}`,
			true, func(p Policy) bool { return p.ReadAll && !p.WriteEnabled && p.MaxPerHour == 10 }},
		{"dupes normalized", `{"read_allow":["` + userA + `","` + userA + `"]}`,
			true, func(p Policy) bool { return len(p.ReadAllow) == 1 }},
		{"garbage", `not json`, false, nil},
		{"empty", ``, false, nil},
		{"truncated", `{"write_enabled":true,"write_allow":[`, false, nil},
		{"trailing data", `{} {}`, false, nil},
		{"unknown field", `{"write_all":true}`, false, nil},
		{"wrong type", `{"write_enabled":"yes"}`, false, nil},
		{"invalid limits", `{"write_enabled":true,"max_per_hour":0}`, false, nil},
		{"invalid jid", `{"write_enabled":true,"write_allow":["status@broadcast"]}`, false, nil},
		{"null", `null`, true, func(p Policy) bool { return !p.WriteEnabled }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := decode([]byte(tt.raw))
			if (err == nil) != tt.ok {
				t.Fatalf("err=%v want ok=%v", err, tt.ok)
			}
			if err != nil && p.WriteEnabled {
				t.Fatal("error result must not enable writes")
			}
			if tt.ok && !tt.want(p) {
				t.Fatalf("unexpected policy %+v", p)
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	p := Default()
	p.ReadAllow = []string{userA, " " + userA + " ", groupA, userA}
	p.WriteAllow = nil
	n := p.normalize()
	if len(n.ReadAllow) != 2 || n.ReadAllow[0] != userA || n.ReadAllow[1] != groupA {
		t.Fatalf("got %v", n.ReadAllow)
	}
	if n.WriteAllow == nil {
		t.Fatal("WriteAllow must be non-nil")
	}
	if len(p.ReadAllow) != 4 {
		t.Fatal("normalize must not mutate the receiver's length")
	}
}

// openStore opens a real encrypted store in a temp dir.
func openStore(t *testing.T) *store.Store {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "warded.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)

	p, err := Load(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if p.WriteEnabled || p.MaxPerHour != 10 {
		t.Fatalf("absent policy should be Default, got %+v", p)
	}

	p.WriteEnabled = true
	p.ReadAllow = []string{userA, userA, groupA}
	p.WriteAllow = []string{userA}
	p.Confirm = ConfirmOSDialog
	if err := Save(ctx, st, p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if !got.WriteEnabled || len(got.ReadAllow) != 2 || got.Confirm != ConfirmOSDialog || len(got.WriteAllow) != 1 {
		t.Fatalf("round trip mismatch %+v", got)
	}

	// Invalid policies are not saved.
	bad := got
	bad.MaxPerHour = 0
	if err := Save(ctx, st, bad); err == nil {
		t.Fatal("expected validation error")
	}
	if again, err := Load(ctx, st); err != nil || again.MaxPerHour != got.MaxPerHour {
		t.Fatalf("invalid save must not overwrite: %+v %v", again, err)
	}

	// A corrupted stored value fails closed.
	if err := st.PutSetting(ctx, settingKey, []byte(`{"write_enabled":true,`)); err != nil {
		t.Fatal(err)
	}
	if p, err := Load(ctx, st); err == nil || p.WriteEnabled {
		t.Fatalf("corrupted policy must error, got %+v %v", p, err)
	}
}
