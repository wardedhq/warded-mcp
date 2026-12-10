// SPDX-License-Identifier: GPL-3.0-or-later

package chatid

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr error
	}{
		// Phone numbers.
		{"+15550000001", "15550000001@s.whatsapp.net", nil},
		{"  +1 (555) 000-0001 ", "15550000001@s.whatsapp.net", nil},
		{"1.555.000.0001", "15550000001@s.whatsapp.net", nil},
		{"1234567", "1234567@s.whatsapp.net", nil},
		{"123456789012345", "123456789012345@s.whatsapp.net", nil},
		{"123456", "", ErrPhone},           // 6 digits: `warded policy` accepts it, permissions do not
		{"1234567890123456", "", ErrPhone}, // 16 digits
		{"+0123456789", "", ErrPhone},      // leading 0
		{"1+5550000001", "", ErrPhone},     // '+' not first
		{"++15550000001", "", ErrPhone},
		{"+", "", ErrPhone},
		{"15550000001x", "", ErrPhone},
		{"١٥٥٥٠٠٠٠٠٠١", "", ErrPhone}, // non-ASCII digits
		{"1555 0000001", "", ErrPhone},
		{"", "", ErrEmpty},
		{" \t\n", "", ErrEmpty},
		// JIDs.
		{"15550000001@s.whatsapp.net", "15550000001@s.whatsapp.net", nil},
		{"15550000001@c.us", "15550000001@s.whatsapp.net", nil},
		{"15550000001:12@s.whatsapp.net", "15550000001@s.whatsapp.net", nil},
		{"15550000001.0:12@s.whatsapp.net", "15550000001@s.whatsapp.net", nil},
		{"15550000001.1@s.whatsapp.net", "15550000001@s.whatsapp.net", nil},
		{"123456789012345@lid", "123456789012345@lid", nil},
		{"120363000000000001@g.us", "120363000000000001@g.us", nil},
		{"15550000001-1600000000@g.us", "15550000001-1600000000@g.us", nil},
		{"15550000001@s.whatsapp.net@other", "15550000001@s.whatsapp.net", nil}, // as the gateway parses it
		{"1-2-3@g.us", "", ErrJID},
		{"-1@g.us", "", ErrJID},
		{"1-@g.us", "", ErrJID},
		{"1-2@s.whatsapp.net", "", ErrJID},
		{"status@broadcast", "", ErrUnsupported},
		{"123@broadcast", "", ErrUnsupported},
		{"123@newsletter", "", ErrUnsupported},
		{"15550000001@S.WHATSAPP.NET", "", ErrJID},
		{"15550000001@example.com", "", ErrJID},
		{"15550000001@bot", "", ErrJID},
		{"@s.whatsapp.net", "", ErrJID},
		{"15550000001@", "", ErrJID},
		{"1.2.3@s.whatsapp.net", "", ErrJID},
		{"1:2:3@s.whatsapp.net", "", ErrJID},
		{"1:x@s.whatsapp.net", "", ErrJID},
		{"1.x@s.whatsapp.net", "", ErrJID},
		{"1.0:1:2@s.whatsapp.net", "", ErrJID},
		{"abc@s.whatsapp.net", "", ErrJID},
		{strings.Repeat("1", 65) + "@lid", "", ErrJID},
	}
	for _, tt := range tests {
		got, err := Normalize(tt.in)
		if got != tt.want || !errors.Is(err, tt.wantErr) || (tt.wantErr == nil) != (err == nil) {
			t.Errorf("Normalize(%q) = %q, %v; want %q, %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestResources(t *testing.T) {
	for _, jid := range []string{"15550000001@s.whatsapp.net", "123@lid", "1-2@g.us", strings.Repeat("9", 64) + "@s.whatsapp.net"} {
		r := Resource(jid)
		if r != "wa:"+jid || !ValidResource(r) {
			t.Errorf("Resource(%q) = %q (valid %t)", jid, r, ValidResource(r))
		}
		if got, ok := JIDOf(r); !ok || got != jid {
			t.Errorf("JIDOf(%q) = %q, %t", r, got, ok)
		}
	}
	for _, r := range []string{"wa:+15550000001", "wa:15550000001@c.us", "wa:15550000001:1@s.whatsapp.net", "x:15550000001@s.whatsapp.net",
		"wa:", "15550000001@s.whatsapp.net", "wa:status@broadcast"} {
		if jid, ok := JIDOf(r); ok {
			t.Errorf("JIDOf(%q) accepted %q", r, jid)
		}
	}
	for r, ok := range map[string]bool{
		"wa:1@s.whatsapp.net": true, "a:b": true, "a-b0:~": true, strings.Repeat("a", 16) + ":x": true,
		strings.Repeat("a", 17) + ":x": false, "A:x": false, "1a:x": false, "wa:": false, "wa:a b": false,
		"wa:" + strings.Repeat("x", 257): false, ":x": false, "wa:é": false,
	} {
		if ValidResource(r) != ok {
			t.Errorf("ValidResource(%q) = %t", r, !ok)
		}
	}
	if !IsGroup("1@g.us") || IsGroup("1@s.whatsapp.net") {
		t.Error("IsGroup")
	}
}

func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"+15550000001", "15550000001@c.us", "1.0:2@s.whatsapp.net", "1-2@g.us", "status@broadcast",
		"(555) 000", "1@lid@x", "١٢٣٤٥٦٧", "\xff", "1:2"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		jid, err := Normalize(s)
		if err != nil {
			if jid != "" {
				t.Fatalf("Normalize(%q) returned %q with an error", s, jid)
			}
			return
		}
		if again, err := Normalize(jid); err != nil || again != jid {
			t.Fatalf("Normalize is not idempotent: %q -> %q -> %q, %v", s, jid, again, err)
		}
		if !IsCanonical(jid) {
			t.Fatalf("%q is not canonical", jid)
		}
		r := Resource(jid)
		if !ValidResource(r) {
			t.Fatalf("resource %q does not match the RFC-0007 syntax", r)
		}
		if back, ok := JIDOf(r); !ok || back != jid {
			t.Fatalf("JIDOf(%q) = %q, %t", r, back, ok)
		}
	})
}
