// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/profile"
)

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"5m": 5 * time.Minute, "1h": time.Hour, "90m": 90 * time.Minute, "7d": 7 * 24 * time.Hour,
		"1d12h": 36 * time.Hour, " 2h ": 2 * time.Hour, "30d": 30 * 24 * time.Hour,
	} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "0d", "-1h", "1.5d", "d", "soon", "1w", "-2d"} {
		if _, err := ParseDuration(in); err == nil || !IsUsage(err) {
			t.Errorf("ParseDuration(%q) accepted (%v)", in, err)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		52 * time.Minute: "52 min", 7*time.Hour + 52*time.Minute: "7 h 52 min", 6 * 24 * time.Hour: "6 d",
		time.Hour: "1 h", 20 * time.Second: "less than a minute", 30 * time.Second: "1 min",
	} {
		if got := FormatDuration(d); got != want {
			t.Errorf("FormatDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

// TestGrantCaps checks the caps of D4 and confirmation 2: sends at most
// 7 days, reads at most 30 days, at least 5 minutes, max_age between 60 s
// and the window (default: the window).
func TestGrantCaps(t *testing.T) {
	ok := [][]string{
		{"bob", "--send", "x", "--for", "7d"},
		{"bob", "--read", "x", "--for", "30d"},
		{"bob", "--read", "x", "--for", "5m"},
		{"bob", "--read", "x", "--send", "y", "--for", "7d", "--max-age", "1m"},
		{"bob", "--refresh"},
		{"bob", "--send", "x", "--for", "1h", "--agreement", "Messaging coordination"},
	}
	for _, a := range ok {
		if _, err := parseGrant(a); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	bad := map[string][]string{
		"at most 7 d":         {"bob", "--send", "x", "--for", "7d1m"},
		"at most 30 d":        {"bob", "--read", "x", "--for", "30d1m"},
		"at least 5 min":      {"bob", "--send", "x", "--for", "4m59s"},
		"--max-age must be":   {"bob", "--send", "x", "--for", "1h", "--max-age", "59s"},
		"--for is required":   {"bob", "--send", "x"},
		"with --send and":     {"bob", "--send", "x", "--read", "y", "--for", "1h", "--agreement", "v"},
		"--agreement needs":   {"bob", "--send", "x", "--for", "1h", "--agreement"},
		"--read needs":        {"bob", "--read"},
		"usage":               {"--read", "x"},
		"not a valid agent":   {"Bob", "--read", "x", "--for", "1h"},
		"--refresh takes no ": {"bob", "--refresh", "--read", "x"},
	}
	for want, a := range bad {
		_, err := parseGrant(a)
		if err == nil || !IsUsage(err) || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v, want a usage error containing %q", a, err, want)
		}
	}
	g, err := parseGrant([]string{"bob", "--send", "x", "--for", "1h"})
	if err != nil || g.maxAge != 0 || g.window != time.Hour {
		t.Fatalf("%+v %v", g, err)
	}
	if profile.MaxSendWindow != 7*24*time.Hour || profile.MaxReadWindow != 30*24*time.Hour ||
		profile.MinGrantWindow != 5*time.Minute || profile.MinMaxAge != time.Minute {
		t.Fatal("caps changed")
	}
}

func TestShortForms(t *testing.T) {
	if got := shortDID("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"); got != "did:key:z6Mk…oK" {
		t.Errorf("shortDID = %q", got)
	}
	if got := shortID("sha256:0123456789abcdef"); got != "sha256:01234567" {
		t.Errorf("shortID = %q", got)
	}
}

// The hint for a call refused because the key of its permission was declared
// compromised names the command that signs the permission again.
func TestRefusalHintCompromisedKey(t *testing.T) {
	for agent, want := range map[string]string{
		"bob": "check the agent, then run `warded agent grant bob --refresh`",
		"":    "check the agent, then run `warded agent grant NAME --refresh`",
	} {
		if got := refusalHint("E_KEY_COMPROMISED", agent); got != want {
			t.Errorf("refusalHint(E_KEY_COMPROMISED, %q) = %q, want %q", agent, got, want)
		}
	}
}
