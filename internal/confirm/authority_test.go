// SPDX-License-Identifier: GPL-3.0-or-later

package confirm

import (
	"strings"
	"testing"
	"time"
)

// TestSummaryAuthorityLine: a send gated by per-agent permissions shows
// who asks and under which permission first, in the dialog and in the
// elicitation; the rest of the summary is unchanged.
func TestSummaryAuthorityLine(t *testing.T) {
	now := time.Now()
	until := now.Add(time.Hour)
	d := directDraft
	d.Authority = &Authority{Agent: "assistant", Until: until, Expires: now.Add(4*time.Minute + 50*time.Second), Now: now}
	s := Summary(d)
	want := "Send this WhatsApp message?\n\nRequested by assistant · allowed by you until " + clockAt(until, now) +
		" · this request expires in 4 min 50 s\n\nChat ID: 15550000001@s.whatsapp.net\n"
	if !strings.HasPrefix(s, want) {
		t.Fatalf("summary does not start with the authority line:\n%s\nwant prefix\n%s", s, want)
	}
	if rest := strings.TrimPrefix(s, "Send this WhatsApp message?\n\n"+authorityLine(*d.Authority)+"\n\n"); rest !=
		strings.TrimPrefix(Summary(directDraft), "Send this WhatsApp message?\n\n") {
		t.Fatal("the authority line changed the rest of the summary")
	}
	if e := ElicitationMessage(d); !strings.Contains(e, "Requested by assistant · ") {
		t.Fatalf("elicitation without the authority line:\n%s", e)
	}

	// A bound permission names its agreement; the names are flattened.
	d.Authority.Agreement, d.Authority.With = "Messaging\ncoordination", "Bob\u202e"
	if s := Summary(d); !strings.Contains(s, ` · under your agreement "Messaging coordination" with Bob · `) {
		t.Fatalf("agreement line:\n%s", s)
	}
}

func TestAuthorityClock(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.Local)
	for _, tc := range []struct {
		t    time.Time
		want string
	}{
		{now.Add(time.Hour), "10:00"},
		{now.Add(48 * time.Hour), "2026-12-12 09:00"},
	} {
		if got := clockAt(tc.t, now); got != tc.want {
			t.Errorf("clockAt(%v) = %q, want %q", tc.t, got, tc.want)
		}
	}
	for d, want := range map[time.Duration]string{
		4*time.Minute + 50*time.Second: "4 min 50 s",
		5 * time.Minute:                "5 min",
		59 * time.Second:               "59 s",
		-time.Second:                   "0 s",
	} {
		if got := remaining(d); got != want {
			t.Errorf("remaining(%v) = %q, want %q", d, got, want)
		}
	}
}
