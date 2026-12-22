// SPDX-License-Identifier: GPL-3.0-or-later

package evidence

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
)

func sample() Record {
	return Record{
		At:           time.Date(2026, 12, 10, 9, 2, 10, 0, time.UTC),
		Gateway:      "did:key:zG",
		Owner:        "did:key:zO",
		Agent:        "did:key:zA",
		Tool:         "send_message",
		Mode:         ModeRequire,
		Phase:        "pre-execute",
		RequestID:    "sha256:" + strings.Repeat("ab", 32),
		BundleSHA256: strings.Repeat("cd", 32),
		Verdict:      "VALID",
		Outcome:      OutcomeExecuted,
	}
}

// TestRecordBytes pins the record format: canonical bytes (members
// sorted), nulls for absent values, and the record id.
func TestRecordBytes(t *testing.T) {
	r := sample()
	want := `{"agent":"did:key:zA","at":"2026-12-10T09:02:10Z","bundle_sha256":"` + strings.Repeat("cd", 32) + `",` +
		`"error":null,"gateway":"did:key:zG","gateway_code":null,"mode":"require","outcome":"executed",` +
		`"owner":"did:key:zO","phase":"pre-execute","request_id":"sha256:` + strings.Repeat("ab", 32) + `",` +
		`"tool":"send_message","type":"warded-mcp.decision","verdict":"VALID","version":1}`
	if got := string(r.Encode()); got != want {
		t.Fatalf("record bytes\n got %s\nwant %s", got, want)
	}
	if id := r.ID(); id != canonical.HashRef(TagRecordID, r.Value()) || !strings.HasPrefix(id, "sha256:") {
		t.Fatalf("record id %s", id)
	}
	// Every member counts in the id.
	other := r
	other.Outcome = OutcomeNotSent
	if other.ID() == r.ID() {
		t.Fatal("the outcome does not change the record id")
	}
	// A local time is written in UTC, to the second.
	r.At = time.Date(2026, 12, 10, 10, 2, 10, 900, time.FixedZone("CET", 3600))
	if !strings.Contains(string(r.Encode()), `"at":"2026-12-10T09:02:10Z"`) {
		t.Fatalf("at not in UTC: %s", r.Encode())
	}
	// An undecodable request: no agent, request or bundle.
	u := Record{At: sample().At, Gateway: "did:key:zG", Tool: "list_chats", Mode: ModeRequire, Phase: "first",
		GatewayCode: "E_REQ_DECODE", Outcome: OutcomeRefused}
	if got := string(u.Encode()); got != `{"agent":null,"at":"2026-12-10T09:02:10Z","bundle_sha256":null,"error":null,`+
		`"gateway":"did:key:zG","gateway_code":"E_REQ_DECODE","mode":"require","outcome":"refused","owner":null,`+
		`"phase":"first","request_id":null,"tool":"list_chats","type":"warded-mcp.decision","verdict":null,"version":1}` {
		t.Fatalf("nulls: %s", u.Encode())
	}
}

func TestParseRecord(t *testing.T) {
	for _, r := range []Record{sample(), {At: sample().At, Tool: "list_chats", Mode: ModeRequire, Phase: "first",
		GatewayCode: "E_REQ_MISSING", Outcome: OutcomeRefused}} {
		got, err := ParseRecord(r.Encode())
		if err != nil {
			t.Fatal(err)
		}
		if got != r {
			t.Fatalf("round trip: %+v, want %+v", got, r)
		}
	}
	good := string(sample().Encode())
	for name, b := range map[string]string{
		"not JSON":       "{",
		"spaces":         strings.Replace(good, `"version":1`, `"version": 1`, 1),
		"other type":     strings.Replace(good, RecordType, "warded-mcp.other", 1),
		"other version":  strings.Replace(good, `"version":1`, `"version":2`, 1),
		"bad time":       strings.Replace(good, "2026-12-10T09:02:10Z", "2026-12-10T09:02:10+01:00", 1),
		"empty string":   strings.Replace(good, `"agent":"did:key:zA"`, `"agent":""`, 1),
		"null tool":      strings.Replace(good, `"tool":"send_message"`, `"tool":null`, 1),
		"number":         strings.Replace(good, `"agent":"did:key:zA"`, `"agent":7`, 1),
		"extra member":   strings.Replace(good, `"version":1}`, `"version":1,"x":null}`, 1),
		"missing member": strings.Replace(good, `"error":null,`, ``, 1),
		"renamed member": strings.Replace(good, `"error":null`, `"errors":null`, 1),
		"not sorted":     strings.Replace(good, `"error":null,"gateway":"did:key:zG"`, `"gateway":"did:key:zG","error":null`, 1),
	} {
		if b == good {
			t.Fatalf("%s: the case does not change the record", name)
		}
		if _, err := ParseRecord([]byte(b)); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: ParseRecord = %v, want ErrRecord", name, err)
		}
	}
}

// TestPreviewRecord: a preview record has the same format and version as
// the others, with mode preview and outcome observed; any other
// combination of mode and outcome is inconsistent.
func TestPreviewRecord(t *testing.T) {
	r := sample()
	r.Mode, r.Phase, r.Outcome, r.GatewayCode = ModePreview, "first", OutcomeObserved, "E_REQ_RECIPIENT"
	want := `{"agent":"did:key:zA","at":"2026-12-10T09:02:10Z","bundle_sha256":"` + strings.Repeat("cd", 32) + `",` +
		`"error":null,"gateway":"did:key:zG","gateway_code":"E_REQ_RECIPIENT","mode":"preview","outcome":"observed",` +
		`"owner":"did:key:zO","phase":"first","request_id":"sha256:` + strings.Repeat("ab", 32) + `",` +
		`"tool":"send_message","type":"warded-mcp.decision","verdict":"VALID","version":1}`
	if got := string(r.Encode()); got != want {
		t.Fatalf("record bytes\n got %s\nwant %s", got, want)
	}
	if got, err := ParseRecord(r.Encode()); err != nil || got != r {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if r.ID() == sample().ID() {
		t.Fatal("the mode does not change the record id")
	}
	for _, tc := range []struct{ mode, outcome string }{
		{ModeRequire, OutcomeObserved},
		{ModePreview, OutcomeExecuted},
		{ModePreview, OutcomeRefused},
		{"off", OutcomeRefused},
		{"off", OutcomeObserved},
	} {
		bad := r
		bad.Mode, bad.Outcome = tc.mode, tc.outcome
		got, err := ParseRecord(bad.Encode())
		if !errors.Is(err, ErrInconsistent) || errors.Is(err, ErrRecord) || got != bad {
			t.Errorf("mode %s, outcome %s: %+v %v", tc.mode, tc.outcome, got, err)
		}
	}
	for _, mode := range []string{ModeRequire, ModePreview} {
		for _, outcome := range []string{OutcomeRefused, OutcomePending, OutcomeDeclined, OutcomeNotSent, OutcomeExecuted, OutcomeObserved} {
			ok := r
			ok.Mode, ok.Outcome = mode, outcome
			if err := ok.Consistent(); (err == nil) != ((mode == ModePreview) == (outcome == OutcomeObserved)) {
				t.Errorf("mode %s, outcome %s: %v", mode, outcome, err)
			}
		}
	}
}

// TestPreviewText: what require mode would have done, as the timeline of
// a check shows it.
func TestPreviewText(t *testing.T) {
	r := sample()
	r.Mode, r.Outcome = ModePreview, OutcomeObserved
	for _, tc := range []struct{ verdict, err, code, want string }{
		{"VALID", "", "", "preview: would allow"},
		{"VALID", "", "E_REQ_RECIPIENT", "preview: would refuse (E_REQ_RECIPIENT)"},
		{"INVALID", "E_SCOPE", "", "preview: would refuse (E_SCOPE)"},
		{"INDETERMINATE", "E_REVOCATION_STALE", "", "preview: would refuse (E_REVOCATION_STALE)"},
		{"", "", "E_REQ_MISSING", "preview: would refuse (E_REQ_MISSING)"},
		{"", "", "", "preview: would refuse"},
	} {
		r.Verdict, r.Error, r.GatewayCode = tc.verdict, tc.err, tc.code
		if got := r.PreviewText(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc, got, tc.want)
		}
	}
}
