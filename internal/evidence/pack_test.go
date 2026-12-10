// SPDX-License-Identifier: GPL-3.0-or-later

package evidence

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
)

// TestPackLayout: the files of a pack, their modes, and a directory that
// is not empty refused.
func TestPackLayout(t *testing.T) {
	decl := sample()
	decl.BundleSHA256, decl.Verdict, decl.GatewayCode, decl.Outcome = "", "", "E_REQ_DECODE", OutcomeRefused
	dir := filepath.Join(t.TempDir(), "pack")
	p := Pack{Pins: Pins{Owner: "did:key:zO", Gateway: "did:key:zG"}, Records: [][]byte{decl.Encode()},
		Audit: [][]byte{[]byte(`{"kind":"send.confirmed"}`)}}
	if err := WritePack(dir, p); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{FileReadme, FilePins, FileAudit, filepath.Join(DirRecords, "0001-"+FileID(decl.ID())+".json")} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", f, fi.Mode())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, DirArgs)); !os.IsNotExist(err) {
		t.Error("an args directory without disclosed arguments")
	}
	if err := WritePack(dir, p); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("second write: %v", err)
	}
	// A declaration without a bundle is reproduced as such.
	rep, err := Verify(dir, VerifyOptions{})
	if err != nil || len(rep.Checks) != 1 || !rep.Checks[0].Reproduced() || rep.Checks[0].Result != nil || rep.ExitCode() != ExitOK {
		t.Fatalf("%+v %v", rep, err)
	}
	// A renamed record, an unreadable one, a missing bundle.
	recs := filepath.Join(dir, DirRecords)
	if err := os.WriteFile(filepath.Join(recs, "0002-"+strings.Repeat("0", 64)+".json"), decl.Encode(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(recs, "0003-x.json"), []byte(`{"type":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withBundle := sample()
	if err := os.WriteFile(filepath.Join(recs, "0004-"+FileID(withBundle.ID())+".json"), withBundle.Encode(), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = Verify(dir, VerifyOptions{})
	if err != nil || len(rep.Checks) != 4 {
		t.Fatalf("%+v %v", rep, err)
	}
	for i, want := range []string{"", "does not match its file name", "not a decision record", "its bundle is missing"} {
		got := strings.Join(rep.Checks[i].Problems, "; ")
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("record %d: %q, want %q", i+1, got, want)
		}
	}
	if rep.ExitCode() != ExitNotReproduced {
		t.Fatalf("exit %d", rep.ExitCode())
	}
	if _, err := Verify(t.TempDir(), VerifyOptions{}); err == nil {
		t.Fatal("an empty directory checked as a pack")
	}
}

// TestExitCode: 3 only for an executed record whose owner or server is not
// the one compared with; otherwise 1 for anything not reproduced.
func TestExitCode(t *testing.T) {
	executed, refused := sample(), sample()
	refused.Outcome = OutcomeRefused
	f := false
	for _, tc := range []struct {
		checks []Check
		want   int
	}{
		{[]Check{{Record: executed}}, ExitOK},
		{[]Check{{Record: refused, PinMismatch: true}}, ExitOK},
		{[]Check{{Record: refused, Problems: []string{"x"}}}, ExitNotReproduced},
		{[]Check{{Record: executed, Args: &f}}, ExitNotReproduced},
		{[]Check{{Record: refused, Problems: []string{"x"}}, {Record: executed, PinMismatch: true}}, ExitPinnedMismatch},
	} {
		if got := (Report{Checks: tc.checks}).ExitCode(); got != tc.want {
			t.Errorf("%+v: %d, want %d", tc.checks, got, tc.want)
		}
	}
}

// TestWithMembersSkipsHeldStatus: a status the bundle already holds (the
// same status_id) is not added again, since the verifier refuses a
// duplicate; any other added status is.
func TestWithMembersSkipsHeldStatus(t *testing.T) {
	status := func(minute int) string {
		return fmt.Sprintf(`{"payload":{"issued_at":"2026-12-10T09:%02d:00Z","type":"warded-status"},"signature":{"value":"x"}}`, minute)
	}
	bundle := []byte(`{"request":{},"revocations":[` + status(4) + `]}`)
	out, err := withMembers(bundle, nil, [][]byte{[]byte(status(4)), []byte(status(5)), []byte(status(5))})
	if err != nil {
		t.Fatal(err)
	}
	v, err := canonical.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	revs, _ := v.Get("revocations")
	if len(revs.Elems) != 2 {
		t.Fatalf("%d statuses, want 2: %s", len(revs.Elems), out)
	}
	if want := `{"request":{},"revocations":[` + status(4) + "," + status(5) + `]}`; string(out) != want {
		t.Fatalf("got  %s\nwant %s", out, want)
	}
}

// TestReadmeLimits: the pack says what a record does not show (RFC-0007
// §11.8): that the gateway acted on its decision, that a request was
// executed only once, and, unless the result is VALID, who signed it.
func TestReadmeLimits(t *testing.T) {
	for _, want := range []string{
		"does not show that the gateway acted on its decisions",
		"that a request was executed only once",
		"A record's agent is the issuer the\nrequest names: only a VALID result shows that this key signed it.",
	} {
		if !strings.Contains(Readme, want) {
			t.Errorf("README.txt does not say %q", want)
		}
	}
}
