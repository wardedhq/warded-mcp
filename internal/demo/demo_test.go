// SPDX-License-Identifier: GPL-3.0-or-later

package demo

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/verifier"

	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// update rewrites testdata/transcript.golden. Review the diff before
// committing it: the transcript is what the demo claims.
var update = flag.Bool("update", false, "rewrite testdata/transcript.golden")

func TestMain(m *testing.M) {
	// As warded-demo does, before anything runs: the demo clock is UTC.
	time.Local = time.UTC
	os.Exit(m.Run())
}

// run runs the scenario, keeping its files in dir ("" for none).
func run(t *testing.T, dir string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Run(context.Background(), Options{Out: &out, Dir: dir}); err != nil {
		t.Fatalf("Run: %v\n%s", err, out.Bytes())
	}
	return out.Bytes()
}

// TestTranscriptGolden: the transcript is byte-stable (two runs, in two
// directories) and is the one in testdata, which warded-demo embeds.
func TestTranscriptGolden(t *testing.T) {
	first := run(t, "")
	second := run(t, filepath.Join(t.TempDir(), "files"))
	if !bytes.Equal(first, second) {
		t.Fatalf("two runs differ:\n%s", firstDiff(first, second))
	}
	path := filepath.Join("testdata", "transcript.golden")
	if *update {
		if err := os.WriteFile(path, first, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("rewrote %s; run the tests again to check the copy warded-demo embeds", path)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, want) {
		t.Fatalf("the transcript differs from %s (run with -update after review):\n%s", path, firstDiff(first, want))
	}
	if !bytes.Equal(Golden, want) {
		t.Fatal("the embedded golden is not testdata/transcript.golden")
	}
}

// TestTranscriptClaims: the transcript carries the same-user sentence, the
// refusal before any prompt, the revoke mid-prompt and the verdicts of
// both re-checks.
func TestTranscriptClaims(t *testing.T) {
	out := string(Golden)
	for _, want := range []string{
		profile.SameUserSentence,
		"NOT ALLOWED (E_SCOPE): the user has not allowed assistant to message this chat.",
		"NOT SENT (E_REVOKED): the user revoked assistant's permission.",
		"NOT ALLOWED (E_REVOKED): the user revoked assistant's permission.",
		"Message sent to " + bobJID + " after the user's confirmation",
		"1 chat(s): Work (group)",
		FileAcceptedRevoked + "  verify at 2026-12-10T09:05:00Z: INVALID E_REVOKED",
		FileSendRevoked + "      verify-request at 2026-12-10T09:02:10Z: INVALID E_REVOKED",
		"the bundle's bytes do not match the record's bundle_sha256",
		`code "E_SIGNATURE"`,
		"the record's id does not match its file name",
		evidence.Footer,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the transcript lacks %q", want)
		}
	}
	// The injected message never reached a dialog: one dialog per message
	// Alice was asked about (09:02:10 and 09:04:00), none for Carol.
	if n := strings.Count(out, "[system dialog] warded: send this WhatsApp message?"); n != 2 {
		t.Errorf("%d message dialogs, want 2", n)
	}
	if strings.Contains(out, "Chat ID: "+carolJID) {
		t.Error("a dialog showed the message to Carol")
	}
}

// TestArtifactsVerify: every file of checks.tsv gets the recorded answer
// from the protocol module's verifier; the pack verifies; no message text
// is in the pack.
func TestArtifactsVerify(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "files")
	run(t, dir)
	f, err := os.Open(filepath.Join(dir, FileChecks))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 7 {
			t.Fatalf("bad line %q", line)
		}
		kind, at, owner, server, file, verdict, code := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		var gotVerdict, gotCode string
		switch kind {
		case "verify":
			r, err := verifier.Verify(b, at)
			if err != nil {
				t.Fatal(err)
			}
			gotVerdict, gotCode = r.Verdict, deref(r.Error)
		case "verify-request":
			r, err := verifier.VerifyRequest(b, at)
			if err != nil {
				t.Fatal(err)
			}
			gotVerdict, gotCode = r.Verdict, deref(r.Error)
			if r.Verdict == verifier.Valid && (deref(r.Owner) != owner || deref(r.Server) != server) {
				t.Errorf("%s: owner %s server %s, want %s %s", file, deref(r.Owner), deref(r.Server), owner, server)
			}
		default:
			t.Fatalf("bad kind %q", kind)
		}
		if code == "-" {
			code = ""
		}
		if gotVerdict != verdict || gotCode != code {
			t.Errorf("%s %s: %s %s, want %s %s", kind, file, gotVerdict, gotCode, verdict, code)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("checks.tsv lists only %d files", n)
	}
	want := map[string]string{
		FileAccepted: "VALID", FileAcceptedRevoked: "INVALID E_REVOKED", FileSendBundle: "VALID", FileSendRevoked: "INVALID E_REVOKED",
	}
	checks, _ := os.ReadFile(filepath.Join(dir, FileChecks))
	for file, v := range want {
		verdict, code, _ := strings.Cut(v, " ")
		if code == "" {
			code = "-"
		}
		if !strings.Contains(string(checks), "\t"+file+"\t"+verdict+"\t"+code+"\n") {
			t.Errorf("checks.tsv: %s is not %s", file, v)
		}
	}
	rep, err := evidence.Verify(filepath.Join(dir, DirPack), evidence.VerifyOptions{})
	if err != nil || rep.ExitCode() != evidence.ExitOK || len(rep.Checks) != 8 {
		t.Fatalf("pack: %d checks, exit %d, %v", len(rep.Checks), rep.ExitCode(), err)
	}
	for _, c := range rep.Checks {
		if c.PinMismatch || c.Uncompared {
			t.Errorf("%s: not pinned to Alice and the gateway", c.File)
		}
	}
	// No message text anywhere in the pack (C21): only chat identifiers.
	texts := []string{"Running 10 min late", "Ping", "home address", "1 Example Street", "Still on for 09:30", "Ping?"}
	err = filepath.WalkDir(filepath.Join(dir, DirPack), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		for _, s := range texts {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s holds the message text %q", p, s)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestDirMustBeEmpty: the files never overwrite anything.
func TestDirMustBeEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := Run(context.Background(), Options{Out: &out, Dir: dir})
	if err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("Run into a directory that is not empty: %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("a failed run printed a transcript")
	}
}

// TestStream: the stand-in for crypto/rand is deterministic per label.
func TestStream(t *testing.T) {
	a, b, c := make([]byte, 100), make([]byte, 100), make([]byte, 100)
	_, _ = newStream("x").Read(a)
	_, _ = newStream("x").Read(b)
	_, _ = newStream("y").Read(c)
	if !bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatal("stream")
	}
	if got := newStream("x").code(4); len(got) != 4 || strings.Trim(got, "0123456789") != "" {
		t.Fatalf("code %q", got)
	}
}

// firstDiff renders the first line where a and b differ.
func firstDiff(a, b []byte) string {
	al, bl := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
	for i := 0; i < len(al) || i < len(bl); i++ {
		var x, y string
		if i < len(al) {
			x = al[i]
		}
		if i < len(bl) {
			y = bl[i]
		}
		if x != y {
			return "line " + strconv.Itoa(i+1) + ":\n  got:  " + x + "\n  want: " + y
		}
	}
	return "(line endings)"
}
