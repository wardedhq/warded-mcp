// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// verifyPack runs `warded evidence verify` without a terminal and returns
// its exit code and output.
func (h *secHarness) verifyPack(args ...string) (int, string) {
	h.t.Helper()
	c, out := h.cli()
	c.stdinTTY = false
	code := run(context.Background(), c, append([]string{"evidence", "verify"}, args...))
	return code, out.String()
}

// packRecord returns the file name and the record of the first record of
// tool with outcome in the pack.
func packRecord(t *testing.T, dir, tool, outcome string) (string, evidence.Record) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, evidence.DirRecords))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, evidence.DirRecords, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if r, err := evidence.ParseRecord(b); err == nil && r.Tool == tool && r.Outcome == outcome {
			return e.Name(), r
		}
	}
	t.Fatalf("no %s %s record in %s", tool, outcome, dir)
	return "", evidence.Record{}
}

func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "copy")
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// flipAfter changes one letter of the first signature value of b after
// marker.
func flipAfter(t *testing.T, b []byte, marker string) []byte {
	t.Helper()
	i := bytes.Index(b, []byte(marker))
	if i < 0 {
		t.Fatalf("no %s in %s", marker, b)
	}
	j := bytes.Index(b[i:], []byte(`"value":"`))
	if j < 0 {
		t.Fatalf("no signature after %s in %s", marker, b)
	}
	k := i + j + len(`"value":"`) + 2
	out := bytes.Clone(b)
	if out[k] == 'A' {
		out[k] = 'B'
	} else {
		out[k] = 'A'
	}
	return out
}

// TestEvidenceExportVerify: the decisions of a relay session are exported
// with the exact bundles; verify reproduces each one, without a terminal
// or the database; any changed byte, record or pin is detected; statuses
// added later re-check them; disclosed arguments verify.
func TestEvidenceExportVerify(t *testing.T) {
	h := grantRelayAgent(t)
	r := startRelay(t, h, "bob", true)
	text := "Running 10 min late"
	if res := r.call(profile.ToolGetMessages, map[string]any{"chat_jid": alice}); res.IsError {
		t.Fatalf("get_messages: %s", resultText(res))
	}
	if res := r.call(profile.ToolGetMessages, map[string]any{"chat_jid": bobChat}); !res.IsError {
		t.Fatal("get_messages outside the permission")
	}
	if res := r.send(alice, text); res.IsError {
		t.Fatalf("send: %s", resultText(res))
	}
	r.stop()

	dir := filepath.Join(t.TempDir(), "pack")
	res := h.must(cmdEvidence, []string{"export", "--out", dir})
	if res.codes != 0 || len(res.dialogs) != 0 {
		t.Fatalf("export: %d codes, %d dialogs", res.codes, len(res.dialogs))
	}
	wantIn(t, res.out, evidence.ExportWarning, "Exported 4 decision records and 3 bundles to "+dir,
		"Check it with: warded evidence verify "+dir)
	if r := h.run(cmdEvidence, []string{"export", "--out", dir}); r.err == nil || !strings.Contains(r.err.Error(), "not empty") {
		t.Fatalf("export into a full directory: %v", r.err)
	}
	// No message text anywhere in the pack.
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if bytes.Contains(b, []byte(text)) {
			t.Errorf("%s holds the message text", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := os.ReadFile(filepath.Join(dir, evidence.FileAudit))
	if err != nil || !bytes.Contains(audit, []byte(`"kind":"send.confirmed"`)) || !bytes.Contains(audit, []byte("record=sha256:")) {
		t.Fatalf("audit.jsonl: %s %v", audit, err)
	}

	code, out := h.verifyPack(dir)
	if code != exitOK {
		t.Fatalf("verify: %d\n%s", code, out)
	}
	wantIn(t, out, "Pack "+dir+": 4 decision records.", "Owner: did:key:", "(pinned)",
		"bob           get_messages     VALID", "executed   reproduced",
		"bob           get_messages     INVALID E_SCOPE", "refused    reproduced",
		"bob           send_message     VALID", "pending    reproduced",
		"warded-verify verify-request --at 2026-12-10T09:01:00Z --owner did:key:",
		"node interop/ts-verifier/src/cli.ts verify-request --at ", evidence.Footer)

	sendFile, sendRec := packRecord(t, dir, profile.ToolSendMessage, evidence.OutcomeExecuted)
	bundlePath := func(d string, sha string) string { return filepath.Join(d, evidence.DirBundles, sha+".json") }
	tamper := func(name string, fn func(t *testing.T, d string), want int, wantOut string) {
		t.Run(name, func(t *testing.T) {
			d := copyDir(t, dir)
			fn(t, d)
			code, out := h.verifyPack(d)
			if code != want || !strings.Contains(out, wantOut) {
				t.Fatalf("code %d, want %d and %q:\n%s", code, want, wantOut, out)
			}
		})
	}
	rewrite := func(t *testing.T, p string, fn func([]byte) []byte) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, fn(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, part := range []string{`"request":`, `"delegations":`, `"revocations":`} {
		tamper("one byte in "+part, func(t *testing.T, d string) {
			rewrite(t, bundlePath(d, sendRec.BundleSHA256), func(b []byte) []byte { return flipAfter(t, b, part) })
		}, 1, "do not match the record's bundle_sha256")
	}
	tamper("record digest", func(t *testing.T, d string) {
		rewrite(t, filepath.Join(d, evidence.DirRecords, sendFile), func(b []byte) []byte {
			return bytes.Replace(b, []byte(sendRec.BundleSHA256), []byte(strings.Repeat("0", 64)), 1)
		})
	}, 1, "does not match its file name")
	// A consistent forgery: the record says INVALID, under its new id.
	tamper("record code", func(t *testing.T, d string) {
		forged := sendRec
		forged.Verdict, forged.Error = "INVALID", "E_SCOPE"
		_ = os.Remove(filepath.Join(d, evidence.DirRecords, sendFile))
		name := sendFile[:5] + evidence.FileID(forged.ID()) + ".json"
		if err := os.WriteFile(filepath.Join(d, evidence.DirRecords, name), forged.Encode(), 0o600); err != nil {
			t.Fatal(err)
		}
	}, 1, "verdict VALID, the record says INVALID")
	tamper("forged bundle and record", func(t *testing.T, d string) {
		b, _ := os.ReadFile(bundlePath(d, sendRec.BundleSHA256))
		b = flipAfter(t, b, `"request":`)
		sha := authstore.BlobSHA256(b)
		_ = os.WriteFile(bundlePath(d, sha), b, 0o600)
		forged := sendRec
		forged.BundleSHA256 = sha
		_ = os.Remove(filepath.Join(d, evidence.DirRecords, sendFile))
		_ = os.WriteFile(filepath.Join(d, evidence.DirRecords, sendFile[:5]+evidence.FileID(forged.ID())+".json"), forged.Encode(), 0o600)
	}, 1, "NOT REPRODUCED")
	tamper("bundle missing", func(_ *testing.T, d string) { _ = os.Remove(bundlePath(d, sendRec.BundleSHA256)) }, 1,
		"its bundle is missing")

	other := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	if code, out := h.verifyPack(dir, "--owner", other); code != 3 || !strings.Contains(out, "Owner: "+other+" (given)") {
		t.Fatalf("other owner: %d\n%s", code, out)
	}
	if code, out := h.verifyPack(dir, "--server", other); code != 3 {
		t.Fatalf("other server: %d\n%s", code, out)
	}

	// A revocation published later: a retroactive check.
	statusFile := filepath.Join(t.TempDir(), "r.json")
	h.must(cmdAgent, []string{"revoke", "bob", "--status-out", statusFile})
	code, out = h.verifyPack(dir, "--add-status", statusFile)
	if code != exitOK {
		t.Fatalf("with the status: %d\n%s", code, out)
	}
	wantIn(t, out, "With the added statuses ("+evidence.RetroLabel+"):", "send_message     INVALID E_REVOKED")

	// Disclosed arguments: the send's from its text, the read's from the
	// request; both verify.
	_, readRec := packRecord(t, dir, profile.ToolGetMessages, evidence.OutcomeExecuted)
	textFile := filepath.Join(t.TempDir(), "text.txt")
	if err := os.WriteFile(textFile, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir2 := filepath.Join(t.TempDir(), "disclosed")
	if r := h.run(cmdEvidence, []string{"export", "--out", dir2, "--disclose-args", sendRec.ID()}); r.err == nil ||
		!strings.Contains(r.err.Error(), "--text-file") {
		t.Fatalf("disclose without the text: %v", r.err)
	}
	res = h.must(cmdEvidence, []string{"export", "--out", dir2, "--disclose-args", sendRec.ID(), "--disclose-args", readRec.ID(),
		"--text-file", textFile})
	if res.codes != 1 {
		t.Fatalf("disclose: %d codes", res.codes)
	}
	wantIn(t, res.out, "the arguments of 2 records, the text of messages included")
	if b, err := os.ReadFile(filepath.Join(dir2, evidence.DirArgs, evidence.FileID(sendRec.ID())+".json")); err != nil ||
		!bytes.Contains(b, []byte(text)) {
		t.Fatalf("disclosed send arguments: %s %v", b, err)
	}
	code, out = h.verifyPack(dir2)
	if code != exitOK || strings.Count(out, "arguments verified") != 2 {
		t.Fatalf("disclosed: %d\n%s", code, out)
	}
	// Disclosed arguments that do not match are reported.
	d3 := copyDir(t, dir2)
	rewrite(t, filepath.Join(d3, evidence.DirArgs, evidence.FileID(sendRec.ID())+".json"), func(b []byte) []byte {
		return bytes.Replace(b, []byte("10 min"), []byte("20 min"), 1)
	})
	if code, out := h.verifyPack(d3); code != 1 || !strings.Contains(out, "DISCLOSED ARGUMENTS DO NOT MATCH") {
		t.Fatalf("other arguments: %d\n%s", code, out)
	}
}

// TestRetentionPrunesRecords: the message retention also prunes decision
// records (and the evidence only they referred to) once per-agent
// permissions are set up.
func TestRetentionPrunesRecords(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	ctx := context.Background()
	put := func(at time.Time) string {
		rec := evidence.Record{At: at, Tool: profile.ToolListChats, Mode: evidence.ModeRequire, Phase: "first",
			GatewayCode: "E_REQ_MISSING", Outcome: evidence.OutcomeRefused}
		if err := authstore.PutDecision(ctx, e.st.DB, authstore.Decision{RecordID: rec.ID(), At: at.Unix(), Record: rec.Encode()}); err != nil {
			t.Fatal(err)
		}
		return rec.ID()
	}
	put(time.Now().Add(-72 * time.Hour))
	recent := put(time.Now())
	purgeOld(ctx, e, func(context.Context) (policy.Policy, error) { return policy.Policy{RetentionDays: 1}, nil }, newRetention(),
		zerolog.Nop())
	recs, err := authstore.Decisions(ctx, e.st.DB, 0)
	if err != nil || len(recs) != 1 || recs[0].RecordID != recent {
		t.Fatalf("records after the purge: %+v %v", recs, err)
	}
}
