// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// TestPolicyAuthorityPreview (T-B3): the transitions to and from preview.
// Leaving require takes the OS dialog whatever the new mode; every other
// change takes a terminal code; preview -> require is off -> require,
// after the summary of what preview saw.
func TestPolicyAuthorityPreview(t *testing.T) {
	h := newAuthHarness(t)
	ctx := context.Background()
	mode := func() (policy.AuthorityMode, policy.AuthorityMode) {
		p := h.policy(ctx)
		return p.SendMode(), p.ReadMode()
	}
	step := func(args []string, dialogs, codes int, want ...string) cmdResult {
		t.Helper()
		r := h.must(cmdPolicy, append([]string{"authority"}, args...))
		if len(r.dialogs) != dialogs || r.codes != codes {
			t.Fatalf("%v: %d dialogs, %d codes\n%s", args, len(r.dialogs), r.codes, r.out)
		}
		wantIn(t, r.out, want...)
		return r
	}

	// off -> preview: a terminal code; it creates the schema.
	step([]string{"send", "preview"}, 0, 1,
		"Per-agent permissions for sends: off → preview. Each send is checked as require mode would check it",
		"Policy saved: per-agent permissions for sends are preview (nothing is refused).")
	if s, r := mode(); s != policy.AuthorityPreview || r != policy.AuthorityOff {
		t.Fatalf("modes %s %s", s, r)
	}
	if p := h.policy(ctx); p.Authority == nil || p.Authority.Send != policy.AuthorityPreview || p.Authority.Read != "" {
		t.Fatalf("stored %+v", p.Authority)
	}
	r := h.must(cmdStatus, nil)
	wantIn(t, r.out, "Per-agent permissions: sends preview (nothing is refused), reads off\n",
		"Preview (last 24 h): no call checked.\n")
	r = h.must(cmdPolicy, []string{"show"})
	wantIn(t, r.out, "per-agent permissions: sends preview (nothing is refused), reads off\n")
	step([]string{"send", "preview"}, 0, 0, "No change: per-agent permissions for sends are already preview.")

	// preview -> require: the summary, then exactly off -> require.
	r = step([]string{"send", "require"}, 0, 1, "Preview (last 24 h): no call checked.\n",
		"Per-agent permissions for sends: preview → require. Every send must then carry a signed request",
		"WARNING: no agent holds a permission to send yet, so every such call will be refused.",
		"Policy saved: per-agent permissions for sends are require.")
	if i, j := strings.Index(r.out, "Preview (last 24 h)"), strings.Index(r.out, "type the code"); i < 0 || i > j {
		t.Fatalf("the summary does not come before the code:\n%s", r.out)
	}
	if s, _ := mode(); s != policy.AuthorityRequire {
		t.Fatal("not require")
	}

	// require -> preview: the OS dialog; declining keeps require.
	h.approve = errors.New("declined")
	if r := h.run(cmdPolicy, []string{"authority", "send", "preview"}); r.err == nil || len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("declined: %v, %d dialogs", r.err, len(r.dialogs))
	}
	if s, _ := mode(); s != policy.AuthorityRequire {
		t.Fatal("a declined dialog left require")
	}
	h.approve = nil
	r = step([]string{"send", "preview"}, 1, 0, "Policy saved: per-agent permissions for sends are preview (nothing is refused).")
	wantIn(t, r.dialogs[0], "warded: approve this security change?\nStop refusing sends that per-agent permissions do not allow? "+
		"Any AI app connected to warded can then ask to send to your allowlisted chats (each message still needs your approval). "+
		"Calls will only be recorded.")

	// preview -> off: a terminal code (nothing is refused before or after).
	step([]string{"send", "off"}, 0, 1, "Per-agent permissions for sends: preview → off. Calls are no longer checked or recorded.",
		"Policy saved: per-agent permissions for sends are off.")
	if p := h.policy(ctx); p.Authority != nil {
		t.Fatalf("policy after off: %+v", p.Authority)
	}

	// Reads, and require -> preview -> require.
	step([]string{"read", "preview"}, 0, 1, "Per-agent permissions for reads: off → preview. Each read is checked")
	step([]string{"read", "require"}, 0, 1, "Per-agent permissions for reads: preview → require.",
		"WARNING: no agent holds a permission to read yet")
	r = step([]string{"read", "preview"}, 1, 0)
	wantIn(t, r.dialogs[0], "Stop refusing reads that per-agent permissions do not allow? Any AI app connected to warded can "+
		"then ask to read your allowlisted chats. Calls will only be recorded.")
	r = step([]string{"read", "off"}, 0, 1)
	if len(r.dialogs) != 0 {
		t.Fatal("preview -> off asked for a dialog")
	}

	for _, bad := range [][]string{{"send", "PREVIEW"}, {"send", "shadow"}, {"write", "preview"}, {"send"}} {
		if r := h.run(cmdPolicy, append([]string{"authority"}, bad...)); r.err == nil || !IsUsageErr(r.err) ||
			!strings.Contains(r.err.Error(), "send|read off|preview|require") {
			t.Fatalf("%v: %v", bad, r.err)
		}
	}
	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("policy authority loaded the owner key %d times", n)
	}
}

// TestGrantInPreview: in preview, agent grant notes that the permission is
// not enforced yet, and offers nothing (the offer turns require on from
// off only).
func TestGrantInPreview(t *testing.T) {
	h := newAuthHarness(t)
	ctx := context.Background()
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdPolicy, []string{"authority", "send", "preview"})
	r := h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"})
	wantIn(t, r.out, "Per-agent permissions are in preview for sends: they are checked and recorded, not enforced "+
		"(`warded policy authority send require` enforces them).")
	if r.codes != 0 || strings.Contains(r.out, "To turn them on") {
		t.Fatalf("an offer in preview:\n%s", r.out)
	}
	if p := h.policy(ctx); p.SendMode() != policy.AuthorityPreview || p.ReadMode() != policy.AuthorityOff {
		t.Fatalf("modes %s %s", p.SendMode(), p.ReadMode())
	}
	// Reads are off: the offer is made for them, and for them only.
	r = h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--send", alice, "--for", "1h"})
	wantIn(t, r.out, "Per-agent permissions are in preview for sends", "Per-agent permissions are off for reads, so they are not checked yet.",
		"Per-agent permissions are now required for reads.")
	if p := h.policy(ctx); p.SendMode() != policy.AuthorityPreview || p.ReadMode() != policy.AuthorityRequire {
		t.Fatalf("modes %s %s", p.SendMode(), p.ReadMode())
	}
}

// TestWideningLeavesRequire: leaving require is widening, whatever the
// new mode, and the dialog names it.
func TestWideningLeavesRequire(t *testing.T) {
	base := policy.Default().WithAuthority(policy.AuthorityRequire, policy.AuthorityRequire)
	for _, tc := range []struct {
		send, read policy.AuthorityMode
		want       []string
	}{
		{policy.AuthorityPreview, policy.AuthorityRequire, []string{"per-agent permission checks for sends: require -> preview"}},
		{policy.AuthorityRequire, policy.AuthorityOff, []string{"per-agent permission checks for reads: require -> off"}},
		{policy.AuthorityOff, policy.AuthorityPreview, []string{"per-agent permission checks for sends: require -> off",
			"per-agent permission checks for reads: require -> preview"}},
		{policy.AuthorityRequire, policy.AuthorityRequire, nil},
	} {
		got := wideningChanges(base, base.WithAuthority(tc.send, tc.read), nil)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s/%s: %q, want %q", tc.send, tc.read, got, tc.want)
		}
	}
	// Entering preview or require refuses no more than before: no dialog.
	for _, m := range []policy.AuthorityMode{policy.AuthorityPreview, policy.AuthorityRequire} {
		off := policy.Default()
		if got := wideningChanges(off, off.WithAuthority(m, m), nil); len(got) != 0 {
			t.Errorf("off -> %s: %q", m, got)
		}
		if got := wideningChanges(off.WithAuthority(policy.AuthorityPreview, policy.AuthorityPreview),
			off.WithAuthority(m, policy.AuthorityOff), nil); len(got) != 0 {
			t.Errorf("preview -> %s: %q", m, got)
		}
	}
}

// TestStatusPreview (T-B13): `warded status` and `policy authority …
// require` sum up what preview mode saw in the last 24 hours, by kind.
func TestStatusPreview(t *testing.T) {
	h := newAuthHarness(t)
	ctx := context.Background()
	h.must(cmdAgent, []string{"add", "bob"})
	h.secrets.clearLoads()
	h.must(cmdPolicy, []string{"authority", "send", "preview"})
	h.must(cmdPolicy, []string{"authority", "read", "preview"})
	n := 0
	// observe stores a preview record at, and its audit entry when the
	// call would have been refused, as a running server does.
	observe := func(at time.Time, tool, code, detail string) {
		t.Helper()
		c, _ := h.cli()
		e, err := c.openEnv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer e.close()
		n++
		rec := evidence.Record{At: at, Gateway: "did:key:z6Mkgateway", Owner: "did:key:z6Mkowner", Tool: tool,
			Mode: evidence.ModePreview, Phase: "first", Outcome: evidence.OutcomeObserved}
		switch code {
		case profile.ErrReqMissing:
			rec.GatewayCode = code
		case "E_SCOPE", "E_REVOKED":
			rec.Verdict, rec.Error = "INVALID", code
		default:
			rec.Verdict, rec.GatewayCode = "VALID", code
		}
		if code != profile.ErrReqMissing {
			rec.Agent = "did:key:z6Mkagent"
			rec.RequestID = fmt.Sprintf("sha256:%064x", n)
		}
		if err := authstore.PutDecision(ctx, e.st.DB, authstore.Decision{RecordID: rec.ID(), RequestID: rec.RequestID,
			At: at.Unix(), Record: rec.Encode()}); err != nil {
			t.Fatal(err)
		}
		if detail != "" {
			if _, err := e.audit.Append(ctx, audit.KindAuthorityPreview, detail); err != nil {
				t.Fatal(err)
			}
		}
	}
	appendEntry := func(detail string) {
		t.Helper()
		c, _ := h.cli()
		e, err := c.openEnv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer e.close()
		if _, err := e.audit.Append(ctx, audit.KindAuthorityPreview, detail); err != nil {
			t.Fatal(err)
		}
	}
	status := func(want ...string) string {
		t.Helper()
		r := h.must(cmdStatus, nil)
		wantIn(t, r.out, want...)
		if strings.Contains(r.out, "refused call") {
			t.Fatalf("preview observations counted as refusals:\n%s", r.out)
		}
		return r.out
	}
	status("Per-agent permissions: sends preview (nothing is refused), reads preview (nothing is refused)\n",
		"Preview (last 24 h): no call checked.\n")

	// Older than 24 hours: not counted.
	observe(t0.Add(-25*time.Hour), profile.ToolListChats, "", "")
	observe(t0.Add(-time.Hour), profile.ToolListChats, "", "")
	observe(t0.Add(-time.Hour), profile.ToolSendMessage, "", "")
	status("Preview (last 24 h): 2 calls checked, none would have been refused.\n")

	observe(t0.Add(-50*time.Minute), profile.ToolListChats, profile.ErrReqMissing,
		"code=E_REQ_MISSING tool=list_chats agent=- phase=first request=- record=x1")
	observe(t0.Add(-40*time.Minute), profile.ToolGetMessages, profile.ErrReqMissing,
		"code=E_REQ_MISSING tool=get_messages agent=- phase=first request=- record=x2")
	observe(t0.Add(-30*time.Minute), profile.ToolSendMessage, "E_SCOPE",
		"code=E_SCOPE tool=send_message agent=bob phase=first request=r3 record=x3")
	observe(t0.Add(-20*time.Minute), profile.ToolSendMessage, profile.ErrReqRecipient,
		"code=E_REQ_RECIPIENT tool=send_message agent=bob phase=first request=r4 record=x4")
	out := status()
	re := regexp.MustCompile("Preview \\(last 24 h\\): 6 calls checked, at least 4 would have been refused: " +
		"E_REQ_MISSING ×2 \\(an AI app without an agent key — start it with `warded agent run NAME`\\), " +
		"E_REQ_RECIPIENT ×1 \\(bob — run `warded agent grant bob --refresh`\\), E_SCOPE ×1 \\(bob\\); latest [0-9: -]+\\.\n")
	if !re.MatchString(out) {
		t.Fatalf("status:\n%s", out)
	}

	// Calls that were not recorded (over the cap), and calls preview could
	// not check.
	observe(t0.Add(-10*time.Minute), profile.ToolGetMessages, "E_SCOPE",
		"code=E_SCOPE tool=get_messages agent=bob phase=first request=r5 record=x5 capped=1")
	observe(t0.Add(-9*time.Minute), profile.ToolGetMessages, "E_SCOPE",
		"code=E_SCOPE tool=get_messages agent=bob phase=first request=r6 record=x6 suppressed=5")
	appendEntry("code=E_REQ_INTERNAL tool=send_message agent=- phase=first request=- record=- unchecked=1")
	appendEntry("code=E_REQ_INTERNAL tool=list_chats agent=- phase=first request=- record=- unchecked=3")
	// Whatever a detail holds, only a code and an agent name are shown.
	observe(t0.Add(-8*time.Minute), profile.ToolListChats, "E_REVOKED", "code=E_\x1b[2J tool=list_chats agent=../../x phase=first")
	observe(t0.Add(-7*time.Minute), profile.ToolListChats, "E_REVOKED", "code=E_REVOKED tool=list_chats agent=Bob\x1b[2J phase=first")
	out = status("at least 13 would have been refused: E_SCOPE ×3 (bob), E_REQ_MISSING ×2 (an AI app without an agent key — "+
		"start it with `warded agent run NAME`), E_REQ_RECIPIENT ×1 (bob — run `warded agent grant bob --refresh`), "+
		"E_REVOKED ×1, 5 more not recorded (over 30 a minute); latest ",
		"Warning:    preview could not check at least 4 calls in the last 24 h; they ran under the off-mode rules "+
			"(the log of `warded serve` says why)\n")
	if strings.Contains(out, "\x1b") || strings.Contains(out, "../") {
		t.Fatalf("status printed a raw detail:\n%s", out)
	}
	if !strings.Contains(out, "Preview (last 24 h): 15 calls checked,") {
		t.Fatalf("checked calls:\n%s", out)
	}

	// Switching one kind to require sums up that kind only.
	r := h.must(cmdPolicy, []string{"authority", "send", "require"})
	re = regexp.MustCompile("Preview \\(last 24 h\\): 3 calls checked, at least 2 would have been refused: " +
		"E_REQ_RECIPIENT ×1 \\(bob — run `warded agent grant bob --refresh`\\), E_SCOPE ×1 \\(bob\\); latest [0-9: -]+\\.\n" +
		"Warning:    preview could not check at least 1 call in the last 24 h")
	if !re.MatchString(r.out) {
		t.Fatalf("preview -> require:\n%s", r.out)
	}
	// Status covers the kinds still in preview.
	status("Per-agent permissions: sends require, reads preview (nothing is refused)\n",
		"Preview (last 24 h): 12 calls checked, at least 11 would have been refused",
		"preview could not check at least 3 calls")
	h.must(cmdPolicy, []string{"authority", "read", "off"})
	if out := status(); strings.Contains(out, "Preview (") || strings.Contains(out, "preview could not") {
		t.Fatalf("status without preview:\n%s", out)
	}
	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("status or policy authority loaded the owner key %d times", n)
	}
}

// TestEvidencePreview (T-B11): through `warded agent run`, in preview mode
// for reads and sends, the AI app sees off-mode results; each call is
// recorded as observed; the export holds the records and their bundles,
// and verify reproduces them, shows what require mode would have decided,
// never exits 3 for them, and reports a record whose mode and outcome
// contradict each other.
func TestEvidencePreview(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--send", alice, "--for", "1h"}, "")
	h.must(cmdPolicy, []string{"allow-read", alice})
	h.must(cmdPolicy, []string{"allow-read", bobChat})
	h.must(cmdPolicy, []string{"write", "on"})
	h.must(cmdPolicy, []string{"allow-write", alice})
	h.must(cmdPolicy, []string{"authority", "read", "preview"})
	h.must(cmdPolicy, []string{"authority", "send", "preview"})
	h.setClock(t0.Add(time.Minute))
	r := startRelay(t, h, "bob", true)
	if res := r.call(profile.ToolGetMessages, map[string]any{"chat_jid": alice}); res.IsError || decisionCode(res) != "" {
		t.Fatalf("get_messages: %s %v", resultText(res), res.Meta)
	}
	// Outside bob's permission, inside the read allowlist: it runs.
	if res := r.call(profile.ToolGetMessages, map[string]any{"chat_jid": bobChat}); res.IsError || decisionCode(res) != "" {
		t.Fatalf("get_messages outside the permission: %s %v", resultText(res), res.Meta)
	}
	if res := r.send(alice, "Running late"); res.IsError || decisionCode(res) != "" {
		t.Fatalf("send: %s %v", resultText(res), res.Meta)
	}
	if n := len(r.wa.messages()); n != 1 {
		t.Fatalf("%d sent", n)
	}
	r.stop()

	dir := filepath.Join(t.TempDir(), "pack")
	res := h.must(cmdEvidence, []string{"export", "--out", dir})
	wantIn(t, res.out, "Exported 3 decision records and 3 bundles to "+dir)
	auditLines, err := os.ReadFile(filepath.Join(dir, evidence.FileAudit))
	if err != nil || bytes.Count(auditLines, []byte("record=sha256:")) < 2 {
		t.Fatalf("audit.jsonl: %s %v", auditLines, err)
	}
	code, out := h.verifyPack(dir)
	if code != exitOK {
		t.Fatalf("verify: %d\n%s", code, out)
	}
	wantIn(t, out, "Pack "+dir+": 3 decision records.",
		"bob           get_messages     VALID                         preview: would allow  reproduced",
		"bob           get_messages     INVALID E_SCOPE               preview: would refuse (E_SCOPE)  reproduced",
		"bob           send_message     VALID                         preview: would allow  reproduced",
		"warded-verify verify-request --at 2026-12-10T09:01:00Z")
	_, sendRec := packRecord(t, dir, profile.ToolSendMessage, evidence.OutcomeObserved)
	if sendRec.Mode != evidence.ModePreview || sendRec.Phase != "first" {
		t.Fatalf("send record %+v", sendRec)
	}

	// Another owner: noted, but nothing was executed on these decisions.
	other := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	if code, out := h.verifyPack(dir, "--owner", other); code != exitOK ||
		!strings.Contains(out, "preview: would allow  reproduced, but its owner or gateway is not the one compared with") {
		t.Fatalf("other owner: %d\n%s", code, out)
	}

	// A record that says observed under mode require is inconsistent.
	d := copyDir(t, dir)
	sendFile, _ := packRecord(t, d, profile.ToolSendMessage, evidence.OutcomeObserved)
	forged := sendRec
	forged.Mode = evidence.ModeRequire
	_ = os.Remove(filepath.Join(d, evidence.DirRecords, sendFile))
	if err := os.WriteFile(filepath.Join(d, evidence.DirRecords, sendFile[:5]+evidence.FileID(forged.ID())+".json"),
		forged.Encode(), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = h.verifyPack(d)
	if code != 1 || !strings.Contains(out, "send_message     VALID                         observed   INCONSISTENT: mode require with outcome observed") ||
		!strings.Contains(out, "A record's mode and outcome contradict each other: see above.") ||
		strings.Contains(out, "Something was not reproduced") {
		t.Fatalf("inconsistent: %d\n%s", code, out)
	}
	if code, _ := h.verifyPack(d, "--owner", other); code != 1 {
		t.Fatalf("inconsistent, another owner: %d", code)
	}

	// The arguments of a preview send cannot be disclosed: preview mode
	// keeps no salt.
	if r := h.run(cmdEvidence, []string{"export", "--out", filepath.Join(t.TempDir(), "args"), "--disclose-args", sendRec.ID()}); r.err == nil ||
		!strings.Contains(r.err.Error(), "preview mode keeps no salt for a message") {
		t.Fatalf("disclose a preview send: %v", r.err)
	}
}
