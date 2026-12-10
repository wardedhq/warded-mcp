// SPDX-License-Identifier: GPL-3.0-or-later

package main

// Off-mode identity (M5): with no per-agent authority configured, the CLI
// output, the database schema and the audit log are identical to the
// build before M5. The goldens under testdata/offmode were generated on
// the tree before any M5 production change; regenerate them only with
// WARDED_UPDATE_OFFMODE=1, and only for a change that is meant to alter
// off-mode behaviour.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// preM5AuditKinds are the audit kinds written before M5.
var preM5AuditKinds = []string{
	audit.KindSendConfirmed, audit.KindSendApproved, audit.KindSendDeclined, audit.KindSendFailed,
	audit.KindPolicyChanged, audit.KindPaired, audit.KindUnpaired,
}

var (
	offModeCodeRe = regexp.MustCompile(`type the code \d{4}`)
	offModeTimeRe = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?`)
)

// offModeCLI runs the off-mode commands of an install in a temporary
// WARDED_HOME and returns their normalized output and the harness.
func offModeCLI(t *testing.T) (string, *secHarness) {
	t.Helper()
	ctx := context.Background()
	var b strings.Builder
	norm := func(s, home string) string {
		s = strings.ReplaceAll(s, home, "$WARDED_HOME")
		s = offModeCodeRe.ReplaceAllString(s, "type the code NNNN")
		return offModeTimeRe.ReplaceAllString(s, "<time>")
	}

	// No install yet.
	empty := t.TempDir()
	t.Setenv("WARDED_HOME", empty)
	c, out, errOut := testCLI("", true)
	c.keyStore = newMemKeys().open
	err := cmdStatus(ctx, c, nil)
	fmt.Fprintf(&b, "== status, not set up\n%s-> err: %v\n-> stderr: %s\n", norm(out.String(), empty), err, errOut.String())

	h := newSecHarness(t)
	home := filepath.Dir(h.p.DataDir)
	run := func(name string, cmd func(context.Context, *cli, []string) error, args ...string) {
		t.Helper()
		c, out := h.cli()
		var shown []string
		c.approve = func(_ context.Context, title, body string) error {
			shown = append(shown, title+"\n"+body)
			return nil
		}
		err := cmd(ctx, c, args)
		fmt.Fprintf(&b, "== %s %s\n%s-> err: %v\n", name, strings.Join(args, " "), norm(out.String(), home), err)
		for i, s := range shown {
			fmt.Fprintf(&b, "-> dialog %d\n%s\n", i+1, s)
		}
	}
	run("status", cmdStatus)
	run("policy", cmdPolicy, "show")

	// Some chats, so that `chats` and the policy dialogs name them.
	{
		c, _ := h.cli()
		e, err := c.openEnv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		for _, ch := range []store.Chat{
			{JID: "15550000001@s.whatsapp.net", Name: "Alice Example", LastMessageAt: base},
			{JID: "120363000000000001@g.us", Name: "Work\u202e group", IsGroup: true, LastMessageAt: base.Add(time.Minute)},
		} {
			if err := e.st.UpsertChat(ctx, ch); err != nil {
				t.Fatal(err)
			}
		}
		e.close()
	}
	run("chats", cmdChats)
	run("policy", cmdPolicy, "allow-read", "15550000001@s.whatsapp.net")
	run("policy", cmdPolicy, "allow-read", "+1 (555) 000-0002")
	run("policy", cmdPolicy, "write", "on")
	run("policy", cmdPolicy, "allow-write", "120363000000000001@g.us")
	run("policy", cmdPolicy, "confirm", "os-dialog")
	run("policy", cmdPolicy, "limits", "5", "20")
	run("policy", cmdPolicy, "retention", "90")
	run("policy", cmdPolicy, "deny-write", "120363000000000001@g.us")
	run("policy", cmdPolicy, "read-all", "on")
	run("policy", cmdPolicy, "read-all", "off")
	run("policy", cmdPolicy, "show")
	run("chats", cmdChats)
	run("audit", cmdAudit)
	run("status", cmdStatus)
	return b.String(), h
}

// TestOffModeStatusOutput checks `warded status` (before setup, after
// setup, after policy changes) and the other off-mode commands it is
// interleaved with against the build before M5.
func TestOffModeStatusOutput(t *testing.T) {
	got, _ := offModeCLI(t)
	checkOffModeGolden(t, "cli.golden", []byte(got))
}

// TestOffModeSchema checks that an install used only in off mode keeps
// schema version 2 and exactly the schema of the build before M5 (warded's
// own objects; whatsmeow's session tables belong to that dependency).
func TestOffModeSchema(t *testing.T) {
	ctx := context.Background()
	_, h := offModeCLI(t)
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	var b strings.Builder
	var v int
	if err := e.st.DB.QueryRowContext(ctx, `SELECT schema_version FROM warded_meta`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "schema_version = %d\n", v)
	rows, err := e.st.DB.QueryContext(ctx, `SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master
WHERE tbl_name NOT LIKE 'whatsmeow\_%' ESCAPE '\' ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var typ, name, tbl, sql string
		if err := rows.Scan(&typ, &name, &tbl, &sql); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "-- %s %s (%s)\n%s\n", typ, name, tbl, sql)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	keys, err := e.st.DB.QueryContext(ctx, `SELECT key FROM warded_settings ORDER BY key`)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	for keys.Next() {
		var k string
		if err := keys.Scan(&k); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "setting %s\n", k)
	}
	if err := keys.Err(); err != nil {
		t.Fatal(err)
	}
	checkOffModeGolden(t, "schema.golden", []byte(b.String()))
}

// TestOffModeNoNewAuditKinds checks that off mode writes only the audit
// kinds of the build before M5, so that an older build still verifies the
// chain.
func TestOffModeNoNewAuditKinds(t *testing.T) {
	ctx := context.Background()
	_, h := offModeCLI(t)
	c, _ := h.cli()
	e, err := c.openEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	entries, err := e.audit.Tail(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no audit entries")
	}
	for _, en := range entries {
		if !slices.Contains(preM5AuditKinds, en.Kind) {
			t.Errorf("off mode wrote the audit kind %q", en.Kind)
		}
	}
	if err := e.audit.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

// checkOffModeGolden compares got with testdata/offmode/name, or writes it
// when WARDED_UPDATE_OFFMODE=1.
func checkOffModeGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "offmode", name)
	if os.Getenv("WARDED_UPDATE_OFFMODE") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the off-mode golden: %v", err)
	}
	if !bytes.Equal(got, want) {
		wl, gl := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
		for i := range max(len(wl), len(gl)) {
			var w, g string
			if i < len(wl) {
				w = wl[i]
			}
			if i < len(gl) {
				g = gl[i]
			}
			if w != g {
				t.Errorf("off-mode output differs from %s (the build before M5) at line %d:\n  want %q\n  got  %q", path, i+1, w, g)
				return
			}
		}
	}
}
