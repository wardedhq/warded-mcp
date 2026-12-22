// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authcli"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

// crossFiles collects files of a did:warded owner and the answers of the
// protocol module's verifier on them, in the checks.tsv format of
// warded-demo, for scripts/demo-crosscheck.sh to compare with both
// reference verifiers.
type crossFiles struct {
	t     *testing.T
	dir   string // "" when WARDED_CROSSCHECK_OUT is not set: verify only
	lines []string
}

func (c *crossFiles) add(kind, at, owner, server, name string, b []byte, verdict, code string) {
	c.t.Helper()
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	c.lines = append(c.lines, strings.Join([]string{kind, dash(at), dash(owner), dash(server), name, verdict, dash(code)}, "\t"))
	if c.dir != "" {
		if err := os.WriteFile(filepath.Join(c.dir, name), b, 0o600); err != nil {
			c.t.Fatal(err)
		}
	}
}

// keys records a key event log and checks its verdict.
func (c *crossFiles) keys(name string, b []byte, want string) {
	c.t.Helper()
	r := keylog.VerifyKeyEvents(b)
	code := ""
	if r.Error != nil {
		code = *r.Error
	}
	if r.Verdict != want {
		c.t.Fatalf("%s: %s %s, want %s", name, r.Verdict, code, want)
	}
	c.add("keys", "", "", "", name, b, r.Verdict, code)
}

// request bundles a signed request with the leaf's delegation and every
// held status and key event, verifies it a second after at as relying
// parties do, and records it.
func (c *crossFiles) request(h *secHarness, name string, env canonical.Value, leaf agentkey.Leaf, at time.Time,
	owner, want string) string {
	c.t.Helper()
	snap := h.snapshot()
	d, ok := snap.Delegation(leaf.ID)
	if !ok {
		c.t.Fatalf("delegation %s is not held", leaf.ID)
	}
	parse := func(b []byte) canonical.Value {
		v, err := canonical.Parse(b)
		if err != nil {
			c.t.Fatal(err)
		}
		return v
	}
	var statuses, events []canonical.Value
	for _, s := range snap.Statuses {
		statuses = append(statuses, parse(s.Bytes))
	}
	for _, k := range snap.KeyEvents {
		events = append(events, parse(k.Bytes))
	}
	b := canonical.Encode(request.Bundle{Request: env, Delegations: []canonical.Value{parse(d.Bytes)},
		Revocations: statuses, KeyEvents: events}.Value())
	ts := ownerkey.Timestamp(at.Add(time.Second))
	r, err := verifier.VerifyRequest(b, ts)
	if err != nil {
		c.t.Fatal(err)
	}
	code := ""
	if r.Error != nil {
		code = *r.Error
	}
	if r.Verdict != want {
		c.t.Fatalf("%s: %s %s, want %s", name, r.Verdict, code, want)
	}
	if r.Verdict == "VALID" && (r.Owner == nil || *r.Owner != owner) {
		c.t.Fatalf("%s: owner %v, want %s", name, r.Owner, owner)
	}
	c.add("verify-request", ts, owner, h.gatewayDID(), name, b, r.Verdict, code)
	return code
}

func (c *crossFiles) write() {
	c.t.Helper()
	if c.dir == "" {
		return
	}
	text := "# warded owner tests: the answers the reference verifiers must give (scripts/demo-crosscheck.sh).\n" +
		"# kind\tat\towner\tserver\tfile\tverdict\terror\n" + strings.Join(c.lines, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(c.dir, "checks.tsv"), []byte(text), 0o600); err != nil {
		c.t.Fatal(err)
	}
}

// TestWardedCrosscheckFiles verifies, with the protocol module's verifier,
// the key event logs and the request bundles of did:warded owners that the
// gateway created, rotated and migrated to: a leaf signed by a key that a
// rotation declared still counts when the rotation sealed it, and stops
// counting when a --compromised rotation did not. With
// WARDED_CROSSCHECK_OUT=DIR it also writes them, with checks.tsv, for
// scripts/demo-crosscheck.sh.
func TestWardedCrosscheckFiles(t *testing.T) {
	c := &crossFiles{t: t, dir: os.Getenv("WARDED_CROSSCHECK_OUT")}
	if c.dir != "" {
		if err := os.MkdirAll(c.dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(filepath.Join("..", "..", "internal", "ownerkey", "testdata", "owner-kel.json"))
	if err != nil {
		t.Fatal(err)
	}
	c.keys("golden-owner-kel.json", golden, keylog.Valid)

	h, hu := wardedOwner(t)
	x := h.snapshot().Owner()
	read := h.leaf("bob", profile.ActionRead, alice)
	at := t0.Add(time.Minute)
	c.request(h, "request-key0.json", h.signCall("bob", read, alice, at), read, at, x, "VALID")

	h.setClock(t0.Add(10 * time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	at = t0.Add(11 * time.Minute)
	c.request(h, "request-key0-sealed.json", h.signCall("bob", read, alice, at), read, at, x, "VALID")

	h.setClock(t0.Add(20 * time.Minute))
	h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
	send := h.leaf("bob", profile.ActionSend, alice)
	at = t0.Add(21 * time.Minute)
	c.request(h, "request-key1.json", h.signCall("bob", send, alice, at), send, at, x, "VALID")

	h.setClock(t0.Add(30 * time.Minute))
	h.mustW(hu.use(1, 2, 0), cmdOwner, []string{"rotate", "--compromised"})
	at = t0.Add(31 * time.Minute)
	code := c.request(h, "request-key1-unsealed.json", h.signCall("bob", send, alice, at), send, at, x, "INDETERMINATE")
	if d := h.gateCheck(h.signCall("bob", send, alice, at), alice, at); d.Code == profile.CodeOK {
		t.Fatalf("the gate accepted a leaf of a compromised key that was not sealed (%s)", code)
	}
	c.request(h, "request-key0-after.json", h.signCall("bob", read, alice, at), read, at, x, "VALID")
	kel, err := os.ReadFile(authcli.KELPath(h.p.DataDir))
	if err != nil {
		t.Fatal(err)
	}
	c.keys("owner-kel.json", kel, keylog.Valid)

	// A did:key owner migrated to did:warded: the re-issued grant.
	m := newAuthHarness(t)
	m.must(cmdAgent, []string{"add", "bob"})
	m.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
	m.setClock(t0.Add(time.Minute))
	m.mustW(newHuman(), cmdOwner, []string{"migrate"})
	y := m.snapshot().Owner()
	read = m.leaf("bob", profile.ActionRead, alice)
	at = t0.Add(2 * time.Minute)
	c.request(m, "request-migrated.json", m.signCall("bob", read, alice, at), read, at, y, "VALID")
	kel, err = os.ReadFile(authcli.KELPath(m.p.DataDir))
	if err != nil {
		t.Fatal(err)
	}
	c.keys("owner-kel-migrated.json", kel, keylog.Valid)
	c.write()
	if testing.Verbose() {
		fmt.Println(strings.Join(c.lines, "\n"))
	}
}
