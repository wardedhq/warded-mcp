// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

func init() {
	// No test opens a real credential-store item for an owner or agent key.
	platformSecret = func(account string) keystore.SecretStore {
		panic("a test opened a real credential-store item: " + account)
	}
}

// recSecrets is an in-memory credential store of owner and agent keys that
// counts the loads of each account.
type recSecrets struct {
	keys  *memKeys
	mu    sync.Mutex
	loads map[string]int
}

func newRecSecrets() *recSecrets { return &recSecrets{keys: newMemKeys(), loads: map[string]int{}} }

func (r *recSecrets) open(account string) keystore.SecretStore {
	return &recItem{memItem: &memItem{m: r.keys, account: account}, r: r}
}

func (r *recSecrets) loaded(account string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.loads[account]
}

func (r *recSecrets) clearLoads() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loads = map[string]int{}
}

func (r *recSecrets) has(account string) bool {
	_, ok := r.keys.get(account)
	return ok
}

type recItem struct {
	*memItem
	r *recSecrets
}

func (i *recItem) Load() ([]byte, error) {
	i.r.mu.Lock()
	i.r.loads[i.account]++
	i.r.mu.Unlock()
	return i.memItem.Load()
}

var (
	t0      = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	alice   = "15550000001@s.whatsapp.net"
	bobChat = "15550000002@s.whatsapp.net"
	work    = "120363000000000001@g.us"
)

// newAuthHarness is an install with three chats and a fixed clock (t0).
func newAuthHarness(t *testing.T) *secHarness {
	t.Helper()
	h := newSecHarness(t)
	now := t0
	h.clock = func() time.Time { return now }
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	for _, ch := range []store.Chat{
		{JID: alice, Name: "Alice Example", LastMessageAt: t0},
		{JID: bobChat, Name: "Bob", LastMessageAt: t0},
		{JID: work, Name: "Work", IsGroup: true, LastMessageAt: t0},
	} {
		if err := e.st.UpsertChat(context.Background(), ch); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *secHarness) setClock(t time.Time) { h.clock = func() time.Time { return t } }

func (h *secHarness) ownerAccount() string {
	return keystore.OwnerAccountFor(h.p.DataDir, h.p.IsPlatformDefault())
}

func (h *secHarness) agentAccount(name string) string {
	return keystore.AgentAccountFor(h.p.DataDir, h.p.IsPlatformDefault(), name)
}

// cmdResult is the outcome of one command run by the harness.
type cmdResult struct {
	out     string
	err     error
	dialogs []string // title, newline, body
	codes   int      // terminal codes shown
}

// run runs cmd with args; input lines are typed before the terminal codes
// (an empty line skips an offer).
func (h *secHarness) run(cmd func(context.Context, *cli, []string) error, args []string, input ...string) cmdResult {
	h.t.Helper()
	c, out := h.cli(input...)
	var dialogs []string
	c.approve = func(_ context.Context, title, body string) error {
		h.approvals.Add(1)
		dialogs = append(dialogs, title+"\n"+body)
		return h.approve
	}
	err := cmd(context.Background(), c, args)
	return cmdResult{out: out.String(), err: err, dialogs: dialogs, codes: len(codeRe.FindAllString(out.String(), -1))}
}

// must runs cmd and fails the test on an error.
func (h *secHarness) must(cmd func(context.Context, *cli, []string) error, args []string, input ...string) cmdResult {
	h.t.Helper()
	r := h.run(cmd, args, input...)
	if r.err != nil {
		h.t.Fatalf("%v: %v\n%s", args, r.err, r.out)
	}
	return r
}

// snapshot returns the verified authority data.
func (h *secHarness) snapshot() *authstore.Snapshot {
	h.t.Helper()
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	defer e.close()
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		h.t.Fatal(err)
	}
	snap, err := as.Snapshot(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return snap
}

func (h *secHarness) gatewayDID() string {
	h.t.Helper()
	master, ok := h.keys.get(keystore.AccountFor(h.p.DataDir, h.p.IsPlatformDefault()))
	if !ok {
		h.t.Fatal("no master key")
	}
	g, err := authstore.GatewayDID(master)
	if err != nil {
		h.t.Fatal(err)
	}
	return g
}

// leaf returns the agent's leaf for action that lists chat.
func (h *secHarness) leaf(name, action, chat string) agentkey.Leaf {
	h.t.Helper()
	ag, err := agentkey.Open(h.secrets.open(h.agentAccount(name)), name)
	if err != nil {
		h.t.Fatal(err)
	}
	leaves, err := ag.ReadLeaves(agentkey.LeavesPath(h.p.DataDir, name))
	if err != nil {
		h.t.Fatal(err)
	}
	for _, l := range leaves {
		if l.Action == action && slices.Contains(l.Resources, "wa:"+chat) {
			return l
		}
	}
	h.t.Fatalf("agent %s has no %s leaf for %s: %+v", name, action, chat, leaves)
	return agentkey.Leaf{}
}

// verifyCall signs a request as agent name with leaf for chat at `at`,
// bundles it with the leaf's delegation and the owner's held statuses, and
// returns the verdict and error code of verifier.VerifyRequest.
func (h *secHarness) verifyCall(name string, leaf agentkey.Leaf, chat string, at time.Time) (string, string) {
	h.t.Helper()
	return h.verifySigned(h.signCall(name, leaf, chat, at), leaf, at)
}

// signCall signs a request as agent name with leaf for chat at `at`.
func (h *secHarness) signCall(name string, leaf agentkey.Leaf, chat string, at time.Time) canonical.Value {
	h.t.Helper()
	ag, err := agentkey.Open(h.secrets.open(h.agentAccount(name)), name)
	if err != nil {
		h.t.Fatal(err)
	}
	var args canonical.Value
	if leaf.Action == profile.ActionSend {
		args, err = profile.SendMessageArgs(bytes.Repeat([]byte{7}, profile.SaltSize), "see you at 6")
	} else {
		args, err = profile.GetMessagesArgs(chat)
	}
	if err != nil {
		h.t.Fatal(err)
	}
	sr, err := ag.SignRequest(agentkey.Call{Leaf: leaf, Action: leaf.Action, Resource: "wa:" + chat, Args: args}, at, rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	return sr.Envelope
}

// verifySigned bundles a signed request with the leaf's delegation and
// the held statuses and key events, and returns the verdict and error code
// of verifier.VerifyRequest a second after at.
func (h *secHarness) verifySigned(env canonical.Value, leaf agentkey.Leaf, at time.Time) (string, string) {
	h.t.Helper()
	snap := h.snapshot()
	d, ok := snap.Delegation(leaf.ID)
	if !ok {
		h.t.Fatalf("delegation %s is not held", leaf.ID)
	}
	parse := func(b []byte) canonical.Value {
		v, err := canonical.Parse(b)
		if err != nil {
			h.t.Fatal(err)
		}
		return v
	}
	var statuses []canonical.Value
	for _, s := range snap.Statuses {
		statuses = append(statuses, parse(s.Bytes))
	}
	var events []canonical.Value
	for _, k := range snap.KeyEvents {
		events = append(events, parse(k.Bytes))
	}
	b := request.Bundle{Request: env, Delegations: []canonical.Value{parse(d.Bytes)}, Revocations: statuses,
		KeyEvents: events}
	r, err := verifier.VerifyRequest(canonical.Encode(b.Value()), ownerkey.Timestamp(at.Add(time.Second)))
	if err != nil {
		h.t.Fatal(err)
	}
	code := ""
	if r.Error != nil {
		code = *r.Error
	}
	return r.Verdict, code
}

func wantIn(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("output does not contain %q:\n%s", w, got)
		}
	}
}

func TestAuthorityUsage(t *testing.T) {
	t.Setenv("WARDED_HOME", t.TempDir())
	tests := []struct {
		name     string
		args     []string
		tty      bool
		wantCode int
		wantErr  string
	}{
		{"owner without subcommand", []string{"owner"}, true, exitUsage, "missing owner subcommand"},
		{"agent without subcommand", []string{"agent"}, true, exitUsage, "missing agent subcommand"},
		{"owner without tty", []string{"owner", "init"}, false, exitError, "interactive terminal"},
		{"agent add without tty", []string{"agent", "add", "bob"}, false, exitError, "interactive terminal"},
		{"status add without tty", []string{"status", "add", "f.json"}, false, exitError, "interactive terminal"},
		{"authority without tty", []string{"policy", "authority", "send", "require"}, false, exitError, "interactive terminal"},
		{"send window cap", []string{"agent", "grant", "bob", "--send", alice, "--for", "8d"}, false, exitUsage, "at most 7 d"},
		{"read window cap", []string{"agent", "grant", "bob", "--read", alice, "--for", "31d"}, false, exitUsage, "at most 30 d"},
		{"send cap with read", []string{"agent", "grant", "bob", "--read", alice, "--send", alice, "--for", "10d"}, false,
			exitUsage, "at most 7 d"},
		{"window too short", []string{"agent", "grant", "bob", "--read", alice, "--for", "4m"}, false, exitUsage, "at least 5 min"},
		{"window required", []string{"agent", "grant", "bob", "--read", alice}, false, exitUsage, "--for is required"},
		{"no chat", []string{"agent", "grant", "bob", "--for", "1h"}, false, exitUsage, "at least one chat"},
		{"max-age too short", []string{"agent", "grant", "bob", "--read", alice, "--for", "1h", "--max-age", "30s"}, false,
			exitUsage, "--max-age must be between"},
		{"max-age above window", []string{"agent", "grant", "bob", "--read", alice, "--for", "1h", "--max-age", "2h"}, false,
			exitUsage, "--max-age must be between"},
		{"agreement with read", []string{"agent", "grant", "bob", "--read", alice, "--send", alice, "--for", "1h", "--agreement", "x"},
			false, exitUsage, "with --send and without --read"},
		{"agreement without send", []string{"agent", "grant", "bob", "--read", alice, "--for", "1h", "--agreement", "x"}, false,
			exitUsage, "with --send and without --read"},
		{"revoke without name", []string{"agent", "revoke"}, false, exitUsage, "usage: warded agent revoke"},
		{"consent without agreement", []string{"agent", "consent", "bob"}, false, exitUsage, "--agreement"},
		{"agreement without tty", []string{"agreement", "list"}, false, exitError, "interactive terminal"},
		{"bad agent name", []string{"agent", "grant", "Bob", "--read", alice, "--for", "1h"}, false, exitUsage, "not a valid agent name"},
		{"bad duration", []string{"agent", "grant", "bob", "--read", alice, "--for", "soon"}, false, exitUsage, "invalid duration"},
		{"refresh alone", []string{"agent", "grant", "bob", "--refresh", "--for", "1h"}, false, exitUsage, "--refresh takes no other"},
		{"reset bad flag", []string{"reset", "--forget"}, true, exitUsage, "reset takes no arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, errOut := testCLI("", tt.tty)
			code := run(context.Background(), c, tt.args)
			if code != tt.wantCode || !strings.Contains(errOut.String(), tt.wantErr) {
				t.Errorf("code %d, stderr %q; want %d and %q", code, errOut.String(), tt.wantCode, tt.wantErr)
			}
		})
	}
	c, out, _ := testCLI("", false)
	if code := run(context.Background(), c, []string{"help"}); code != exitOK {
		t.Fatal(code)
	}
	wantIn(t, out.String(), "owner init [--did DID]", "agent grant NAME ...", "policy authority send|read off|preview|require",
		"Per-agent permissions (optional; off unless you turn them on)")
}

// TestGrantFlow covers local mode end to end: agent add (which creates the
// owner), grant, the leaves file, a request that verifies, list/show,
// status, renew, the read-set replacement and its revocation.
func TestGrantFlow(t *testing.T) {
	h := newAuthHarness(t)
	ctx := context.Background()

	r := h.must(cmdAgent, []string{"add", "bob"})
	if len(r.dialogs) != 0 || r.codes != 1 {
		t.Fatalf("agent add: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "To add agent bob, type the code", "Created your owner identity did:key:z6Mk",
		"This gateway's identity is "+h.gatewayDID(), "Agent bob added (did:key:z6Mk",
		"warded agent grant bob --read CHAT --send CHAT --for 1h", "agent run bob", profile.SameUserSentence)
	if !h.secrets.has(h.ownerAccount()) || !h.secrets.has(h.agentAccount("bob")) {
		t.Fatal("owner or agent item missing")
	}
	if r := h.run(cmdAgent, []string{"add", "bob"}); r.err == nil || !strings.Contains(r.err.Error(), "already exists") {
		t.Fatalf("second add: %v", r.err)
	}

	// Chats by name or by identifier; the offer to turn the checks on is skipped.
	r = h.must(cmdAgent, []string{"grant", "bob", "--read", "Alice Example", "--send", alice, "--for", "1h"}, "")
	if len(r.dialogs) != 1 {
		t.Fatalf("grant: %d dialogs", len(r.dialogs))
	}
	wantIn(t, r.dialogs[0], "Allow bob until 10:00?",
		"bob may read Alice Example ("+alice+") and send messages to Alice Example ("+alice+") until 10:00 today. "+
			"Every message still needs your approval.")
	if strings.Contains(r.dialogs[0], "did:") {
		t.Errorf("the dialog names a DID: %s", r.dialogs[0])
	}
	wantIn(t, r.out, "Signed 2 permission(s) for bob (Warded delegations): read Alice Example, send Alice Example, until 10:00 today.",
		"They stay fresh until they end and need no renewal.",
		"Note: sending is off in your policy", "Alice Example is not on your write allowlist",
		"Alice Example is not on your read allowlist",
		"Per-agent permissions are off for sends and reads, so they are not checked yet.",
		"To turn them on for sends and reads now, type the code")
	if p := h.policy(ctx); p.SendMode() != policy.AuthorityOff || p.ReadMode() != policy.AuthorityOff {
		t.Fatal("a skipped offer changed the policy")
	}
	snap := h.snapshot()
	if len(snap.Delegations) != 2 || len(snap.Statuses) != 1 || len(snap.Log) != 3 {
		t.Fatalf("held: %d delegations, %d statuses, %d log entries", len(snap.Delegations), len(snap.Statuses), len(snap.Log))
	}
	for _, d := range snap.Delegations {
		if d.NotBefore != t0.Unix() || d.NotAfter != t0.Add(time.Hour).Unix() || d.Agent != "bob" || d.Origin != authstore.OriginSigned {
			t.Fatalf("delegation row %+v", d)
		}
	}

	// The leaves file lets the agent sign requests that verify.
	readLeaf, sendLeaf := h.leaf("bob", profile.ActionRead, alice), h.leaf("bob", profile.ActionSend, alice)
	for _, l := range []agentkey.Leaf{readLeaf, sendLeaf} {
		if v, code := h.verifyCall("bob", l, alice, t0.Add(time.Minute)); v != verifier.Valid {
			t.Fatalf("%s request: %s %s", l.Action, v, code)
		}
	}
	// A chat outside the permission does not.
	if v, _ := h.verifyCall("bob", sendLeaf, bobChat, t0.Add(time.Minute)); v == verifier.Valid {
		t.Fatal("a request for another chat verified")
	}
	// Nor after the end.
	if v, _ := h.verifyCall("bob", sendLeaf, alice, t0.Add(61*time.Minute)); v == verifier.Valid {
		t.Fatal("a request after the end verified")
	}

	// list, show, owner show and status never load the owner key.
	h.secrets.clearLoads()
	r = h.must(cmdAgent, []string{"list"})
	wantIn(t, r.out, "NAME", "bob", "enabled", "read Alice Example; send Alice Example", "in 1 h (10:00)")
	r = h.must(cmdAgent, []string{"show", "bob"})
	wantIn(t, r.out, "Agent:   bob (enabled)", "read Alice Example ("+alice+")", "must be renewed every 1 h", "(signed here)")
	r = h.must(cmdOwner, []string{"show"})
	wantIn(t, r.out, "Signing log:           3 entries", "Unexpired permissions: 2 of 90", "Gateway:               "+h.gatewayDID())
	r = h.must(cmdStatus, nil)
	wantIn(t, r.out, "Per-agent permissions: sends off, reads off", "Agents:     bob (enabled, until 10:00 today)")
	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("read-only commands loaded the owner key %d times", n)
	}

	// owner renew: an OS dialog; it lists exactly the active ids.
	h.setClock(t0.Add(10 * time.Minute))
	r = h.must(cmdOwner, []string{"renew"})
	if len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("renew: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "Signed a status listing 2 active permissions.")
	if h.secrets.loaded(h.ownerAccount()) == 0 {
		t.Fatal("renew did not use the owner key")
	}

	// A new read set replaces the old one, which is revoked first.
	h.setClock(t0.Add(20 * time.Minute))
	r = h.must(cmdAgent, []string{"grant", "bob", "--read", bobChat, "--for", "2h"}, "")
	wantIn(t, r.dialogs[0], "No longer readable: Alice Example.")
	wantIn(t, r.out, "No longer readable by bob: Alice Example.", "read Bob")
	snap = h.snapshot()
	if !snap.IsRevoked(readLeaf.ID) || snap.IsRevoked(sendLeaf.ID) {
		t.Fatal("revoked set in the database")
	}
	o, err := ownerkey.Open(h.secrets.open(h.ownerAccount()))
	if err != nil {
		t.Fatal(err)
	}
	if !o.IsRevoked(readLeaf.ID) || o.IsRevoked(sendLeaf.ID) {
		t.Fatal("revoked set in the keychain item")
	}
	if v, code := h.verifyCall("bob", readLeaf, alice, t0.Add(21*time.Minute)); v == verifier.Valid || code != "E_REVOKED" {
		t.Fatalf("revoked read: %s %s", v, code)
	}
	if v, code := h.verifyCall("bob", h.leaf("bob", profile.ActionRead, bobChat), bobChat, t0.Add(21*time.Minute)); v != verifier.Valid {
		t.Fatalf("new read: %s %s", v, code)
	}
	if v, code := h.verifyCall("bob", sendLeaf, alice, t0.Add(21*time.Minute)); v != verifier.Valid {
		t.Fatalf("kept send: %s %s", v, code)
	}
	// A renewal never lists the revoked id again.
	h.must(cmdOwner, []string{"renew"})
	if v, code := h.verifyCall("bob", readLeaf, alice, t0.Add(22*time.Minute)); code != "E_REVOKED" {
		t.Fatalf("revoked read after renew: %s %s", v, code)
	}

	// The log export holds every entry and the signed objects.
	out := filepath.Join(t.TempDir(), "log.jsonl")
	r = h.must(cmdOwner, []string{"log", "export", "--out", out})
	wantIn(t, r.out, "Keep it off this computer, somewhere private.")
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "\n"); n != len(h.snapshot().Log) {
		t.Fatalf("export has %d lines", n)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("export mode %v %v", fi.Mode(), err)
	}
	if r := h.run(cmdOwner, []string{"log", "export", "--out", out}); r.err == nil {
		t.Fatal("export overwrote a file")
	}
}

func TestGrantRefusals(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	before := len(h.snapshot().Log)

	// A group send needs --group, before any dialog.
	r := h.run(cmdAgent, []string{"grant", "bob", "--send", "Work", "--for", "1h"})
	if r.err == nil || len(r.dialogs) != 0 {
		t.Fatalf("group send: %v, %d dialogs", r.err, len(r.dialogs))
	}
	wantIn(t, r.err.Error(), "Work is a group: every member would receive the agent's messages, and they have not agreed. "+
		"Add --group to allow it anyway.")
	r = h.must(cmdAgent, []string{"grant", "bob", "--send", work, "--for", "1h", "--group"}, "")
	wantIn(t, r.dialogs[0], "Every member of the group will receive the agent's messages")

	// Unknown chats and agents.
	if r := h.run(cmdAgent, []string{"grant", "bob", "--read", "Nobody", "--for", "1h"}); r.err == nil ||
		!strings.Contains(r.err.Error(), "neither a chat ID") {
		t.Fatalf("unknown chat: %v", r.err)
	}
	if r := h.run(cmdAgent, []string{"grant", "carol", "--read", alice, "--for", "1h"}); r.err == nil ||
		!strings.Contains(r.err.Error(), "no agent named carol") {
		t.Fatalf("unknown agent: %v", r.err)
	}

	// A declined dialog changes nothing.
	n := len(h.snapshot().Log)
	h.approve = errors.New("declined")
	if r := h.run(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}); r.err == nil {
		t.Fatal("a declined grant succeeded")
	}
	h.approve = nil
	if got := len(h.snapshot().Log); got != n || n <= before {
		t.Fatalf("log %d -> %d", n, got)
	}
}

func TestGrantOfferTurnsChecksOn(t *testing.T) {
	h := newAuthHarness(t)
	ctx := context.Background()
	h.must(cmdAgent, []string{"add", "bob"})
	// No input line: the human types the offered code.
	r := h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"})
	wantIn(t, r.out, "Per-agent permissions are off for sends, so they are not checked yet.",
		"Per-agent permissions are now required for sends.")
	p := h.policy(ctx)
	if p.SendMode() != policy.AuthorityRequire || p.ReadMode() != policy.AuthorityOff {
		t.Fatalf("modes %s %s", p.SendMode(), p.ReadMode())
	}
	r = h.must(cmdPolicy, []string{"show"})
	wantIn(t, r.out, "per-agent permissions: sends require, reads off")
}

func TestPolicyAuthority(t *testing.T) {
	h := newAuthHarness(t)
	ctx := context.Background()
	def := h.policy(ctx)

	// off -> require: a terminal code; it creates the schema and warns.
	r := h.must(cmdPolicy, []string{"authority", "read", "require"})
	if len(r.dialogs) != 0 || r.codes != 1 {
		t.Fatalf("require: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "Per-agent permissions for reads: off → require.", "WARNING: no agent holds a permission to read yet")
	if p := h.policy(ctx); p.ReadMode() != policy.AuthorityRequire || p.SendMode() != policy.AuthorityOff {
		t.Fatal("mode not saved")
	}
	r = h.must(cmdStatus, nil)
	wantIn(t, r.out, "Per-agent permissions: sends off, reads require", "Owner:      none", "Agents:     none")

	// require -> off: an OS dialog; declining keeps the mode.
	h.approve = errors.New("declined")
	if r := h.run(cmdPolicy, []string{"authority", "read", "off"}); r.err == nil || len(r.dialogs) != 1 {
		t.Fatalf("declined off: %v", r.err)
	}
	h.approve = nil
	r = h.must(cmdPolicy, []string{"authority", "read", "off"})
	if len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("off: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.dialogs[0], "Turn off per-agent permission checks for reads? Any AI app connected to warded can then ask to read your allowlisted chats.")
	// Back to off: the policy is the default one again.
	p := h.policy(ctx)
	if p.Authority != nil || p.SendMode() != def.SendMode() {
		t.Fatalf("policy after off: %+v", p.Authority)
	}
	r = h.must(cmdPolicy, []string{"show"})
	if strings.Contains(r.out, "per-agent") {
		t.Fatalf("policy show mentions the modes while off:\n%s", r.out)
	}
	if r := h.run(cmdPolicy, []string{"authority", "write", "require"}); r.err == nil || !IsUsageErr(r.err) {
		t.Fatalf("bad kind: %v", r.err)
	}
	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("policy authority loaded the owner key %d times", n)
	}
}

// IsUsageErr reports whether err is a usage error of this command.
func IsUsageErr(err error) bool {
	var u usageError
	return errors.As(err, &u)
}

// TestDIDOnlyMode pins an external owner, enrolls a permission signed
// elsewhere and adds statuses for it.
func TestDIDOnlyMode(t *testing.T) {
	h := newAuthHarness(t)
	ownerPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, 32))
	owner := identity.EncodeDIDKey(ownerPriv.Public().(ed25519.PublicKey))

	r := h.must(cmdOwner, []string{"init", "--did", owner})
	if len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("pin: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.dialogs[0], "Pin "+owner+" as the owner of this gateway? Permissions signed by that identity will be accepted here.")
	if h.secrets.has(h.ownerAccount()) {
		t.Fatal("DID-only mode created an owner key")
	}
	if r := h.run(cmdOwner, []string{"init", "--did", owner}); r.err == nil || !strings.Contains(r.err.Error(), "--replace") {
		t.Fatalf("second pin: %v", r.err)
	}
	r = h.must(cmdAgent, []string{"add", "bob"})
	if len(r.dialogs) != 0 || r.codes != 1 {
		t.Fatalf("agent add: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	snap := h.snapshot()
	bob, _ := snap.Agent("bob")
	g := h.gatewayDID()

	// Commands that sign are refused: the key is elsewhere.
	if r := h.run(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}); r.err == nil ||
		!strings.Contains(r.err.Error(), "external") {
		t.Fatalf("grant in DID-only mode: %v", r.err)
	}

	dir := t.TempDir()
	write := func(name string, v canonical.Value) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, canonical.Encode(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ts := ownerkey.Timestamp
	mk := func(mut func(*authority.Delegation)) authority.Delegation {
		d := authority.Delegation{Issuer: owner, Audience: bob.DID, Nonce: bytes.Repeat([]byte{3}, 16),
			Actions: []string{profile.ActionSend}, Servers: []string{g}, Resources: []string{"wa:" + alice},
			NotBefore: ts(t0), NotAfter: ts(t0.Add(time.Hour)), Check: authority.CheckStatus, MaxAge: 3600}
		if mut != nil {
			mut(&d)
		}
		return d
	}
	for _, tc := range []struct {
		name string
		mut  func(*authority.Delegation)
		want string
	}{
		{"other audience", func(d *authority.Delegation) { d.Audience = owner }, "another agent key"},
		{"other server", func(d *authority.Delegation) { d.Servers = []string{owner} }, "does not name this gateway"},
		{"delegable", func(d *authority.Delegation) { d.Delegate = 1 }, "delegate 0"},
		{"two actions", func(d *authority.Delegation) { d.Actions = []string{profile.ActionRead, profile.ActionSend} }, "exactly one action"},
		{"too long", func(d *authority.Delegation) { d.NotAfter = ts(t0.Add(8 * 24 * time.Hour)) }, "more than the 7 d"},
		{"unchecked", func(d *authority.Delegation) { d.Check = authority.CheckNone; d.MaxAge = 0 }, `revocation check "status"`},
		{"group", func(d *authority.Delegation) { d.Resources = []string{"wa:" + work} }, "is a group"},
	} {
		d := mk(tc.mut)
		f := write(tc.name+".json", authority.SignDelegation(d.Value(), ownerPriv))
		if r := h.run(cmdAgent, []string{"enroll", "bob", f}); r.err == nil || !strings.Contains(r.err.Error(), tc.want) ||
			len(r.dialogs) != 0 {
			t.Errorf("%s: %v (%d dialogs)", tc.name, r.err, len(r.dialogs))
		}
	}
	// Signed by someone else.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, 32))
	if r := h.run(cmdAgent, []string{"enroll", "bob", write("other.json", authority.SignDelegation(mk(nil).Value(), other))}); r.err == nil {
		t.Error("a delegation with a bad signature was enrolled")
	}

	d := mk(nil)
	f := write("send.json", authority.SignDelegation(d.Value(), ownerPriv))
	r = h.must(cmdAgent, []string{"enroll", "bob", f})
	if len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("enroll: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "Enrolled permission sha256:", "send Alice Example", "It is not fresh yet")
	id := authority.DelegationID(d.Value())
	if row, ok := h.snapshot().Delegation(id); !ok || row.Origin != authstore.OriginEnrolled || row.Agent != "bob" {
		t.Fatalf("enrolled row %+v %v", row, ok)
	}
	leaf := h.leaf("bob", profile.ActionSend, alice)
	if v, code := h.verifyCall("bob", leaf, alice, t0.Add(time.Minute)); v == verifier.Valid || code != "E_REVOCATION_STALE" {
		t.Fatalf("without a status: %s %s", v, code)
	}

	// status add: a terminal code.
	st := authority.Status{Issuer: owner, IssuedAt: ts(t0), Active: []string{id}, Revoked: []string{}}
	r = h.must(cmdStatus, []string{"add", write("status.json", authority.SignStatus(st.Value(), ownerPriv))})
	if len(r.dialogs) != 0 || r.codes != 1 {
		t.Fatalf("status add: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "Added a status from "+owner+": it keeps 1 permission(s) fresh.")
	if v, code := h.verifyCall("bob", leaf, alice, t0.Add(time.Minute)); v != verifier.Valid {
		t.Fatalf("with the status: %s %s", v, code)
	}
	// A status naming nothing held, or from the future, is refused.
	none := authority.Status{Issuer: owner, IssuedAt: ts(t0), Active: []string{"sha256:" + strings.Repeat("0", 64)}, Revoked: []string{}}
	if r := h.run(cmdStatus, []string{"add", write("none.json", authority.SignStatus(none.Value(), ownerPriv))}); r.err == nil {
		t.Error("a status naming nothing held was added")
	}
	future := authority.Status{Issuer: owner, IssuedAt: ts(t0.Add(time.Hour)), Active: []string{id}, Revoked: []string{}}
	if r := h.run(cmdStatus, []string{"add", write("future.json", authority.SignStatus(future.Value(), ownerPriv))}); r.err == nil {
		t.Error("a status from the future was added")
	}
	// A revoking status.
	h.setClock(t0.Add(time.Minute))
	rev := authority.Status{Issuer: owner, IssuedAt: ts(t0.Add(time.Second)), Active: []string{}, Revoked: []string{id}}
	r = h.must(cmdStatus, []string{"add", write("revoke.json", authority.SignStatus(rev.Value(), ownerPriv))})
	wantIn(t, r.out, "revokes 1 permission(s) of bob")
	if v, code := h.verifyCall("bob", leaf, alice, t0.Add(2*time.Minute)); code != "E_REVOKED" {
		t.Fatalf("after the revoking status: %s %s", v, code)
	}
	// No command of DID-only mode reads an owner key from the keychain.
	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("DID-only mode loaded the owner key %d times", n)
	}
}

// TestDIDWardedOwner pins a did:warded owner, imports its key events and
// enrolls a permission its current key signed.
func TestDIDWardedOwner(t *testing.T) {
	h := newAuthHarness(t)
	didOf := func(k ed25519.PrivateKey) string { return identity.EncodeDIDKey(k.Public().(ed25519.PublicKey)) }
	op := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, 32))
	rot := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x32}, 32))
	ev := keylog.Event{Kind: keylog.KindInception, Nonce: bytes.Repeat([]byte{5}, 16), Key: didOf(op)}
	ev.Next = keylog.Commit(ev.Nonce, 1, didOf(rot))
	x := keylog.Identity(ev.Value())
	dir := t.TempDir()
	write := func(name string, v canonical.Value) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, canonical.Encode(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	kel := write("kel.json", keylog.Log(keylog.Sign(ev.Value(), op)))

	if r := h.run(cmdOwner, []string{"kel", "import", kel}); r.err == nil || !strings.Contains(r.err.Error(), "did:warded owner") {
		t.Fatalf("import without an owner: %v", r.err)
	}
	r := h.must(cmdOwner, []string{"init", "--did", x})
	wantIn(t, r.out, "Next, import its key events: warded owner kel import FILE")
	// The events of another identity are refused.
	other := keylog.Event{Kind: keylog.KindInception, Nonce: bytes.Repeat([]byte{6}, 16), Key: didOf(rot)}
	other.Next = keylog.Commit(other.Nonce, 1, didOf(op))
	if r := h.run(cmdOwner, []string{"kel", "import", write("other.json", keylog.Log(keylog.Sign(other.Value(), rot)))}); r.err == nil ||
		!strings.Contains(r.err.Error(), "another identity") || len(r.dialogs) != 0 {
		t.Fatalf("other identity: %v", r.err)
	}
	r = h.must(cmdOwner, []string{"kel", "import", kel})
	if len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("kel import: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "Imported 1 key event of "+x+" (verdict VALID).", "sequence 0")

	h.must(cmdAgent, []string{"add", "bob"})
	bob, _ := h.snapshot().Agent("bob")
	ts := ownerkey.Timestamp
	d := authority.Delegation{Issuer: x, Audience: bob.DID, Nonce: bytes.Repeat([]byte{4}, 16),
		Actions: []string{profile.ActionRead}, Servers: []string{h.gatewayDID()}, Resources: []string{"wa:" + alice},
		NotBefore: ts(t0), NotAfter: ts(t0.Add(24 * time.Hour)), Check: authority.CheckStatus, MaxAge: 3600}
	// Signed by a key that is not the identity's: refused.
	if r := h.run(cmdAgent, []string{"enroll", "bob", write("rot.json", authority.SignDelegation(d.Value(), rot))}); r.err == nil {
		t.Fatal("a permission signed by a rotation key was enrolled")
	}
	h.must(cmdAgent, []string{"enroll", "bob", write("read.json", authority.SignDelegation(d.Value(), op))})
	id := authority.DelegationID(d.Value())
	st := authority.Status{Issuer: x, IssuedAt: ts(t0), Active: []string{id}, Revoked: []string{}}
	h.must(cmdStatus, []string{"add", write("status.json", authority.SignStatus(st.Value(), op))})
	if v, code := h.verifyCall("bob", h.leaf("bob", profile.ActionRead, alice), alice, t0.Add(time.Minute)); v != verifier.Valid {
		t.Fatalf("did:warded owner: %s %s", v, code)
	}

	// After a rotation, objects signed by the old key are refused.
	op2 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x35}, 32))
	rot2 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x36}, 32))
	rv := keylog.Event{Kind: keylog.KindRotation, Identity: x, Sequence: 1, Prev: keylog.EventID(ev.Value()),
		Nonce: bytes.Repeat([]byte{7}, 16), Key: didOf(op2)}
	rv.Next = keylog.Commit(rv.Nonce, 1, didOf(rot2))
	h.must(cmdOwner, []string{"kel", "import", write("kel2.json", keylog.Log(keylog.Sign(ev.Value(), op),
		keylog.Sign(rv.Value(), rot, op2)))})
	h.setClock(t0.Add(time.Minute))
	d.Actions, d.Nonce = []string{profile.ActionSend}, bytes.Repeat([]byte{8}, 16)
	if r := h.run(cmdAgent, []string{"enroll", "bob", write("old.json", authority.SignDelegation(d.Value(), op))}); r.err == nil ||
		!strings.Contains(r.err.Error(), "no longer current") || len(r.dialogs) != 0 {
		t.Fatalf("old key: %v", r.err)
	}
	st2 := authority.Status{Issuer: x, IssuedAt: ts(t0.Add(time.Minute)), Active: []string{id}, Revoked: []string{}}
	if r := h.run(cmdStatus, []string{"add", write("old-status.json", authority.SignStatus(st2.Value(), op))}); r.err == nil ||
		!strings.Contains(r.err.Error(), "no longer current") {
		t.Fatalf("old-key status: %v", r.err)
	}
	h.must(cmdAgent, []string{"enroll", "bob", write("new.json", authority.SignDelegation(d.Value(), op2))})
}

// TestOwnerKeyEventsAboveLimit: with more key events held for a did:warded
// owner than CheckLink takes (257 > keylog.MaxEvents), agent enroll and
// status add refuse, with no dialog and nothing stored, whatever key
// signed. The newest event declares the previous key compromised and has
// the greatest id: the first 256 events by id, which earlier versions
// checked against, leave it out, and the compromised key passed as
// current.
func TestOwnerKeyEventsAboveLimit(t *testing.T) {
	h := newAuthHarness(t)
	didOf := func(k ed25519.PrivateKey) string { return identity.EncodeDIDKey(k.Public().(ed25519.PublicKey)) }
	key := func(kind byte, i int) ed25519.PrivateKey {
		seed := make([]byte, ed25519.SeedSize)
		seed[0], seed[1], seed[2] = kind, byte(i>>8), byte(i)
		return ed25519.NewKeyFromSeed(seed)
	}
	op := func(i int) ed25519.PrivateKey { return key(0x51, i) }  // the op key of event i
	rot := func(i int) ed25519.PrivateKey { return key(0x52, i) } // the rotation key event i commits to
	nonce := func(i, try int) []byte {
		n := make([]byte, keylog.MinNonce)
		n[0], n[1], n[2], n[3] = byte(i>>8), byte(i), byte(try>>8), byte(try)
		return n
	}
	dir := t.TempDir()
	write := func(name string, v canonical.Value) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, canonical.Encode(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Events 0 to 255: an inception and 255 rotations.
	inc := keylog.Event{Kind: keylog.KindInception, Nonce: nonce(0, 0), Key: didOf(op(0))}
	inc.Next = keylog.Commit(inc.Nonce, 1, didOf(rot(0)))
	x := keylog.Identity(inc.Value())
	envs := []canonical.Value{keylog.Sign(inc.Value(), op(0))}
	prev := inc.Value()
	ids := []string{keylog.EventID(prev)}
	const last = keylog.MaxEvents // the sequence of the 257th event
	for i := 1; i < last; i++ {
		ev := keylog.Event{Kind: keylog.KindRotation, Identity: x, Sequence: int64(i), Prev: keylog.EventID(prev),
			Nonce: nonce(i, 0), Key: didOf(op(i))}
		ev.Next = keylog.Commit(ev.Nonce, 1, didOf(rot(i)))
		envs = append(envs, keylog.Sign(ev.Value(), rot(i-1), op(i)))
		prev = ev.Value()
		ids = append(ids, keylog.EventID(prev))
	}
	// Event 256 declares op(255) compromised. Its nonce is chosen so that
	// its id is greater than those of the 256 others.
	maxID := slices.Max(ids)
	var newest canonical.Value
	found := false
	for try := 0; try < 1<<16 && !found; try++ {
		ev := keylog.Event{Kind: keylog.KindRotation, Identity: x, Sequence: last, Prev: keylog.EventID(prev),
			Nonce: nonce(last, try), Key: didOf(op(last)), Compromised: []string{didOf(op(last - 1))}}
		ev.Next = keylog.Commit(ev.Nonce, 1, didOf(rot(last)))
		if found = keylog.EventID(ev.Value()) > maxID; found {
			newest = keylog.Sign(ev.Value(), rot(last-1), op(last))
		}
	}
	if !found {
		t.Fatal("no nonce gives the newest event the greatest id")
	}
	// All 257 events show op(255) compromised. The 256 others, which are
	// the first 256 by id, show it current.
	unsealed := func() string { return "" }
	for _, tc := range []struct {
		events []canonical.Value
		want   keylog.Judgement
	}{
		{append(slices.Clone(envs), newest), keylog.Judgement{Code: keylog.EKeyCompromised}},
		{envs, keylog.Judgement{Basis: keylog.BasisCurrent}},
	} {
		st := keylog.Check(tc.events)
		if st.Code != "" || st.HasGap() || st.HasFork() {
			t.Fatalf("%d events: code %q, gap %v, fork %v", len(tc.events), st.Code, st.HasGap(), st.HasFork())
		}
		if j := st.KeyState(x, didOf(op(last-1)), unsealed); j != tc.want {
			t.Fatalf("%d events: op(255) judged %+v, want %+v", len(tc.events), j, tc.want)
		}
	}

	h.must(cmdOwner, []string{"init", "--did", x})
	r := h.must(cmdOwner, []string{"kel", "import", write("kel.json", keylog.Log(envs...))})
	wantIn(t, r.out, "Imported 256 key events of "+x+" (verdict VALID).", "sequence 255")
	h.must(cmdAgent, []string{"add", "bob"})
	bob, _ := h.snapshot().Agent("bob")
	ts := ownerkey.Timestamp
	perm := func(n byte) authority.Delegation {
		return authority.Delegation{Issuer: x, Audience: bob.DID, Nonce: bytes.Repeat([]byte{n}, 16),
			Actions: []string{profile.ActionSend}, Servers: []string{h.gatewayDID()}, Resources: []string{"wa:" + alice},
			NotBefore: ts(t0), NotAfter: ts(t0.Add(time.Hour)), Check: authority.CheckStatus, MaxAge: 3600}
	}
	// 256 events: op(255) is current.
	d := perm(1)
	h.must(cmdAgent, []string{"enroll", "bob", write("d.json", authority.SignDelegation(d.Value(), op(last-1)))})
	id := authority.DelegationID(d.Value())
	st := authority.Status{Issuer: x, IssuedAt: ts(t0), Active: []string{id}, Revoked: []string{}}
	h.must(cmdStatus, []string{"add", write("st.json", authority.SignStatus(st.Value(), op(last-1)))})

	// Event 256 is added to the store (a later import, or an agreement
	// bundle, may carry it).
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		e.close()
		t.Fatal(err)
	}
	p, _ := newest.Get("payload")
	newestID := keylog.EventID(p)
	err = as.Update(context.Background(), "test: newest key event", func(tx *authstore.Tx) error {
		return tx.PutKeyEvent(authstore.KeyEvent{ID: newestID, Identity: x, Bytes: canonical.Encode(newest)})
	})
	e.close()
	if err != nil {
		t.Fatal(err)
	}
	snap := h.snapshot()
	if n := len(snap.KeyEvents); n != last+1 || snap.KeyEvents[n-1].ID != newestID {
		t.Fatalf("%d key events held; want 257, the newest last by id", n)
	}

	h.setClock(t0.Add(time.Minute))
	const refused = "your owner identity has 257 key events, more than 256: this version cannot check permissions against them"
	for i, signer := range []ed25519.PrivateKey{op(last - 1), op(last)} {
		d2 := perm(byte(2 + i))
		r = h.run(cmdAgent, []string{"enroll", "bob", write("enroll.json", authority.SignDelegation(d2.Value(), signer))})
		if r.err == nil || r.err.Error() != refused+"; nothing was enrolled" || len(r.dialogs) != 0 {
			t.Errorf("enroll signed by op(%d): %v (%d dialogs)", last-1+i, r.err, len(r.dialogs))
		}
		if _, ok := h.snapshot().Delegation(authority.DelegationID(d2.Value())); ok {
			t.Errorf("enroll signed by op(%d): the permission was stored", last-1+i)
		}
		st2 := authority.Status{Issuer: x, IssuedAt: ts(t0.Add(time.Duration(i+1) * time.Second)), Active: []string{id},
			Revoked: []string{}}
		r = h.run(cmdStatus, []string{"add", write("status.json", authority.SignStatus(st2.Value(), signer))})
		if r.err == nil || r.err.Error() != refused+"; nothing was added" || r.codes != 0 {
			t.Errorf("status signed by op(%d): %v (%d codes)", last-1+i, r.err, r.codes)
		}
		stID := authority.StatusID(st2.Value())
		if slices.ContainsFunc(h.snapshot().Statuses, func(s authstore.Status) bool { return s.ID == stID }) {
			t.Errorf("status signed by op(%d): the status was stored", last-1+i)
		}
	}
}

// TestOwnerInitAndReplace covers owner init in local mode and --replace.
func TestOwnerInitAndReplace(t *testing.T) {
	h := newAuthHarness(t)
	r := h.must(cmdOwner, []string{"init"})
	if len(r.dialogs) != 0 || r.codes != 1 {
		t.Fatalf("init: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "To create your owner identity, type the code", "Created your owner identity did:key:")
	if r := h.run(cmdOwner, []string{"init"}); r.err == nil || !strings.Contains(r.err.Error(), "already has an owner") {
		t.Fatalf("second init: %v", r.err)
	}
	// Replacing a local owner is not supported in this version.
	other := identity.EncodeDIDKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)).Public().(ed25519.PublicKey))
	r = h.must(cmdOwner, []string{"init", "--did", other, "--replace"})
	if len(r.dialogs) != 1 {
		t.Fatalf("replace: %d dialogs", len(r.dialogs))
	}
	wantIn(t, r.dialogs[0], "This replaces the current owner")
	if got := h.snapshot().Owner(); got != other {
		t.Fatalf("owner %s", got)
	}
}

// TestResetAndAdoption: reset deletes the agent keys and keeps the owner
// identity, which the next owner init offers to reuse with its revoked set.
func TestResetAndAdoption(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}, "")
	oldRead := h.leaf("bob", profile.ActionRead, alice)
	h.must(cmdAgent, []string{"grant", "bob", "--read", bobChat, "--for", "1h"}, "")
	ownerItem, _ := h.secrets.keys.get(h.ownerAccount())
	o, err := ownerkey.Open(h.secrets.open(h.ownerAccount()))
	if err != nil || !o.IsRevoked(oldRead.ID) {
		t.Fatal("revoked set")
	}
	ownerDID := o.Issuer()

	h.secrets.clearLoads()
	r := h.must(cmdReset, nil, "delete everything")
	wantIn(t, r.out, "the key of agent bob in memory", filepath.Join(h.p.DataDir, "agents"),
		"Your owner identity stays in your keychain")
	if h.secrets.has(h.agentAccount("bob")) || fileExists(agentkey.Dir(h.p.DataDir)) {
		t.Fatal("agent key or folder left")
	}
	if got, _ := h.secrets.keys.get(h.ownerAccount()); !bytes.Equal(got, ownerItem) {
		t.Fatal("reset changed the owner item")
	}
	if h.secrets.loaded(h.ownerAccount()) != 0 {
		t.Fatal("reset loaded the owner key")
	}

	// A new install in the same data directory.
	h.reinstall()
	h2 := h
	r = h2.must(cmdOwner, []string{"init"})
	wantIn(t, r.out, "An owner identity from an earlier install is in your keychain ("+ownerDID+", 1 revoked permissions).",
		"Reuse it? Its revoked permissions stay revoked.", "To reuse it, type the code", "Reusing your owner identity "+ownerDID)
	snap := h2.snapshot()
	if snap.Owner() != ownerDID || len(snap.Log) != 1 || snap.Log[0].Kind != authstore.LogAdopt {
		t.Fatalf("adopted: owner %s, log %+v", snap.Owner(), snap.Log)
	}
	h2.must(cmdAgent, []string{"add", "bob"})
	h2.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
	if v, code := h2.verifyCall("bob", h2.leaf("bob", profile.ActionSend, alice), alice, t0.Add(time.Minute)); v != verifier.Valid {
		t.Fatalf("after adoption: %s %s", v, code)
	}
	o, err = ownerkey.Open(h2.secrets.open(h2.ownerAccount()))
	if err != nil || !o.IsRevoked(oldRead.ID) {
		t.Fatal("the adopted identity lost its revoked set")
	}

	// --forget-owner deletes it.
	r = h2.must(cmdReset, []string{"--forget-owner"}, "delete everything")
	wantIn(t, r.out, "the owner identity of this data directory in memory, if there is one")
	if h2.secrets.has(h2.ownerAccount()) {
		t.Fatal("--forget-owner kept the owner item")
	}
}

// reinstall does what setup does after a reset: a new master key and a new
// database in the same data directory.
func (h *secHarness) reinstall() {
	h.t.Helper()
	master, err := keystore.NewMasterKey()
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.keys.open(keystore.AccountFor(h.p.DataDir, h.p.IsPlatformDefault())).Store(master); err != nil {
		h.t.Fatal(err)
	}
	e := &env{paths: h.p, master: bytes.Clone(master)}
	if err := e.openStore(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	e.close()
}

// TestResetOffMode: an install that never used per-agent permissions is
// reset exactly as before; no owner or agent item is touched.
func TestResetOffMode(t *testing.T) {
	h := newSecHarness(t)
	r := h.must(cmdReset, nil, "delete everything")
	if strings.Contains(r.out, "agent") || strings.Contains(r.out, "owner") {
		t.Fatalf("reset mentions per-agent permissions:\n%s", r.out)
	}
	h.secrets.mu.Lock()
	n := len(h.secrets.loads)
	h.secrets.mu.Unlock()
	if n != 0 {
		t.Fatal("reset opened an owner or agent item")
	}
}

// TestLogBehindRefused: a database restored from before the last signing is
// refused, with the recovery text.
func TestLogBehindRefused(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}, "")
	backup := map[string][]byte{}
	for _, f := range dbFiles(h.p.DB()) {
		if b, err := os.ReadFile(f); err == nil {
			backup[f] = b
		}
	}
	h.must(cmdAgent, []string{"grant", "bob", "--read", bobChat, "--for", "1h"}, "")
	for _, f := range dbFiles(h.p.DB()) {
		_ = os.Remove(f)
		if b, ok := backup[f]; ok {
			if err := os.WriteFile(f, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, args := range [][]string{{"grant", "bob", "--send", alice, "--for", "1h"}} {
		r := h.run(cmdAgent, args)
		if r.err == nil || !strings.Contains(r.err.Error(), "older than the one recorded in your keychain") || len(r.dialogs) != 0 {
			t.Fatalf("%v: %v (%d dialogs)", args, r.err, len(r.dialogs))
		}
	}
	if r := h.run(cmdOwner, []string{"renew"}); r.err == nil || !strings.Contains(r.err.Error(), "docs/authority.md#recovery") {
		t.Fatalf("renew: %v", r.err)
	}
}

// TestTamperedAuthorityRefused: an edited row fails the integrity check.
func TestTamperedAuthorityRefused(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB.Exec(`UPDATE warded_auth_agents SET did = 'did:key:z6MkTampered'`); err != nil {
		t.Fatal(err)
	}
	e.close()
	if r := h.run(cmdAgent, []string{"list"}); r.err == nil || !strings.Contains(r.err.Error(), "integrity check") {
		t.Fatalf("list: %v", r.err)
	}
	r := h.must(cmdStatus, nil)
	wantIn(t, r.out, "INTEGRITY CHECK FAILED")
}

// TestRefreshAddsAliases: a hidden identifier that appears after a grant is
// reported by status and added by grant --refresh.
func TestRefreshAddsAliases(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
	old := h.leaf("bob", profile.ActionSend, alice)
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB.Exec(`CREATE TABLE IF NOT EXISTS whatsmeow_lid_map (lid TEXT PRIMARY KEY, pn TEXT UNIQUE NOT NULL);
		INSERT INTO whatsmeow_lid_map (lid, pn) VALUES ('123456789012345', '15550000001')`); err != nil {
		t.Fatal(err)
	}
	e.close()
	r := h.must(cmdStatus, nil)
	wantIn(t, r.out, "run `warded agent grant bob --refresh`")
	h.setClock(t0.Add(5 * time.Minute))
	r = h.must(cmdAgent, []string{"grant", "bob", "--refresh"})
	if len(r.dialogs) != 1 {
		t.Fatalf("refresh: %d dialogs", len(r.dialogs))
	}
	wantIn(t, r.dialogs[0], "+ wa:123456789012345@lid")
	wantIn(t, r.out, "Re-signed 1 permission(s) of bob")
	l := h.leaf("bob", profile.ActionSend, "123456789012345@lid")
	if l.NotAfter != old.NotAfter || l.ID == old.ID {
		t.Fatalf("refreshed leaf %+v", l)
	}
	if v, code := h.verifyCall("bob", l, "123456789012345@lid", t0.Add(6*time.Minute)); v != verifier.Valid {
		t.Fatalf("alias: %s %s", v, code)
	}
	if _, code := h.verifyCall("bob", old, alice, t0.Add(6*time.Minute)); code != "E_REVOKED" {
		t.Fatalf("old leaf: %s", code)
	}
	if r := h.must(cmdStatus, nil); strings.Contains(r.out, "--refresh") {
		t.Fatal("status still asks for a refresh")
	}
	r = h.must(cmdAgent, []string{"grant", "bob", "--refresh"})
	wantIn(t, r.out, "already list every known identifier")
}

// TestCapacity: the owner item holds at most ownerkey.Capacity unexpired
// ids; a grant beyond it is refused before any dialog.
func TestCapacity(t *testing.T) {
	if testing.Short() {
		t.Skip("signs many permissions")
	}
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	for i := 0; i < ownerkey.Capacity; i++ {
		h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
	}
	r := h.run(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"})
	var full *ownerkey.FullError
	if !errors.As(r.err, &full) || len(r.dialogs) != 0 {
		t.Fatalf("over capacity: %v (%d dialogs)", r.err, len(r.dialogs))
	}
	// After the first permissions end, there is room again.
	h.setClock(t0.Add(61 * time.Minute))
	h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, "")
}
