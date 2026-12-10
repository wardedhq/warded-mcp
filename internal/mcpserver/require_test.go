// SPDX-License-Identifier: GPL-3.0-or-later

package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/request"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/gate/gatetest"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// t0 is when the agents sign their requests; the gateway clock starts ten
// seconds later.
var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *testClock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// genv is a server with per-agent permissions: the agent "assistant" may
// read chatA and group, and message chatA, from an hour before t0 to an
// hour after.
type genv struct {
	*env
	f          *gatetest.Fixture
	clk        *testClock
	read, send agentkey.Leaf
}

func requirePolicy(p policy.Policy, send, read bool) policy.Policy {
	mode := func(on bool) policy.AuthorityMode {
		if on {
			return policy.AuthorityRequire
		}
		return policy.AuthorityOff
	}
	return p.WithAuthority(mode(send), mode(read))
}

func newGatedEnv(t *testing.T, p policy.Policy) *genv {
	t.Helper()
	e := newEnv(t, p)
	f := gatetest.New(t, e.st, e.audit, randKey(t))
	g, err := gate.New(f.AS, e.audit, f.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	clk := &testClock{t: t0.Add(10 * time.Second)}
	e.deps.Gate, e.deps.Now = g, clk.now
	ge := &genv{env: e, f: f, clk: clk}
	f.AddAgent("assistant")
	ge.read = f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA, group},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	ge.send = f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionSend, Chats: []string{chatA},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	f.Renew(t0.Add(-time.Minute))
	return ge
}

// signed returns the _meta of a call signed by "assistant" at t0 under
// its read or send permission (c overrides either).
func (g *genv) signed(c gatetest.Call) map[string]any {
	g.t.Helper()
	if c.Agent == "" {
		c.Agent = "assistant"
	}
	if c.At.IsZero() {
		c.At = t0
	}
	if c.Leaf.ID == "" {
		c.Leaf = g.read
		if c.Tool == profile.ToolSendMessage {
			c.Leaf = g.send
		}
	}
	meta, _ := g.f.Request(c)
	return meta
}

func (g *genv) sendMeta(text string) map[string]any {
	return g.signed(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: text})
}

func sendArgs(text string) map[string]any { return map[string]any{"to": chatA, "text": text} }

// requestID returns the id of the signed request in meta.
func requestID(t *testing.T, meta map[string]any) string {
	t.Helper()
	env, _ := meta[profile.MetaRequest].(map[string]any)
	b, err := json.Marshal(env["payload"])
	if err != nil {
		t.Fatal(err)
	}
	p, err := canonical.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return request.RequestID(p)
}

func callMeta(t *testing.T, cs *mcp.ClientSession, name string, args, meta map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Meta: meta, Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", name, err)
	}
	return res
}

// decision returns the result's dev.warded/decision, nil when absent.
func decision(res *mcp.CallToolResult) map[string]any {
	m, _ := res.Meta[profile.MetaDecision].(map[string]any)
	return m
}

// hasWardedMeta reports whether the result carries any dev.warded/ key.
func hasWardedMeta(res *mcp.CallToolResult) bool {
	for k := range res.Meta {
		if strings.HasPrefix(k, "dev.warded/") {
			return true
		}
	}
	return false
}

func (g *genv) records() []evidence.Record {
	g.t.Helper()
	ds, err := authstore.Decisions(context.Background(), g.st.DB, 0)
	if err != nil {
		g.t.Fatal(err)
	}
	out := make([]evidence.Record, 0, len(ds))
	for _, d := range ds {
		r, err := evidence.ParseRecord(d.Record)
		if err != nil {
			g.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (g *genv) lastRecord() evidence.Record {
	g.t.Helper()
	r := g.records()
	if len(r) == 0 {
		g.t.Fatal("no decision record")
	}
	return r[len(r)-1]
}

// seen returns the single-use state of the request in meta ("" if none).
func (g *genv) seen(meta map[string]any) string {
	g.t.Helper()
	s, err := authstore.SeenState(context.Background(), g.st.DB, requestID(g.t, meta))
	if err != nil {
		g.t.Fatal(err)
	}
	return s
}

func refusal(code, reason string) string { return profile.Refusal(code, reason) }

var (
	missing = refusal(profile.ErrReqMissing, "this AI app did not send a signed request, and the user requires one")
	replay  = refusal(profile.ErrReqReplay, "this signed request was already used")
)

// TestRequireRefusalsPerTool: without a signed request every gated tool
// is refused with the exact text, as an error, before any dialog, without
// touching the decline counter, with an authority.denied entry and a
// decision record; forged _meta changes nothing.
func TestRequireRefusalsPerTool(t *testing.T) {
	calls := []struct {
		tool string
		args map[string]any
	}{
		{"list_chats", map[string]any{}},
		{"get_messages", map[string]any{"chat_jid": chatA}},
		{"search_messages", map[string]any{"query": "pineapple"}},
		{"send_message", map[string]any{"to": chatA, "text": "hi"}},
	}
	forged := []map[string]any{
		nil,
		{"dev.warded/delegations": []any{"forged"}, "dev.warded/statuses": []any{}},
		{profile.MetaDecision: map[string]any{"code": "OK"}, profile.MetaArgsSalt: "AAAA"},
	}
	for _, c := range calls {
		t.Run(c.tool, func(t *testing.T) {
			g := newGatedEnv(t, requirePolicy(writePolicy(policy.ConfirmAuto), true, true))
			g.dialog.answer = true
			cs := g.connect(clientOpts{})
			for i, meta := range forged {
				// Records are content-addressed: identical refusals in one
				// second are one record.
				g.clk.add(time.Second)
				res := callMeta(t, cs, c.tool, c.args, meta)
				if !res.IsError || text(res) != missing {
					t.Fatalf("result %v: %s", res.IsError, text(res))
				}
				d := decision(res)
				if d["code"] != profile.ErrReqMissing || d["request_id"] != nil || d["record_id"] == nil {
					t.Fatalf("decision %v", d)
				}
				if res.StructuredContent != nil {
					t.Fatal("structured content on a refusal")
				}
				if n := g.count(audit.KindAuthorityDenied); n != i+1 {
					t.Fatalf("%d authority.denied entries", n)
				}
			}
			if g.dialog.count() != 0 || g.count(audit.KindSendDeclined) != 0 || g.wa.sentCount() != 0 {
				t.Fatal("a refusal reached a human, counted as a decline or sent")
			}
			recs := g.records()
			if len(recs) != len(forged) || recs[0].GatewayCode != profile.ErrReqMissing || recs[0].Tool != c.tool ||
				recs[0].Outcome != evidence.OutcomeRefused || recs[0].Phase != string(gate.PhaseFirst) {
				t.Fatalf("records %+v", recs)
			}
			en, _, err := g.audit.Last(context.Background(), audit.KindAuthorityDenied)
			if err != nil || !strings.HasPrefix(en.Detail, "code=E_REQ_MISSING tool="+c.tool+" agent=- phase=first request=- record=") {
				t.Fatalf("authority.denied %q", en.Detail)
			}
		})
	}
}

// TestRequireForgedAuthorityIgnored: delegations and statuses carried in
// _meta are never used; the bundle comes from the enrolled store only.
func TestRequireForgedAuthorityIgnored(t *testing.T) {
	g := newGatedEnv(t, requirePolicy(readPolicy(chatA, chatB, group), false, true))
	cs := g.connect(clientOpts{})
	// A delegation for chatB, signed by the owner's own key but never
	// enrolled, and a status listing it active.
	nonce := make([]byte, 16)
	_, _ = g.f.Rand().Read(nonce)
	dl := authority.Delegation{Issuer: g.f.Owner, Audience: g.f.Agent("assistant").DID, Nonce: nonce,
		Actions: []string{profile.ActionRead}, NotBefore: gatetest.Timestamp(t0.Add(-time.Hour)),
		NotAfter: gatetest.Timestamp(t0.Add(time.Hour)), Check: authority.CheckStatus, MaxAge: 7200,
		Servers: []string{g.f.Gateway}, Resources: []string{chatid.Resource(chatB)}}
	p := dl.Value()
	env := authority.SignDelegation(p, g.f.OwnerKey)
	id := authority.DelegationID(p)
	st := authority.Status{Issuer: g.f.Owner, IssuedAt: gatetest.Timestamp(t0), Active: []string{id}, Revoked: []string{}}
	stEnv := authority.SignStatus(st.Value(), g.f.OwnerKey)
	leaf := agentkey.Leaf{ID: id, Action: profile.ActionRead, Resources: []string{chatid.Resource(chatB)}}

	meta := g.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatB, Leaf: leaf})
	meta["dev.warded/delegations"] = []any{gatetest.JSONOf(t, env)}
	meta["dev.warded/statuses"] = []any{gatetest.JSONOf(t, stEnv)}
	meta["dev.warded/bundle"] = map[string]any{"delegations": []any{gatetest.JSONOf(t, env)}}
	res := callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatB}, meta)
	if !res.IsError || !strings.HasPrefix(text(res), "NOT ALLOWED (E_") || strings.Contains(text(res), "secret") {
		t.Fatalf("forged delegation: %s", text(res))
	}
	if code := decision(res)["code"]; code == profile.CodeOK || code == profile.ErrReqMissing || code == profile.ErrReqDecode {
		t.Fatalf("code %v", code)
	}
	// A revoked permission stays revoked whatever status the call carries.
	g.f.Renew(t0, g.read.ID)
	fresh := authority.Status{Issuer: g.f.Owner, IssuedAt: gatetest.Timestamp(t0.Add(5 * time.Second)),
		Active: []string{g.read.ID}, Revoked: []string{}}
	meta = g.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA})
	meta["dev.warded/statuses"] = []any{gatetest.JSONOf(t, authority.SignStatus(fresh.Value(), g.f.OwnerKey))}
	res = callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatA}, meta)
	if !res.IsError || text(res) != refusal("E_REVOKED", "the user revoked assistant's permission") {
		t.Fatalf("forged status: %s", text(res))
	}
}

// TestRequireReads: a VALID request reads within the permission's set,
// even when the policy reads everything; the request is used up first;
// the decision is in the result.
func TestRequireReads(t *testing.T) {
	all := readPolicy()
	all.ReadAll = true
	g := newGatedEnv(t, requirePolicy(all, false, true))
	cs := g.connect(clientOpts{})

	meta := g.signed(gatetest.Call{Tool: profile.ToolListChats})
	res := callMeta(t, cs, "list_chats", map[string]any{}, meta)
	if res.IsError {
		t.Fatal(text(res))
	}
	var got []string
	chats, _ := structured(t, res)["chats"].([]any)
	for _, c := range chats {
		got = append(got, c.(map[string]any)["jid"].(string))
	}
	if strings.Join(got, ",") != chatA+","+group || strings.Contains(text(res), "Bob") {
		t.Fatalf("chats %v:\n%s", got, text(res))
	}
	d := decision(res)
	if d["code"] != profile.CodeOK || d["request_id"] != requestID(t, meta) || d["record_id"] != g.lastRecord().ID() {
		t.Fatalf("decision %v", d)
	}
	if r := g.lastRecord(); r.Outcome != evidence.OutcomeExecuted || r.Tool != "list_chats" || r.Agent != g.f.Agent("assistant").DID {
		t.Fatalf("record %+v", r)
	}
	if g.seen(meta) != authstore.SeenConsumed {
		t.Fatal("request not used up")
	}
	// Once.
	if res := callMeta(t, cs, "list_chats", map[string]any{}, meta); !res.IsError || text(res) != replay {
		t.Fatalf("replay: %s", text(res))
	}

	// search_messages without a chat searches the permitted set only.
	meta = g.signed(gatetest.Call{Tool: profile.ToolSearchMessages})
	res = callMeta(t, cs, "search_messages", map[string]any{"query": "pineapple"}, meta)
	if res.IsError || strings.Contains(text(res), "secret") || !strings.Contains(text(res), "lunch tomorrow") {
		t.Fatalf("search: %s", text(res))
	}
	// One chat of the set.
	meta = g.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA})
	res = callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatA}, meta)
	if res.IsError || !strings.Contains(text(res), "lunch tomorrow") || decision(res)["code"] != profile.CodeOK {
		t.Fatalf("get_messages: %s", text(res))
	}
	// A chat outside it, even with a request for that chat.
	meta = g.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatB})
	res = callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatB}, meta)
	if !res.IsError || text(res) != refusal("E_SCOPE", "the user has not allowed assistant to read this chat") {
		t.Fatalf("other chat: %s", text(res))
	}
	// A request for chatA does not read group.
	meta = g.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA})
	res = callMeta(t, cs, "get_messages", map[string]any{"chat_jid": group}, meta)
	if !res.IsError || text(res) != refusal(profile.ErrReqTool, "the signed request is for another tool") {
		t.Fatalf("other target: %s", text(res))
	}
	// A request for the set does not search one chat.
	meta = g.signed(gatetest.Call{Tool: profile.ToolSearchMessages})
	res = callMeta(t, cs, "search_messages", map[string]any{"query": "pineapple", "chat_jid": chatB}, meta)
	if !res.IsError || strings.Contains(text(res), "secret") {
		t.Fatalf("set request on one chat: %s", text(res))
	}

	// The local policy still applies to a VALID request.
	g2 := newGatedEnv(t, requirePolicy(readPolicy(group), false, true))
	cs2 := g2.connect(clientOpts{})
	meta = g2.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA})
	res = callMeta(t, cs2, "get_messages", map[string]any{"chat_jid": chatA}, meta)
	if !res.IsError || !strings.Contains(text(res), "is not readable under the current policy") ||
		decision(res)["code"] != profile.CodeOK {
		t.Fatalf("policy: %s", text(res))
	}
	if g2.seen(meta) != "" {
		t.Fatal("a request the policy refused was used up")
	}
	meta = g2.signed(gatetest.Call{Tool: profile.ToolListChats})
	res = callMeta(t, cs2, "list_chats", map[string]any{}, meta)
	if res.IsError || !strings.Contains(text(res), "1 readable chat(s):") || !strings.Contains(text(res), group) ||
		strings.Contains(text(res), chatA) {
		t.Fatalf("intersection: %s", text(res))
	}
	// An empty intersection never becomes every chat.
	g3 := newGatedEnv(t, requirePolicy(readPolicy(chatB), false, true))
	cs3 := g3.connect(clientOpts{})
	meta = g3.signed(gatetest.Call{Tool: profile.ToolSearchMessages})
	res = callMeta(t, cs3, "search_messages", map[string]any{"query": "pineapple"}, meta)
	msgs, _ := structured(t, res)["messages"].([]any)
	if res.IsError || strings.Contains(text(res), "pineapple") || len(msgs) != 0 {
		t.Fatalf("empty set: %s", text(res))
	}
	meta = g3.signed(gatetest.Call{Tool: profile.ToolListChats})
	res = callMeta(t, cs3, "list_chats", map[string]any{}, meta)
	if res.IsError || strings.Contains(text(res), "Bob") || strings.Contains(text(res), "Alice") {
		t.Fatalf("empty list: %s", text(res))
	}
}

// TestRequireReadRecordFailure: if the use of the request cannot be
// recorded, nothing is read.
func TestRequireReadRecordFailure(t *testing.T) {
	g := newGatedEnv(t, requirePolicy(readPolicy(chatA, group), false, true))
	cs := g.connect(clientOpts{})
	if _, err := g.st.DB.Exec(`CREATE TRIGGER no_use BEFORE INSERT ON warded_request_seen BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tool string
		args map[string]any
		call gatetest.Call
	}{
		{"list_chats", map[string]any{}, gatetest.Call{Tool: profile.ToolListChats}},
		{"get_messages", map[string]any{"chat_jid": chatA}, gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA}},
		{"search_messages", map[string]any{"query": "pineapple"}, gatetest.Call{Tool: profile.ToolSearchMessages}},
	} {
		res := callMeta(t, cs, c.tool, c.args, g.signed(c.call))
		if !res.IsError || text(res) != refusal(profile.ErrReqInternal, "the gateway could not check the permission") ||
			strings.Contains(text(res), "Alice") || strings.Contains(text(res), "lunch") {
			t.Fatalf("%s: %s", c.tool, text(res))
		}
	}
}

// TestRequireOffModeUnchanged: in off mode a signed request changes
// nothing: no decision, no use, no record, no extra instructions or
// dialog line.
func TestRequireOffModeUnchanged(t *testing.T) {
	g := newGatedEnv(t, writePolicy(policy.ConfirmOSDialog))
	g.dialog.answer = true
	cs := g.connect(clientOpts{})
	meta := g.signed(gatetest.Call{Tool: profile.ToolListChats})
	res := callMeta(t, cs, "list_chats", map[string]any{}, meta)
	if res.IsError || hasWardedMeta(res) {
		t.Fatalf("off mode: %v %v", res.IsError, res.Meta)
	}
	smeta := g.sendMeta("hi")
	res = callMeta(t, cs, "send_message", sendArgs("hi"), smeta)
	if res.IsError || hasWardedMeta(res) || g.wa.sentCount() != 1 {
		t.Fatalf("off mode send: %s", text(res))
	}
	if len(g.records()) != 0 || g.seen(meta) != "" || g.seen(smeta) != "" || g.count(audit.KindAuthorityDenied) != 0 {
		t.Fatal("off mode used the gate")
	}
	if strings.Contains(cs.InitializeResult().Instructions, "Per-agent permissions") {
		t.Fatal("require-mode instructions in off mode")
	}
	if strings.Contains(g.dialog.bodies[0], "Requested by") {
		t.Fatal("authority line in off mode")
	}
	en, _, err := g.audit.Last(context.Background(), audit.KindSendConfirmed)
	if err != nil || strings.Contains(en.Detail, "request=") {
		t.Fatalf("send.confirmed %q", en.Detail)
	}
}

func TestRequireInstructions(t *testing.T) {
	for _, tc := range []struct {
		send, read bool
		want       string
	}{
		{true, false, "for sending."}, {false, true, "for reading."}, {true, true, "for reading and sending."},
	} {
		g := newGatedEnv(t, requirePolicy(writePolicy(policy.ConfirmAuto), tc.send, tc.read))
		ins := g.connect(clientOpts{}).InitializeResult().Instructions
		extra, ok := strings.CutPrefix(ins, instructions+"\n\nPer-agent permissions:\n")
		if !ok || !strings.Contains(extra, tc.want) || strings.Contains(extra, "`") || strings.Contains(extra, "warded agent") {
			t.Fatalf("instructions:\n%s", ins)
		}
	}
}

// sendEnv is a gated server for sends whose OS dialog approves.
func sendEnv(t *testing.T, ch policy.ConfirmChannel) *genv {
	g := newGatedEnv(t, requirePolicy(writePolicy(ch), true, false))
	g.dialog.answer = true
	return g
}

func TestRequireSendWithDialog(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	cs := g.connect(clientOpts{})
	meta := g.sendMeta("See you at 6")
	res := callMeta(t, cs, "send_message", sendArgs("See you at 6"), meta)
	if res.IsError || g.wa.sentCount() != 1 || g.dialog.count() != 1 {
		t.Fatalf("send: %s", text(res))
	}
	if s := structured(t, res); s["status"] != "sent" {
		t.Fatalf("structured %v", s)
	}
	// The trusted line comes first in the dialog.
	until := t0.Add(time.Hour).Local().Format("15:04")
	body := g.dialog.bodies[0]
	if !strings.HasPrefix(body, "Send this WhatsApp message?\n\nRequested by assistant · allowed by you until "+until+
		" · this request expires in 4 min 50 s\n\nChat ID: "+chatA+"\n") {
		t.Fatalf("dialog:\n%s", body)
	}
	id := requestID(t, meta)
	d := decision(res)
	if d["code"] != profile.CodeOK || d["request_id"] != id || d["record_id"] == nil {
		t.Fatalf("decision %v", d)
	}
	// send.approved and send.confirmed name the request, the agent and the
	// record; the record says executed.
	for _, kind := range []string{audit.KindSendApproved, audit.KindSendConfirmed} {
		en, ok, err := g.audit.Last(context.Background(), kind)
		if err != nil || !ok || !strings.Contains(en.Detail, " request="+id+" agent=assistant record="+d["record_id"].(string)) {
			t.Fatalf("%s: %q", kind, en.Detail)
		}
	}
	last := g.lastRecord()
	if last.Outcome != evidence.OutcomeExecuted || last.Phase != string(gate.PhasePreExecute) || last.ID() != d["record_id"] {
		t.Fatalf("record %+v", last)
	}
	if g.seen(meta) != authstore.SeenConsumed {
		t.Fatal("not used up")
	}
	// Exactly once.
	res = callMeta(t, cs, "send_message", sendArgs("See you at 6"), meta)
	if !res.IsError || text(res) != replay || g.dialog.count() != 1 || g.wa.sentCount() != 1 {
		t.Fatalf("replay: %s", text(res))
	}
	// The salt makes the arguments: another text under this request is
	// refused before the dialog.
	meta = g.sendMeta("one text")
	res = callMeta(t, cs, "send_message", sendArgs("another text"), meta)
	if !res.IsError || text(res) != refusal(profile.ErrReqArgs, "the signed request does not match the arguments of this call") ||
		g.dialog.count() != 1 {
		t.Fatalf("args: %s", text(res))
	}
}

// TestRequireSendStillConfirmed: a VALID request never waives the
// human's confirmation, the allowlist or the limits.
func TestRequireSendStillConfirmed(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	g.dialog.answer = false
	cs := g.connect(clientOpts{})
	meta := g.sendMeta("hi")
	res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if !res.IsError || !strings.Contains(text(res), "the user did not approve this message (declined)") || g.wa.sentCount() != 0 {
		t.Fatalf("declined: %s", text(res))
	}
	// A decline uses the request up and counts as a decline.
	if g.seen(meta) != authstore.SeenConsumed || g.count(audit.KindSendDeclined) != 1 {
		t.Fatal("decline not recorded")
	}
	if d := decision(res); d["code"] != profile.CodeOK || d["record_id"] != g.lastRecord().ID() {
		t.Fatalf("decision %v", d)
	}
	if r := g.lastRecord(); r.Outcome != evidence.OutcomeDeclined {
		t.Fatalf("record %+v", r)
	}
	if res := callMeta(t, cs, "send_message", sendArgs("hi"), meta); !res.IsError || g.dialog.count() != 1 {
		t.Fatalf("a declined request reached the human again: %s", text(res))
	}

	// The allowlist: the permission lists the chat, the policy does not.
	p := requirePolicy(writePolicy(policy.ConfirmOSDialog), true, false)
	p.WriteAllow = []string{group}
	g2 := newGatedEnv(t, p)
	g2.dialog.answer = true
	cs2 := g2.connect(clientOpts{})
	meta = g2.sendMeta("hi")
	res = callMeta(t, cs2, "send_message", sendArgs("hi"), meta)
	if !res.IsError || !strings.Contains(text(res), "allow-write") || g2.dialog.count() != 0 || g2.wa.sentCount() != 0 {
		t.Fatalf("allowlist: %s", text(res))
	}
	if g2.seen(meta) != "" || decision(res)["code"] != profile.CodeOK {
		t.Fatal("a request the policy refused was used up, or no decision")
	}

	// The limits.
	p = requirePolicy(writePolicy(policy.ConfirmOSDialog), true, false)
	p.MaxPerHour = 1
	g3 := newGatedEnv(t, p)
	g3.dialog.answer = true
	cs3 := g3.connect(clientOpts{})
	if res := callMeta(t, cs3, "send_message", sendArgs("one"), g3.sendMeta("one")); res.IsError {
		t.Fatal(text(res))
	}
	res = callMeta(t, cs3, "send_message", sendArgs("two"), g3.sendMeta("two"))
	if !res.IsError || g3.wa.sentCount() != 1 || g3.dialog.count() != 1 {
		t.Fatalf("limit: %s", text(res))
	}
}

// TestRequireSendLifetime: a request with less than a minute left never
// reaches a human; it is used up and recorded, and is not a decline.
func TestRequireSendLifetime(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	cs := g.connect(clientOpts{})
	meta := g.signed(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "hi",
		At: t0.Add(10*time.Second + 59*time.Second - profile.RequestLifetime)})
	res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if !res.IsError || text(res) != refusal(profile.ErrReqLifetime, "the signed request expires too soon to ask the user") {
		t.Fatalf("lifetime: %s", text(res))
	}
	if g.dialog.count() != 0 || g.count(audit.KindSendDeclined) != 0 || g.seen(meta) != authstore.SeenConsumed {
		t.Fatal("lifetime refusal reached a human, counted as a decline, or left the request usable")
	}
	if r := g.lastRecord(); r.Outcome != evidence.OutcomeRefused || r.GatewayCode != profile.ErrReqLifetime {
		t.Fatalf("record %+v", r)
	}
	// Sixty seconds are enough.
	meta = g.signed(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "hi",
		At: t0.Add(10*time.Second + 60*time.Second - profile.RequestLifetime)})
	if res := callMeta(t, cs, "send_message", sendArgs("hi"), meta); res.IsError || g.wa.sentCount() != 1 {
		t.Fatalf("sixty seconds: %s", text(res))
	}
}

// TestRequireSendChangesDuringPrompt: matrix cases e, f, h and k:
// whatever happens while the human decides, the request is verified again
// before sending, and an approval that cannot be used is NOT SENT, not a
// decline.
func TestRequireSendChangesDuringPrompt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		at     time.Time // request time; the clock starts 10 s later
		change func(g *genv, meta map[string]any)
		code   string
		reason string
	}{
		{"e: revoked", t0, func(g *genv, _ map[string]any) {
			g.f.Renew(t0.Add(20*time.Second), g.send.ID)
			g.clk.add(20 * time.Second)
		}, "E_REVOKED", "the user revoked assistant's permission"},
		{"e: agent disabled", t0, func(g *genv, _ map[string]any) { g.f.DisableAgent("assistant") },
			profile.ErrReqAgent, "the user disabled assistant"},
		{"f: permission ends", t0.Add(time.Hour - 2*time.Minute), func(g *genv, _ map[string]any) {
			g.clk.set(t0.Add(time.Hour + time.Second))
		}, "E_AUTHORITY_EXPIRED", "assistant's permission ended at " + t0.Add(time.Hour).Local().Format("15:04")},
		{"k: request expires", t0, func(g *genv, _ map[string]any) { g.clk.add(profile.RequestLifetime) },
			"E_REQUEST_EXPIRED", "the signed request has expired"},
		{"h: used meanwhile", t0, func(g *genv, meta map[string]any) {
			if _, err := g.st.DB.Exec(`UPDATE warded_request_seen SET state = 'consumed' WHERE request_id = ?`,
				requestID(g.t, meta)); err != nil {
				panic(err)
			}
		}, profile.ErrReqReplay, "this signed request was already used"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := sendEnv(t, policy.ConfirmOSDialog)
			g.clk.set(tc.at.Add(10 * time.Second))
			cs := g.connect(clientOpts{})
			meta := g.signed(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "hi", At: tc.at})
			g.dialog.onAsk = func() { tc.change(g, meta) }
			res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
			if want := profile.NotSent(tc.code, tc.reason); !res.IsError || text(res) != want {
				t.Fatalf("result:\n%s\nwant\n%s", text(res), want)
			}
			if g.wa.sentCount() != 0 || g.dialog.count() != 1 {
				t.Fatal("sent, or not asked")
			}
			if g.count(audit.KindSendDeclined) != 0 || g.count(audit.KindSendApproved) != 0 {
				t.Fatal("counted as a decline or an approval")
			}
			if g.seen(meta) != authstore.SeenConsumed {
				t.Fatal("not used up")
			}
			last := g.lastRecord()
			if last.Outcome != evidence.OutcomeNotSent || last.Phase != string(gate.PhasePreExecute) {
				t.Fatalf("record %+v", last)
			}
			en, _, _ := g.audit.Last(context.Background(), audit.KindAuthorityDenied)
			if !strings.HasPrefix(en.Detail, "code="+tc.code+" tool=send_message ") || !strings.Contains(en.Detail, " phase=pre-execute ") {
				t.Fatalf("authority.denied %q", en.Detail)
			}
			if d := decision(res); d["code"] != tc.code || d["record_id"] != last.ID() {
				t.Fatalf("decision %v", d)
			}
		})
	}
	// A legacy elicitation (inside the call) is verified again the same way.
	g := newGatedEnv(t, requirePolicy(writePolicy(policy.ConfirmAuto), true, false))
	cs := g.connect(clientOpts{protocol: "2025-11-25", elicit: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		if !strings.Contains(r.Params.Message, "Requested by assistant · ") {
			t.Errorf("elicitation without the trusted line:\n%s", r.Params.Message)
		}
		g.f.Renew(t0.Add(20*time.Second), g.send.ID)
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}, nil
	}})
	res := callMeta(t, cs, "send_message", sendArgs("hi"), g.sendMeta("hi"))
	if !res.IsError || text(res) != profile.NotSent("E_REVOKED", "the user revoked assistant's permission") || g.wa.sentCount() != 0 {
		t.Fatalf("legacy elicitation: %s", text(res))
	}
}

// TestRequireSendExpiresUnanswered: the dialog of a send stays open no
// longer than its request: when the request expires and nobody answered,
// the call ends NOT SENT (E_REQUEST_EXPIRED). That is not a decision by
// the human (RFC-0007 §11.5): it is not counted as a decline.
func TestRequireSendExpiresUnanswered(t *testing.T) {
	saved := promptDeadline
	t.Cleanup(func() { promptDeadline = saved })
	// The request's remaining lifetime, a thousand times faster.
	promptDeadline = func(now, expiresAt time.Time) time.Time { return time.Now().Add(expiresAt.Sub(now) / 1000) }
	g := sendEnv(t, policy.ConfirmOSDialog)
	var asked atomic.Int32
	g.deps.Confirmer = confirm.NewWithDialog(func(ctx context.Context, _, _, _ string) (bool, error) {
		asked.Add(1)
		g.clk.add(profile.RequestLifetime) // the request expires while the dialog is open
		<-ctx.Done()                       // and nobody answers
		return false, ctx.Err()
	}, time.Now)
	cs := g.connect(clientOpts{})
	meta := g.sendMeta("hi")
	start := time.Now()
	res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if waited := time.Since(start); waited > confirm.TTL/2 {
		t.Fatalf("the dialog stayed open %s, past the request's expiry", waited)
	}
	if want := profile.NotSent("E_REQUEST_EXPIRED", "the signed request has expired"); !res.IsError || text(res) != want {
		t.Fatalf("result:\n%s\nwant\n%s", text(res), want)
	}
	if asked.Load() != 1 || g.wa.sentCount() != 0 {
		t.Fatal("not asked once, or sent")
	}
	if g.count(audit.KindSendDeclined) != 0 {
		t.Fatal("an unanswered request that expired was counted as a decline")
	}
	if g.seen(meta) != authstore.SeenConsumed {
		t.Fatal("not used up")
	}
	if last := g.lastRecord(); last.Outcome != evidence.OutcomeNotSent || last.Phase != string(gate.PhasePreExecute) ||
		last.Error != "E_REQUEST_EXPIRED" {
		t.Fatalf("record %+v", last)
	}
	if d := decision(res); d["code"] != "E_REQUEST_EXPIRED" {
		t.Fatalf("decision %v", d)
	}
}

// TestRequireSendDeclinedAtExpiry: a human who declines is a decision,
// even when the request expires as it is given: it counts as a decline
// and uses up the request, as any decline does.
func TestRequireSendDeclinedAtExpiry(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	g.deps.Confirmer = confirm.NewWithDialog(func(context.Context, string, string, string) (bool, error) {
		g.clk.add(profile.RequestLifetime) // the request expires while the dialog is open
		return false, nil                  // and the human declines
	}, time.Now)
	cs := g.connect(clientOpts{})
	meta := g.sendMeta("hi")
	res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if !res.IsError || !strings.Contains(text(res), "did not approve this message (declined)") {
		t.Fatalf("result: %s", text(res))
	}
	if g.wa.sentCount() != 0 || g.count(audit.KindSendDeclined) != 1 {
		t.Fatalf("sent %d, send.declined %d", g.wa.sentCount(), g.count(audit.KindSendDeclined))
	}
	if g.seen(meta) != authstore.SeenConsumed {
		t.Fatal("not used up")
	}
	if last := g.lastRecord(); last.Outcome != evidence.OutcomeDeclined {
		t.Fatalf("record %+v", last)
	}
}

// TestRequireSendRevokedWhileQueued: a send that passed the gate while
// another confirmation of the same server was open waits for the send
// lock; it is checked again once it holds it, so that a revocation made
// meanwhile refuses it before any prompt (RFC-0007 §11.7): the human is
// never asked about it. (Calls of one session run concurrently.)
func TestRequireSendRevokedWhileQueued(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	cs := g.connect(clientOpts{})
	meta2 := g.sendMeta("second")
	var (
		second    *mcp.CallToolResult
		secondErr error
		wg        sync.WaitGroup
		once      sync.Once
	)
	g.dialog.onAsk = func() {
		once.Do(func() {
			wg.Add(1)
			go func() {
				defer wg.Done()
				second, secondErr = cs.CallTool(context.Background(), &mcp.CallToolParams{Meta: meta2, Name: "send_message",
					Arguments: sendArgs("second")})
			}()
			// The second call passes the gate and waits for the send lock;
			// then the user revokes the permission.
			time.Sleep(500 * time.Millisecond)
			g.f.Renew(t0.Add(20*time.Second), g.send.ID)
			g.clk.add(20 * time.Second)
		})
	}
	first := callMeta(t, cs, "send_message", sendArgs("first"), g.sendMeta("first"))
	wg.Wait()
	if secondErr != nil {
		t.Fatal(secondErr)
	}
	if want := profile.NotSent("E_REVOKED", "the user revoked assistant's permission"); text(first) != want {
		t.Fatalf("first: %s", text(first))
	}
	if want := refusal("E_REVOKED", "the user revoked assistant's permission"); !second.IsError || text(second) != want {
		t.Fatalf("second:\n%s\nwant\n%s", text(second), want)
	}
	if g.dialog.count() != 1 || g.wa.sentCount() != 0 || g.count(audit.KindSendDeclined) != 0 {
		t.Fatalf("dialogs %d, sent %d, declines %d", g.dialog.count(), g.wa.sentCount(), g.count(audit.KindSendDeclined))
	}
	if s := g.seen(meta2); s != "" {
		t.Fatalf("the refused request was recorded %q", s)
	}
}

// TestRequireApprovalNotRecorded: if the approval transaction fails, the
// message is not sent (matrix case h, at the transaction itself).
func TestRequireApprovalNotRecorded(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	cs := g.connect(clientOpts{})
	if _, err := g.st.DB.Exec(`CREATE TRIGGER no_salt BEFORE INSERT ON warded_request_salts BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	meta := g.sendMeta("hi")
	res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if !res.IsError || !strings.HasPrefix(text(res), "NOT SENT: warded could not record the approval") || g.wa.sentCount() != 0 {
		t.Fatalf("result: %s", text(res))
	}
	if g.count(audit.KindSendApproved) != 0 || g.seen(meta) != authstore.SeenConsumed {
		t.Fatal("approval recorded, or request left usable")
	}
	if d := decision(res); d["code"] != profile.ErrReqInternal {
		t.Fatalf("decision %v", d)
	}
}

// mrtrClient drives the multi-round-trip flow by hand.
type mrtrClient struct {
	t  *testing.T
	cs *mcp.ClientSession
}

func (g *genv) mrtr() mrtrClient {
	return mrtrClient{g.t, g.connect(clientOpts{noMRTR: true, elicit: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return nil, fmt.Errorf("not used")
	}})}
}

func (m mrtrClient) first(text string, meta map[string]any) (*mcp.CallToolResult, string) {
	m.t.Helper()
	res, err := m.cs.CallTool(context.Background(), &mcp.CallToolParams{Meta: meta, Name: "send_message", Arguments: sendArgs(text)})
	if err != nil {
		m.t.Fatal(err)
	}
	if !res.NeedsInput() {
		return res, ""
	}
	if hasWardedMeta(res) {
		m.t.Fatal("decision on an input request")
	}
	ep, _ := res.InputRequests[elicitID].(*mcp.ElicitParams)
	if ep == nil || !strings.Contains(ep.Message, text) {
		m.t.Fatalf("input request %+v", res.InputRequests)
	}
	if meta != nil && !strings.Contains(ep.Message, "Requested by assistant · ") && !strings.Contains(ep.Message, "Requested by other · ") {
		m.t.Fatalf("elicitation without the trusted line:\n%s", ep.Message)
	}
	return res, res.RequestState
}

func (m mrtrClient) retryTo(to, text, state string, meta map[string]any, accept bool) *mcp.CallToolResult {
	m.t.Helper()
	ans := &mcp.ElicitResult{Action: "decline"}
	if accept {
		ans = &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}
	}
	res, err := m.cs.CallTool(context.Background(), &mcp.CallToolParams{Meta: meta, Name: "send_message",
		Arguments: map[string]any{"to": to, "text": text}, InputResponses: mcp.InputResponseMap{elicitID: ans}, RequestState: state})
	if err != nil {
		m.t.Fatal(err)
	}
	return res
}

func (m mrtrClient) retry(text, state string, meta map[string]any, accept bool) *mcp.CallToolResult {
	m.t.Helper()
	return m.retryTo(chatA, text, state, meta, accept)
}

// TestRequireMultiRoundTrip is the RequestState matrix of the
// multi-round-trip flow (cases a, b, c, d, i, l).
func TestRequireMultiRoundTrip(t *testing.T) {
	t.Run("a: once", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		c := g.mrtr()
		meta := g.sendMeta("hi")
		_, state := c.first("hi", meta)
		if state == "" || g.seen(meta) != authstore.SeenPending || g.lastRecord().Outcome != evidence.OutcomePending {
			t.Fatal("not pending")
		}
		res := c.retry("hi", state, meta, true)
		if res.IsError || g.wa.sentCount() != 1 || decision(res)["code"] != profile.CodeOK {
			t.Fatalf("retry: %s", text(res))
		}
		if res, _ := c.first("hi", meta); !res.IsError || text(res) != replay {
			t.Fatalf("third presentation: %s", text(res))
		}
		res = c.retry("hi", state, meta, true)
		if !res.IsError || text(res) != profile.NotSent(profile.ErrReqReplay, "this signed request was already used") ||
			g.wa.sentCount() != 1 {
			t.Fatalf("second retry: %s", text(res))
		}
	})
	t.Run("a: stock client", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		asked := 0
		cs := g.connect(clientOpts{elicit: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked++
			if !strings.Contains(r.Params.Message, "Requested by assistant · ") {
				t.Errorf("elicitation:\n%s", r.Params.Message)
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}, nil
		}})
		meta := g.sendMeta("hi")
		res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
		if res.IsError || asked != 1 || g.wa.sentCount() != 1 || g.seen(meta) != authstore.SeenConsumed {
			t.Fatalf("stock client: %s", text(res))
		}
	})
	t.Run("b: the retry carries something else", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		c := g.mrtr()
		meta := g.sendMeta("hi")
		_, state := c.first("hi", meta)
		for _, tc := range []struct {
			to, text string
			meta     map[string]any
			code     string
		}{
			{chatA, "other", g.sendMeta("other"), profile.ErrReqReplay},
			{chatA, "hi!", meta, profile.ErrReqArgs},
			{chatB, "hi", meta, profile.ErrReqTool},
		} {
			res := c.retryTo(tc.to, tc.text, state, tc.meta, true)
			if !res.IsError || !strings.HasPrefix(text(res), "NOT SENT ("+tc.code+"): ") || decision(res)["code"] != tc.code {
				t.Fatalf("%s: %s", tc.code, text(res))
			}
		}
		if g.wa.sentCount() != 0 || g.dialog.count() != 0 || g.count(audit.KindSendDeclined) != 0 {
			t.Fatal("sent, asked or declined")
		}
		// The genuine retry still works: nothing above claimed it.
		if res := c.retry("hi", state, meta, true); res.IsError || g.wa.sentCount() != 1 {
			t.Fatalf("genuine retry: %s", text(res))
		}
	})
	t.Run("c: two first presentations", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		c := g.mrtr()
		meta := g.sendMeta("hi")
		_, s1 := c.first("hi", meta)
		res, s2 := c.first("hi", meta)
		if s2 != "" || !res.IsError || text(res) != replay {
			t.Fatalf("second first: %s", text(res))
		}
		var n int
		if err := g.st.DB.QueryRow(`SELECT COUNT(*) FROM warded_request_seen`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%d rows (%v)", n, err)
		}
		if res := c.retry("hi", s1, meta, true); res.IsError || g.wa.sentCount() != 1 {
			t.Fatal(text(res))
		}
	})
	t.Run("d: revoked before the retry", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		c := g.mrtr()
		meta := g.sendMeta("hi")
		_, state := c.first("hi", meta)
		g.f.Renew(t0.Add(20*time.Second), g.send.ID)
		g.clk.add(20 * time.Second)
		res := c.retry("hi", state, meta, true)
		if !res.IsError || text(res) != profile.NotSent("E_REVOKED", "the user revoked assistant's permission") {
			t.Fatalf("retry: %s", text(res))
		}
		if g.wa.sentCount() != 0 || g.count(audit.KindSendDeclined) != 0 {
			t.Fatal("sent or counted as a decline")
		}
	})
	t.Run("declined", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		c := g.mrtr()
		meta := g.sendMeta("hi")
		_, state := c.first("hi", meta)
		res := c.retry("hi", state, meta, false)
		if !res.IsError || g.seen(meta) != authstore.SeenConsumed || g.count(audit.KindSendDeclined) != 1 ||
			g.lastRecord().Outcome != evidence.OutcomeDeclined {
			t.Fatalf("decline: %s", text(res))
		}
	})
	t.Run("i: one agent cannot push another's confirmation out", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		g.f.AddAgent("other")
		leaf := g.f.Delegate(gatetest.Grant{Agent: "other", Action: profile.ActionSend, Chats: []string{chatA},
			From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
		g.f.Renew(t0.Add(-30 * time.Second))
		c := g.mrtr()
		ymeta := g.signed(gatetest.Call{Agent: "other", Leaf: leaf, Tool: profile.ToolSendMessage, To: chatA, Text: "from Y"})
		_, ystate := c.first("from Y", ymeta)
		var (
			xstate string
			xmeta  map[string]any
		)
		for i := range 40 {
			txt := fmt.Sprintf("from X %d", i)
			meta := g.sendMeta(txt)
			_, s := c.first(txt, meta)
			if s == "" {
				t.Fatalf("call %d refused", i)
			}
			if i == 0 {
				xstate, xmeta = s, meta
			}
		}
		if res := c.retry("from Y", ystate, ymeta, true); res.IsError || g.wa.sentCount() != 1 {
			t.Fatalf("Y's confirmation was pushed out: %s", text(res))
		}
		// X's own oldest confirmations went first.
		if res := c.retry("from X 0", xstate, xmeta, true); !res.IsError || g.wa.sentCount() != 1 {
			t.Fatalf("X's oldest survived: %s", text(res))
		}
	})
	t.Run("l: off to require between the calls", func(t *testing.T) {
		g := newGatedEnv(t, writePolicy(policy.ConfirmAuto))
		c := g.mrtr()
		_, state := c.first("hi", nil)
		if err := policy.Save(context.Background(), g.st, requirePolicy(writePolicy(policy.ConfirmAuto), true, false)); err != nil {
			t.Fatal(err)
		}
		res := c.retry("hi", state, nil, true)
		if !res.IsError || !strings.HasPrefix(text(res), "NOT SENT ("+profile.ErrReqMissing+"): ") {
			t.Fatalf("no request: %s", text(res))
		}
		res = c.retry("hi", state, g.sendMeta("hi"), true)
		if !res.IsError || !strings.HasPrefix(text(res), "NOT SENT ("+profile.ErrReqReplay+"): ") || g.wa.sentCount() != 0 {
			t.Fatalf("a request that was never pending: %s", text(res))
		}
	})
	t.Run("l: require to off between the calls", func(t *testing.T) {
		g := sendEnv(t, policy.ConfirmAuto)
		c := g.mrtr()
		meta := g.sendMeta("hi")
		_, state := c.first("hi", meta)
		if err := policy.Save(context.Background(), g.st, writePolicy(policy.ConfirmAuto)); err != nil {
			t.Fatal(err)
		}
		if res := c.retry("hi", state, meta, true); res.IsError || g.wa.sentCount() != 1 || hasWardedMeta(res) {
			t.Fatalf("off retry: %s", text(res))
		}
	})
}

// TestRequireRetryRefusedAfterAnswer: a multi-round-trip retry carries the
// human's answer; when the gate refuses it on authority grounds, the
// request it was pending for is used up and the answer recorded, never
// capped: an approval ends NOT SENT, a decline is a decline (RFC-0007
// §11.4: one request never reaches a human twice).
func TestRequireRetryRefusedAfterAnswer(t *testing.T) {
	revoke := func(g *genv) {
		g.f.Renew(t0.Add(20*time.Second), g.send.ID)
		g.clk.add(20 * time.Second)
	}
	declined := "NOT SENT: the user did not approve this message (declined). Nothing was sent. " +
		"Do not retry or rephrase it unless the user explicitly asks you to send it again."
	for _, tc := range []struct {
		name     string
		accept   bool
		change   func(g *genv)
		code     string
		outcome  string
		want     string
		declines int
	}{
		{"approved, agent disabled", true, func(g *genv) { g.f.DisableAgent("assistant") }, profile.ErrReqAgent,
			evidence.OutcomeNotSent, profile.NotSent(profile.ErrReqAgent, "the user disabled assistant"), 0},
		{"approved, revoked", true, revoke, "E_REVOKED", evidence.OutcomeNotSent,
			profile.NotSent("E_REVOKED", "the user revoked assistant's permission"), 0},
		{"declined, revoked", false, revoke, "E_REVOKED", evidence.OutcomeDeclined, declined, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := sendEnv(t, policy.ConfirmAuto)
			m := g.mrtr()
			meta := g.sendMeta("hi")
			_, state := m.first("hi", meta)
			if state == "" || g.seen(meta) != authstore.SeenPending {
				t.Fatal("not pending")
			}
			// The agent's refusals of this minute are capped already.
			other := g.sendMeta("one text")
			for range 32 {
				if res := callMeta(t, m.cs, "send_message", sendArgs("another text"), other); !res.IsError {
					t.Fatal(text(res))
				}
			}
			tc.change(g)
			records, denied := len(g.records()), g.count(audit.KindAuthorityDenied)
			res := m.retry("hi", state, meta, tc.accept)
			if !res.IsError || text(res) != tc.want {
				t.Fatalf("retry:\n%s\nwant\n%s", text(res), tc.want)
			}
			if g.wa.sentCount() != 0 || g.seen(meta) != authstore.SeenConsumed {
				t.Fatalf("sent, or left %q", g.seen(meta))
			}
			if n := g.count(audit.KindSendDeclined); n != tc.declines {
				t.Fatalf("%d declines", n)
			}
			last := g.lastRecord()
			if len(g.records()) != records+1 || last.Outcome != tc.outcome || last.Phase != string(gate.PhaseRetry) {
				t.Fatalf("record %+v", last)
			}
			if g.count(audit.KindAuthorityDenied) != denied+1 {
				t.Fatal("no authority.denied entry")
			}
			if d := decision(res); d["code"] != tc.code || d["record_id"] != last.ID() {
				t.Fatalf("decision %v", d)
			}
			// The same retry again: an ordinary (capped) refusal; nothing
			// more is recorded.
			if res := m.retry("hi", state, meta, tc.accept); !res.IsError || len(g.records()) != records+1 {
				t.Fatalf("second retry: %s", text(res))
			}
		})
	}
}

// TestRequireModeTurnedOnDuringCall: a call that began in off mode and
// reaches the policy after require mode was turned on is refused (fail
// closed).
func TestRequireModeTurnedOnDuringCall(t *testing.T) {
	g := newGatedEnv(t, writePolicy(policy.ConfirmOSDialog))
	g.dialog.answer = true
	var (
		mu    sync.Mutex
		armed bool
		reads int
	)
	base := g.deps.Policy
	g.deps.Policy = func(ctx context.Context) (policy.Policy, error) {
		p, err := base(ctx)
		mu.Lock()
		defer mu.Unlock()
		if armed {
			reads++
			if reads >= 2 { // the pre-read sees off, the locked read require
				p = requirePolicy(p, true, false)
			}
		}
		return p, err
	}
	cs := g.connect(clientOpts{})
	mu.Lock()
	armed = true
	mu.Unlock()
	res := callMeta(t, cs, "send_message", sendArgs("hi"), nil)
	if !res.IsError || text(res) != missing || g.dialog.count() != 0 || g.wa.sentCount() != 0 {
		t.Fatalf("result: %s", text(res))
	}
	mu.Lock()
	defer mu.Unlock()
	if reads != 2 {
		t.Fatalf("%d policy reads", reads)
	}
}

// TestRequireRecipient: the chat a recipient resolves to must be one the
// permission lists; a phone-number JID and a hidden-identity JID are
// distinct resources (the alias rule).
func TestRequireRecipient(t *testing.T) {
	const lid = "123456789012345@lid"
	for _, tc := range []struct {
		name    string
		chats   []string // the permission
		to      string
		resolve string // what WhatsApp resolves it to
		ok      bool
	}{
		{"phone-number JID", []string{chatA}, chatA, chatA, true},
		{"phone number", []string{chatA}, "+15550000001", chatA, true},
		{"resolves to the hidden identity", []string{chatA}, chatA, lid, false},
		{"both forms listed", []string{chatA, lid}, chatA, lid, true},
		{"hidden identity listed only", []string{lid}, lid, lid, true},
		{"hidden identity resolving to the number", []string{lid}, lid, chatA, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := requirePolicy(writePolicy(policy.ConfirmOSDialog), true, false)
			p.WriteAllow = []string{chatA, lid}
			g := newGatedEnv(t, p)
			g.dialog.answer = true
			g.wa.alias = map[string]string{tc.to: tc.resolve}
			leaf := g.f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionSend, Chats: tc.chats,
				From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
			g.f.Renew(t0.Add(-30 * time.Second))
			cs := g.connect(clientOpts{})
			meta := g.signed(gatetest.Call{Tool: profile.ToolSendMessage, Leaf: leaf, To: tc.to, Text: "hi"})
			res := callMeta(t, cs, "send_message", map[string]any{"to": tc.to, "text": "hi"}, meta)
			if tc.ok {
				if res.IsError || g.wa.sentCount() != 1 || g.wa.lastSent().jid != tc.resolve {
					t.Fatalf("refused: %s", text(res))
				}
				return
			}
			want := refusal(profile.ErrReqRecipient, "the recipient resolves to an identifier that the permission does not list")
			if !res.IsError || text(res) != want || g.dialog.count() != 0 || g.wa.sentCount() != 0 {
				t.Fatalf("result: %s", text(res))
			}
			if g.lastRecord().GatewayCode != profile.ErrReqRecipient {
				t.Fatalf("record %+v", g.lastRecord())
			}
		})
	}
}

// TestRequireNotConnected: matrix case m, an instance without the
// connection: an unauthorized call gets the gate's code, an authorized one
// today's text.
func TestRequireNotConnected(t *testing.T) {
	for _, nilWA := range []bool{false, true} {
		g := sendEnv(t, policy.ConfirmOSDialog)
		g.wa.setConnected(false)
		if nilWA {
			g.deps.WA = nil
		}
		cs := g.connect(clientOpts{})
		if res := callMeta(t, cs, "send_message", sendArgs("hi"), nil); text(res) != missing {
			t.Fatalf("unauthorized: %s", text(res))
		}
		meta := g.sendMeta("hi")
		res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
		if !res.IsError || !strings.HasPrefix(text(res), "WhatsApp is not connected right now; nothing was sent.") ||
			decision(res)["code"] != profile.CodeOK {
			t.Fatalf("authorized: %s", text(res))
		}
		if g.seen(meta) != "" {
			t.Fatal("request used up without a prompt")
		}
	}
}

// TestRequireTwoInstances: two servers on one database, each with its own
// gate, let a request through once, even while the first one's dialog is
// open.
func TestRequireTwoInstances(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	cs1 := g.connect(clientOpts{})
	other, err := gate.New(g.f.AS, g.audit, g.f.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	g.deps.Gate = other
	cs2 := g.connect(clientOpts{})
	meta := g.sendMeta("hi")
	var second *mcp.CallToolResult
	g.dialog.onAsk = func() {
		g.dialog.mu.Lock()
		g.dialog.onAsk = nil
		g.dialog.mu.Unlock()
		res, err := cs2.CallTool(context.Background(), &mcp.CallToolParams{Meta: meta, Name: "send_message", Arguments: sendArgs("hi")})
		if err != nil {
			panic(err)
		}
		second = res
	}
	res := callMeta(t, cs1, "send_message", sendArgs("hi"), meta)
	if res.IsError || g.wa.sentCount() != 1 || g.dialog.count() != 1 {
		t.Fatalf("first: %s", text(res))
	}
	if second == nil || !second.IsError || text(second) != replay {
		t.Fatalf("second: %v", second)
	}
}

// TestRequireRefusalsAreCapped: a flood of refused calls writes at most
// 31 authority.denied entries a minute, and never reaches a human.
func TestRequireRefusalsAreCapped(t *testing.T) {
	g := newGatedEnv(t, requirePolicy(readPolicy(chatA), false, true))
	cs := g.connect(clientOpts{})
	for range 40 {
		g.clk.add(time.Second) // one window: 40 s
		if res := callMeta(t, cs, "list_chats", map[string]any{}, nil); text(res) != missing {
			t.Fatal(text(res))
		}
	}
	if n := g.count(audit.KindAuthorityDenied); n != 31 {
		t.Fatalf("%d entries", n)
	}
	if n := len(g.records()); n != 31 {
		t.Fatalf("%d records", n)
	}
}

// TestRequireNoGate: require mode without a gate refuses every gated call.
func TestRequireNoGate(t *testing.T) {
	g := sendEnv(t, policy.ConfirmOSDialog)
	g.deps.Gate = nil
	g.deps.Policy = func(ctx context.Context) (policy.Policy, error) {
		p, err := policy.Load(ctx, g.st)
		return requirePolicy(p, true, true), err
	}
	cs := g.connect(clientOpts{})
	want := refusal(profile.ErrReqInternal, "the gateway could not check the permission")
	for _, c := range []struct {
		tool string
		args map[string]any
		meta map[string]any
	}{
		{"list_chats", map[string]any{}, g.signed(gatetest.Call{Tool: profile.ToolListChats})},
		{"send_message", sendArgs("hi"), g.sendMeta("hi")},
	} {
		if res := callMeta(t, cs, c.tool, c.args, c.meta); !res.IsError || text(res) != want {
			t.Fatalf("%s: %s", c.tool, text(res))
		}
	}
	if g.dialog.count() != 0 || g.wa.sentCount() != 0 {
		t.Fatal("asked or sent")
	}
}

func TestPendingStoreQuota(t *testing.T) {
	s := newPendingStore()
	now := time.Now()
	h := [32]byte{1}
	var xs []string
	for i := range 6 {
		st, err := s.put(h, now.Add(time.Duration(i)*time.Millisecond), "X", fmt.Sprint("x", i))
		if err != nil {
			t.Fatal(err)
		}
		xs = append(xs, st)
	}
	if len(s.m) != maxPendingPerAgent {
		t.Fatalf("%d entries for one agent", len(s.m))
	}
	if s.take(xs[0], h, now, "x0") || !s.take(xs[5], h, now, "x5") {
		t.Fatal("eviction order")
	}
	// The request binding.
	st, _ := s.put(h, now, "Y", "y")
	if s.take(st, h, now, "other") {
		t.Fatal("taken for another request")
	}
	st, _ = s.put(h, now, "Y", "y")
	if !s.take(st, h, now, "") {
		t.Fatal("a call without a request (require switched off) ignores the binding")
	}
	// Off mode: no quota, the global cap as before.
	s = newPendingStore()
	for i := range maxPending + 3 {
		if _, err := s.put(h, now.Add(time.Duration(i)*time.Millisecond), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.m) != maxPending {
		t.Fatalf("%d entries", len(s.m))
	}
	st, _ = s.put(h, now, "", "")
	s.drop(st)
	if s.take(st, h, now, "") {
		t.Fatal("dropped entry taken")
	}
}
