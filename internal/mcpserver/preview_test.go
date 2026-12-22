// SPDX-License-Identifier: GPL-3.0-or-later

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/gate/gatetest"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// previewPolicy returns p with preview mode for sends, reads or both.
func previewPolicy(p policy.Policy, send, read bool) policy.Policy {
	mode := func(on bool) policy.AuthorityMode {
		if on {
			return policy.AuthorityPreview
		}
		return policy.AuthorityOff
	}
	return p.WithAuthority(mode(send), mode(read))
}

// setModes stores the current policy with other per-agent permission
// modes; the server reads it on the next call.
func (g *genv) setModes(send, read policy.AuthorityMode) {
	g.t.Helper()
	ctx := context.Background()
	p, err := policy.Load(ctx, g.st)
	if err != nil {
		g.t.Fatal(err)
	}
	if err := policy.Save(ctx, g.st, p.WithAuthority(send, read)); err != nil {
		g.t.Fatal(err)
	}
}

func (g *genv) exec(q string) {
	g.t.Helper()
	if _, err := g.st.DB.Exec(q); err != nil {
		g.t.Fatalf("%s: %v", q, err)
	}
}

// details returns the details of the audit entries of kind, oldest first.
func (g *genv) details(kind string) []string {
	g.t.Helper()
	all, err := g.audit.Tail(context.Background(), 1000)
	if err != nil {
		g.t.Fatal(err)
	}
	var out []string
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Kind == kind {
			out = append(out, all[i].Detail)
		}
	}
	return out
}

// resultJSON is a result as the AI app receives it, with the random
// untrusted block ids numbered.
func resultJSON(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return normalize(string(raw))
}

// TestPreviewNoOffComparison: the modes are compared with one mode each,
// never with != off, so that preview can never take a require branch
// (and the instructions test == require).
func TestPreviewNoOffComparison(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("%v %v", files, err)
	}
	bad := regexp.MustCompile(`!=\s*(policy\.)?Authority` + `Off\b`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := bad.FindIndex(b); loc != nil {
			t.Errorf("%s:%d compares a per-agent permission mode with != off", f, bytes.Count(b[:loc[0]], []byte("\n"))+1)
		}
	}
}

// previewTool is a gated tool call: the arguments the AI app sends, the
// request an agent signs for it, and a request for another call.
type previewTool struct {
	name  string
	args  map[string]any
	call  gatetest.Call
	other gatetest.Call
}

var previewTools = []previewTool{
	{"list_chats", map[string]any{}, gatetest.Call{Tool: profile.ToolListChats},
		gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA}},
	{"get_messages", map[string]any{"chat_jid": chatA}, gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA},
		gatetest.Call{Tool: profile.ToolGetMessages, Chat: group}},
	{"search_messages", map[string]any{"query": "pineapple"}, gatetest.Call{Tool: profile.ToolSearchMessages},
		gatetest.Call{Tool: profile.ToolSearchMessages, Chat: group}},
	{"search_messages in a chat", map[string]any{"query": "pineapple", "chat_jid": group},
		gatetest.Call{Tool: profile.ToolSearchMessages, Chat: group}, gatetest.Call{Tool: profile.ToolSearchMessages}},
	{"send_message", map[string]any{"to": chatA, "text": "hi"}, gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "hi"},
		gatetest.Call{Tool: profile.ToolSendMessage, To: group, Text: "hi"}},
}

// previewCodes set up each outcome of the check's steps (and OK) for a
// call, and return the request metadata it is presented with.
var previewCodes = []struct {
	code  string
	setup func(g *genv, tl previewTool) map[string]any
}{
	{profile.CodeOK, func(g *genv, tl previewTool) map[string]any { return g.signed(tl.call) }},
	{profile.ErrReqMissing, func(*genv, previewTool) map[string]any { return nil }},
	{profile.ErrReqDecode, func(*genv, previewTool) map[string]any {
		return map[string]any{profile.MetaRequest: "eyJ0eXBlIjoid2FyZGVkLnJlcXVlc3QifQ"}
	}},
	{profile.ErrReqInternal, func(g *genv, tl previewTool) map[string]any {
		g.exec(`UPDATE warded_auth_delegations SET not_after = not_after + 3600`)
		return g.signed(tl.call)
	}},
	{profile.ErrReqStatusLimit, func(g *genv, tl previewTool) map[string]any {
		for i := range profile.MaxRequiredStatuses + 1 {
			g.f.Status(t0.Add(-time.Duration(30+i)*time.Second), nil, []string{g.read.ID, g.send.ID})
		}
		return g.signed(tl.call)
	}},
	{"E_SCOPE", func(g *genv, tl previewTool) map[string]any {
		c := tl.call
		c.Leaf = g.send
		if c.Tool == profile.ToolSendMessage {
			c.Leaf = g.read
		}
		return g.signed(c)
	}},
	{"E_REVOKED", func(g *genv, tl previewTool) map[string]any {
		g.f.Renew(t0.Add(-30*time.Second), g.read.ID, g.send.ID)
		return g.signed(tl.call)
	}},
	{"E_REQUEST_EXPIRED", func(g *genv, tl previewTool) map[string]any {
		c := tl.call
		c.At = t0.Add(-profile.RequestLifetime)
		g.clk.set(t0)
		return g.signed(c)
	}},
	{"E_AUTHORITY_EXPIRED", func(g *genv, tl previewTool) map[string]any {
		c := tl.call
		c.At = t0.Add(time.Hour - 10*time.Second)
		g.clk.set(t0.Add(time.Hour))
		return g.signed(c)
	}},
	{profile.ErrReqOwner, func(g *genv, tl previewTool) map[string]any {
		k := g.f.NewKey()
		action := profile.ActionRead
		if tl.call.Tool == profile.ToolSendMessage {
			action = profile.ActionSend
		}
		leaf := g.f.Delegate(gatetest.Grant{Agent: "assistant", Action: action, Chats: []string{chatA, group}, Issuer: k,
			From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
		g.f.Status(t0.Add(-30*time.Second), []string{leaf.ID}, nil, k)
		c := tl.call
		c.Leaf = leaf
		return g.signed(c)
	}},
	{profile.ErrReqServer, func(g *genv, tl previewTool) map[string]any {
		other := gatetest.DIDOf(g.f.NewKey())
		g.f.AddAgentFor("remote", other)
		action := profile.ActionRead
		if tl.call.Tool == profile.ToolSendMessage {
			action = profile.ActionSend
		}
		leaf := g.f.Delegate(gatetest.Grant{Agent: "remote", Action: action, Chats: []string{chatA, group}, Servers: []string{other},
			From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
		g.f.Renew(t0.Add(-30 * time.Second))
		c := tl.call
		c.Agent, c.Leaf = "remote", leaf
		return g.signed(c)
	}},
	{profile.ErrReqAgent, func(g *genv, tl previewTool) map[string]any {
		g.f.DisableAgent("assistant")
		return g.signed(tl.call)
	}},
	{profile.ErrReqRevoked, func(g *genv, tl previewTool) map[string]any {
		g.f.Update("revoked here", func(tx *authstore.Tx) error {
			for _, id := range []string{g.read.ID, g.send.ID} {
				if err := tx.PutRevoked(authstore.Revoked{ID: id, NotAfter: t0.Add(time.Hour).Unix(), RevokedAt: t0.Unix()}); err != nil {
					return err
				}
			}
			return nil
		})
		return g.signed(tl.call)
	}},
	{profile.ErrReqTool, func(g *genv, tl previewTool) map[string]any {
		c := tl.other
		if c.Tool == profile.ToolSendMessage {
			// A permission for both chats: the request is VALID, for
			// another recipient.
			c.Leaf = g.f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionSend, Chats: []string{chatA, group},
				From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
			g.f.Renew(t0.Add(-30 * time.Second))
		}
		return g.signed(c)
	}},
	{profile.ErrReqArgs, func(g *genv, tl previewTool) map[string]any {
		c := tl.call
		args := profile.ListChatsArgs()
		switch c.Tool {
		case profile.ToolListChats:
			args, _ = profile.SearchMessagesArgs(group)
		case profile.ToolSendMessage:
			args, _ = profile.SendMessageArgs(make([]byte, profile.SaltSize), "another text")
		}
		c.ArgsOf = &args
		return g.signed(c)
	}},
	{profile.ErrReqReplay, func(g *genv, tl previewTool) map[string]any {
		meta := g.signed(tl.call)
		// A first presentation in preview mode uses the request up.
		g.t.Helper()
		cs := g.connect(clientOpts{})
		if res := callMeta(g.t, cs, tl.call.Tool, tl.args, meta); hasWardedMeta(res) {
			g.t.Fatal("a decision in preview mode")
		}
		if g.seen(meta) != authstore.SeenConsumed {
			g.t.Fatal("an OK observation left its request unused")
		}
		return meta
	}},
}

// gateCall is the call the gate checks for tl, with meta.
func gateCall(tl previewTool, meta map[string]any) gate.Call {
	return gate.Call{Tool: tl.call.Tool, Meta: meta, Chat: tl.call.Chat, To: tl.call.To, Text: tl.call.Text, Phase: gate.PhaseFirst}
}

// TestPreviewMatrix (T-B4, T-B14): for each gated tool, each outcome of
// the check's steps and OK, a call in preview mode:
//   - gets exactly the result of the same call in off mode, with no
//     _meta, the off-mode instructions, the off-mode dialog and the
//     off-mode server log;
//   - is recorded once, mode preview, phase first, outcome observed, with
//     exactly what require mode would have decided on the same database
//     and clock;
//   - writes authority.preview if and only if the decision is not OK,
//     never authority.denied, and uses its request up if and only if the
//     decision is OK.
func TestPreviewMatrix(t *testing.T) {
	ctx := context.Background()
	for _, tl := range previewTools {
		for _, tc := range previewCodes {
			t.Run(tl.name+"/"+tc.code, func(t *testing.T) {
				p := previewPolicy(writePolicy(policy.ConfirmOSDialog), true, true)
				p.ReadAllow = []string{chatA, group}
				g := newGatedEnv(t, p)
				g.dialog.answer = true
				var logs syncBuffer
				g.deps.Log = zerolog.New(&logs)
				cs := g.connect(clientOpts{})
				if ins := cs.InitializeResult().Instructions; ins != instructions {
					t.Fatalf("instructions in preview mode:\n%s", ins)
				}
				meta := tc.setup(g, tl)
				// What require mode would decide (the check writes nothing).
				want := g.deps.Gate.Check(ctx, gateCall(tl, meta), g.clk.now())
				if want.Code != tc.code {
					t.Fatalf("require mode would decide %s, want %s", want.Code, tc.code)
				}
				records, observed := len(g.records()), len(g.details(audit.KindAuthorityPreview))
				dialogs, sent := g.dialog.count(), g.wa.sentCount()
				seenBefore := ""
				if meta != nil && tc.code != profile.ErrReqDecode {
					seenBefore = g.seen(meta)
				}

				logged := len(logs.String())
				res := callMeta(t, cs, tl.call.Tool, tl.args, meta)
				previewLog := logs.String()[logged:]
				if hasWardedMeta(res) {
					t.Fatalf("_meta in preview mode: %v", res.Meta)
				}
				recs := g.records()
				if len(recs) != records+1 {
					t.Fatalf("%d records, want %d", len(recs), records+1)
				}
				r := recs[len(recs)-1]
				if r.Mode != evidence.ModePreview || r.Phase != string(gate.PhaseFirst) || r.Outcome != evidence.OutcomeObserved ||
					r.Tool != tl.call.Tool {
					t.Fatalf("record %+v", r)
				}
				// T-B14: the observation is require mode's decision.
				code := want.Code
				if want.OK() {
					code = ""
				}
				verdict, bundle := "", ""
				if want.Result != nil {
					verdict = want.Result.Verdict
				}
				if want.Bundle != nil {
					bundle = authstore.BlobSHA256(want.Bundle)
				}
				if r.Code() != code || r.Verdict != verdict || r.BundleSHA256 != bundle || r.RequestID != want.RequestID ||
					r.Agent != want.AgentDID || r.Owner != want.Owner || !r.At.Equal(want.At) || r.Gateway != g.f.Gateway {
					t.Fatalf("record %+v\nrequire mode: %+v", r, want)
				}
				if want.OK() != (r.PreviewText() == "preview: would allow") {
					t.Fatalf("%q", r.PreviewText())
				}
				entries := g.details(audit.KindAuthorityPreview)
				if n := len(entries) - observed; n != map[bool]int{true: 0, false: 1}[want.OK()] {
					t.Fatalf("%d authority.preview entries", n)
				}
				if !want.OK() && !strings.HasPrefix(entries[len(entries)-1], "code="+want.Code+" tool="+tl.call.Tool+" agent=") {
					t.Fatalf("authority.preview %q", entries[len(entries)-1])
				}
				if n := g.count(audit.KindAuthorityDenied); n != 0 {
					t.Fatalf("%d authority.denied entries", n)
				}
				if meta != nil && tc.code != profile.ErrReqDecode {
					wantSeen := seenBefore
					if want.OK() {
						wantSeen = authstore.SeenConsumed
					}
					if s := g.seen(meta); s != wantSeen {
						t.Fatalf("request state %q, want %q", s, wantSeen)
					}
				}

				// The same call in off mode.
				g.setModes(policy.AuthorityOff, policy.AuthorityOff)
				logged = len(logs.String())
				off := callMeta(t, cs, tl.call.Tool, tl.args, meta)
				if got, want := resultJSON(t, res), resultJSON(t, off); got != want {
					t.Fatalf("preview result\n%s\noff-mode result\n%s", got, want)
				}
				// The server's log, which the AI app may read, too.
				if offLog := logs.String()[logged:]; previewLog != offLog {
					t.Fatalf("preview log\n%s\noff-mode log\n%s", previewLog, offLog)
				}
				if len(g.records()) != records+1 {
					t.Fatal("off mode recorded a decision")
				}
				if tl.call.Tool == profile.ToolSendMessage {
					if g.dialog.count() != dialogs+2 || g.dialog.bodies[dialogs] != g.dialog.bodies[dialogs+1] ||
						g.wa.sentCount() != sent+2 {
						t.Fatalf("dialogs %q, %d sent", g.dialog.bodies, g.wa.sentCount())
					}
					// The send.* entries name the observation's record.
					extras := " request=" + orDash(want.RequestID) + " agent=" + orDash(want.Agent) + " record=" + r.ID()
					for _, kind := range []string{audit.KindSendApproved, audit.KindSendConfirmed} {
						d := g.details(kind)
						if len(d) < 2 || !strings.HasSuffix(d[len(d)-2], extras) || strings.Contains(d[len(d)-1], "record=") {
							t.Fatalf("%s %q, want the preview one with %q", kind, d, extras)
						}
					}
				}
			})
		}
	}
}

// TestPreviewSends (T-B5): the recipient and lifetime rules of sends are
// observed, the human sees the off-mode dialog, and a call the off-mode
// path stops before the prompt is recorded exactly once.
func TestPreviewSends(t *testing.T) {
	const lid = "123456789012345@lid"
	for _, tc := range []struct {
		name    string
		prepare func(g *genv) (args, meta map[string]any)
		code    string // the observation's
		used    bool   // the request is used up
		sent    bool
	}{
		{"recipient: the alias rule", func(g *genv) (map[string]any, map[string]any) {
			g.wa.alias = map[string]string{chatA: lid}
			return sendArgs("hi"), g.sendMeta("hi")
		}, profile.ErrReqRecipient, false, true},
		{"lifetime", func(g *genv) (map[string]any, map[string]any) {
			return sendArgs("hi"), g.signed(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "hi",
				At: t0.Add(10*time.Second + 59*time.Second - profile.RequestLifetime)})
		}, profile.ErrReqLifetime, true, true},
		{"sixty seconds are enough", func(g *genv) (map[string]any, map[string]any) {
			return sendArgs("hi"), g.signed(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "hi",
				At: t0.Add(10*time.Second + 60*time.Second - profile.RequestLifetime)})
		}, profile.CodeOK, true, true},
		{"early exit: not connected", func(g *genv) (map[string]any, map[string]any) {
			g.wa.setConnected(false)
			return sendArgs("hi"), g.sendMeta("hi")
		}, profile.CodeOK, true, false},
		{"early exit: the allowlist", func(g *genv) (map[string]any, map[string]any) {
			return map[string]any{"to": group, "text": "hi"},
				g.signed(gatetest.Call{Tool: profile.ToolSendMessage, To: group, Text: "hi"})
		}, "E_SCOPE", false, false},
		{"early exit: the limits", func(g *genv) (map[string]any, map[string]any) {
			for range 10 {
				if _, err := g.audit.Append(context.Background(), audit.KindSendApproved, "to=x"); err != nil {
					g.t.Fatal(err)
				}
			}
			return sendArgs("hi"), nil
		}, profile.ErrReqMissing, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := previewPolicy(writePolicy(policy.ConfirmOSDialog), true, false)
			p.WriteAllow = []string{chatA, lid}
			g := newGatedEnv(t, p)
			g.dialog.answer = true
			cs := g.connect(clientOpts{})
			args, meta := tc.prepare(g)
			res := callMeta(t, cs, "send_message", args, meta)
			if hasWardedMeta(res) || (g.wa.sentCount() == 1) != tc.sent || res.IsError == tc.sent {
				t.Fatalf("result %v: %s (%d sent)", res.IsError, text(res), g.wa.sentCount())
			}
			if (g.dialog.count() == 1) != tc.sent || (tc.sent && strings.Contains(g.dialog.bodies[0], "Requested by")) {
				t.Fatalf("dialogs %q", g.dialog.bodies)
			}
			recs := g.records()
			if len(recs) != 1 || recs[0].Mode != evidence.ModePreview || recs[0].Outcome != evidence.OutcomeObserved {
				t.Fatalf("records %+v", recs)
			}
			if code := recs[0].Code(); (tc.code == profile.CodeOK && code != "") || (tc.code != profile.CodeOK && code != tc.code) {
				t.Fatalf("code %q, want %s", code, tc.code)
			}
			if meta != nil {
				if used := g.seen(meta) == authstore.SeenConsumed; used != tc.used {
					t.Fatalf("request state %q", g.seen(meta))
				}
			}
			if n := len(g.details(audit.KindAuthorityPreview)); n != map[bool]int{true: 0, false: 1}[tc.code == profile.CodeOK] {
				t.Fatalf("%d authority.preview entries", n)
			}
			// The same call in off mode.
			g.setModes(policy.AuthorityOff, policy.AuthorityOff)
			off := callMeta(t, cs, "send_message", args, meta)
			if got, want := resultJSON(t, res), resultJSON(t, off); got != want {
				t.Fatalf("preview result\n%s\noff-mode result\n%s", got, want)
			}
			if tc.sent && g.dialog.bodies[0] != g.dialog.bodies[1] {
				t.Fatalf("dialogs %q", g.dialog.bodies)
			}
		})
	}
}

// TestPreviewDeclined: a decline is the off-mode decline, and its
// send.declined entry names the observation's record.
func TestPreviewDeclined(t *testing.T) {
	g := newGatedEnv(t, previewPolicy(writePolicy(policy.ConfirmOSDialog), true, false))
	cs := g.connect(clientOpts{})
	meta := g.sendMeta("hi")
	res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if !res.IsError || !strings.Contains(text(res), "(declined)") || hasWardedMeta(res) || g.wa.sentCount() != 0 {
		t.Fatalf("result: %s", text(res))
	}
	r := g.lastRecord()
	d := g.details(audit.KindSendDeclined)
	if len(d) != 1 || !strings.HasSuffix(d[0], " reason=declined request="+requestID(t, meta)+" agent=assistant record="+r.ID()) {
		t.Fatalf("send.declined %q", d)
	}
	if g.seen(meta) != authstore.SeenConsumed || g.count(audit.KindSendDeclined) != 1 {
		t.Fatal("not used up, or not one decline")
	}
}

// TestPreviewSingleUse (T-B6): a request observed in preview mode is used
// up: presented again, in preview mode the call still runs and the
// observation is E_REQ_REPLAY; in require mode it is refused.
func TestPreviewSingleUse(t *testing.T) {
	g := newGatedEnv(t, previewPolicy(readPolicy(chatA, group), false, true))
	cs := g.connect(clientOpts{})
	meta := g.signed(gatetest.Call{Tool: profile.ToolListChats})
	first := callMeta(t, cs, "list_chats", map[string]any{}, meta)
	second := callMeta(t, cs, "list_chats", map[string]any{}, meta)
	if first.IsError || resultJSON(t, first) != resultJSON(t, second) {
		t.Fatalf("results:\n%s\n%s", resultJSON(t, first), resultJSON(t, second))
	}
	recs := g.records()
	if len(recs) != 2 || recs[0].Code() != "" || recs[1].GatewayCode != profile.ErrReqReplay || recs[0].RequestID != recs[1].RequestID {
		t.Fatalf("records %+v", recs)
	}
	g.setModes(policy.AuthorityOff, policy.AuthorityRequire)
	if res := callMeta(t, cs, "list_chats", map[string]any{}, meta); !res.IsError || text(res) != replay {
		t.Fatalf("require after preview: %s", text(res))
	}
	// A request presented in require mode first is a replay for preview.
	meta = g.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA})
	if res := callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatA}, meta); res.IsError {
		t.Fatal(text(res))
	}
	g.setModes(policy.AuthorityOff, policy.AuthorityPreview)
	if res := callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatA}, meta); res.IsError || hasWardedMeta(res) {
		t.Fatalf("preview after require: %s", text(res))
	}
	if r := g.lastRecord(); r.Mode != evidence.ModePreview || r.GatewayCode != profile.ErrReqReplay {
		t.Fatalf("record %+v", r)
	}
}

// TestPreviewRetryNotObserved (T-B7): the first leg of a multi-round-trip
// send is observed; its retry, which carries the human's answer, is
// neither observed nor recorded, whatever request it carries, and its
// send.* entries name the first leg's observation.
func TestPreviewRetryNotObserved(t *testing.T) {
	ctx := context.Background()
	g := newGatedEnv(t, previewPolicy(writePolicy(policy.ConfirmAuto), true, false))
	m := g.mrtr()
	meta := g.sendMeta("hi")
	first, err := m.cs.CallTool(ctx, &mcp.CallToolParams{Meta: meta, Name: "send_message", Arguments: sendArgs("hi")})
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := first.InputRequests[elicitID].(*mcp.ElicitParams)
	if !first.NeedsInput() || hasWardedMeta(first) || ep == nil || strings.Contains(ep.Message, "Requested by") {
		t.Fatalf("first leg %+v", first)
	}
	if len(g.records()) != 1 || g.seen(meta) != authstore.SeenConsumed {
		t.Fatal("the first leg was not observed")
	}
	other := g.sendMeta("hi")
	res := m.retry("hi", first.RequestState, other, true)
	if res.IsError || hasWardedMeta(res) || g.wa.sentCount() != 1 {
		t.Fatalf("retry: %s", text(res))
	}
	if len(g.records()) != 1 || g.seen(other) != "" || len(g.details(audit.KindAuthorityPreview)) != 0 {
		t.Fatal("the retry was observed")
	}
	extras := " request=" + requestID(t, meta) + " agent=assistant record=" + g.lastRecord().ID()
	for _, kind := range []string{audit.KindSendApproved, audit.KindSendConfirmed} {
		if d := g.details(kind); len(d) != 1 || !strings.HasSuffix(d[0], extras) {
			t.Fatalf("%s %q, want %q", kind, d, extras)
		}
	}
	// A retry whose state is not valid carries nothing of it.
	first, err = m.cs.CallTool(ctx, &mcp.CallToolParams{Meta: g.sendMeta("hi"), Name: "send_message", Arguments: sendArgs("hi")})
	if err != nil || !first.NeedsInput() {
		t.Fatalf("first leg: %v", err)
	}
	if res := m.retry("other text", first.RequestState, nil, true); !res.IsError || g.wa.sentCount() != 1 {
		t.Fatalf("retry for another text: %s", text(res))
	}
	if d := g.details(audit.KindSendDeclined); len(d) != 1 || strings.Contains(d[0], "record=") {
		t.Fatalf("send.declined %q", d)
	}
}

// TestPreviewModeChangesDuringCall (T-B8): a send that meets require mode
// after the send lock is refused E_REQ_MISSING (the observation is never
// promoted); one that started in require mode keeps the require checks
// when it meets preview mode.
func TestPreviewModeChangesDuringCall(t *testing.T) {
	ctx := context.Background()
	// switching returns a policy function whose first read (the arrival
	// check) sees from, and the later ones to.
	switching := func(g *genv, from, to policy.AuthorityMode) {
		var (
			mu    sync.Mutex
			reads int
		)
		base := g.deps.Policy
		g.deps.Policy = func(ctx context.Context) (policy.Policy, error) {
			p, err := base(ctx)
			mu.Lock()
			defer mu.Unlock()
			reads++
			if reads <= 2 { // the server's start, then the arrival check
				return p.WithAuthority(from, policy.AuthorityOff), err
			}
			return p.WithAuthority(to, policy.AuthorityOff), err
		}
	}

	g := newGatedEnv(t, writePolicy(policy.ConfirmOSDialog))
	g.dialog.answer = true
	switching(g, policy.AuthorityPreview, policy.AuthorityRequire)
	cs := g.connect(clientOpts{})
	meta := g.sendMeta("hi")
	res := callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if !res.IsError || text(res) != missing || g.dialog.count() != 0 || g.wa.sentCount() != 0 {
		t.Fatalf("preview to require: %s", text(res))
	}
	for _, r := range g.records() {
		if r.Mode == evidence.ModePreview {
			t.Fatalf("observed: %+v", r)
		}
	}
	if g.seen(meta) != "" {
		t.Fatal("the request was used up")
	}

	g = newGatedEnv(t, writePolicy(policy.ConfirmOSDialog))
	g.dialog.answer = true
	switching(g, policy.AuthorityRequire, policy.AuthorityPreview)
	cs = g.connect(clientOpts{})
	meta = g.sendMeta("hi")
	res = callMeta(t, cs, "send_message", sendArgs("hi"), meta)
	if res.IsError || g.wa.sentCount() != 1 || decision(res)["code"] != profile.CodeOK ||
		!strings.Contains(g.dialog.bodies[0], "Requested by assistant") {
		t.Fatalf("require to preview: %s %v", text(res), res.Meta)
	}
	recs := g.records()
	if len(recs) != 1 || recs[0].Mode != evidence.ModeRequire || recs[0].Outcome != evidence.OutcomeExecuted {
		t.Fatalf("records %+v", recs)
	}
	if en, _, err := g.audit.Last(ctx, audit.KindSendConfirmed); err != nil || !strings.HasSuffix(en.Detail, " record="+recs[0].ID()) {
		t.Fatalf("send.confirmed %q", en.Detail)
	}
}

// TestPreviewCapped (T-B9): a flood of calls that would be refused writes
// at most 31 records and authority.preview entries a minute; every call
// runs as in off mode.
func TestPreviewCapped(t *testing.T) {
	g := newGatedEnv(t, previewPolicy(readPolicy(chatA), false, true))
	cs := g.connect(clientOpts{})
	var want string
	for i := range 40 {
		g.clk.add(time.Second) // one window: 40 s
		res := callMeta(t, cs, "list_chats", map[string]any{}, nil)
		if i == 0 {
			want = resultJSON(t, res)
		}
		if res.IsError || resultJSON(t, res) != want {
			t.Fatalf("call %d: %s", i, text(res))
		}
	}
	if n := len(g.details(audit.KindAuthorityPreview)); n != 31 {
		t.Fatalf("%d entries", n)
	}
	if n := len(g.records()); n != 31 {
		t.Fatalf("%d records", n)
	}
	// OK observations are never capped.
	for range 3 {
		if res := callMeta(t, cs, "list_chats", map[string]any{}, g.signed(gatetest.Call{Tool: profile.ToolListChats,
			At: g.clk.now().Add(-10 * time.Second)})); res.IsError {
			t.Fatal(text(res))
		}
	}
	if n := len(g.records()); n != 34 {
		t.Fatalf("%d records", n)
	}
}

// syncBuffer is a log sink the server writes from its own goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestPreviewFailures (T-B10): when preview mode cannot check a call or
// record it, the call runs as in off mode, the error is logged, and an
// authority.preview entry counts it for `warded status`.
func TestPreviewFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inject func(g *genv)
	}{
		{"the check panics", func(*genv) {
			previewCheckFn = func(*gate.Gate, context.Context, gate.Call, time.Time) *gate.Decision { panic("boom") }
		}},
		{"the record fails", func(*genv) {
			previewObserveFn = func(*gate.Gate, context.Context, *gate.Decision) error { return errors.New("disk full") }
		}},
		{"the record panics", func(*genv) {
			previewObserveFn = func(*gate.Gate, context.Context, *gate.Decision) error { panic("boom") }
		}},
		{"the database refuses the record", func(g *genv) {
			g.exec(`CREATE TRIGGER no_record BEFORE INSERT ON warded_decisions BEGIN SELECT RAISE(ABORT, 'boom'); END`)
		}},
		{"no gate", func(g *genv) { g.deps.Gate = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			savedCheck, savedObserve := previewCheckFn, previewObserveFn
			t.Cleanup(func() { previewCheckFn, previewObserveFn = savedCheck, savedObserve })
			p := previewPolicy(writePolicy(policy.ConfirmOSDialog), true, true)
			p.ReadAllow = []string{chatA, group}
			g := newGatedEnv(t, p)
			g.dialog.answer = true
			var logs syncBuffer
			g.deps.Log = zerolog.New(&logs)
			tc.inject(g)
			cs := g.connect(clientOpts{})
			read := callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatA},
				g.signed(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA}))
			send := callMeta(t, cs, "send_message", sendArgs("hi"), g.sendMeta("hi"))
			if read.IsError || send.IsError || g.wa.sentCount() != 1 || hasWardedMeta(read) || hasWardedMeta(send) {
				t.Fatalf("results: %s / %s", text(read), text(send))
			}
			if !strings.Contains(logs.String(), "preview could not check this call") {
				t.Fatalf("not logged:\n%s", logs.String())
			}
			// One entry for the first failure; the second waits for the
			// next minute.
			got := g.details(audit.KindAuthorityPreview)
			if len(got) != 1 || got[0] != "code=E_REQ_INTERNAL tool=get_messages agent=- phase=first request=- record=- unchecked=1" {
				t.Fatalf("authority.preview %q", got)
			}
			if n := len(g.records()); n != 0 {
				t.Fatalf("%d records", n)
			}
			// The same calls in off mode.
			g.setModes(policy.AuthorityOff, policy.AuthorityOff)
			if off := callMeta(t, cs, "get_messages", map[string]any{"chat_jid": chatA}, nil); resultJSON(t, off) != resultJSON(t, read) {
				t.Fatal("the read differs from off mode")
			}
			if off := callMeta(t, cs, "send_message", sendArgs("hi"), nil); resultJSON(t, off) != resultJSON(t, send) {
				t.Fatal("the send differs from off mode")
			}
		})
	}
}

// TestUncheckedCounter: at most one count a minute, carrying the calls
// since the previous one; a count that could not be written is kept.
func TestUncheckedCounter(t *testing.T) {
	u := &uncheckedCounter{}
	if n := u.add(t0); n != 1 {
		t.Fatalf("first: %d", n)
	}
	for i := range 3 {
		if n := u.add(t0.Add(time.Duration(i+1) * time.Second)); n != 0 {
			t.Fatalf("within the minute: %d", n)
		}
	}
	if n := u.add(t0.Add(uncheckedEvery)); n != 4 {
		t.Fatalf("next minute: %d", n)
	}
	u.restore(4)
	if n := u.add(t0.Add(uncheckedEvery - time.Second)); n != 5 { // the clock went back
		t.Fatalf("clock back: %d", n)
	}
}

// offModePreviewRun makes newOffModeEnv serve in preview mode for sends
// and reads, with an enrolled agent, at a fixed gateway clock
// (TestPreviewMCPGolden).
type offModePreviewRun struct {
	sign       bool // every call carries a request the agent signed for it
	f          *gatetest.Fixture
	read, send gatetest.Call
	envs       []*env
}

var offModePreview *offModePreviewRun

// setup gives e a gate in preview mode over an owner and the agent
// "assistant", which may read chatA and group and message chatA.
func (r *offModePreviewRun) setup(t *testing.T, e *env) {
	t.Helper()
	f := gatetest.New(t, e.st, e.audit, randKey(t))
	g, err := gate.New(f.AS, e.audit, f.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	f.AddAgent("assistant")
	read := f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA, group},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	send := f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionSend, Chats: []string{chatA},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	f.Renew(t0.Add(-time.Minute))
	e.deps.Gate = g
	e.deps.Now = func() time.Time { return t0.Add(10 * time.Second) }
	r.f = f
	r.read = gatetest.Call{Agent: "assistant", Leaf: read, At: t0}
	r.send = gatetest.Call{Agent: "assistant", Leaf: send, At: t0}
	r.envs = append(r.envs, e)
}

// meta returns the request the agent signs for a call, or none when the
// call cannot be signed (invalid arguments).
func (r *offModePreviewRun) meta(name string, args map[string]any) mcp.Meta {
	str := func(k string) string { s, _ := args[k].(string); return s }
	c := r.read
	c.Tool = name
	switch name {
	case profile.ToolListChats:
	case profile.ToolGetMessages:
		c.Chat = str("chat_jid")
		if _, err := profile.GetMessagesArgs(c.Chat); err != nil || !chatid.IsCanonical(c.Chat) {
			return nil
		}
	case profile.ToolSearchMessages:
		c.Chat = str("chat_jid")
		if _, err := profile.SearchMessagesArgs(c.Chat); err != nil || (c.Chat != "" && !chatid.IsCanonical(c.Chat)) {
			return nil
		}
	case profile.ToolSendMessage:
		c = r.send
		c.Tool, c.To, c.Text = name, str("to"), str("text")
		if _, err := profile.SendMessageArgs(make([]byte, profile.SaltSize), c.Text); err != nil {
			return nil
		}
		if _, err := chatid.Normalize(c.To); err != nil {
			return nil
		}
	default:
		return nil
	}
	m, _ := r.f.Request(c)
	return m
}

// TestPreviewMCPGolden (PV-I1, T-B1): in preview mode for sends and reads,
// whatever the calls carry (no request, an undecodable one, or a request
// the agent signed for each call), every exchange of the off-mode
// transcript is byte-identical to the off-mode golden of the build before
// M5, while each gated call is observed and recorded.
func TestPreviewMCPGolden(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "offmode", "mcp.golden"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { offModePreview = nil })
	for _, tc := range []struct {
		name string
		sign bool
		meta func() mcp.Meta
		code string // of every observation ("" for a signed run)
	}{
		{"no request", false, nil, profile.ErrReqMissing},
		{"an undecodable request", false, func() mcp.Meta {
			return mcp.Meta{"dev.warded/request": "eyJ0eXBlIjoiZ2FyYmFnZSJ9", "dev.warded/args-salt": "AAAAAAAAAAAAAAAAAAAAAA"}
		}, profile.ErrReqDecode},
		{"signed requests", true, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &offModePreviewRun{sign: tc.sign}
			offModePreview = run
			got := offModeTranscript(t, tc.meta)
			offModePreview = nil
			if got != string(want) {
				t.Fatalf("preview mode changed the off-mode transcript:\n%s", firstDiff(string(want), got))
			}
			codes := map[string]int{}
			for _, e := range run.envs {
				ds, err := authstore.Decisions(context.Background(), e.st.DB, 0)
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range ds {
					r, err := evidence.ParseRecord(d.Record)
					if err != nil {
						t.Fatal(err)
					}
					if r.Mode != evidence.ModePreview || r.Phase != string(gate.PhaseFirst) || r.Outcome != evidence.OutcomeObserved {
						t.Fatalf("record %+v", r)
					}
					codes[r.Code()]++
				}
				if n, err := e.audit.CountSince(context.Background(), audit.KindAuthorityDenied, time.Time{}); err != nil || n != 0 {
					t.Fatalf("%d authority.denied entries (%v)", n, err)
				}
			}
			switch {
			case tc.code != "" && (len(codes) != 1 || codes[tc.code] == 0):
				t.Fatalf("observations %v", codes)
			case tc.code == "" && (codes[""] < 10 || codes[profile.ErrReqRecipient]+codes["E_SCOPE"] == 0):
				t.Fatalf("observations %v", codes)
			}
		})
	}
}
