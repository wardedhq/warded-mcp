// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/verifier"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/gate/gatetest"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

const (
	chatA = "15550000001@s.whatsapp.net"
	chatB = "15550000002@s.whatsapp.net"
	group = "120363000000000001@g.us"
)

// tenv is a gate over a store where the owner allowed the agent
// "assistant" to read chatA and group, and to message chatA, from one
// hour before t0 to one hour after, renewed a minute before t0.
type tenv struct {
	*gatetest.Fixture
	g          *Gate
	read, send agentkey.Leaf
}

func newTEnv(t *testing.T) *tenv {
	t.Helper()
	st, lg, master := gatetest.OpenStore(t)
	f := gatetest.New(t, st, lg, master)
	g, err := New(f.AS, lg, f.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	e := &tenv{Fixture: f, g: g}
	f.AddAgent("assistant")
	e.read = f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA, group},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	e.send = f.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionSend, Chats: []string{chatA},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	f.Renew(t0.Add(-time.Minute))
	return e
}

// revokeHere records id as revoked by this install, as the CLI does
// before it signs the status that carries it.
func (e *tenv) revokeHere(id string) {
	e.Update("revoked here", func(tx *authstore.Tx) error {
		return tx.PutRevoked(authstore.Revoked{ID: id, NotAfter: t0.Add(time.Hour).Unix(), RevokedAt: t0.Unix()})
	})
}

// call signs c (agent "assistant", at t0, the read or send leaf by
// default) and returns the gate call.
func (e *tenv) call(c gatetest.Call) (Call, string) {
	e.T.Helper()
	if c.Agent == "" {
		c.Agent = "assistant"
	}
	if c.At.IsZero() {
		c.At = t0
	}
	if c.Leaf.ID == "" {
		c.Leaf = e.read
		if c.Tool == profile.ToolSendMessage {
			c.Leaf = e.send
		}
	}
	meta, id := e.Request(c)
	return Call{Tool: c.Tool, Meta: meta, Chat: c.Chat, To: c.To, Text: c.Text, Phase: PhaseFirst}, id
}

func (e *tenv) check(c Call, now time.Time) *Decision {
	e.T.Helper()
	if c.Phase == "" {
		c.Phase = PhaseFirst
	}
	return e.g.Check(context.Background(), c, now)
}

func readCall(tool, chat string) gatetest.Call { return gatetest.Call{Tool: tool, Chat: chat} }

func sendCall(to, text string) gatetest.Call {
	return gatetest.Call{Tool: profile.ToolSendMessage, To: to, Text: text}
}

func TestCheckValid(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    gatetest.Call
	}{
		{"list_chats", readCall(profile.ToolListChats, "")},
		{"get_messages", readCall(profile.ToolGetMessages, chatA)},
		{"get_messages group", readCall(profile.ToolGetMessages, group)},
		{"search_messages everywhere", readCall(profile.ToolSearchMessages, "")},
		{"search_messages in a chat", readCall(profile.ToolSearchMessages, group)},
		{"send_message to a JID", sendCall(chatA, "See you at 6")},
		{"send_message to a phone number", sendCall("+1 555-000-0001", "See you at 6")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTEnv(t)
			c, id := e.call(tc.c)
			d := e.check(c, t0.Add(10*time.Second))
			if !d.OK() {
				t.Fatalf("code %s, want OK (result %+v)", d.Code, d.Result)
			}
			if d.RequestID != id || d.Agent != "assistant" || d.AgentDID != e.Agent("assistant").DID || d.Owner != e.Owner ||
				!d.ExpiresAt.Equal(t0.Add(profile.RequestLifetime)) || d.Bundle == nil || d.Result.Verdict != verifier.Valid {
				t.Fatalf("decision %+v", d)
			}
			if d.Claimed() {
				t.Fatal("a first presentation is claimed by the check")
			}
			if (tc.c.Tool == profile.ToolSendMessage) != (d.Salt != nil) {
				t.Fatalf("salt %x", d.Salt)
			}
			// The relay's own signing code gives the same result.
			meta, _ := e.Signed(gatetest.Call{Agent: "assistant", Leaf: e.leafOf(tc.c.Tool), Tool: tc.c.Tool, Chat: tc.c.Chat,
				To: tc.c.To, Text: tc.c.Text, At: t0})
			c.Meta = meta
			if d := e.check(c, t0.Add(10*time.Second)); !d.OK() {
				t.Fatalf("agentkey request: %s", d.Code)
			}
		})
	}
}

func (e *tenv) leafOf(tool string) agentkey.Leaf {
	if tool == profile.ToolSendMessage {
		return e.send
	}
	return e.read
}

// row is one case of the check order: setup builds the call (and breaks
// what the case needs), want is the first failing check's code.
type row struct {
	name  string
	setup func(e *tenv) (Call, time.Time)
	want  string
}

func at0(c Call, _ string) (Call, time.Time) { return c, t0 }

// tamperPayload changes the nonce of the request after it was signed.
func tamperPayload(c Call) Call {
	env := c.Meta[profile.MetaRequest].(map[string]any)
	p := env["payload"].(map[string]any)
	p["nonce"] = "AAAAAAAAAAAAAAAAAAAAAA"
	return c
}

// holdRevoking stores n statuses of the owner that revoke id.
func (e *tenv) holdRevoking(id string, n int) {
	for i := range n {
		e.Status(t0.Add(-time.Duration(30+i)*time.Second), nil, []string{id})
	}
}

func (e *tenv) closeDB() { _ = e.Store.DB.Close() }

func (e *tenv) exec(q string, args ...any) {
	e.T.Helper()
	if _, err := e.Store.DB.Exec(q, args...); err != nil {
		e.T.Fatalf("%s: %v", q, err)
	}
}

// otherServer enrolls "remote", whose requests and leaf name another
// gateway.
func (e *tenv) otherServer() (Call, time.Time) {
	other := gatetest.DIDOf(e.NewKey())
	e.AddAgentFor("remote", other)
	leaf := e.Delegate(gatetest.Grant{Agent: "remote", Action: profile.ActionRead, Chats: []string{chatA}, Servers: []string{other},
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	e.Renew(t0.Add(-30 * time.Second))
	c, _ := e.call(gatetest.Call{Agent: "remote", Leaf: leaf, Tool: profile.ToolListChats})
	return c, t0
}

// otherOwner returns a list_chats call under a leaf that another key
// issued to the agent: VALID, but not the pinned owner's authority.
func (e *tenv) otherOwner() (Call, time.Time) {
	k := e.NewKey()
	leaf := e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA}, Issuer: k,
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	e.Status(t0.Add(-30*time.Second), []string{leaf.ID}, nil, k)
	c, _ := e.call(gatetest.Call{Leaf: leaf, Tool: profile.ToolListChats})
	return c, t0
}

func TestCheckOrder(t *testing.T) {
	rows := []row{
		{"missing", func(e *tenv) (Call, time.Time) {
			return Call{Tool: profile.ToolListChats, Meta: map[string]any{}}, t0
		}, profile.ErrReqMissing},
		{"missing without metadata", func(e *tenv) (Call, time.Time) {
			return Call{Tool: profile.ToolListChats}, t0
		}, profile.ErrReqMissing},
		{"missing beats a broken database", func(e *tenv) (Call, time.Time) {
			e.closeDB()
			return Call{Tool: profile.ToolListChats, Meta: map[string]any{profile.MetaArgsSalt: "x"}}, t0
		}, profile.ErrReqMissing},
		{"decode", func(e *tenv) (Call, time.Time) {
			return Call{Tool: profile.ToolListChats, Meta: map[string]any{profile.MetaRequest: "eyJ0eXBlIjoid2FyZGVkLnJlcXVlc3QifQ"}}, t0
		}, profile.ErrReqDecode},
		{"decode beats a broken database", func(e *tenv) (Call, time.Time) {
			e.closeDB()
			return Call{Tool: profile.ToolListChats, Meta: map[string]any{profile.MetaRequest: []any{}}}, t0
		}, profile.ErrReqDecode},
		{"tampered row", func(e *tenv) (Call, time.Time) {
			e.exec(`UPDATE warded_auth_delegations SET not_after = not_after + 3600`)
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, profile.ErrReqInternal},
		{"tampered row beats a bad signature", func(e *tenv) (Call, time.Time) {
			e.exec(`UPDATE warded_auth_delegations SET not_after = not_after + 3600`)
			c, _ := e.call(readCall(profile.ToolListChats, ""))
			return tamperPayload(c), t0
		}, profile.ErrReqInternal},
		{"another cached gateway", func(e *tenv) (Call, time.Time) {
			e.Update("gateway", func(tx *authstore.Tx) error {
				return tx.PutSetting(authstore.SettingGateway, []byte(gatetest.DIDOf(e.NewKey())))
			})
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, profile.ErrReqInternal},
		{"status limit", func(e *tenv) (Call, time.Time) {
			e.holdRevoking(e.read.ID, profile.MaxRequiredStatuses+1)
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, profile.ErrReqStatusLimit},
		{"status limit beats a bad signature", func(e *tenv) (Call, time.Time) {
			e.holdRevoking(e.read.ID, profile.MaxRequiredStatuses+1)
			c, _ := e.call(readCall(profile.ToolListChats, ""))
			return tamperPayload(c), t0
		}, profile.ErrReqStatusLimit},
		{"signature", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(readCall(profile.ToolListChats, ""))
			return tamperPayload(c), t0
		}, verifier.ESignature},
		{"unknown leaf", func(e *tenv) (Call, time.Time) {
			return at0(e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: agentkey.Leaf{ID: "sha256:" + strings.Repeat("0", 64)}}))
		}, verifier.EAuthorityMissing},
		{"scope", func(e *tenv) (Call, time.Time) {
			return at0(e.call(readCall(profile.ToolGetMessages, chatB)))
		}, verifier.EScope},
		{"scope: a read permission does not send", func(e *tenv) (Call, time.Time) {
			return at0(e.call(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "x", Leaf: e.read}))
		}, verifier.EScope},
		{"revoked", func(e *tenv) (Call, time.Time) {
			e.Renew(t0.Add(-30*time.Second), e.read.ID)
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, verifier.ERevoked},
		{"revoked beats a disabled agent", func(e *tenv) (Call, time.Time) {
			e.Renew(t0.Add(-30*time.Second), e.read.ID)
			e.DisableAgent("assistant")
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, verifier.ERevoked},
		{"permission ended", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(gatetest.Call{Tool: profile.ToolListChats, At: t0.Add(time.Hour - 10*time.Second)})
			return c, t0.Add(time.Hour)
		}, verifier.EAuthorityExpired},
		{"permission not started", func(e *tenv) (Call, time.Time) {
			leaf := e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA},
				From: t0.Add(time.Hour), To: t0.Add(2 * time.Hour)})
			e.Renew(t0.Add(-30 * time.Second))
			return at0(e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf}))
		}, verifier.EAuthorityNotYetValid},
		{"stale", func(e *tenv) (Call, time.Time) {
			// Granted after the last renewal: no status lists it.
			leaf := e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA},
				From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
			return at0(e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf}))
		}, verifier.ERevocationStale},
		{"request expired", func(e *tenv) (Call, time.Time) {
			return at0(e.call(gatetest.Call{Tool: profile.ToolListChats, At: t0.Add(-profile.RequestLifetime)}))
		}, verifier.ERequestExpired},
		{"request dated in the future", func(e *tenv) (Call, time.Time) {
			return at0(e.call(gatetest.Call{Tool: profile.ToolListChats, At: t0.Add(61 * time.Second)}))
		}, verifier.ERequestNotYetValid},
		{"owner", func(e *tenv) (Call, time.Time) { return e.otherOwner() }, profile.ErrReqOwner},
		{"owner beats a disabled agent", func(e *tenv) (Call, time.Time) {
			c, now := e.otherOwner()
			e.DisableAgent("assistant")
			return c, now
		}, profile.ErrReqOwner},
		{"server", func(e *tenv) (Call, time.Time) { return e.otherServer() }, profile.ErrReqServer},
		{"server beats a disabled agent and another tool", func(e *tenv) (Call, time.Time) {
			c, now := e.otherServer()
			e.DisableAgent("remote")
			c.Tool, c.Chat = profile.ToolGetMessages, chatA
			return c, now
		}, profile.ErrReqServer},
		{"agent disabled", func(e *tenv) (Call, time.Time) {
			e.DisableAgent("assistant")
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, profile.ErrReqAgent},
		{"agent disabled beats another tool", func(e *tenv) (Call, time.Time) {
			e.DisableAgent("assistant")
			c, _ := e.call(readCall(profile.ToolListChats, ""))
			c.Tool = profile.ToolSearchMessages
			c.Chat = group
			return c, t0
		}, profile.ErrReqAgent},
		{"revoked here, before any status", func(e *tenv) (Call, time.Time) {
			e.revokeHere(e.read.ID)
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, profile.ErrReqRevoked},
		{"a signed revocation beats one recorded here", func(e *tenv) (Call, time.Time) {
			e.revokeHere(e.read.ID)
			e.Renew(t0.Add(-30*time.Second), e.read.ID)
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, verifier.ERevoked},
		{"agent disabled beats revoked here", func(e *tenv) (Call, time.Time) {
			e.revokeHere(e.read.ID)
			e.DisableAgent("assistant")
			return at0(e.call(readCall(profile.ToolListChats, "")))
		}, profile.ErrReqAgent},
		{"revoked here beats another tool", func(e *tenv) (Call, time.Time) {
			e.revokeHere(e.read.ID)
			c, _ := e.call(readCall(profile.ToolListChats, ""))
			c.Tool, c.Chat = profile.ToolGetMessages, group
			return c, t0
		}, profile.ErrReqRevoked},
		{"tool: another action", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(readCall(profile.ToolGetMessages, chatA))
			c.Tool, c.To, c.Text = profile.ToolSendMessage, chatA, "x"
			return c, t0
		}, profile.ErrReqTool},
		{"tool: another chat", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(readCall(profile.ToolGetMessages, chatA))
			c.Chat = group
			return c, t0
		}, profile.ErrReqTool},
		{"tool: one chat for the set", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(readCall(profile.ToolGetMessages, chatA))
			c.Tool, c.Chat = profile.ToolListChats, ""
			return c, t0
		}, profile.ErrReqTool},
		{"tool: the set for one chat", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(readCall(profile.ToolSearchMessages, ""))
			c.Chat = chatA
			return c, t0
		}, profile.ErrReqTool},
		{"tool: a chat not normalized", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(readCall(profile.ToolGetMessages, chatA))
			c.Chat = chatA + " "
			return c, t0
		}, profile.ErrReqTool},
		{"tool: another recipient", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			c.To = chatB
			return c, t0
		}, profile.ErrReqTool},
		{"tool: a recipient that does not parse", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			c.To = "not a number"
			return c, t0
		}, profile.ErrReqTool},
		{"tool: a resource of another scheme", func(e *tenv) (Call, time.Time) {
			leaf := e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA},
				Resources: []string{"mail:inbox"}, From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
			e.Renew(t0.Add(-30 * time.Second))
			return at0(e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf}))
		}, profile.ErrReqTool},
		{"tool beats arguments", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			c.To, c.Text = chatB, "other"
			return c, t0
		}, profile.ErrReqTool},
		{"arguments: no digest", func(e *tenv) (Call, time.Time) {
			return at0(e.call(gatetest.Call{Tool: profile.ToolListChats, NoArgs: true}))
		}, profile.ErrReqArgs},
		{"arguments: another object", func(e *tenv) (Call, time.Time) {
			other, _ := profile.GetMessagesArgs(group)
			return at0(e.call(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA, ArgsOf: &other}))
		}, profile.ErrReqArgs},
		{"arguments: another text", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "See you at 6"))
			c.Text = "See you at 7"
			return c, t0
		}, profile.ErrReqArgs},
		{"arguments: no salt", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			delete(c.Meta, profile.MetaArgsSalt)
			return c, t0
		}, profile.ErrReqArgs},
		{"arguments: a salt that does not decode", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			c.Meta[profile.MetaArgsSalt] = "!!!!!!!!!!!!!!!!!!!!!!"
			return c, t0
		}, profile.ErrReqArgs},
		{"arguments: a salt that is not a string", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			c.Meta[profile.MetaArgsSalt] = 7.0
			return c, t0
		}, profile.ErrReqArgs},
		{"arguments: another salt", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			c.Meta[profile.MetaArgsSalt] = profile.EncodeSalt(make([]byte, profile.SaltSize))
			return c, t0
		}, profile.ErrReqArgs},
		{"replay", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(readCall(profile.ToolListChats, ""))
			if d := e.check(c, t0); !d.OK() || e.g.Execute(context.Background(), d) != nil {
				e.T.Fatalf("first use: %s", d.Code)
			}
			return c, t0.Add(time.Second)
		}, profile.ErrReqReplay},
		{"arguments beat replay", func(e *tenv) (Call, time.Time) {
			c, _ := e.call(sendCall(chatA, "hi"))
			d := e.check(c, t0)
			if !d.OK() || e.g.Claim(context.Background(), d) != nil {
				e.T.Fatalf("first use: %s", d.Code)
			}
			c.Text = "hi!"
			return c, t0
		}, profile.ErrReqArgs},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			e := newTEnv(t)
			c, now := r.setup(e)
			d := e.check(c, now)
			if d.Code != r.want {
				var res string
				if d.Result != nil && d.Result.Error != nil {
					res = *d.Result.Error
				}
				t.Fatalf("code %s (verifier %s), want %s", d.Code, res, r.want)
			}
			if d.OK() {
				t.Fatal("refused case is OK")
			}
			// Only VerifyRequest's verdict authorizes: a gateway code after
			// step 5 always comes with a VALID result.
			if code := d.Code; strings.HasPrefix(code, "E_REQ_") && d.Result != nil && code != profile.ErrReqInternal &&
				d.Result.Verdict != verifier.Valid {
				t.Fatalf("%s with verdict %s", code, d.Result.Verdict)
			}
		})
	}
	// Every gateway code but those only the caller gives has a row.
	for _, code := range profile.GatewayCodes {
		switch code {
		case profile.ErrReqRecipient, profile.ErrReqLifetime:
			continue
		}
		found := false
		for _, r := range rows {
			found = found || r.want == code
		}
		if !found {
			t.Errorf("no row for %s", code)
		}
	}
}

func TestCheckNotEnabled(t *testing.T) {
	st, lg, master := gatetest.OpenStore(t)
	as, err := authstore.New(st, lg, master)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(as, lg, "did:key:zG")
	if err != nil {
		t.Fatal(err)
	}
	c := Call{Tool: profile.ToolListChats, Phase: PhaseFirst, Meta: map[string]any{profile.MetaRequest: map[string]any{"a": "b"}}}
	if d := g.Check(context.Background(), c, t0); d.Code != profile.ErrReqInternal {
		t.Fatalf("code %s", d.Code)
	}
	if _, err := New(nil, lg, "g"); err == nil {
		t.Fatal("New without a store")
	}
}

// TestCheckInternalErrors: a database failure at any step refuses, never
// allows.
func TestCheckInternalErrors(t *testing.T) {
	for name, brk := range map[string]func(e *tenv){
		"closed database":     func(e *tenv) { e.closeDB() },
		"single-use table":    func(e *tenv) { e.exec(`DROP TABLE warded_request_seen`) },
		"low-water mark gone": func(e *tenv) { e.exec(`DROP TABLE warded_request_lwm`) },
		"agents tampered":     func(e *tenv) { e.exec(`UPDATE warded_auth_agents SET status = 'enabled'`) },
		"status deleted":      func(e *tenv) { e.exec(`DELETE FROM warded_auth_statuses`) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTEnv(t)
			if name == "agents tampered" {
				e.DisableAgent("assistant")
			}
			c, _ := e.call(readCall(profile.ToolListChats, ""))
			brk(e)
			if d := e.check(c, t0); d.Code != profile.ErrReqInternal {
				t.Fatalf("code %s", d.Code)
			}
		})
	}
	t.Run("retry and re-verification", func(t *testing.T) {
		e := newTEnv(t)
		c, _ := e.call(sendCall(chatA, "hi"))
		e.exec(`DROP TABLE warded_request_seen`)
		for _, ph := range []Phase{PhaseRetry, PhasePreExecute} {
			c.Phase, c.State = ph, "s"
			if d := e.check(c, t0); d.Code != profile.ErrReqInternal {
				t.Fatalf("%s: code %s", ph, d.Code)
			}
		}
		c.Phase = "later"
		if d := e.check(c, t0); d.Code != profile.ErrReqInternal {
			t.Fatalf("unknown phase: code %s", d.Code)
		}
	})
}

func TestDecode(t *testing.T) {
	e := newTEnv(t)
	c, _ := e.call(readCall(profile.ToolListChats, ""))
	env := c.Meta[profile.MetaRequest].(map[string]any)
	// The request with one more member, padded to n canonical bytes.
	padded := func(n int) map[string]any {
		m := map[string]any{}
		for k, v := range env {
			m[k] = v
		}
		m["x"] = ""
		v, ok := decodeRequest(m)
		if !ok {
			t.Fatal("padding base")
		}
		m["x"] = strings.Repeat("p", n-len(canonical.Encode(v)))
		return m
	}
	if v, ok := decodeRequest(padded(profile.MaxRequestSize)); !ok || len(canonical.Encode(v)) != profile.MaxRequestSize {
		t.Fatal("8192 bytes refused")
	}
	if _, ok := decodeRequest(padded(profile.MaxRequestSize + 1)); ok {
		t.Fatal("8193 bytes accepted")
	}
	// Through the gate: 8193 bytes never reach the database or the
	// verifier; 8192 bytes do (and the extra member is a schema error).
	for n, want := range map[int]string{profile.MaxRequestSize + 1: profile.ErrReqDecode, profile.MaxRequestSize: verifier.ESchema} {
		c := Call{Tool: profile.ToolListChats, Meta: map[string]any{profile.MetaRequest: padded(n)}}
		if d := e.check(c, t0); d.Code != want {
			t.Errorf("%d bytes: %s, want %s", n, d.Code, want)
		}
	}
	nested := map[string]any{}
	for range canonical.MaxDepth + 2 {
		nested = map[string]any{"a": nested}
	}
	for name, raw := range map[string]any{
		"string":          "x",
		"array":           []any{env},
		"number":          7.0,
		"null":            nil,
		"bool":            true,
		"fraction":        map[string]any{"n": 1.5},
		"unsafe integer":  map[string]any{"n": 9007199254740992.0},
		"invalid UTF-8":   map[string]any{"s": "a\xffb"},
		"invalid key":     map[string]any{"\xff": "b"},
		"nested invalid":  map[string]any{"a": []any{map[string]any{"s": "\xc3"}}},
		"too deep":        nested,
		"huge":            map[string]any{"s": strings.Repeat(" ", profile.MaxRequestSize)},
		"typed map":       map[string]string{"a": "b"},
		"non-JSON values": map[string]any{"f": func() {}},
	} {
		if _, ok := decodeRequest(raw); ok {
			t.Errorf("%s: decoded", name)
		}
		c := Call{Tool: profile.ToolListChats, Meta: map[string]any{profile.MetaRequest: raw}}
		if d := e.check(c, t0); d.Code != profile.ErrReqDecode || d.Bundle != nil || d.Result != nil {
			t.Errorf("%s: code %s", name, d.Code)
		}
	}
	// Characters JSON encoders like to escape are kept as they are.
	v, ok := decodeRequest(map[string]any{"s": "<a&b>", "n": 7.0})
	if !ok || string(canonical.Encode(v)) != `{"n":7,"s":"<a&b>"}` {
		t.Fatalf("re-encoding: %s", canonical.Encode(v))
	}
}

// TestAssemblyFromStoreOnly: the bundle holds the request and the objects
// the user enrolled, never what the call carries.
func TestAssemblyFromStoreOnly(t *testing.T) {
	e := newTEnv(t)
	c, _ := e.call(readCall(profile.ToolListChats, ""))
	// A forged leaf (issued by the agent to itself) and a forged status in
	// the call's metadata, where the bundle members would be.
	forged := gatetest.JSONOf(t, canonical.Object(canonical.M("type", canonical.String("warded.delegation"))))
	for _, k := range []string{"dev.warded/delegations", "dev.warded/revocations", "dev.warded/key_events", "dev.warded/bundle"} {
		c.Meta[k] = []any{forged}
	}
	env := c.Meta[profile.MetaRequest].(map[string]any)
	d := e.check(c, t0)
	if !d.OK() {
		t.Fatalf("code %s", d.Code)
	}
	b, err := canonical.Parse(d.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := e.AS.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	held, _ := snap.Delegation(e.read.ID)
	dels, _ := b.Get("delegations")
	if len(dels.Elems) != 1 || string(canonical.Encode(dels.Elems[0])) != string(held.Bytes) {
		t.Fatalf("delegations %s", canonical.Encode(dels))
	}
	revs, _ := b.Get("revocations")
	if len(revs.Elems) != 1 || string(canonical.Encode(revs.Elems[0])) != string(snap.Statuses[0].Bytes) {
		t.Fatalf("revocations %s", canonical.Encode(revs))
	}
	if _, ok := b.Get("args"); ok {
		t.Fatal("the bundle discloses the arguments")
	}
	if _, ok := b.Get("key_events"); ok {
		t.Fatal("key events for a did:key owner")
	}
	q, _ := b.Get("request")
	if string(canonical.Encode(q)) != string(canonical.Encode(must(decodeRequest(env)))) {
		t.Fatal("the request is not the one received")
	}
	if *d.Result.Args != verifier.ArgsUndisclosed {
		t.Fatalf("args %s", *d.Result.Args)
	}

	// A delegation held only as part of an agreement is not a chain link.
	e2 := newTEnv(t)
	leaf := e2.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA},
		Origin: authstore.OriginAgreement, From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	e2.Renew(t0.Add(-30 * time.Second))
	c2, _ := e2.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf})
	if d := e2.check(c2, t0); d.Code != verifier.EAuthorityMissing {
		t.Fatalf("agreement delegation: %s", d.Code)
	}
	// An enrolled one is.
	leaf = e2.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA},
		Origin: authstore.OriginEnrolled, From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	e2.Renew(t0.Add(-20 * time.Second))
	c2, _ = e2.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf})
	if d := e2.check(c2, t0); !d.OK() {
		t.Fatalf("enrolled delegation: %s", d.Code)
	}
}

func must(v canonical.Value, ok bool) canonical.Value {
	if !ok {
		panic("decode")
	}
	return v
}

// TestMD2ConsentLeaf: a consent delegation that CheckLink accepts never
// authorizes a request (it is not a resource delegation).
func TestMD2ConsentLeaf(t *testing.T) {
	e := newTEnv(t)
	leaf := e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Consent: true,
		From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
	e.Renew(t0.Add(-30 * time.Second))
	snap, err := e.AS.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	held, _ := snap.Delegation(leaf.ID)
	var statuses [][]byte
	for _, s := range snap.Statuses {
		statuses = append(statuses, s.Bytes)
	}
	lr, err := verifier.CheckLink(held.Bytes, statuses, nil, gatetest.Timestamp(t0))
	if err != nil || lr.Verdict != verifier.Valid {
		t.Fatalf("CheckLink: %+v %v", lr, err)
	}
	for _, tool := range []string{profile.ToolListChats, profile.ToolSendMessage} {
		c, _ := e.call(gatetest.Call{Tool: tool, Leaf: leaf, To: chatA, Text: "x"})
		if d := e.check(c, t0); d.Code != verifier.EScope {
			t.Fatalf("%s: code %s", tool, d.Code)
		}
	}
}

func TestReplayAndPhases(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	c, id := e.call(sendCall(chatA, "hi"))

	// Multi round trip: pending under the request state, claimed by the
	// retry that carries it, once.
	d := e.check(c, t0)
	if !d.OK() {
		t.Fatal(d.Code)
	}
	if err := e.g.Pend(ctx, d, "state-1"); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Pend(ctx, d, "state-2"); !errors.Is(err, authstore.ErrReplay) {
		t.Fatalf("second pending: %v", err)
	}
	if d := e.check(c, t0); d.Code != profile.ErrReqReplay {
		t.Fatalf("first presentation of a pending request: %s", d.Code)
	}
	retry := c
	retry.Phase, retry.State = PhaseRetry, "state-2"
	if d := e.check(retry, t0.Add(time.Second)); d.Code != profile.ErrReqReplay || d.Claimed() {
		t.Fatalf("retry with another state: %s", d.Code)
	}
	retry.State = "state-1"
	rd := e.check(retry, t0.Add(time.Second))
	if !rd.OK() || !rd.Claimed() {
		t.Fatalf("retry: %s", rd.Code)
	}
	if d := e.check(retry, t0.Add(2*time.Second)); d.Code != profile.ErrReqReplay {
		t.Fatalf("second retry: %s", d.Code)
	}
	if s, _ := authstore.SeenState(ctx, e.Store.DB, id); s != authstore.SeenClaimed {
		t.Fatalf("state %q", s)
	}
	// Re-verification needs the claim of this call, for this request.
	if d := e.g.Recheck(ctx, d, c, t0.Add(3*time.Second)); d.Code != profile.ErrReqReplay {
		t.Fatalf("re-verification without the claim: %s", d.Code)
	}
	pre := e.g.Recheck(ctx, rd, c, t0.Add(3*time.Second))
	if !pre.OK() || !pre.Claimed() || pre.Phase != PhasePreExecute {
		t.Fatalf("re-verification: %s", pre.Code)
	}
	other, _ := e.call(sendCall(chatA, "other"))
	if d := e.g.Recheck(ctx, rd, other, t0.Add(3*time.Second)); d.Code != profile.ErrReqReplay {
		t.Fatalf("re-verification of another request: %s", d.Code)
	}
	if err := e.g.Approve(ctx, pre, func(string) string { return "x" }); err != nil {
		t.Fatal(err)
	}
	if d := e.g.Recheck(ctx, rd, c, t0.Add(4*time.Second)); d.Code != profile.ErrReqReplay {
		t.Fatalf("re-verification after use: %s", d.Code)
	}
	if err := e.g.Approve(ctx, pre, func(string) string { return "x" }); !errors.Is(err, authstore.ErrReplay) {
		t.Fatalf("second approval: %v", err)
	}

	// A claim is exclusive.
	c2, _ := e.call(sendCall(chatA, "again"))
	d2 := e.check(c2, t0)
	if err := e.g.Claim(ctx, d2); err != nil || !d2.Claimed() {
		t.Fatal(err)
	}
	if err := e.g.Claim(ctx, e.check(c2, t0)); err == nil {
		t.Fatal("second claim")
	}
	if d := e.check(c2, t0); d.Code != profile.ErrReqReplay {
		t.Fatalf("first presentation of a claimed request: %s", d.Code)
	}
}

// TestLowWaterMark: once pruned, a request stays used even if the clock
// steps back to a time it is valid at.
func TestLowWaterMark(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	c1, _ := e.call(readCall(profile.ToolListChats, ""))
	d := e.check(c1, t0)
	if err := e.g.Execute(ctx, d); err != nil {
		t.Fatal(err)
	}
	// Seven minutes later another request prunes the first one.
	later := t0.Add(7 * time.Minute)
	c2, _ := e.call(gatetest.Call{Tool: profile.ToolListChats, At: later})
	if err := e.g.Execute(ctx, e.check(c2, later)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.Store.DB.QueryRow(`SELECT COUNT(*) FROM warded_request_seen`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows %d %v", n, err)
	}
	// The clock steps back: the first request verifies, and is refused.
	if d := e.check(c1, t0.Add(time.Minute)); d.Code != profile.ErrReqReplay || d.Result.Verdict != verifier.Valid {
		t.Fatalf("after a clock step back: %s", d.Code)
	}
}

// TestTwoInstances: two gates on one database let a request through once.
func TestTwoInstances(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	g2, err := New(e.AS, e.Audit, e.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := e.call(readCall(profile.ToolListChats, ""))
	d1, d2 := e.g.Check(ctx, c, t0), g2.Check(ctx, c, t0)
	if !d1.OK() || !d2.OK() {
		t.Fatal("both checks should pass before either records")
	}
	if err := g2.Execute(ctx, d2); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Execute(ctx, d1); !errors.Is(err, authstore.ErrReplay) {
		t.Fatalf("second instance: %v", err)
	}
	s, _ := e.call(sendCall(chatA, "x"))
	s1, s2 := e.g.Check(ctx, s, t0), g2.Check(ctx, s, t0)
	if e.g.Claim(ctx, s1) != nil || g2.Claim(ctx, s2) == nil {
		t.Fatal("two claims of one request")
	}
}

// TestOwnerAndServerResultsAreValid: the gateway's own comparisons refuse
// results that VerifyRequest considers VALID.
func TestOwnerAndServerResultsAreValid(t *testing.T) {
	for name, f := range map[string]func(e *tenv) (Call, time.Time){
		profile.ErrReqOwner:  (*tenv).otherOwner,
		profile.ErrReqServer: (*tenv).otherServer,
	} {
		e := newTEnv(t)
		c, now := f(e)
		d := e.check(c, now)
		if d.Code != name || d.Result.Verdict != verifier.Valid {
			t.Fatalf("%s: %s %s", name, d.Code, d.Result.Verdict)
		}
	}
}

// TestDIDWardedOwner: the key events of a did:warded owner are assembled
// from the store, and VerifyRequest judges the keys.
func TestDIDWardedOwner(t *testing.T) {
	setup := func(t *testing.T, hold bool) (*tenv, *gatetest.Identity, agentkey.Leaf) {
		e := newTEnv(t)
		id := e.NewIdentity()
		if hold {
			e.HoldEvents(id)
		}
		e.PinOwner(id.DID, authstore.OwnerModeDID, id.Keys[0])
		leaf := e.Delegate(gatetest.Grant{Agent: "assistant", Action: profile.ActionRead, Chats: []string{chatA},
			From: t0.Add(-time.Hour), To: t0.Add(time.Hour)})
		e.Renew(t0.Add(-30 * time.Second))
		return e, id, leaf
	}
	t.Run("current key", func(t *testing.T) {
		e, id, leaf := setup(t, true)
		c, _ := e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf})
		d := e.check(c, t0)
		if !d.OK() || d.Owner != id.DID {
			t.Fatalf("code %s", d.Code)
		}
		b, _ := canonical.Parse(d.Bundle)
		if ev, _ := b.Get("key_events"); len(ev.Elems) != 1 {
			t.Fatalf("key events %s", canonical.Encode(ev))
		}
	})
	t.Run("events not held", func(t *testing.T) {
		e, _, leaf := setup(t, false)
		c, _ := e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf})
		d := e.check(c, t0)
		if d.OK() || d.Result == nil || d.Result.Error == nil || d.Code != *d.Result.Error {
			t.Fatalf("code %s", d.Code)
		}
	})
	t.Run("compromised", func(t *testing.T) {
		e, id, leaf := setup(t, true)
		e.Rotate(id, id.Keys[0])
		e.HoldEvents(id)
		c, _ := e.call(gatetest.Call{Tool: profile.ToolListChats, Leaf: leaf})
		d := e.check(c, t0)
		b, _ := canonical.Parse(d.Bundle)
		if ev, _ := b.Get("key_events"); len(ev.Elems) != 2 {
			t.Fatalf("key events %s", canonical.Encode(ev))
		}
		res, err := verifier.VerifyRequest(d.Bundle, gatetest.Timestamp(t0))
		if err != nil || res.Verdict == verifier.Valid || d.OK() || d.Code != *res.Error {
			t.Fatalf("code %s, verifier %+v", d.Code, res)
		}
		t.Logf("compromised signing key: %s", d.Code)
	})
}

// TestGatewayReportsVerifier: every result the gate reports is what
// VerifyRequest gives on the recorded bytes at the recorded time.
func TestGatewayReportsVerifier(t *testing.T) {
	e := newTEnv(t)
	for _, tc := range []gatetest.Call{
		readCall(profile.ToolListChats, ""), readCall(profile.ToolGetMessages, chatB), sendCall(chatA, "x"),
		{Tool: profile.ToolListChats, At: t0.Add(-profile.RequestLifetime)},
	} {
		c, _ := e.call(tc)
		d := e.check(c, t0)
		res, err := verifier.VerifyRequest(d.Bundle, gatetest.Timestamp(d.At))
		if err != nil || res.Verdict != d.Result.Verdict || (res.Error == nil) != (d.Result.Error == nil) {
			t.Fatalf("%s: %+v, recorded %+v", tc.Tool, res, d.Result)
		}
	}
}
