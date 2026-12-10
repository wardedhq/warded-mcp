// SPDX-License-Identifier: GPL-3.0-or-later

package demo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog"
	"github.com/wardedhq/warded/protocol/canonical"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/mcpserver"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// agent is an AI agent of the scenario: an MCP client connected to its own
// instance of the gateway (as each AI app starts its own), which signs
// each gated call itself with its key, naming one of the permissions of
// its leaves file (D3: a native signer). Like a running relay, it loads
// its key and its permissions once, when it starts.
type agent struct {
	w      *world
	name   string
	key    *agentkey.Agent
	leaves []agentkey.Leaf
	rand   io.Reader
	cs     *mcp.ClientSession
	cancel context.CancelFunc
	done   chan error
}

// startAgent starts the gateway instance of agent name, on the install's
// database, with backend b, and connects the agent to it over in-memory
// transports.
func (w *world) startAgent(name string, b *backend) (*agent, error) {
	key, err := agentkey.Open(w.secret(keystore.AgentAccountFor(w.dataDir, false, name)), name)
	if err != nil {
		return nil, err
	}
	leaves, err := key.ReadLeaves(agentkey.LeavesPath(w.dataDir, name))
	if err != nil {
		return nil, err
	}
	as, err := authstore.New(w.st, w.audit, w.master)
	if err != nil {
		return nil, err
	}
	g, err := gate.New(as, w.audit, w.gateway)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(w.ctx)
	a := &agent{w: w, name: name, key: key, leaves: leaves, rand: newStream("agent/" + name), cancel: cancel, done: make(chan error, 1)}
	clientT, serverT := mcp.NewInMemoryTransports()
	go func() {
		a.done <- mcpserver.Run(ctx, mcpserver.Deps{
			Store: w.st, WA: b, Confirmer: confirm.NewWithDialog(w.sendDialog, nil), Audit: w.audit,
			Policy: func(ctx context.Context) (policy.Policy, error) {
				return policy.LoadSigned(ctx, w.st, w.audit, w.policyKey)
			},
			Log: zerolog.Nop(), Version: "demo", Transport: serverT, Gate: g, Now: w.clk.now,
		})
	}()
	// No elicitation handler: the gateway confirms in its own dialog.
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "demo-" + name, Version: "1"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		cancel()
		return nil, errors.Join(err, quiet(<-a.done))
	}
	a.cs = cs
	w.agents = append(w.agents, a)
	return a, nil
}

// stop closes the agent's session and waits for its gateway instance.
func (a *agent) stop() error {
	err := a.cs.Close()
	a.cancel()
	return errors.Join(err, quiet(<-a.done))
}

// quiet drops the error of a gateway instance that ended because its
// context was cancelled.
func quiet(err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// call makes a tool call, printing it, the request the agent signs and the
// result.
func (a *agent) call(tool string, args map[string]any) (*mcp.CallToolResult, error) {
	w := a.w
	now := w.clk.now()
	w.out.printf("\n%s  %s: %s\n", now.Format("15:04:05"), a.name, w.callLabel(tool, args))
	c, salt, err := callOf(tool, args, a.rand)
	if err != nil {
		return nil, err
	}
	var meta mcp.Meta
	if leaf, ok := agentkey.Pick(a.leaves, c.Action, c.Resource, now); ok {
		c.Leaf = leaf
		sr, err := a.key.SignRequest(c, now, a.rand)
		if err != nil {
			return nil, err
		}
		meta = mcp.Meta{profile.MetaRequest: json.RawMessage(canonical.Encode(sr.Envelope))}
		if salt != "" {
			meta[profile.MetaArgsSalt] = salt
		}
		w.out.printf("  signs request %s: %s, under its permission %s (%s)\n", short(sr.ID), w.actionLabel(c.Action, c.Resource),
			short(leaf.ID), w.leafLabel(leaf))
	} else {
		w.out.printf("  holds no permission: the call carries no signed request\n")
	}
	res, err := a.cs.CallTool(w.ctx, &mcp.CallToolParams{Name: tool, Arguments: args, Meta: meta})
	if err != nil {
		return nil, err
	}
	if err := w.printResult(tool, res); err != nil {
		return nil, err
	}
	return res, nil
}

// callOf builds the call of the warded-mcp profile 1 for a tool call: the
// action, the resource, the arguments object and, for a send, its salt.
func callOf(tool string, args map[string]any, r io.Reader) (agentkey.Call, string, error) {
	var c agentkey.Call
	action, ok := profile.ActionOf(tool)
	if !ok {
		return c, "", fmt.Errorf("demo: %s is not a gated tool", tool)
	}
	c.Action = action
	target := func(key string) (string, error) {
		s, _ := args[key].(string)
		jid, err := chatid.Normalize(s)
		if err != nil {
			return "", err
		}
		c.Resource = chatid.Resource(jid)
		return jid, nil
	}
	var err error
	switch tool {
	case profile.ToolListChats:
		c.Args = profile.ListChatsArgs()
	case profile.ToolGetMessages:
		jid, terr := target("chat_jid")
		if terr != nil {
			return c, "", terr
		}
		c.Args, err = profile.GetMessagesArgs(jid)
	case profile.ToolSendMessage:
		if _, terr := target("to"); terr != nil {
			return c, "", terr
		}
		salt := make([]byte, profile.SaltSize)
		if _, err := io.ReadFull(r, salt); err != nil {
			return c, "", err
		}
		text, _ := args["text"].(string)
		c.Args, err = profile.SendMessageArgs(salt, text)
		return c, profile.EncodeSalt(salt), err
	default:
		return c, "", fmt.Errorf("demo: no call for %s", tool)
	}
	return c, "", err
}

// callLabel renders a call with names: send_message(to: Bob, text: "…").
func (w *world) callLabel(tool string, args map[string]any) string {
	var parts []string
	for _, k := range []string{"chat_jid", "to", "text"} {
		v, ok := args[k].(string)
		if !ok {
			continue
		}
		if k == "text" {
			parts = append(parts, fmt.Sprintf("%s: %q", k, v))
		} else {
			parts = append(parts, k+": "+w.nameOf(v))
		}
	}
	return tool + "(" + strings.Join(parts, ", ") + ")"
}

// actionLabel renders what a request asks for: "msg.send on Bob".
func (w *world) actionLabel(action, resource string) string {
	if resource == "" {
		return action + " on the chats it may read"
	}
	return action + " on " + w.nameOf(resource)
}

// leafLabel renders a permission: "send Bob, until 10:00".
func (w *world) leafLabel(l agentkey.Leaf) string {
	verb := map[string]string{profile.ActionRead: "read", profile.ActionSend: "send"}[l.Action]
	return fmt.Sprintf("%s %s, until %s", verb, w.namesOf(l.Resources), time.Unix(l.NotAfter, 0).UTC().Format("15:04"))
}

// The structured results of the read tools, as a client sees them.
type (
	untrustedJSON struct {
		Untrusted string `json:"untrusted"`
	}
	chatsJSON struct {
		Chats []struct {
			JID     string        `json:"jid"`
			Name    untrustedJSON `json:"name"`
			IsGroup bool          `json:"is_group"`
		} `json:"chats"`
		Note string `json:"note"`
	}
	messagesJSON struct {
		Messages []struct {
			FromMe     bool          `json:"from_me"`
			SenderName untrustedJSON `json:"sender_name"`
			Timestamp  string        `json:"timestamp"`
			Text       untrustedJSON `json:"text"`
		} `json:"messages"`
	}
)

// decisionOf returns the gateway's decision on a result: its code and
// record id ("" when absent).
func decisionOf(res *mcp.CallToolResult) (code, record string) {
	d, _ := res.Meta[profile.MetaDecision].(map[string]any)
	code, _ = d["code"].(string)
	record, _ = d["record_id"].(string)
	return code, record
}

// textOf returns the text content of a result.
func textOf(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, t.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// printResult prints a result: the gateway's decision, then the text of a
// refusal or of a send, or what a read returned (from its structured
// content, whose untrusted texts are the same on every run).
func (w *world) printResult(tool string, res *mcp.CallToolResult) error {
	code, record := decisionOf(res)
	head := "  -> " + code
	if record != "" {
		head += " (record " + short(record) + ")"
	}
	w.out.printf("%s\n", head)
	if res.IsError || tool == profile.ToolSendMessage {
		w.out.printf("     %s\n", textOf(res))
		return nil
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return err
	}
	switch tool {
	case profile.ToolListChats:
		var out chatsJSON
		if err := json.Unmarshal(raw, &out); err != nil {
			return err
		}
		var names []string
		for _, c := range out.Chats {
			n := c.Name.Untrusted
			if c.IsGroup {
				n += " (group)"
			}
			names = append(names, n)
		}
		w.out.printf("     %d chat(s): %s\n", len(out.Chats), strings.Join(names, ", "))
		if out.Note != "" {
			w.out.printf("     note: %s\n", out.Note)
		}
	case profile.ToolGetMessages:
		var out messagesJSON
		if err := json.Unmarshal(raw, &out); err != nil {
			return err
		}
		w.out.printf("     %d message(s), newest first:\n", len(out.Messages))
		for _, m := range out.Messages {
			t, err := time.Parse(time.RFC3339Nano, m.Timestamp)
			if err != nil {
				return err
			}
			from := m.SenderName.Untrusted
			if m.FromMe {
				from = "Alice"
			}
			w.out.printf("       %s  %s: %s\n", t.UTC().Format("15:04"), from, m.Text.Untrusted)
		}
	default:
		return errors.New("demo: unexpected tool " + tool)
	}
	return nil
}
