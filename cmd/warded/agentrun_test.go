// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded-mcp/internal/relay"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// sendWA is a WhatsApp connection that resolves chats by identifier and
// records what it is asked to send.
type sendWA struct {
	mu   sync.Mutex
	sent []string // chat, NUL, text
}

func (f *sendWA) IsPaired() bool                           { return true }
func (f *sendWA) Pair(context.Context, func(string)) error { return errors.New("not supported") }
func (f *sendWA) Connect(context.Context) error            { return nil }
func (f *sendWA) Connected() bool                          { return true }
func (f *sendWA) Logout(context.Context) error             { return nil }
func (f *sendWA) Close()                                   {}

func (f *sendWA) Resolve(_ context.Context, s string) (wa.Recipient, error) {
	jid, err := chatid.Normalize(s)
	if err != nil {
		return wa.Recipient{}, err
	}
	return wa.Recipient{JID: jid, Name: "Alice Example", Phone: strings.TrimSuffix(jid, "@s.whatsapp.net"), NameFromAddressBook: true}, nil
}

func (f *sendWA) Send(_ context.Context, d confirm.ConfirmedDraft) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, d.ChatJID()+"\x00"+d.Text())
	return fmt.Sprintf("MSG%d", len(f.sent)), nil
}

func (f *sendWA) messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

// relayRun is `warded agent run NAME` run in-process in front of an
// in-process `warded serve`, with a stock MCP client connected to it.
type relayRun struct {
	t           *testing.T
	cs          *mcp.ClientSession
	relayLog    *syncBuffer
	serveLog    *syncBuffer
	wa          *sendWA
	connected   chan struct{}
	elicited    chan string
	exit        chan int
	masterLoads atomic.Int32
	mu          sync.Mutex
	relayItems  []string // credential-store items the relay opened
	serveItems  []string // and the server
	stopped     bool
	code        int
}

func (r *relayRun) opened() (relayItems, serveItems []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.relayItems), slices.Clone(r.serveItems)
}

// relayOpts are the options of startRelay.
type relayOpts struct {
	protocol string // the client's protocol version ("": the latest)
	onElicit func() // runs when the client is asked to confirm, before it answers
}

// startRelay starts the relay of agent name; the stock client accepts
// every confirmation it is asked for when accept is true.
func startRelay(t *testing.T, h *secHarness, name string, accept bool, opts ...relayOpts) *relayRun {
	t.Helper()
	r := &relayRun{t: t, relayLog: &syncBuffer{}, serveLog: &syncBuffer{}, wa: &sendWA{},
		connected: make(chan struct{}), elicited: make(chan string, 8), exit: make(chan int, 1)}
	var once sync.Once

	serveC, _ := h.cli()
	serveC.errOut = r.serveLog
	serveC.secretStore = func(account string) keystore.SecretStore {
		r.mu.Lock()
		r.serveItems = append(r.serveItems, account)
		r.mu.Unlock()
		return h.secrets.open(account)
	}
	oldT, oldC, oldS := serveTransport, serveConnect, agentRunStart
	t.Cleanup(func() { serveTransport, serveConnect, agentRunStart = oldT, oldC, oldS })
	serveConnect = func(context.Context, *env, config, func() time.Time, zerolog.Logger) wa.Client {
		once.Do(func() { close(r.connected) })
		return r.wa
	}
	agentRunStart = func(*cli) (*relay.Child, error) {
		inR, inW := io.Pipe()   // relay → serve
		outR, outW := io.Pipe() // serve → relay
		serveTransport = func(zerolog.Logger) (mcp.Transport, func()) {
			return &mcp.IOTransport{Reader: inR, Writer: outW}, func() {}
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			err := cmdServe(ctx, serveC, nil)
			_ = outW.Close()
			_ = inR.Close()
			done <- err
		}()
		return &relay.Child{Stdin: inW, Stdout: outR,
			Wait:   func() error { defer cancel(); return <-done },
			Signal: func(os.Signal) error { cancel(); return nil }}, nil
	}

	cr, cw := io.Pipe() // client → relay
	rr, rw := io.Pipe() // relay → client
	rc, _ := h.cli()
	rc.in, rc.out, rc.errOut = bufio.NewReader(cr), rw, r.relayLog
	rc.stdinTTY, rc.stdoutTTY = false, false // started by an AI app
	rc.keyStore = func(account string) keystore.KeyStore {
		r.masterLoads.Add(1)
		return h.keys.open(account)
	}
	rc.secretStore = func(account string) keystore.SecretStore {
		r.mu.Lock()
		r.relayItems = append(r.relayItems, account)
		r.mu.Unlock()
		return h.secrets.open(account)
	}
	go func() {
		code := run(context.Background(), rc, []string{"agent", "run", name})
		_ = rw.Close()
		_ = cr.Close()
		r.exit <- code
	}()

	var o relayOpts
	if len(opts) > 0 {
		o = opts[0]
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "stock-client", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			r.elicited <- req.Params.Message
			if o.onElicit != nil {
				o.onElicit()
			}
			if !accept {
				return &mcp.ElicitResult{Action: "decline"}, nil
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}, nil
		},
	})
	cs, err := client.Connect(context.Background(), &mcp.IOTransport{Reader: rr, Writer: cw},
		&mcp.ClientSessionOptions{ProtocolVersion: o.protocol})
	if err != nil {
		t.Fatalf("connect: %v\nrelay:\n%s\nserve:\n%s", err, r.relayLog, r.serveLog)
	}
	r.cs = cs
	t.Cleanup(func() { r.stop() })
	return r
}

// stop closes the client and returns the relay's exit code.
func (r *relayRun) stop() int {
	r.t.Helper()
	if r.stopped {
		return r.code
	}
	r.stopped = true
	_ = r.cs.Close()
	select {
	case r.code = <-r.exit:
	case <-time.After(10 * time.Second):
		r.t.Fatalf("the relay did not end\nrelay:\n%s", r.relayLog)
	}
	return r.code
}

func (r *relayRun) call(tool string, args map[string]any) *mcp.CallToolResult {
	r.t.Helper()
	res, err := r.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		r.t.Fatalf("%s: %v\nrelay:\n%s", tool, err, r.relayLog)
	}
	return res
}

// send sends through the relay once the server holds the (fake)
// connection: it is published just after the server takes the connection
// lock, so a call made in between is retried.
func (r *relayRun) send(to, text string) *mcp.CallToolResult {
	r.t.Helper()
	select {
	case <-r.connected:
	case <-time.After(10 * time.Second):
		r.t.Fatal("the server never connected")
	}
	for i := 0; ; i++ {
		res := r.call(profile.ToolSendMessage, map[string]any{"to": to, "text": text})
		if !strings.Contains(resultText(res), "not connected right now") || i == 100 {
			return res
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func resultText(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func decisionCode(res *mcp.CallToolResult) string {
	d, _ := res.Meta[profile.MetaDecision].(map[string]any)
	code, _ := d["code"].(string)
	return code
}

// grantRelayAgent sets up agent bob with a read and a send permission on
// alice, and per-agent permissions required for both.
func grantRelayAgent(t *testing.T) *secHarness {
	t.Helper()
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--send", alice, "--for", "1h"}, "")
	h.must(cmdPolicy, []string{"allow-read", alice})
	h.must(cmdPolicy, []string{"write", "on"})
	h.must(cmdPolicy, []string{"allow-write", alice})
	h.must(cmdPolicy, []string{"authority", "read", "require"})
	h.must(cmdPolicy, []string{"authority", "send", "require"})
	h.setClock(t0.Add(time.Minute))
	return h
}

// TestAgentRunEndToEnd: a stock MCP client, through `warded agent run
// bob`, reads and sends under bob's permissions, the confirmation of the
// send included (the retry carries the request of the first call); a
// call outside them is refused. The relay loads bob's key and nothing
// else: never the owner key or the master key; the server opens no
// credential-store item.
func TestAgentRunEndToEnd(t *testing.T) {
	h := grantRelayAgent(t)
	h.secrets.clearLoads()
	r := startRelay(t, h, "bob", true)

	res := r.call(profile.ToolListChats, map[string]any{})
	if res.IsError || decisionCode(res) != profile.CodeOK || !strings.Contains(resultText(res), alice) {
		t.Fatalf("list_chats: %s %v", resultText(res), res.Meta)
	}
	if res := r.call(profile.ToolGetMessages, map[string]any{"chat_jid": " " + alice + " "}); res.IsError || decisionCode(res) != profile.CodeOK {
		t.Fatalf("get_messages: %s %v", resultText(res), res.Meta)
	}
	// Outside the permission: refused by the gateway.
	res = r.call(profile.ToolGetMessages, map[string]any{"chat_jid": bobChat})
	if !res.IsError || decisionCode(res) == profile.CodeOK || decisionCode(res) == "" {
		t.Fatalf("get_messages outside the permission: %s %v", resultText(res), res.Meta)
	}

	text := "Running 10 min late"
	res = r.send(alice, text)
	if res.IsError || decisionCode(res) != profile.CodeOK {
		t.Fatalf("send_message: %s %v\nrelay:\n%s", resultText(res), res.Meta, r.relayLog)
	}
	if got := r.wa.messages(); len(got) != 1 || got[0] != alice+"\x00"+text {
		t.Fatalf("sent %q", got)
	}
	select {
	case msg := <-r.elicited:
		wantIn(t, msg, text, "Requested by bob · ")
	default:
		t.Fatal("the send was not confirmed")
	}

	if code := r.stop(); code != exitOK {
		t.Fatalf("relay exit %d\nrelay:\n%s\nserve:\n%s", code, r.relayLog, r.serveLog)
	}

	// Custody.
	relayItems, serveItems := r.opened()
	if want := []string{h.agentAccount("bob")}; !slices.Equal(relayItems, want) {
		t.Fatalf("the relay opened %q, want %q", relayItems, want)
	}
	if len(serveItems) != 0 {
		t.Fatalf("the server opened %q", serveItems)
	}
	if n := r.masterLoads.Load(); n != 0 {
		t.Fatalf("the relay opened the master key %d times", n)
	}
	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("the owner key was loaded %d times", n)
	}

	// The relay's log: tools, short ids and codes; never a chat or a text.
	log := r.relayLog.String()
	wantIn(t, log, "warded agent run bob: list_chats: request sha256:", ": OK", "send_message retry: request sha256:")
	for _, bad := range []string{text, "15550000001", "15550000002", "Alice"} {
		if strings.Contains(log, bad) {
			t.Errorf("the relay log holds %q:\n%s", bad, log)
		}
	}

	// The gateway recorded each decision: the send pending, then executed.
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	recs, err := authstore.Decisions(context.Background(), e.st.DB, 0)
	if err != nil {
		t.Fatal(err)
	}
	var outcomes []string
	for _, d := range recs {
		rec, err := evidence.ParseRecord(d.Record)
		if err != nil {
			t.Fatal(err)
		}
		outcomes = append(outcomes, rec.Tool+" "+rec.Outcome)
	}
	for _, want := range []string{"list_chats executed", "get_messages executed", "get_messages refused",
		"send_message pending", "send_message executed"} {
		if !slices.Contains(outcomes, want) {
			t.Errorf("no %q record in %q", want, outcomes)
		}
	}
}

// TestAgentRunDeclined: a declined confirmation sends nothing.
func TestAgentRunDeclined(t *testing.T) {
	h := grantRelayAgent(t)
	r := startRelay(t, h, "bob", false)
	res := r.send(alice, "no")
	if !res.IsError || !strings.Contains(resultText(res), "NOT SENT") || len(r.wa.messages()) != 0 {
		t.Fatalf("declined send: %s", resultText(res))
	}
}

// TestAgentRunRevokeDuringPrompt: the agent is revoked while the human is
// asked to confirm its message; the approval then finds the request
// revoked and nothing is sent (the retry of a multi-round-trip client is
// refused; a single-call confirmation ends NOT SENT at its
// re-verification).
func TestAgentRunRevokeDuringPrompt(t *testing.T) {
	for _, tc := range []struct{ name, protocol, want string }{
		{"multi round-trip", "", ""},
		{"single call", "2025-11-25", "NOT SENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := grantRelayAgent(t)
			var revoked cmdResult
			r := startRelay(t, h, "bob", true, relayOpts{protocol: tc.protocol, onElicit: func() {
				revoked = h.run(cmdAgent, []string{"revoke", "bob", "--status-out", filepath.Join(t.TempDir(), "r.json")})
			}})
			res := r.send(alice, "Running 10 min late")
			if revoked.err != nil {
				t.Fatalf("revoke: %v\n%s", revoked.err, revoked.out)
			}
			if !res.IsError || decisionCode(res) != "E_REVOKED" || len(r.wa.messages()) != 0 ||
				!strings.Contains(resultText(res), tc.want) {
				t.Fatalf("after the revocation: %s %v, sent %q", resultText(res), res.Meta, r.wa.messages())
			}
		})
	}
}

// TestAgentRunWithoutAgent: `agent run` needs no terminal, but an agent
// that exists; its usage errors are usage errors.
func TestAgentRunWithoutAgent(t *testing.T) {
	h := newAuthHarness(t)
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"agent", "run"}, exitUsage, "usage: warded agent run NAME"},
		{[]string{"agent", "run", "a", "b"}, exitUsage, "usage: warded agent run NAME"},
		{[]string{"agent", "run", "Not A Name"}, exitUsage, "not a valid agent name"},
		{[]string{"agent", "run", "nobody"}, exitError, "agent nobody does not exist or was revoked"},
	} {
		c, out := h.cli()
		c.stdinTTY, c.stdoutTTY = false, false
		c.keyStore = func(string) keystore.KeyStore { panic("the relay opened the master key") }
		if code := run(context.Background(), c, tc.args); code != tc.code || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: exit %d, want %d; output:\n%s", tc.args, code, tc.code, out)
		}
	}
}

// TestAgentRunChildStatus: the relay exits with the status of the gateway
// process it started; that process gets the relay's input and its output
// reaches the client.
func TestAgentRunChildStatus(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	old := agentRunStart
	t.Cleanup(func() { agentRunStart = old })
	agentRunStart = func(c *cli) (*relay.Child, error) {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return startProcess(c.errOut, exe, "-test.run=^TestAgentRunHelperProcess$")
	}
	t.Setenv("WARDED_RELAY_HELPER", "3")
	c, _ := h.cli()
	out, errOut := &syncBuffer{}, &syncBuffer{}
	c.out, c.errOut = out, errOut
	c.stdinTTY, c.stdoutTTY = false, false
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	c.in = bufio.NewReader(strings.NewReader(ping))
	if code := run(context.Background(), c, []string{"agent", "run", "bob"}); code != 3 {
		t.Fatalf("exit %d, want 3\n%s", code, errOut)
	}
	if out.String() != ping {
		t.Fatalf("the client got %q, want %q", out, ping)
	}
	wantIn(t, errOut.String(), "warded agent: the gateway exited: exit status 3")
}

// TestAgentRunHelperProcess is the gateway of TestAgentRunChildStatus: it
// echoes its input and exits with the status the test asks for.
func TestAgentRunHelperProcess(t *testing.T) {
	status := os.Getenv("WARDED_RELAY_HELPER")
	if status == "" {
		t.Skip("helper process only")
	}
	_, _ = io.Copy(os.Stdout, os.Stdin)
	code := 0
	_, _ = fmt.Sscan(status, &code)
	os.Exit(code)
}
