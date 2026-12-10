// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded-mcp/internal/wa"
	"github.com/wardedhq/warded/protocol/canonical"
)

// syncBuffer is a bytes.Buffer safe for the server's goroutines.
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

// serveInProcess runs cmdServe with c over an in-memory transport and
// without a WhatsApp connection, and returns a client session and a
// function that stops the server and returns its error.
func serveInProcess(t *testing.T, c *cli) (*mcp.ClientSession, func() error) {
	t.Helper()
	sT, cT := mcp.NewInMemoryTransports()
	oldT, oldC := serveTransport, serveConnect
	serveTransport = func(zerolog.Logger) (mcp.Transport, func()) { return sT, func() {} }
	serveConnect = func(context.Context, *env, config, func() time.Time, zerolog.Logger) wa.Client { return nil }
	t.Cleanup(func() { serveTransport, serveConnect = oldT, oldC })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cmdServe(ctx, c, nil) }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil).Connect(ctx, cT, nil)
	if err != nil {
		cancel()
		t.Fatalf("connect: %v (server: %v)", err, <-done)
	}
	stopped := false
	stop := func() error {
		if stopped {
			return nil
		}
		stopped = true
		_ = cs.Close()
		cancel()
		return <-done
	}
	t.Cleanup(func() { _ = stop() })
	return cs, stop
}

// TestServeNeverLoadsOwnerKey is the runtime custody test of `warded
// serve`: with per-agent permissions required, it refuses a call without a
// signed request, serves one with it, and never opens a credential-store
// item (the owner key above all).
func TestServeNeverLoadsOwnerKey(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}, "")
	h.must(cmdPolicy, []string{"allow-read", alice})
	h.must(cmdPolicy, []string{"authority", "read", "require"})
	leaf := h.leaf("bob", profile.ActionRead, alice)
	at := t0.Add(time.Minute)
	h.setClock(at)

	// What bob's relay would attach.
	ag, err := agentkey.Open(h.secrets.open(h.agentAccount("bob")), "bob")
	if err != nil {
		t.Fatal(err)
	}
	sr, err := ag.SignRequest(agentkey.Call{Leaf: leaf, Action: profile.ActionRead, Args: profile.ListChatsArgs()}, at, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var env any
	if err := json.Unmarshal(canonical.Encode(sr.Envelope), &env); err != nil {
		t.Fatal(err)
	}

	h.secrets.clearLoads()
	c, _ := h.cli()
	logs := &syncBuffer{}
	c.errOut = logs
	var (
		mu     sync.Mutex
		opened []string
	)
	c.secretStore = func(account string) keystore.SecretStore {
		mu.Lock()
		opened = append(opened, account)
		mu.Unlock()
		return h.secrets.open(account)
	}
	cs, stop := serveInProcess(t, c)

	call := func(meta map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Meta: meta, Name: "list_chats", Arguments: map[string]any{}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	textOf := func(res *mcp.CallToolResult) string {
		var b strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				b.WriteString(tc.Text)
			}
		}
		return b.String()
	}
	if ins := cs.InitializeResult().Instructions; !strings.Contains(ins, "Per-agent permissions:") {
		t.Errorf("instructions without the require-mode paragraph:\n%s", ins)
	}
	res := call(nil)
	if !res.IsError || !strings.HasPrefix(textOf(res), "NOT ALLOWED (E_REQ_MISSING): ") {
		t.Fatalf("unsigned call: %s", textOf(res))
	}
	res = call(map[string]any{profile.MetaRequest: env})
	if res.IsError || !strings.Contains(textOf(res), "Alice Example") || strings.Contains(textOf(res), "Bob") ||
		strings.Contains(textOf(res), "Work") {
		t.Fatalf("signed call: %s", textOf(res))
	}
	if d, _ := res.Meta[profile.MetaDecision].(map[string]any); d["code"] != profile.CodeOK || d["request_id"] != sr.ID {
		t.Fatalf("decision %v", res.Meta)
	}
	// Once.
	if res := call(map[string]any{profile.MetaRequest: env}); !res.IsError ||
		!strings.HasPrefix(textOf(res), "NOT ALLOWED (E_REQ_REPLAY): ") {
		t.Fatalf("replayed call: %s", textOf(res))
	}
	if err := stop(); err != nil {
		t.Fatalf("serve: %v\n%s", err, logs.String())
	}

	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("serve loaded the owner key %d times", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(opened) != 0 {
		t.Fatalf("serve opened credential-store items: %v", opened)
	}
	if strings.Contains(logs.String(), "FAILED VERIFICATION") || strings.Contains(logs.String(), "unavailable") {
		t.Fatalf("serve logs:\n%s", logs.String())
	}
}

// TestServeOffModeBuildsQuietGate: without per-agent permissions, serve
// builds its gate silently and serves as before (no decision, no
// require-mode instructions).
func TestServeOffModeBuildsQuietGate(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdPolicy, []string{"allow-read", alice})
	c, _ := h.cli()
	logs := &syncBuffer{}
	c.errOut = logs
	cs, stop := serveInProcess(t, c)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_chats", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("list_chats: %v %v", err, res)
	}
	if _, ok := res.Meta[profile.MetaDecision]; ok {
		t.Fatal("a decision in off mode")
	}
	if strings.Contains(cs.InitializeResult().Instructions, "Per-agent permissions") {
		t.Fatal("require-mode instructions in off mode")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "per-agent") || strings.Contains(logs.String(), "PER-AGENT") {
		t.Fatalf("serve logs:\n%s", logs.String())
	}
}
