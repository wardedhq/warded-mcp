// SPDX-License-Identifier: GPL-3.0-or-later

package relay

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

const (
	bob   = "15550000002@s.whatsapp.net"
	carol = "15550000003@s.whatsapp.net"
)

// detRand is a deterministic byte source.
type detRand struct {
	mu sync.Mutex
	n  uint64
}

func (d *detRand) Read(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := 0; i < len(p); {
		d.n++
		var ctr [8]byte
		binary.BigEndian.PutUint64(ctr[:], d.n)
		sum := sha256.Sum256(append([]byte("relay-test\x00"), ctr[:]...))
		i += copy(p[i:], sum[:])
	}
	return len(p), nil
}

// syncBuf is a buffer safe for concurrent writes.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

const (
	ownerDID   = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	gatewayDID = "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG"
)

// fixture is an agent with leaves, a relay in front of a scripted gateway
// and the client side of the relay's stdio.
type fixture struct {
	t      *testing.T
	agent  *agentkey.Agent
	path   string
	rand   *detRand
	now    time.Time
	mu     sync.Mutex
	log    *syncBuf
	got    chan []byte // lines the gateway received
	client *io.PipeWriter
	from   *bufio.Reader // what the client receives
	done   chan error
	// reply returns the gateway's answer lines to a received line.
	reply func(line []byte) [][]byte
}

func newFixture(t *testing.T, leaves ...agentkey.Leaf) *fixture {
	t.Helper()
	f := &fixture{t: t, rand: &detRand{}, now: t0.Add(time.Minute), log: &syncBuf{}, got: make(chan []byte, 64)}
	ag, err := agentkey.Create(keystore.NewMemorySecret(), "assistant", ownerDID, gatewayDID, f.rand)
	if err != nil {
		t.Fatal(err)
	}
	f.agent = ag
	f.path = filepath.Join(t.TempDir(), "assistant.leaves")
	if leaves != nil {
		f.writeLeaves(leaves...)
	}
	return f
}

func (f *fixture) writeLeaves(leaves ...agentkey.Leaf) {
	f.t.Helper()
	if err := f.agent.WriteLeaves(f.path, leaves, f.rand); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fixture) setClock(t time.Time) {
	f.mu.Lock()
	f.now = t
	f.mu.Unlock()
}

// start runs the relay in front of a scripted gateway that exits with
// exitErr when its input ends.
func (f *fixture) start(exitErr error, opts ...func(*Config)) {
	f.t.Helper()
	cr, cw := io.Pipe()   // client → relay
	rr, rw := io.Pipe()   // relay → client
	gir, giw := io.Pipe() // relay → gateway
	gor, gow := io.Pipe() // gateway → relay
	gwDone := make(chan error, 1)
	go func() {
		br := bufio.NewReader(gir)
		for {
			line, err := br.ReadBytes('\n')
			if len(line) > 0 {
				f.got <- bytes.Clone(line)
				if f.reply != nil {
					for _, out := range f.reply(line) {
						if _, err := gow.Write(out); err != nil {
							break
						}
					}
				}
			}
			if err != nil {
				_ = gow.Close()
				_, _ = io.Copy(io.Discard, gir)
				gwDone <- exitErr
				return
			}
		}
	}()
	cfg := Config{
		Agent: f.agent, LeavesPath: f.path, In: cr, Out: rw, Log: f.log, Now: f.clock, Rand: f.rand,
		Start: func() (*Child, error) {
			return &Child{Stdin: giw, Stdout: gor, Wait: func() error { return <-gwDone }}, nil
		},
	}
	for _, o := range opts {
		o(&cfg)
	}
	f.client, f.from = cw, bufio.NewReader(rr)
	f.done = make(chan error, 1)
	go func() {
		err := Run(cfg)
		_ = rw.Close()
		f.done <- err
	}()
	f.t.Cleanup(func() {
		_ = cw.Close()
		_ = rr.Close()
	})
}

func (f *fixture) send(line string) {
	f.t.Helper()
	if _, err := io.WriteString(f.client, line); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) received() []byte {
	f.t.Helper()
	select {
	case l := <-f.got:
		return l
	case <-time.After(5 * time.Second):
		f.t.Fatal("the gateway received nothing")
		return nil
	}
}

func (f *fixture) answer() []byte {
	f.t.Helper()
	line, err := f.from.ReadBytes('\n')
	if err != nil {
		f.t.Fatalf("read from the relay: %v", err)
	}
	return line
}

func (f *fixture) close() error {
	f.t.Helper()
	_ = f.client.Close()
	select {
	case err := <-f.done:
		return err
	case <-time.After(5 * time.Second):
		f.t.Fatal("the relay did not end")
		return nil
	}
}

func leaf(id, action string, chats []string, issued int64, from, to time.Time, agreement string) agentkey.Leaf {
	var res []string
	for _, c := range chats {
		res = append(res, "wa:"+c)
	}
	return agentkey.Leaf{ID: id, Action: action, Resources: res, NotBefore: from.Unix(), NotAfter: to.Unix(),
		IssuedAt: issued, Agreement: agreement}
}

func hashID(n int) string { return fmt.Sprintf("sha256:%064x", n) }

// metaOfLine returns the params._meta of a forwarded message.
func metaOfLine(t *testing.T, line []byte) map[string]json.RawMessage {
	t.Helper()
	var msg struct {
		Params struct {
			Meta map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	if err := json.Unmarshal(line, &msg); err != nil {
		t.Fatalf("forwarded line %q: %v", line, err)
	}
	return msg.Params.Meta
}

// requestOf decodes the attached request's payload.
func requestOf(t *testing.T, meta map[string]json.RawMessage) canonical.Value {
	t.Helper()
	raw, ok := meta[profile.MetaRequest]
	if !ok {
		t.Fatalf("no request attached: %v", meta)
	}
	v, err := canonical.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := v.Get("payload")
	return p
}

func member(v canonical.Value, name string) string {
	m, ok := v.Get(name)
	if !ok {
		return ""
	}
	return m.Str
}

func callLine(id any, tool string, args map[string]any, meta map[string]any) string {
	params := map[string]any{"name": tool, "arguments": args}
	if meta != nil {
		params["_meta"] = meta
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
	return string(b) + "\n"
}

// TestRelayStripsAndSigns: every dev.warded/ key a client sends is
// dropped, from any request; a gated call gets the relay's own request,
// naming the covering permission, with the arguments digest the gateway
// will recompute; other metadata is kept.
func TestRelayStripsAndSigns(t *testing.T) {
	sendLeaf := leaf(hashID(1), profile.ActionSend, []string{bob}, 100, t0, t0.Add(time.Hour), "")
	f := newFixture(t, sendLeaf)
	f.start(nil)

	forged := map[string]any{profile.MetaRequest: map[string]any{"payload": "forged"}, "dev.warded/args-salt": "x",
		"dev.warded/other": 1, "progressToken": 7}
	f.send(callLine(1, "send_message", map[string]any{"to": " " + bob + " ", "text": "Running 10 min late"}, forged))
	meta := metaOfLine(t, f.received())
	if _, ok := meta["dev.warded/other"]; ok {
		t.Fatal("a client dev.warded/ key was forwarded")
	}
	if string(meta["progressToken"]) != "7" {
		t.Fatalf("other metadata lost: %v", meta)
	}
	p := requestOf(t, meta)
	var salt string
	if err := json.Unmarshal(meta[profile.MetaArgsSalt], &salt); err != nil {
		t.Fatal(err)
	}
	sb, err := profile.DecodeSalt(salt)
	if err != nil {
		t.Fatal(err)
	}
	args, _ := profile.SendMessageArgs(sb, "Running 10 min late")
	for name, want := range map[string]string{
		"issuer": f.agent.DID(), "server": gatewayDID, "action": profile.ActionSend, "resource": "wa:" + bob,
		"authority": sendLeaf.ID, "args": profile.ArgsDigest(args), "issued_at": "2026-12-10T09:01:00Z",
		"expires_at": "2026-12-10T09:06:00Z",
	} {
		if got := member(p, name); got != want {
			t.Errorf("request %s = %q, want %q", name, got, want)
		}
	}
	if _, ok := p.Get("agreement"); ok {
		t.Error("an unbound permission gave a bound request")
	}

	// A notification and a non-gated call: stripped, nothing attached.
	f.send(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"_meta":{"dev.warded/request":1},"progress":1}}` + "\n")
	if m := metaOfLine(t, f.received()); len(m) != 0 {
		t.Fatalf("notification meta %v", m)
	}
	f.send(callLine(2, "list_contacts", map[string]any{}, map[string]any{profile.MetaRequest: "x"}))
	if m := metaOfLine(t, f.received()); len(m) != 0 {
		t.Fatalf("ungated call meta %v", m)
	}
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
}

// TestRelayPassesBytes: a line the relay does not rewrite reaches the
// other side byte for byte, both ways; a batch is handled element by
// element.
func TestRelayPassesBytes(t *testing.T) {
	readLeaf := leaf(hashID(2), profile.ActionRead, []string{bob}, 100, t0, t0.Add(time.Hour), "")
	f := newFixture(t, readLeaf)
	serverLine := `{"jsonrpc":"2.0", "id":9,  "result":{"tools":[]}}` + "\n"
	f.reply = func(line []byte) [][]byte {
		if bytes.Contains(line, []byte(`"tools/list"`)) {
			return [][]byte{[]byte(serverLine)}
		}
		return nil
	}
	f.start(nil)
	odd := `{ "jsonrpc" : "2.0", "id" : 9, "method" : "tools/list", "params" : { "_meta" : { "progressToken" : "é\u00e9" } } }` + "\n"
	f.send(odd)
	if got := f.received(); string(got) != odd {
		t.Fatalf("forwarded %q, want %q", got, odd)
	}
	if got := f.answer(); string(got) != serverLine {
		t.Fatalf("client got %q, want %q", got, serverLine)
	}
	// A batch: the gated call is rewritten, the other element kept.
	batch := `[{"jsonrpc":"2.0","id":3,"method":"ping"},` + strings.TrimSuffix(callLine(4, "get_messages",
		map[string]any{"chat_jid": bob}, nil), "\n") + "]\n"
	f.send(batch)
	var elems []json.RawMessage
	if err := json.Unmarshal(f.received(), &elems); err != nil || len(elems) != 2 {
		t.Fatalf("batch: %v %d", err, len(elems))
	}
	if string(elems[0]) != `{"jsonrpc":"2.0","id":3,"method":"ping"}` {
		t.Fatalf("batch element 0: %s", elems[0])
	}
	p := requestOf(t, metaOfLine(t, elems[1]))
	if member(p, "resource") != "wa:"+bob || member(p, "authority") != readLeaf.ID {
		t.Fatalf("batch element 1 request: %s", canonical.Encode(p))
	}
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
}

// inputRequired is a gateway result asking for the user's input.
func inputRequired(id json.RawMessage, state string) []byte {
	return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"content":[],"inputRequests":{"c":{"method":"elicitation/create"}},`+
		`"requestState":%q,"resultType":"input_required","_meta":{"dev.warded/decision":{"code":"OK","record":"r"}}}}`, id, state) + "\n")
}

func idOf(line []byte) json.RawMessage {
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(line, &m)
	return m.ID
}

// TestRelayRetryReattaches: a retry carrying a cached request state gets
// the exact request and salt of its first presentation; an unknown state
// gets a new request; the cache holds at most 32 states and drops them at
// expires_at + 60 s.
func TestRelayRetryReattaches(t *testing.T) {
	sendLeaf := leaf(hashID(1), profile.ActionSend, []string{bob}, 100, t0, t0.Add(time.Hour), "")
	f := newFixture(t, sendLeaf)
	n := 0
	f.reply = func(line []byte) [][]byte {
		var m struct {
			Params struct {
				RequestState string `json:"requestState"`
			} `json:"params"`
		}
		_ = json.Unmarshal(line, &m)
		if m.Params.RequestState != "" {
			return [][]byte{[]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}`+"\n", idOf(line)))}
		}
		n++
		return [][]byte{inputRequired(idOf(line), fmt.Sprintf("state-%d", n))}
	}
	f.start(nil)
	args := map[string]any{"to": bob, "text": "hello"}
	f.send(callLine("a", "send_message", args, nil))
	first := metaOfLine(t, f.received())
	f.answer()
	retry := func(id any, state string) map[string]json.RawMessage {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{
			"name": "send_message", "arguments": args, "requestState": state, "inputResponses": map[string]any{"c": map[string]any{}},
			"_meta": map[string]any{profile.MetaRequest: "forged"}}})
		f.send(string(b) + "\n")
		m := metaOfLine(t, f.received())
		f.answer()
		return m
	}
	again := retry("b", "state-1")
	for _, k := range []string{profile.MetaRequest, profile.MetaArgsSalt} {
		if string(again[k]) != string(first[k]) {
			t.Fatalf("retry %s = %s, want %s", k, again[k], first[k])
		}
	}
	// Unknown state: a new request.
	other := retry("c", "state-unknown")
	if string(other[profile.MetaRequest]) == string(first[profile.MetaRequest]) {
		t.Fatal("an unknown state re-attached a cached request")
	}
	// 33 more pending calls evict state-1 (32 states at most).
	for i := 0; i < 33; i++ {
		f.send(callLine(100+i, "send_message", args, nil))
		f.received()
		f.answer()
	}
	if evicted := retry("d", "state-1"); string(evicted[profile.MetaRequest]) == string(first[profile.MetaRequest]) {
		t.Fatal("the cache keeps more than 32 states")
	}
	// The newest state is kept until expires_at + 60 s, not after.
	newest := fmt.Sprintf("state-%d", n)
	exp := f.clock().Add(profile.RequestLifetime + profile.ReplayAllowance)
	f.setClock(exp.Add(-time.Second))
	f.send(callLine(500, "send_message", args, nil)) // a new pending state, so that the kept one is not the last one
	f.received()
	f.answer()
	kept := retry("e", newest)
	f.setClock(exp)
	dropped := retry("f", newest)
	if string(kept[profile.MetaRequest]) == string(dropped[profile.MetaRequest]) {
		t.Fatal("a state outlived expires_at + 60 s")
	}
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
}

// TestRelayPick: the covering permission, the most recent first; then the
// closest one, so that the refusal is informative; none without leaves.
func TestRelayPick(t *testing.T) {
	now := t0.Add(30 * time.Minute)
	readOld := leaf(hashID(1), profile.ActionRead, []string{bob}, 10, t0, t0.Add(time.Hour), "")
	readNew := leaf(hashID(2), profile.ActionRead, []string{bob, carol}, 20, t0, t0.Add(time.Hour), "")
	sendBob := leaf(hashID(3), profile.ActionSend, []string{bob}, 30, t0, t0.Add(time.Hour), "")
	expired := leaf(hashID(4), profile.ActionSend, []string{carol}, 40, t0.Add(-2*time.Hour), t0.Add(-time.Hour), "")
	expiredOld := leaf(hashID(5), profile.ActionRead, []string{carol}, 5, t0.Add(-2*time.Hour), t0.Add(-time.Hour), "")
	future := leaf(hashID(6), profile.ActionSend, []string{carol}, 50, now.Add(time.Hour), now.Add(2*time.Hour), "")
	f := newFixture(t, readOld, readNew, sendBob, expired, expiredOld, future)
	s := leafSet{path: f.path}
	nolog := func(string, ...any) {}
	for _, tc := range []struct {
		name, action, resource, want string
	}{
		{"covering, most recent", profile.ActionRead, "wa:" + bob, readNew.ID},
		{"covering, only one", profile.ActionRead, "wa:" + carol, readNew.ID},
		{"set operation", profile.ActionRead, "", readNew.ID},
		{"send covering", profile.ActionSend, "wa:" + bob, sendBob.ID},
		{"send not covered: same action, unexpired", profile.ActionSend, "wa:" + carol, future.ID},
	} {
		got, ok := s.pick(f.agent, tc.action, tc.resource, now, nolog)
		if !ok || got.ID != tc.want {
			t.Errorf("%s: picked %s (%v), want %s", tc.name, got.ID, ok, tc.want)
		}
	}
	// Only expired leaves: the most recently issued.
	f.writeLeaves(expired, expiredOld)
	if got, _ := s.pick(f.agent, profile.ActionRead, "wa:"+bob, now, nolog); got.ID != expired.ID {
		t.Errorf("expired: picked %s, want %s", got.ID, expired.ID)
	}
	// Any unexpired one before an expired one of the same action.
	f.writeLeaves(expiredOld, sendBob)
	if got, _ := s.pick(f.agent, profile.ActionRead, "wa:"+bob, now, nolog); got.ID != sendBob.ID {
		t.Errorf("unexpired other action: picked %s, want %s", got.ID, sendBob.ID)
	}
	// No leaves.
	f.writeLeaves()
	if _, ok := s.pick(f.agent, profile.ActionRead, "", now, nolog); ok {
		t.Error("picked a leaf from an empty list")
	}
}

// TestRelayLeavesFile: the file is re-read when it changes; a tampered
// file is no permission (the call carries no request), and is said once.
func TestRelayLeavesFile(t *testing.T) {
	readLeaf := leaf(hashID(2), profile.ActionRead, []string{bob}, 100, t0, t0.Add(time.Hour), "")
	f := newFixture(t)
	f.start(nil)
	f.send(callLine(1, "list_chats", map[string]any{}, nil))
	if m := metaOfLine(t, f.received()); len(m) != 0 {
		t.Fatalf("a request without permissions: %v", m)
	}
	f.writeLeaves(readLeaf)
	f.send(callLine(2, "list_chats", map[string]any{}, nil))
	if p := requestOf(t, metaOfLine(t, f.received())); member(p, "authority") != readLeaf.ID {
		t.Fatal("the new leaves file was not read")
	}
	// Tampered: no request.
	if err := writeFile(f.path, []byte("garbage that is long enough to be a nonce and a tag........")); err != nil {
		t.Fatal(err)
	}
	f.send(callLine(3, "list_chats", map[string]any{}, nil))
	if m := metaOfLine(t, f.received()); len(m) != 0 {
		t.Fatalf("a request from a tampered file: %v", m)
	}
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.log.String(), "unreadable or was modified") {
		t.Fatalf("log:\n%s", f.log.String())
	}
}

// TestRelayBoundLeaf: a permission bound to an agreement gives a request
// naming the agreement.
func TestRelayBoundLeaf(t *testing.T) {
	v := hashID(77)
	f := newFixture(t, leaf(hashID(1), profile.ActionSend, []string{bob}, 100, t0, t0.Add(time.Hour), v))
	f.start(nil)
	f.send(callLine(1, "send_message", map[string]any{"to": bob, "text": "x"}, nil))
	if p := requestOf(t, metaOfLine(t, f.received())); member(p, "agreement") != v {
		t.Fatalf("bound request: %s", canonical.Encode(p))
	}
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
}

// TestRelayLongLine: a message longer than the cap ends the session.
func TestRelayLongLine(t *testing.T) {
	f := newFixture(t)
	f.start(nil, func(c *Config) { c.maxLine = 1024 })
	// Written from another goroutine: the relay stops reading mid-line.
	go func() { _, _ = io.WriteString(f.client, strings.Repeat("a", 2048)+"\n") }()
	select {
	case err := <-f.done:
		if !errors.Is(err, ErrLineTooLong) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the relay did not end")
	}
}

// TestRelayChildExit: the relay ends with the gateway's exit error.
func TestRelayChildExit(t *testing.T) {
	f := newFixture(t)
	crash := errors.New("exit status 3")
	f.start(crash)
	err := f.close()
	var ee *ExitError
	if !errors.As(err, &ee) || !errors.Is(err, crash) {
		t.Fatalf("err = %v", err)
	}
	// A start failure is reported.
	err = Run(Config{Agent: f.agent, In: strings.NewReader(""), Out: io.Discard, Now: time.Now, Rand: f.rand,
		Start: func() (*Child, error) { return nil, errors.New("no executable") }})
	if err == nil || !strings.Contains(err.Error(), "no executable") {
		t.Fatalf("start failure: %v", err)
	}
}

// TestRelayLogs: the log names the tool, short ids and the decision code,
// never the text, the chat or the salt.
func TestRelayLogs(t *testing.T) {
	sendLeaf := leaf(hashID(1), profile.ActionSend, []string{bob}, 100, t0, t0.Add(time.Hour), "")
	f := newFixture(t, sendLeaf)
	f.reply = func(line []byte) [][]byte {
		return [][]byte{[]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"NOT ALLOWED"}],`+
			`"isError":true,"_meta":{"dev.warded/decision":{"code":"E_SCOPE","record":"sha256:x"}}}}`+"\n", idOf(line)))}
	}
	f.start(nil)
	f.send(callLine(1, "send_message", map[string]any{"to": bob, "text": "secret plans"}, nil))
	meta := metaOfLine(t, f.received())
	f.answer()
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
	var salt string
	_ = json.Unmarshal(meta[profile.MetaArgsSalt], &salt)
	log := f.log.String()
	for _, bad := range []string{"secret plans", bob, salt, "15550000002"} {
		if strings.Contains(log, bad) {
			t.Errorf("the log holds %q:\n%s", bad, log)
		}
	}
	for _, want := range []string{"send_message: request sha256:", "(permission sha256:00000000)", ": E_SCOPE"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log lacks %q:\n%s", want, log)
		}
	}
}

// TestRelaySignals: signals reach the gateway.
func TestRelaySignals(t *testing.T) {
	f := newFixture(t)
	osSigs := make(chan os.Signal, 1)
	got := make(chan string, 1)
	f.start(nil, func(c *Config) {
		start := c.Start
		c.Start = func() (*Child, error) {
			ch, err := start()
			if err == nil {
				ch.Signal = func(s os.Signal) error { got <- s.String(); return nil }
			}
			return ch, err
		}
		c.Signals = osSigs
	})
	osSigs <- fakeSignal("terminated")
	select {
	case s := <-got:
		if s != "terminated" {
			t.Fatalf("signal %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the signal was not forwarded")
	}
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
}

// fakeSignal is a signal for tests.
type fakeSignal string

func (s fakeSignal) String() string { return string(s) }

func (fakeSignal) Signal() {}

func writeFile(path string, b []byte) error { return os.WriteFile(path, b, 0o600) }
