// SPDX-License-Identifier: GPL-3.0-or-later

// Package relay is the stdio relay of one AI agent (`warded agent run
// NAME`): it starts `warded serve` as a child process, forwards the
// newline-delimited JSON-RPC messages of the MCP stdio transport both
// ways, and attaches to each gated tool call a warded/0.7 request signed
// with the agent's key (RFC-0007), naming one of the permissions the agent
// holds.
//
// The relay holds the agent's key and nothing else: it never loads the
// owner key or the master key, never opens the database, and decides
// nothing. The gateway checks every request against what it holds itself;
// the relay only lets a stock MCP client present one. It is least
// authority, not isolation: any program running as the same user can
// start it.
package relay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// MaxLine is the longest JSON-RPC message the relay forwards, in bytes:
// a longer one ends the session.
const MaxLine = 32 << 20

// maxInFlight bounds the tool calls awaiting their result.
const maxInFlight = 256

// ErrLineTooLong means a message exceeded MaxLine.
var ErrLineTooLong = errors.New("relay: a JSON-RPC message is longer than 32 MiB; the session is ended")

// Child is the gateway process the relay fronts.
type Child struct {
	Stdin  io.WriteCloser // the gateway's standard input
	Stdout io.Reader      // the gateway's standard output
	// Wait waits for the gateway to exit, once its output has been read
	// to the end, and returns its exit error.
	Wait func() error
	// Signal forwards a signal to the gateway (nil: not supported).
	Signal func(os.Signal) error
}

// Config is what the relay needs.
type Config struct {
	Agent *agentkey.Agent
	// LeavesPath is the agent's leaves file (its permissions), re-read
	// whenever it changes.
	LeavesPath string
	// Start starts the gateway (`warded serve`).
	Start func() (*Child, error)
	In    io.Reader // from the MCP client
	Out   io.Writer // to the MCP client
	// Log receives one line per gated call (nil: discarded). It never
	// holds message text, chats or salts.
	Log     io.Writer
	Signals <-chan os.Signal // forwarded to the gateway
	Now     func() time.Time
	Rand    io.Reader

	maxLine int // tests: a smaller MaxLine
}

// ExitError is the gateway's own exit error: the relay exits with its
// status.
type ExitError struct{ Err error }

func (e *ExitError) Error() string { return "the gateway exited: " + e.Err.Error() }

func (e *ExitError) Unwrap() error { return e.Err }

// entry is a signed request attached to a call.
type entry struct {
	request []byte // canonical envelope
	salt    string // b64url, sends only
	id      string // request_id
	leaf    string
	tool    string
	expires time.Time
	retry   bool
}

type relay struct {
	cfg     Config
	log     io.Writer
	maxLine int

	mu       sync.Mutex
	leaves   leafSet
	inFlight map[string]entry // JSON-RPC id → the request attached
	order    []string         // in-flight ids, oldest first
	cache    map[string]entry // request state → the request it is pending for
	states   []string         // cached states, oldest first
}

// Run relays between cfg.In/cfg.Out and a gateway started with cfg.Start,
// until the gateway exits. It returns an *ExitError when the gateway
// exits with an error, ErrLineTooLong when a message is too long, and the
// error of a failed read or write otherwise.
func Run(cfg Config) error {
	if cfg.Agent == nil || cfg.Start == nil || cfg.In == nil || cfg.Out == nil || cfg.Now == nil || cfg.Rand == nil {
		return errors.New("relay: incomplete configuration")
	}
	r := &relay{cfg: cfg, log: cfg.Log, inFlight: map[string]entry{}, cache: map[string]entry{}, maxLine: cfg.maxLine}
	if r.log == nil {
		r.log = io.Discard
	}
	if r.maxLine <= 0 {
		r.maxLine = MaxLine
	}
	r.leaves.path = cfg.LeavesPath
	child, err := cfg.Start()
	if err != nil {
		return fmt.Errorf("relay: start the gateway: %w", err)
	}
	stop := make(chan struct{})
	defer close(stop)
	if cfg.Signals != nil && child.Signal != nil {
		go func() {
			for {
				select {
				case s := <-cfg.Signals:
					_ = child.Signal(s)
				case <-stop:
					return
				}
			}
		}()
	}
	clientErr := make(chan error, 1)
	var closeOnce sync.Once
	closeChild := func() { closeOnce.Do(func() { _ = child.Stdin.Close() }) }
	go func() {
		err := r.clientToServer(cfg.In, child.Stdin)
		// The client is gone (or broke the framing): the gateway ends
		// when its input ends.
		closeChild()
		clientErr <- err
	}()
	serverErr := r.serverToClient(child.Stdout, cfg.Out)
	if serverErr != nil {
		// Stop the gateway, and drain its output so that it can exit.
		closeChild()
		_, _ = io.Copy(io.Discard, child.Stdout)
	}
	waitErr := child.Wait()
	var cErr error
	select {
	case cErr = <-clientErr:
	default:
	}
	switch {
	case cErr != nil:
		return cErr
	case serverErr != nil:
		return serverErr
	case waitErr != nil:
		return &ExitError{Err: waitErr}
	}
	return nil
}

// readLine reads one message, its newline included. At the end of the
// input it returns the last bytes, if any, with io.EOF.
func readLine(br *bufio.Reader, maxLine int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) > maxLine {
			return nil, ErrLineTooLong
		}
		line = append(line, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return line, err
	}
}

func (r *relay) clientToServer(in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(br, r.maxLine)
		if len(line) > 0 {
			if _, werr := out.Write(r.fromClient(line)); werr != nil {
				return nil // the gateway is gone; its exit decides
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (r *relay) serverToClient(in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(br, r.maxLine)
		if len(line) > 0 {
			// Inspect first: a cached request state must be known before
			// the client can retry with it.
			r.fromServer(line)
			if _, werr := out.Write(line); werr != nil {
				return fmt.Errorf("relay: write to the client: %w", werr)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// fromClient returns the line to forward to the gateway: the same bytes,
// unless a message's request metadata was rewritten.
func (r *relay) fromClient(line []byte) []byte {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return line
	}
	if trimmed[0] == '[' {
		var elems []json.RawMessage
		if json.Unmarshal(trimmed, &elems) != nil {
			return line
		}
		changed := false
		for i, e := range elems {
			if out, ok := r.clientMessage(e); ok {
				elems[i], changed = out, true
			}
		}
		if !changed {
			return line
		}
		b, err := json.Marshal(elems)
		if err != nil {
			return line
		}
		return append(b, '\n')
	}
	out, ok := r.clientMessage(trimmed)
	if !ok {
		return line
	}
	return append(out, '\n')
}

// clientMessage rewrites one message from the client: every dev.warded/
// metadata key is removed, and a gated tools/call gets a signed request.
// It reports false when the message is to be forwarded unchanged.
func (r *relay) clientMessage(raw []byte) ([]byte, bool) {
	var msg map[string]json.RawMessage
	if json.Unmarshal(raw, &msg) != nil || msg == nil {
		return nil, false
	}
	var method string
	if m, ok := msg["method"]; !ok || json.Unmarshal(m, &method) != nil {
		return nil, false // a response, or not JSON-RPC
	}
	pr, ok := msg["params"]
	if !ok {
		return nil, false
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(pr, &params) != nil || params == nil {
		return nil, false
	}
	meta, metaOK := metaOf(params)
	changed := false
	for k := range meta {
		if strings.HasPrefix(k, "dev.warded/") {
			delete(meta, k)
			changed = true
		}
	}
	if method == "tools/call" && metaOK {
		if id, ok := msg["id"]; ok && r.attach(id, params, meta) {
			changed = true
		}
	}
	if !changed {
		return nil, false
	}
	if !metaOK {
		return nil, false // cannot happen: nothing was stripped
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return nil, false
	}
	params["_meta"] = b
	if msg["params"], err = json.Marshal(params); err != nil {
		return nil, false
	}
	out, err := json.Marshal(msg)
	if err != nil {
		return nil, false
	}
	return out, true
}

// metaOf returns the params' _meta object (an empty one when absent), and
// false when _meta is present but not an object.
func metaOf(params map[string]json.RawMessage) (map[string]json.RawMessage, bool) {
	raw, ok := params["_meta"]
	if !ok || string(bytes.TrimSpace(raw)) == "null" {
		return map[string]json.RawMessage{}, true
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(raw, &meta) != nil || meta == nil {
		return nil, false
	}
	return meta, true
}

// attach adds the signed request of a tools/call to meta, if the tool is
// gated: the request cached for the call's request state (a retry), or a
// new one under the best permission held. It reports whether meta changed.
func (r *relay) attach(id json.RawMessage, params, meta map[string]json.RawMessage) bool {
	var tool string
	if json.Unmarshal(params["name"], &tool) != nil {
		return false
	}
	action, ok := profile.ActionOf(tool)
	if !ok {
		return false
	}
	now := r.cfg.Now()
	var state string
	if raw, ok := params["requestState"]; ok {
		_ = json.Unmarshal(raw, &state)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if state != "" {
		if e, ok := r.cachedLocked(state, now); ok {
			e.retry = true
			r.setMeta(meta, e)
			r.trackLocked(id, e)
			r.logf("%s retry: request %s (permission %s)", tool, short(e.id), short(e.leaf))
			return true
		}
	}
	c, ok := callOf(tool, params["arguments"], r.cfg.Rand)
	if !ok {
		r.logf("%s: arguments not understood, no request attached", tool)
		return false
	}
	c.Action = action
	leaf, ok := r.leaves.pick(r.cfg.Agent, action, c.Resource, now, r.logf)
	if !ok {
		r.logf("%s: no permission held, no request attached", tool)
		return false
	}
	c.Leaf = leaf
	sr, err := r.cfg.Agent.SignRequest(c.Call, now, r.cfg.Rand)
	if err != nil {
		r.logf("%s: cannot sign (%v), no request attached", tool, err)
		return false
	}
	e := entry{request: canonical.Encode(sr.Envelope), salt: c.salt, id: sr.ID, leaf: leaf.ID, tool: tool, expires: sr.ExpiresAt}
	r.setMeta(meta, e)
	r.trackLocked(id, e)
	r.logf("%s: request %s (permission %s)", tool, short(e.id), short(e.leaf))
	return true
}

func (r *relay) setMeta(meta map[string]json.RawMessage, e entry) {
	meta[profile.MetaRequest] = bytes.Clone(e.request)
	if e.salt != "" {
		b, _ := json.Marshal(e.salt)
		meta[profile.MetaArgsSalt] = b
	}
}

func (r *relay) trackLocked(id json.RawMessage, e entry) {
	k := idKey(id)
	if _, ok := r.inFlight[k]; !ok {
		r.order = append(r.order, k)
	}
	r.inFlight[k] = e
	for len(r.order) > maxInFlight {
		delete(r.inFlight, r.order[0])
		r.order = r.order[1:]
	}
}

// cachedLocked returns the request cached for state, unless it has been
// used up (expires_at + the replay allowance).
func (r *relay) cachedLocked(state string, now time.Time) (entry, bool) {
	e, ok := r.cache[state]
	if !ok {
		return entry{}, false
	}
	if !now.Before(e.expires.Add(profile.ReplayAllowance)) {
		r.dropStateLocked(state)
		return entry{}, false
	}
	return e, true
}

func (r *relay) dropStateLocked(state string) {
	delete(r.cache, state)
	for i, s := range r.states {
		if s == state {
			r.states = append(r.states[:i:i], r.states[i+1:]...)
			break
		}
	}
}

// cacheLocked remembers the request a call is pending for, under the
// request state its retry will carry.
func (r *relay) cacheLocked(state string, e entry, now time.Time) {
	for _, s := range append([]string(nil), r.states...) {
		if c := r.cache[s]; !now.Before(c.expires.Add(profile.ReplayAllowance)) {
			r.dropStateLocked(s)
		}
	}
	if _, ok := r.cache[state]; !ok {
		r.states = append(r.states, state)
	}
	e.retry = false
	r.cache[state] = e
	for len(r.states) > profile.RelayCacheSize {
		delete(r.cache, r.states[0])
		r.states = r.states[1:]
	}
}

// fromServer inspects a line from the gateway (it is forwarded unchanged).
func (r *relay) fromServer(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] == '[' {
		var elems []json.RawMessage
		if json.Unmarshal(trimmed, &elems) != nil {
			return
		}
		for _, e := range elems {
			r.serverMessage(e)
		}
		return
	}
	r.serverMessage(trimmed)
}

// serverMessage notes the result of a call the relay attached a request
// to: a result asking for input caches the request for its retry.
func (r *relay) serverMessage(raw []byte) {
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method *string         `json:"method"`
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(raw, &msg) != nil || msg.Method != nil || msg.ID == nil {
		return
	}
	k := idKey(msg.ID)
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.inFlight[k]
	if !ok {
		return
	}
	delete(r.inFlight, k)
	for i, o := range r.order {
		if o == k {
			r.order = append(r.order[:i:i], r.order[i+1:]...)
			break
		}
	}
	var res struct {
		InputRequests map[string]json.RawMessage `json:"inputRequests"`
		RequestState  string                     `json:"requestState"`
		Meta          map[string]json.RawMessage `json:"_meta"`
	}
	if msg.Result == nil || json.Unmarshal(msg.Result, &res) != nil {
		r.logf("%s: request %s: error response", e.tool, short(e.id))
		return
	}
	code := "no decision"
	var d struct {
		Code string `json:"code"`
	}
	if raw, ok := res.Meta[profile.MetaDecision]; ok && json.Unmarshal(raw, &d) == nil && codeLike(d.Code) {
		code = d.Code
	}
	if len(res.InputRequests) > 0 && res.RequestState != "" {
		r.cacheLocked(res.RequestState, e, r.cfg.Now())
		code += ", waiting for the user"
	}
	r.logf("%s: request %s: %s", e.tool, short(e.id), code)
}

// codeLike reports whether s looks like a decision code (OK or E_…), so
// that the log never echoes anything else.
func codeLike(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, c := range s {
		if (c < 'A' || c > 'Z') && c != '_' {
			return false
		}
	}
	return true
}

func (r *relay) logf(format string, a ...any) {
	fmt.Fprintf(r.log, "warded agent run %s: %s\n", r.cfg.Agent.Name(), fmt.Sprintf(format, a...))
}

// idKey normalizes a JSON-RPC id (a string or a number).
func idKey(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return "s:" + s
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		if i, err := n.Int64(); err == nil {
			return "n:" + strconv.FormatInt(i, 10)
		}
		return "n:" + n.String()
	}
	return "r:" + string(bytes.TrimSpace(raw))
}

// short abbreviates a hashref: sha256:1a2b3c4d.
func short(id string) string {
	if rest, ok := strings.CutPrefix(id, "sha256:"); ok && len(rest) >= 8 {
		return "sha256:" + rest[:8]
	}
	if id == "" {
		return "-"
	}
	return "?"
}

// call is what a request is signed for.
type call struct {
	agentkey.Call
	salt string
}

// callOf computes the resource and the arguments object of a tool call,
// as the gateway will (profile 1): the chat or recipient normalized, the
// arguments with a fresh salt for a send. Arguments the relay cannot
// read get no request.
func callOf(tool string, raw json.RawMessage, rnd io.Reader) (call, bool) {
	var in struct {
		ChatJID string `json:"chat_jid"`
		To      string `json:"to"`
		Text    string `json:"text"`
	}
	if len(raw) != 0 && string(bytes.TrimSpace(raw)) != "null" {
		if json.Unmarshal(raw, &in) != nil {
			return call{}, false
		}
	}
	var (
		c   call
		err error
	)
	target := func(s string) (string, bool) {
		jid, err := chatid.Normalize(strings.TrimSpace(s))
		if err != nil {
			return "", false
		}
		c.Resource = chatid.Resource(jid)
		return jid, true
	}
	switch tool {
	case profile.ToolListChats:
		c.Args = profile.ListChatsArgs()
	case profile.ToolGetMessages:
		jid, ok := target(in.ChatJID)
		if !ok {
			return call{}, false
		}
		c.Args, err = profile.GetMessagesArgs(jid)
	case profile.ToolSearchMessages:
		jid := ""
		if strings.TrimSpace(in.ChatJID) != "" {
			var ok bool
			if jid, ok = target(in.ChatJID); !ok {
				return call{}, false
			}
		}
		c.Args, err = profile.SearchMessagesArgs(jid)
	case profile.ToolSendMessage:
		if _, ok := target(in.To); !ok {
			return call{}, false
		}
		salt := make([]byte, profile.SaltSize)
		if _, err := io.ReadFull(rnd, salt); err != nil {
			return call{}, false
		}
		c.salt = profile.EncodeSalt(salt)
		c.Args, err = profile.SendMessageArgs(salt, in.Text)
	default:
		return call{}, false
	}
	if err != nil {
		return call{}, false
	}
	return c, true
}
