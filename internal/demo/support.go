// SPDX-License-Identifier: GPL-3.0-or-later

package demo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// stream is a deterministic byte stream (SHA-256 in counter mode over a
// fixed seed). It stands in for crypto/rand so that every key, nonce, salt
// and code of the scenario is the same on every run. It is for the demo
// only: its output is public.
type stream struct {
	mu   sync.Mutex
	seed [32]byte
	n    uint64
	buf  []byte
}

func newStream(label string) *stream {
	return &stream{seed: sha256.Sum256([]byte("warded-demo/stream/" + label))}
}

func (s *stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range p {
		if len(s.buf) == 0 {
			var b [40]byte
			copy(b[:], s.seed[:])
			binary.BigEndian.PutUint64(b[32:], s.n)
			s.n++
			sum := sha256.Sum256(b[:])
			s.buf = sum[:]
		}
		p[i] = s.buf[0]
		s.buf = s.buf[1:]
	}
	return len(p), nil
}

// code returns a code of n digits.
func (s *stream) code(n int) string {
	var b [8]byte
	_, _ = s.Read(b[:])
	v := binary.BigEndian.Uint64(b[:])
	mod := uint64(1)
	for range n {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", n, v%mod)
}

// clock is the scenario's clock: the gateway's, the agents' and the
// commands'. Only the scenes move it.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// at sets the clock to hh:mm:ss on the day of Start.
func (c *clock) at(hms string) time.Time {
	t, err := time.Parse("15:04:05", hms)
	if err != nil {
		panic("demo: bad time " + hms)
	}
	d := time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute + time.Duration(t.Second())*time.Second
	c.set(Start.Truncate(24 * time.Hour).Add(d))
	return c.now()
}

// transcript collects what the scenario prints. Writes may come from the
// server's goroutine (a dialog) while an agent waits for its result.
type transcript struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (t *transcript) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf.Write(p)
}

func (t *transcript) printf(format string, a ...any) { _, _ = fmt.Fprintf(t, format, a...) }

// len returns the length of the transcript so far.
func (t *transcript) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf.Len()
}

// since returns what was printed after the transcript had length n.
func (t *transcript) since(n int) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf.Bytes()[n:])
}

// bytes returns the transcript with the scenario's directory shown as
// relative paths: files written there are named by their base name only.
func (t *transcript) bytes(dirs ...string) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := bytes.Clone(t.buf.Bytes())
	for _, d := range dirs {
		out = bytes.ReplaceAll(out, []byte(d+string(os.PathSeparator)), nil)
		out = bytes.ReplaceAll(out, []byte(d), []byte("."))
	}
	return out
}

// backend is the fake messaging backend: a wa.Client that never opens a
// connection. Sent messages are stored as the real client stores them;
// Resolve knows the scenario's contacts only.
type backend struct {
	st        *store.Store
	now       func() time.Time
	connected bool
	contacts  map[string]wa.Recipient

	mu   sync.Mutex
	sent int
}

func (b *backend) IsPaired() bool                           { return true }
func (b *backend) Pair(context.Context, func(string)) error { return errors.New("demo: no pairing") }
func (b *backend) Connect(context.Context) error            { return nil }
func (b *backend) Connected() bool                          { return b.connected }
func (b *backend) Logout(context.Context) error             { return errors.New("demo: no logout") }
func (b *backend) Close()                                   {}

func (b *backend) Resolve(_ context.Context, chatOrPhone string) (wa.Recipient, error) {
	jid, err := chatid.Normalize(strings.TrimSpace(chatOrPhone))
	if err != nil {
		return wa.Recipient{}, err
	}
	r, ok := b.contacts[jid]
	if !ok {
		return wa.Recipient{}, fmt.Errorf("%s is not a contact of this scenario", jid)
	}
	return r, nil
}

// Send stores the approved message, as the real client does once it is
// out, and returns its id.
func (b *backend) Send(ctx context.Context, d confirm.ConfirmedDraft) (string, error) {
	if !d.Valid() {
		return "", wa.ErrInvalidDraft
	}
	if !b.connected {
		return "", errors.New("demo: not connected")
	}
	b.mu.Lock()
	b.sent++
	id := fmt.Sprintf("DEMO%04d", b.sent)
	b.mu.Unlock()
	ts := b.now()
	if err := b.st.InsertMessage(ctx, store.Message{ID: id, ChatJID: d.ChatJID(), FromMe: true, Timestamp: ts, Text: d.Text()}); err != nil {
		return "", err
	}
	name := b.contacts[d.ChatJID()].Name
	if err := b.st.UpsertChat(ctx, store.Chat{JID: d.ChatJID(), Name: name, LastMessageAt: ts}); err != nil {
		return "", err
	}
	return id, nil
}

// receive stores an incoming message, as the real client does.
func (b *backend) receive(ctx context.Context, chat, from, text string) error {
	b.mu.Lock()
	b.sent++
	id := fmt.Sprintf("DEMOIN%04d", b.sent)
	b.mu.Unlock()
	ts := b.now()
	c := b.contacts[chat]
	if err := b.st.InsertMessage(ctx, store.Message{ID: id, ChatJID: chat, SenderJID: from, SenderName: b.contacts[from].Name,
		Timestamp: ts, Text: text}); err != nil {
		return err
	}
	return b.st.UpsertChat(ctx, store.Chat{JID: chat, Name: c.Name, IsGroup: c.IsGroup, LastMessageAt: ts})
}

// writeFile writes a new file of the scenario (never over an existing one).
func writeFile(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// prepareDir makes dir an empty directory and returns its absolute path
// with symbolic links resolved.
func prepareDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return "", err
	}
	if len(entries) != 0 {
		return "", fmt.Errorf("%s is not empty: give a new or empty directory", dir)
	}
	return filepath.EvalSymlinks(abs)
}

// copyTree copies the regular files under src into dst (a new directory).
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return writeFile(target, b)
	})
}
