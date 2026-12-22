// SPDX-License-Identifier: GPL-3.0-or-later

// Package authcli implements the terminal commands that manage per-agent
// permissions: the owner identity, agents and their permissions (warded/0.7
// resource delegations), statuses signed elsewhere, and the per-agent
// permission modes of the policy. Every input, prompt, dialog, clock and
// random source goes through Env, so that the commands run unchanged in
// tests and in the demo.
//
// These commands are the only way authority enters warded: no MCP tool can
// obtain, change, enroll or revoke it.
package authcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// Env is everything a command needs, as seams.
type Env struct {
	Out  io.Writer
	Now  func() time.Time
	Rand io.Reader
	// Loc is the time zone times are shown in (nil: time.Local).
	Loc *time.Location

	// Secret opens the keychain item of an account (owner and agent keys).
	Secret          func(account string) keystore.SecretStore
	DataDir         string
	PlatformDefault bool
	// Exe is the path of the warded executable, for the lines that show
	// how to configure an AI app ("" prints "warded").
	Exe string

	Store     *store.Store
	Audit     *audit.Log
	Master    []byte // the database master key (authority MAC key, G)
	PolicyKey []byte

	// Approve asks the human to approve a change that gives more authority,
	// in a native dialog whose code never appears in the terminal. It
	// returns nil only on approval.
	Approve func(ctx context.Context, title, body string) error
	// ConfirmCode prints lead followed by ", type the code NNNN: " and
	// requires the code (narrowing changes; it catches mistakes only).
	ConfirmCode func(lead string) error
	// OfferCode is ConfirmCode where an empty answer skips: it returns
	// false, nil on an empty answer.
	OfferCode func(lead string) (bool, error)

	// ChatName returns the display name of a chat ("" when unknown). Names
	// are chosen by third parties: they are shown next to the identifier.
	ChatName func(jid string) string
	// Aliases returns the other identifiers of a chat (phone number and
	// hidden identifier of the same contact).
	Aliases func(jid string) []string
	// FindChats returns the identifiers of the chats named exactly name.
	FindChats func(name string) []string

	// Secrets shows and reads the recovery codes of a did:warded owner
	// held here, in system dialogs (nil: none can be shown, ErrNoDialog).
	Secrets Secrets
	// Fault, in tests only, fails an owner ceremony at a named step, as a
	// crash would there (nil in production).
	Fault func(step string) error
}

func (e *Env) now() time.Time { return e.Now().UTC().Truncate(time.Second) }

func (e *Env) loc() *time.Location {
	if e.Loc != nil {
		return e.Loc
	}
	return time.Local
}

func (e *Env) printf(format string, a ...any) { fmt.Fprintf(e.Out, format, a...) }

func (e *Env) println(a ...any) { fmt.Fprintln(e.Out, a...) }

// authStore opens the authority data.
func (e *Env) authStore() (*authstore.Store, error) {
	return authstore.New(e.Store, e.Audit, e.Master)
}

// gateway returns G.
func (e *Env) gateway() (string, error) { return authstore.GatewayDID(e.Master) }

func (e *Env) ownerSecret() keystore.SecretStore {
	return e.Secret(keystore.OwnerAccountFor(e.DataDir, e.PlatformDefault))
}

func (e *Env) agentSecret(name string) keystore.SecretStore {
	return e.Secret(keystore.AgentAccountFor(e.DataDir, e.PlatformDefault, name))
}

// snapshot returns the verified authority data, or an empty one when the
// install never turned per-agent permissions on.
func (e *Env) snapshot(ctx context.Context, as *authstore.Store) (*authstore.Snapshot, bool, error) {
	ok, err := authstore.Enabled(ctx, e.Store.DB)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return &authstore.Snapshot{Settings: map[string][]byte{}}, false, nil
	}
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return nil, true, explainTamper(err)
	}
	return snap, true, nil
}

func explainTamper(err error) error {
	if errors.Is(err, authstore.ErrTampered) {
		return errors.New("the per-agent permission data in the database failed its integrity check " +
			"(it may have been rolled back or tampered with); nothing was changed. A running server refuses " +
			"every call that needs a permission until this is resolved")
	}
	return err
}

// usageError is a command-line usage error (exit code 2 in cmd/warded).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// IsUsage reports whether err is a usage error.
func IsUsage(err error) bool {
	var u usageError
	return errors.As(err, &u)
}

func usagef(format string, a ...any) error { return usageError{msg: fmt.Sprintf(format, a...)} }

// ParseDuration parses a duration such as 90m, 1h, 7d or 1d12h.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	var days int64
	if i := strings.IndexByte(s, 'd'); i > 0 {
		n, err := strconv.ParseInt(s[:i], 10, 32)
		if err != nil || n < 0 {
			return 0, usagef("invalid duration %q (examples: 30m, 1h, 7d)", s)
		}
		days, s = n, s[i+1:]
	}
	var d time.Duration
	if s != "" {
		v, err := time.ParseDuration(s)
		if err != nil || v < 0 {
			return 0, usagef("invalid duration %q (examples: 30m, 1h, 7d)", s)
		}
		d = v
	}
	total := time.Duration(days)*24*time.Hour + d
	if total <= 0 {
		return 0, usagef("the duration must be positive")
	}
	return total, nil
}

// FormatDuration renders d for humans ("52 min", "7 h 52 min", "6 d").
func FormatDuration(d time.Duration) string {
	d = d.Round(time.Minute)
	if d < time.Minute {
		return "less than a minute"
	}
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	h := d / time.Hour
	m := (d - h*time.Hour) / time.Minute
	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d d", days))
	}
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%d h", h))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%d min", m))
	}
	return strings.Join(parts, " ")
}

// clock renders t: the time of day when it is the same day as now, the
// date and time otherwise.
func (e *Env) clock(t time.Time) string {
	t, n := t.In(e.loc()), e.now().In(e.loc())
	if t.Year() == n.Year() && t.YearDay() == n.YearDay() {
		return t.Format("15:04")
	}
	return t.Format("2006-01-02 15:04")
}

// until renders "until 10:00 today" or "until 2026-12-17 09:00".
func (e *Env) until(t time.Time) string {
	c := e.clock(t)
	if len(c) == 5 {
		return "until " + c + " today"
	}
	return "until " + c
}

// ends renders the end of a window relative to now: "in 52 min (10:00)".
func (e *Env) ends(t time.Time) string {
	if !t.After(e.now()) {
		return "ended " + e.clock(t)
	}
	return fmt.Sprintf("in %s (%s)", FormatDuration(t.Sub(e.now())), e.clock(t))
}

// shortDID abbreviates a DID for tables: did:key:z6Mk…ab.
func shortDID(did string) string {
	for _, p := range []string{"did:key:", "did:warded:"} {
		if rest, ok := strings.CutPrefix(did, p); ok && len(rest) > 8 {
			return p + rest[:4] + "…" + rest[len(rest)-2:]
		}
	}
	return did
}

// shortID abbreviates a hashref: sha256:1a2b3c4d.
func shortID(id string) string {
	if rest, ok := strings.CutPrefix(id, "sha256:"); ok && len(rest) >= 8 {
		return "sha256:" + rest[:8]
	}
	return id
}

func unixTime(n int64) time.Time { return time.Unix(n, 0).UTC() }
