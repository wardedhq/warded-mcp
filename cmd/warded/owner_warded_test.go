// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authcli"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/ownerkey/recovery"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// codeHuman plays the human in front of the secret dialogs: it writes down
// every code shown (by state), types it back, and types the codes it is
// told to when asked for recovery codes.
type codeHuman struct {
	shown     map[int64][]string
	last      string
	answers   []string
	wrongBack int    // type-backs to get wrong
	cancelAt  string // "show", "back" or "enter": cancel that dialog
	none      bool   // no dialog can be shown
	fault     string // the ceremony step that "crashes"
	texts     []string
}

var stateRe = regexp.MustCompile(`state (\d+)`)

var errCrash = errors.New("simulated crash")

func newHuman() *codeHuman { return &codeHuman{shown: map[int64][]string{}} }

func (hu *codeHuman) attach(c *cli) {
	c.secretDialog = func() error {
		if hu.none {
			return fmt.Errorf("%w: no display", confirm.ErrNoChannel)
		}
		return nil
	}
	c.showSecret = func(_ context.Context, title, body, secret string) error {
		hu.texts = append(hu.texts, title+"\n"+body)
		if hu.cancelAt == "show" {
			return confirm.ErrDeclined
		}
		m := stateRe.FindStringSubmatch(body)
		s, _ := strconv.ParseInt(m[1], 10, 64)
		hu.shown[s] = append(hu.shown[s], secret)
		hu.last = secret
		return nil
	}
	c.enterSecret = func(_ context.Context, title, body string) (string, error) {
		hu.texts = append(hu.texts, title+"\n"+body)
		if strings.Contains(title, "back") {
			if hu.cancelAt == "back" {
				return "", confirm.ErrDeclined
			}
			if hu.wrongBack > 0 {
				hu.wrongBack--
				return "WR1-00000-00000-00000-00000-00000-0J90", nil
			}
			return strings.ToLower(hu.last), nil // typed loosely: parsing ignores case
		}
		if hu.cancelAt == "enter" || len(hu.answers) == 0 {
			return "", confirm.ErrDeclined
		}
		a := hu.answers[0]
		hu.answers = hu.answers[1:]
		return a, nil
	}
	c.fault = func(step string) error {
		if step == hu.fault {
			return errCrash
		}
		return nil
	}
}

// use queues codes idx of state s, to be typed when asked.
func (hu *codeHuman) use(s int64, idx ...int) *codeHuman {
	for _, i := range idx {
		hu.answers = append(hu.answers, hu.shown[s][i])
	}
	return hu
}

// typer is a new human who types codes idx of state s that hu wrote down.
func (hu *codeHuman) typer(s int64, idx ...int) *codeHuman {
	n := newHuman()
	for _, i := range idx {
		n.answers = append(n.answers, hu.shown[s][i])
	}
	return n
}

// runW is run with the secret dialogs played by hu.
func (h *secHarness) runW(hu *codeHuman, cmd func(context.Context, *cli, []string) error, args []string,
	input ...string) cmdResult {
	h.t.Helper()
	c, out := h.cli(input...)
	var dialogs []string
	c.approve = func(_ context.Context, title, body string) error {
		h.approvals.Add(1)
		dialogs = append(dialogs, title+"\n"+body)
		return h.approve
	}
	hu.attach(c)
	err := cmd(context.Background(), c, args)
	return cmdResult{out: out.String(), err: err, dialogs: dialogs, codes: len(codeRe.FindAllString(out.String(), -1))}
}

func (h *secHarness) mustW(hu *codeHuman, cmd func(context.Context, *cli, []string) error, args []string,
	input ...string) cmdResult {
	h.t.Helper()
	r := h.runW(hu, cmd, args, input...)
	if r.err != nil {
		h.t.Fatalf("%v: %v\n%s", args, r.err, r.out)
	}
	return r
}

// activate points WARDED_HOME at h again, after another harness of the
// same test took it.
func (h *secHarness) activate() { h.t.Setenv("WARDED_HOME", h.p.ConfigDir) }

func (h *secHarness) nextAccount() string {
	return keystore.OwnerNextAccountFor(h.p.DataDir, h.p.IsPlatformDefault())
}

func (h *secHarness) ownerItem() ownerkey.Item {
	h.t.Helper()
	it, err := ownerkey.OpenItem(h.secrets.open(h.ownerAccount()))
	if err != nil {
		h.t.Fatal(err)
	}
	return it
}

func (h *secHarness) ownerKEL() *ownerkey.KEL {
	h.t.Helper()
	snap := h.snapshot()
	k, err := ownerkey.HeldKEL(snap, snap.Owner())
	if err != nil {
		h.t.Fatal(err)
	}
	return k
}

// wardedOwner sets up a did:warded owner (3 codes, 2 needed) and agent bob
// reading alice.
func wardedOwner(t *testing.T) (*secHarness, *codeHuman) {
	t.Helper()
	h := newAuthHarness(t)
	hu := newHuman()
	r := h.mustW(hu, cmdOwner, []string{"init", "--warded"})
	if r.codes != 1 || len(hu.shown[0]) != 3 || !strings.Contains(r.out, "Created your owner identity did:warded:") {
		t.Fatalf("init: %d codes, %d shown\n%s", r.codes, len(hu.shown[0]), r.out)
	}
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
	return h, hu
}

func (h *secHarness) gateOK(name, chat string, at time.Time) string {
	h.t.Helper()
	leaf := h.leaf(name, profile.ActionRead, chat)
	return h.gateCheck(h.signCall(name, leaf, chat, at), chat, at).Code
}

// The life of a did:warded owner held here: creation, signing, a hard
// rotation that keeps the agents working, and no secret anywhere but the
// dialogs (T-A3, T-A4, T-A6, T-A7).
func TestWardedOwnerHardRotation(t *testing.T) {
	h, hu := wardedOwner(t)
	var outs strings.Builder
	snap := h.snapshot()
	x := snap.Owner()
	if snap.OwnerMode() != authstore.OwnerModeWarded || !strings.HasPrefix(x, "did:warded:") {
		t.Fatalf("owner %s mode %s", x, snap.OwnerMode())
	}
	it := h.ownerItem()
	if it.IdentityDID() != x || h.secrets.has(h.nextAccount()) {
		t.Fatalf("item %+v, candidate left: %t", it.IdentityDID(), h.secrets.has(h.nextAccount()))
	}
	k := h.ownerKEL()
	if k.Result.Verdict != keylog.Valid || len(k.Events) != 1 || k.Current() != ownerkey.KeyOf(it) {
		t.Fatalf("KEL %s %d", k.Result.Verdict, len(k.Events))
	}
	file, err := os.ReadFile(authcli.KELPath(h.p.DataDir))
	if err != nil || string(file) != string(k.Bytes) {
		t.Fatalf("owner-kel.json: %v", err)
	}
	if code := h.gateOK("bob", alice, t0.Add(time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate before the rotation: %s", code)
	}
	leaves, _ := os.ReadFile(agentkey.LeavesPath(h.p.DataDir, "bob"))
	show := h.must(cmdOwner, []string{"show"})
	outs.WriteString(show.out)
	if !strings.Contains(show.out, "Recovery:              2 of 3 codes, not on this computer") ||
		!strings.Contains(show.out, "Unexpired permissions: 1 of 89") {
		t.Fatalf("show:\n%s", show.out)
	}

	h.setClock(t0.Add(10 * time.Minute))
	r := h.mustW(hu.use(0, 2, 0), cmdOwner, []string{"rotate"})
	outs.WriteString(r.out)
	if len(hu.shown[1]) != 3 || !strings.Contains(r.out, "Rotated "+x+" to state 1") ||
		!strings.Contains(r.out, "Destroy every recovery code of state 0") {
		t.Fatalf("rotate:\n%s", r.out)
	}
	k = h.ownerKEL()
	tip := k.Tip()
	if len(k.Events) != 2 || len(tip.Compromised) != 1 || len(tip.Seals) != 1 || tip.Key != ownerkey.KeyOf(h.ownerItem()) ||
		tip.Key == ownerkey.KeyOf(it) || h.secrets.has(h.nextAccount()) {
		t.Fatalf("after the rotation: %d events, tip %+v", len(k.Events), tip)
	}
	if _, ok := h.snapshot().PendingRotation(); ok {
		t.Fatal("rotation left pending")
	}
	// The earlier leaf is sealed: bob keeps working, its leaves unchanged.
	if code := h.gateOK("bob", alice, t0.Add(11*time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate after the rotation: %s", code)
	}
	if after, _ := os.ReadFile(agentkey.LeavesPath(h.p.DataDir, "bob")); string(after) != string(leaves) {
		t.Fatal("the leaves file changed")
	}
	// Signing works with the new key; a code of state 0 no longer counts.
	h.setClock(t0.Add(20 * time.Minute))
	outs.WriteString(h.must(cmdAgent, []string{"grant", "bob", "--read", bobChat, "--for", "1h"}, "").out)
	r = h.runW(newHuman(), cmdOwner, []string{"rotate"}) // no code typed
	if r.err == nil {
		t.Fatal("rotation with no codes of the current state")
	}
	bad := newHuman()
	bad.answers = []string{hu.shown[0][0], hu.shown[0][1], "not a code", hu.shown[0][2], hu.shown[0][0]}
	r = h.runW(bad, cmdOwner, []string{"rotate"})
	if !errors.Is(r.err, ownerkey.ErrTooFewCodes) || !strings.Contains(r.out, "does not belong to the current state (sequence 1)") ||
		!strings.Contains(r.out, "this is not a recovery code") {
		t.Fatalf("old codes: %v\n%s", r.err, r.out)
	}
	outs.WriteString(r.out)
	if n := len(h.ownerKEL().Events); n != 2 {
		t.Fatalf("%d events after refused rotations", n)
	}

	// No code and no seed outside the dialogs (T-A4). See also
	// TestNoSecretLeavesTheDialogs.
	secrets := []secretForms{formsOf(it.Seed, ""), formsOf(h.ownerItem().Seed, "")}
	for _, codes := range hu.shown {
		for _, c := range codes {
			s, err := recovery.Parse(c)
			if err != nil {
				t.Fatal(err)
			}
			secrets = append(secrets, formsOf(s.Seed(), c))
		}
	}
	all := h.everything()
	all["the output"] = []byte(outs.String())
	for where, data := range all {
		for _, s := range secrets {
			if s.in(data) {
				t.Errorf("a secret is in %s", where)
			}
		}
	}
	for _, d := range hu.texts {
		for _, c := range hu.shown[1] {
			if strings.Contains(d, c) {
				t.Errorf("a code is in a dialog's text: %q", d)
			}
		}
	}
}

// Soft, keep-key and compromised rotations (T-A8).
func TestWardedRotateVariants(t *testing.T) {
	h, hu := wardedOwner(t)
	key0 := h.ownerKEL().Current()

	h.setClock(t0.Add(5 * time.Minute))
	r := h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--keep-key", "--codes", "2", "--threshold", "2"})
	k := h.ownerKEL()
	if k.Current() != key0 || len(k.Tip().Compromised) != 0 || len(k.Tip().Digests) != 2 ||
		!strings.Contains(r.out, "only the recovery codes changed") || !strings.Contains(r.out, "losing one code freezes") {
		t.Fatalf("keep-key: %+v\n%s", k.Tip(), r.out)
	}
	h.setClock(t0.Add(6 * time.Minute))
	r = h.mustW(hu.use(1, 1, 0), cmdOwner, []string{"rotate", "--soft"})
	k = h.ownerKEL()
	if k.Current() == key0 || len(k.Tip().Compromised) != 0 || r.codes != 1 || !strings.Contains(r.out, "keychain backup") {
		t.Fatalf("soft: %+v\n%s", k.Tip(), r.out)
	}
	if code := h.gateOK("bob", alice, t0.Add(7*time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate after a soft rotation: %s", code)
	}
	// --compromised with a copy of the log: the grant is confirmed and
	// sealed; without one, nothing is.
	copyPath := filepath.Join(t.TempDir(), "log.jsonl")
	h.must(cmdOwner, []string{"log", "export", "--out", copyPath})
	h.setClock(t0.Add(8 * time.Minute))
	r = h.mustW(hu.use(2, 0, 1), cmdOwner, []string{"rotate", "--compromised", "--log", copyPath})
	tip := h.ownerKEL().Tip()
	if len(tip.Compromised) != 2 || len(tip.Seals) == 0 || r.codes != 1 ||
		!strings.Contains(r.out, "confirmed: it keeps counting") {
		t.Fatalf("compromised --log: %+v\n%s", tip, r.out)
	}
	if code := h.gateOK("bob", alice, t0.Add(9*time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate after --compromised --log: %s", code)
	}
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", bobChat, "--for", "1h"}, "")
	h.setClock(t0.Add(10 * time.Minute))
	r = h.mustW(hu.use(3, 0, 1), cmdOwner, []string{"rotate", "--compromised"})
	tip = h.ownerKEL().Tip()
	if len(tip.Seals) != 0 || !strings.Contains(r.out, "NOT confirmed by a copy of the log: it stops counting") ||
		!strings.Contains(r.out, "These permissions stop counting") {
		t.Fatalf("compromised: %+v\n%s", tip, r.out)
	}
	if code := h.gateOK("carol", bobChat, t0.Add(11*time.Minute)); code != "E_KEY_COMPROMISED" {
		t.Fatalf("gate for a permission that is not confirmed: %s", code)
	}
	// The grant, signed by K0, was sealed by the rotation that declared K0:
	// a later rotation that seals nothing does not change that.
	read := h.leaf("bob", profile.ActionRead, alice)
	at := t0.Add(11 * time.Minute)
	if v, code := h.verifySigned(h.signCall("bob", read, alice, at), read, at); v != "VALID" {
		t.Fatalf("sealed grant after --compromised: %s %s", v, code)
	}
	if b, err := os.ReadFile(authcli.KELPath(h.p.DataDir)); err != nil || !bytes.Equal(b, h.ownerKEL().Bytes) {
		t.Fatalf("owner-kel.json: %v", err)
	}
}

// Crash injection: every step of the ceremonies resolves (T-A9).
func TestWardedCrashResolution(t *testing.T) {
	t.Run("init", func(t *testing.T) {
		for _, step := range []string{"init:candidate", "init:committed", "promoted"} {
			h := newAuthHarness(t)
			hu := newHuman()
			hu.fault = step
			if r := h.runW(hu, cmdOwner, []string{"init", "--warded"}); !errors.Is(r.err, errCrash) {
				t.Fatalf("%s: %v", step, r.err)
			}
			r := h.runW(newHuman(), cmdOwner, []string{"init", "--warded"})
			switch step {
			case "init:candidate":
				if r.err != nil || !strings.Contains(r.out, "are void") || !strings.Contains(r.out, "Created your owner identity") {
					t.Fatalf("%s: %v\n%s", step, r.err, r.out)
				}
			case "init:committed":
				if r.err == nil || !strings.Contains(r.err.Error(), "already has an owner") ||
					!strings.Contains(r.out, "Finished an owner ceremony") {
					t.Fatalf("%s: %v\n%s", step, r.err, r.out)
				}
			default:
				if r.err == nil || !strings.Contains(r.err.Error(), "already has an owner") {
					t.Fatalf("%s: %v\n%s", step, r.err, r.out)
				}
				h.must(cmdOwner, []string{"renew"})
			}
			if h.secrets.has(h.nextAccount()) || ownerkey.KeyOf(h.ownerItem()) != h.ownerKEL().Current() {
				t.Fatalf("%s: not resolved", step)
			}
		}
	})
	t.Run("rotate", func(t *testing.T) {
		for _, step := range []string{"rotate:candidate", "rotate:prepared", "rotate:committed", "promoted"} {
			h, hu := wardedOwner(t)
			h.setClock(t0.Add(time.Minute))
			hu.fault = step
			if r := h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"}); !errors.Is(r.err, errCrash) {
				t.Fatalf("%s: %v", step, r.err)
			}
			hu.fault = ""
			h.setClock(t0.Add(2 * time.Minute))
			switch step {
			case "rotate:candidate":
				// Nothing was prepared: the candidate is discarded, the codes
				// of state 0 still count.
				r := h.mustW(hu.use(0, 1, 2), cmdOwner, []string{"rotate"})
				if !strings.Contains(r.out, "are void") {
					t.Fatalf("%s:\n%s", step, r.out)
				}
			case "rotate:prepared":
				pb, ok := h.snapshot().PendingRotation()
				if !ok {
					t.Fatal("not pending")
				}
				want := keylog.EventID(mustPayload(t, pb))
				if r := h.run(cmdAgent, []string{"grant", "bob", "--read", work, "--for", "1h"}, ""); !errors.Is(r.err, ownerkey.ErrRotationPending) {
					t.Fatalf("grant while pending: %v", r.err)
				}
				if r := h.must(cmdOwner, []string{"show"}); !strings.Contains(r.out, "Pending rotation:") {
					t.Fatalf("show:\n%s", r.out)
				}
				r := h.mustW(hu.use(0, 2, 1), cmdOwner, []string{"rotate"}) // other codes: same event
				if !strings.Contains(r.out, "A rotation of") || h.ownerKEL().Tip().ID != want {
					t.Fatalf("resume:\n%s", r.out)
				}
			default:
				// Committed: the next owner command promotes.
				r := h.must(cmdOwner, []string{"renew"})
				if step == "rotate:committed" && !strings.Contains(r.out, "Finished an owner ceremony") {
					t.Fatalf("%s:\n%s", step, r.out)
				}
			}
			k := h.ownerKEL()
			if h.secrets.has(h.nextAccount()) || ownerkey.KeyOf(h.ownerItem()) != k.Current() || len(k.Events) != 2 {
				t.Fatalf("%s: not resolved (%d events)", step, len(k.Events))
			}
			if code := h.gateOK("bob", alice, t0.Add(3*time.Minute)); code != profile.CodeOK {
				t.Fatalf("%s: gate %s", step, code)
			}
		}
	})
	t.Run("migrate", func(t *testing.T) {
		for _, step := range []string{"migrate:candidate", "migrate:committed", "promoted"} {
			h := newAuthHarness(t)
			h.must(cmdAgent, []string{"add", "bob"})
			h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
			old := h.snapshot().Owner()
			h.setClock(t0.Add(time.Minute))
			hu := newHuman()
			hu.fault = step
			if r := h.runW(hu, cmdOwner, []string{"migrate"}); !errors.Is(r.err, errCrash) {
				t.Fatalf("%s: %v", step, r.err)
			}
			h.setClock(t0.Add(2 * time.Minute))
			r := h.runW(newHuman(), cmdOwner, []string{"migrate"})
			switch step {
			case "migrate:candidate": // nothing recorded: the did:key owner moves again
				if r.err != nil || !strings.Contains(r.out, "are void") || !strings.Contains(r.out, "Moved the owner") {
					t.Fatalf("%s: %v\n%s", step, r.err, r.out)
				}
			case "migrate:committed": // promoted by W1
				if r.err == nil || !strings.Contains(r.out, "Finished an owner ceremony") {
					t.Fatalf("%s: %v\n%s", step, r.err, r.out)
				}
			default:
				if r.err == nil || !strings.Contains(r.err.Error(), "is not one") {
					t.Fatalf("%s: %v\n%s", step, r.err, r.out)
				}
			}
			snap := h.snapshot()
			if snap.Owner() == old || snap.OwnerMode() != authstore.OwnerModeWarded || h.secrets.has(h.nextAccount()) ||
				h.ownerItem().IdentityDID() != snap.Owner() {
				t.Fatalf("%s: not resolved (%s)", step, snap.Owner())
			}
			if code := h.gateOK("bob", alice, t0.Add(3*time.Minute)); code != profile.CodeOK {
				t.Fatalf("%s: gate %s", step, code)
			}
			h.must(cmdOwner, []string{"renew"})
			b, err := os.ReadFile(authcli.KELPath(h.p.DataDir))
			if err != nil || !bytes.Equal(b, h.ownerKEL().Bytes) {
				t.Fatalf("%s: owner-kel.json is not up to date (%v)", step, err)
			}
		}
	})
	t.Run("abandon", func(t *testing.T) {
		h, hu := wardedOwner(t)
		hu.fault = "rotate:prepared"
		h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
		r := h.must(cmdOwner, []string{"rotate", "--abandon"})
		if !strings.Contains(r.out, "fork that freezes") || r.codes != 1 || h.secrets.has(h.nextAccount()) {
			t.Fatalf("abandon:\n%s", r.out)
		}
		if _, ok := h.snapshot().PendingRotation(); ok {
			t.Fatal("still pending")
		}
		h.setClock(t0.Add(time.Minute))
		hu.fault = ""
		h.mustW(hu.use(0, 0, 2), cmdOwner, []string{"rotate"})
		if k := h.ownerKEL(); len(k.Events) != 2 || k.Report.Fork != nil {
			t.Fatalf("after abandon: %d events", len(k.Events))
		}
	})
	t.Run("lost candidate", func(t *testing.T) {
		h, hu := wardedOwner(t)
		hu.fault = "rotate:prepared"
		h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
		if err := h.secrets.open(h.nextAccount()).Delete(); err != nil {
			t.Fatal(err)
		}
		r := h.must(cmdOwner, []string{"renew"})
		if !strings.Contains(r.out, "next key was lost") {
			t.Fatalf("lost candidate:\n%s", r.out)
		}
		if _, ok := h.snapshot().PendingRotation(); ok {
			t.Fatal("still pending")
		}
	})
}

func mustPayload(t *testing.T, pb []byte) canonical.Value {
	t.Helper()
	v, err := canonical.Parse(pb)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A restored database, a restored keychain item and a forked log never
// sign (T-A10).
func TestWardedRestoredState(t *testing.T) {
	h, hu := wardedOwner(t)
	oldItem := h.ownerItem()
	raw, err := oldItem.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dbCopy, err := os.ReadFile(h.p.DB())
	if err != nil {
		t.Fatal(err)
	}
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})

	// The keychain restored from a backup: its key is not current.
	cur, _ := h.ownerItem().Encode()
	if err := h.secrets.open(h.ownerAccount()).Store(raw); err != nil {
		t.Fatal(err)
	}
	r := h.run(cmdOwner, []string{"renew"})
	if !errors.Is(r.err, ownerkey.ErrKeyNotCurrent) {
		t.Fatalf("restored item: %v", r.err)
	}
	if err := h.secrets.open(h.ownerAccount()).Store(cur); err != nil {
		t.Fatal(err)
	}
	// The database restored from before the rotation: it is behind.
	if err := os.WriteFile(h.p.DB(), dbCopy, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{h.p.DB() + "-wal", h.p.DB() + "-shm"} {
		_ = os.Remove(f)
	}
	r = h.run(cmdOwner, []string{"renew"})
	if r.err == nil || !strings.Contains(r.err.Error(), "older than the one recorded") {
		t.Fatalf("restored database: %v", r.err)
	}
}

// Recover on the same install, after the key was lost, and on a new one
// (T-A11).
func TestWardedRecover(t *testing.T) {
	h, hu := wardedOwner(t)
	x := h.snapshot().Owner()
	key0 := h.ownerKEL().Current()
	if err := h.secrets.open(h.ownerAccount()).Delete(); err != nil {
		t.Fatal(err)
	}
	if r := h.run(cmdOwner, []string{"renew"}); r.err == nil || !strings.Contains(r.err.Error(), "warded owner recover") {
		t.Fatalf("lost key: %v", r.err)
	}
	copyPath := filepath.Join(t.TempDir(), "log.jsonl")
	h.must(cmdOwner, []string{"log", "export", "--out", copyPath})
	h.setClock(t0.Add(time.Minute))
	r := h.mustW(hu.use(0, 1, 2), cmdOwner, []string{"recover", "--log", copyPath})
	k := h.ownerKEL()
	if !strings.Contains(r.out, "Took control of "+x+" again") || k.Current() != ownerkey.KeyOf(h.ownerItem()) ||
		!slices.Contains(k.Tip().Compromised, key0) || len(k.Tip().Seals) == 0 {
		t.Fatalf("recover:\n%s", r.out)
	}
	if code := h.gateOK("bob", alice, t0.Add(2*time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate after recover --log: %s", code)
	}
	if code := h.must(cmdAgent, []string{"grant", "bob", "--send", alice, "--for", "1h"}, ""); code.err != nil {
		t.Fatal(code.err)
	}

	// A new install: the key events and the codes of state 1 take control.
	kelPath := filepath.Join(t.TempDir(), "owner-kel.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kelPath})
	n := newAuthHarness(t)
	if r := n.run(cmdOwner, []string{"recover"}); r.err == nil {
		t.Fatal("recover without --kel on a new install")
	}
	n.setClock(t0.Add(3 * time.Minute))
	nh := newHuman()
	nh.answers = []string{hu.shown[1][0], hu.shown[1][2]}
	r = n.mustW(nh, cmdOwner, []string{"recover", "--kel", kelPath})
	snap := n.snapshot()
	if snap.Owner() != x || snap.OwnerMode() != authstore.OwnerModeWarded || len(r.dialogs) != 1 ||
		!strings.Contains(r.out, "add your agents again") {
		t.Fatalf("new install: %s %s\n%s", snap.Owner(), snap.OwnerMode(), r.out)
	}
	k = n.ownerKEL()
	if len(k.Events) != 3 || k.Current() != ownerkey.KeyOf(n.ownerItem()) {
		t.Fatalf("new install: %d events", len(k.Events))
	}
	for _, ev := range k.Events {
		if !slices.ContainsFunc(snap.Log, func(l authstore.LogEntry) bool { return l.ObjectID == ev.ID }) {
			t.Fatalf("event %s is not in the signing log", ev.ID)
		}
	}
}

// Migrate from a did:key owner, with and without --revoke-old (T-A12).
func TestWardedMigrate(t *testing.T) {
	for _, revokeOld := range []bool{false, true} {
		h := newAuthHarness(t)
		h.must(cmdAgent, []string{"add", "bob"})
		h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
		old := h.snapshot().Owner()
		oldLeaf := h.leaf("bob", profile.ActionRead, alice)
		h.setClock(t0.Add(time.Minute))
		args := []string{"migrate"}
		if revokeOld {
			args = append(args, "--revoke-old")
		}
		hu := newHuman()
		if r := h.runW(hu, cmdOwner, []string{"rotate"}); r.err == nil || !strings.Contains(r.err.Error(), "migrate") {
			t.Fatalf("rotate a did:key: %v", r.err)
		}
		r := h.mustW(hu, cmdOwner, args)
		snap := h.snapshot()
		y := snap.Owner()
		if !strings.HasPrefix(y, "did:warded:") || snap.OwnerMode() != authstore.OwnerModeWarded || len(r.dialogs) != 1 ||
			!strings.Contains(r.dialogs[0], "1 permission in force") || h.ownerItem().IdentityDID() != y {
			t.Fatalf("migrate: %s\n%s", y, r.out)
		}
		newLeaf := h.leaf("bob", profile.ActionRead, alice)
		if newLeaf.ID == oldLeaf.ID {
			t.Fatal("the leaves file was not rewritten")
		}
		if code := h.gateOK("bob", alice, t0.Add(2*time.Minute)); code != profile.CodeOK {
			t.Fatalf("gate with the re-issued grant: %s", code)
		}
		want := "E_REQ_OWNER"
		if revokeOld {
			want = "E_REVOKED" // refused here before the owner is checked
		}
		if d := h.gateCheck(h.signCall("bob", oldLeaf, alice, t0.Add(2*time.Minute)), alice, t0.Add(2*time.Minute)); d.Code != want {
			t.Fatalf("old grant: %s", d.Code)
		}
		revoked := h.revokedByStatus(oldLeaf.ID)
		if revoked != revokeOld || revokeOld != strings.Contains(r.out, "Revocation status of the old owner") {
			t.Fatalf("--revoke-old=%t: revoked %t\n%s", revokeOld, revoked, r.out)
		}
		for _, s := range h.snapshot().Statuses {
			if _, rev, _ := authstore.StatusLists(s.Bytes); slices.Contains(rev, oldLeaf.ID) && s.Issuer != old {
				t.Fatalf("the old grant was revoked by %s, not by the old owner", s.Issuer)
			}
		}
		h.setClock(t0.Add(3 * time.Minute))
		h.must(cmdAgent, []string{"grant", "bob", "--read", work, "--for", "1h"}, "")
	}
}

// kel import is refused for an owner held here (T-A13); kel export writes
// a VALID log.
func TestWardedKELImportExport(t *testing.T) {
	h, _ := wardedOwner(t)
	out := filepath.Join(t.TempDir(), "kel.json")
	r := h.must(cmdOwner, []string{"kel", "export", "--out", out})
	if !strings.Contains(r.out, "warded-verify keys "+out) {
		t.Fatalf("export:\n%s", r.out)
	}
	b, _ := os.ReadFile(out)
	if res := keylog.VerifyKeyEvents(b); res.Verdict != keylog.Valid {
		t.Fatalf("exported log: %s", res.Verdict)
	}
	if r := h.run(cmdOwner, []string{"kel", "import", out}); r.err == nil || !strings.Contains(r.err.Error(), "warded owner recover --kel") {
		t.Fatalf("import: %v", r.err)
	}
}

// reset keeps the item and owner-kel.json, refuses while a rotation is
// pending; the item is reused with a matching tip; --forget-owner deletes
// all three (T-A16).
func TestWardedReset(t *testing.T) {
	h, hu := wardedOwner(t)
	x := h.snapshot().Owner()
	hu.fault = "rotate:prepared"
	h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	if r := h.run(cmdReset, nil, "delete everything"); r.err == nil || !strings.Contains(r.err.Error(), "abandon") {
		t.Fatalf("reset while pending: %v", r.err)
	}
	h.must(cmdOwner, []string{"rotate", "--abandon"})
	kel0 := filepath.Join(t.TempDir(), "kel0.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
	h.setClock(t0.Add(time.Minute))
	hu.fault = ""
	h.mustW(hu.use(0, 1, 2), cmdOwner, []string{"rotate"})
	h.must(cmdReset, nil, "delete everything")
	if !h.secrets.has(h.ownerAccount()) {
		t.Fatal("reset deleted the owner item")
	}
	if _, err := os.Stat(authcli.KELPath(h.p.DataDir)); err != nil {
		t.Fatal(err)
	}
	h.reinstall()
	if r := h.run(cmdOwner, []string{"init"}); r.err == nil || !strings.Contains(r.err.Error(), "init --warded") {
		t.Fatalf("init without --warded: %v", r.err)
	}
	// Key events that end before the key in the keychain: not reused.
	latest := mustRead(t, authcli.KELPath(h.p.DataDir))
	if err := os.Remove(authcli.KELPath(h.p.DataDir)); err != nil {
		t.Fatal(err)
	}
	if r := h.runW(newHuman(), cmdOwner, []string{"init", "--warded", "--kel", kel0}); !errors.Is(r.err, ownerkey.ErrKeyNotCurrent) {
		t.Fatalf("stale key events: %v", r.err)
	}
	if err := os.WriteFile(authcli.KELPath(h.p.DataDir), latest, 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
	if !strings.Contains(r.out, "Reusing your owner identity "+x) || h.snapshot().Owner() != x {
		t.Fatalf("reuse:\n%s", r.out)
	}
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", alice, "--for", "1h"}, "")
	r = h.must(cmdReset, []string{"--forget-owner"}, "delete everything")
	if !strings.Contains(r.out, "only your recovery codes") || h.secrets.has(h.ownerAccount()) ||
		h.secrets.has(h.nextAccount()) {
		t.Fatalf("forget-owner:\n%s", r.out)
	}
	if _, err := os.Stat(authcli.KELPath(h.p.DataDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("owner-kel.json: %v", err)
	}
}

// Without a dialog the ceremonies refuse; the terminal fallback works only
// when the build allows it (T-A17). A cancelled or mistyped code changes
// nothing (T-A5).
func TestWardedDialogs(t *testing.T) {
	h := newAuthHarness(t)
	hu := newHuman()
	hu.none = true
	if r := h.runW(hu, cmdOwner, []string{"init", "--warded"}); !errors.Is(r.err, authcli.ErrNoDialog) {
		t.Fatalf("no dialog: %v", r.err)
	}
	for _, c := range []struct {
		cancel string
		wrong  int
	}{{"show", 0}, {"back", 0}, {"", 3}} {
		hu := newHuman()
		hu.cancelAt, hu.wrongBack = c.cancel, c.wrong
		r := h.runW(hu, cmdOwner, []string{"init", "--warded"})
		if r.err == nil || h.secrets.has(h.ownerAccount()) || h.secrets.has(h.nextAccount()) {
			t.Fatalf("%+v: %v", c, r.err)
		}
		if c.wrong == 3 && !errors.Is(r.err, ownerkey.ErrTypeBack) {
			t.Fatalf("type-back: %v", r.err)
		}
	}
	// The fallback: codes in the terminal, typed with echo off.
	h.fallback = true
	c, _ := h.cli()
	var out bytes.Buffer
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	c.in, c.out = bufio.NewReader(pr), &fallbackEcho{w: &out, reply: pw}
	c.secretDialog = func() error { return fmt.Errorf("%w: no display", confirm.ErrNoChannel) }
	var typed []string
	c.readHidden = func() (string, error) {
		m := regexp.MustCompile(`WR1(-[0-9A-Z]{4,5}){6}`).FindAllString(out.String(), -1)
		typed = append(typed, m[len(m)-1])
		return m[len(m)-1], nil
	}
	if err := cmdOwner(context.Background(), c, []string{"init", "--warded"}); err != nil {
		t.Fatalf("fallback: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "does not protect against programs running as your user") || len(typed) != 3 {
		t.Fatalf("fallback output:\n%s", out.String())
	}
}

// fallbackEcho is codeEcho that also presses Enter after a code is shown
// in the terminal.
type fallbackEcho struct {
	w     *bytes.Buffer
	reply *io.PipeWriter
}

func (f *fallbackEcho) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	var line []byte
	if m := codeRe.FindSubmatch(p); m != nil {
		line = append(bytes.Clone(m[1]), '\n')
	} else if bytes.Contains(p, []byte("Press Enter once")) {
		line = []byte("\n")
	}
	if line != nil {
		go func() { _, _ = f.reply.Write(line) }()
	}
	return n, err
}

// serve never opens a credential item of a did:warded owner, the next key
// included (T-A15).
func TestServeNeverLoadsWardedOwnerKey(t *testing.T) {
	h, hu := wardedOwner(t)
	hu.fault = "rotate:prepared" // a candidate item exists
	h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	h.must(cmdOwner, []string{"rotate", "--abandon"})
	h.setClock(t0.Add(time.Minute))
	hu.fault = ""
	h.mustW(hu.use(0, 1, 2), cmdOwner, []string{"rotate"})
	h.must(cmdPolicy, []string{"allow-read", alice})
	h.must(cmdPolicy, []string{"authority", "read", "require"})
	h.secrets.clearLoads()
	c, _ := h.cli()
	var opened []string
	c.secretStore = func(account string) keystore.SecretStore {
		opened = append(opened, account)
		return h.secrets.open(account)
	}
	_, stop := serveInProcess(t, c)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 0 || h.secrets.loaded(h.ownerAccount()) != 0 || h.secrets.loaded(h.nextAccount()) != 0 {
		t.Fatalf("serve opened %v", opened)
	}
}

// A copy of the signing log confirms statements only if it chains (L1,
// L2), is a prefix of this computer's log (L3) and holds the statement
// itself (L4); otherwise the rotation is refused or the statement stops
// counting.
func TestWardedLogCopy(t *testing.T) {
	h, hu := wardedOwner(t)
	dir := t.TempDir()
	good := filepath.Join(dir, "log.jsonl")
	h.must(cmdOwner, []string{"log", "export", "--out", good})
	b, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	write := func(name string, ls []string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	edit := func(i int, old, new string) []string {
		out := slices.Clone(lines)
		if !strings.Contains(out[i], old) {
			t.Fatalf("line %d has no %q", i, old)
		}
		out[i] = strings.Replace(out[i], old, new, 1)
		return out
	}
	headRe := regexp.MustCompile(`"head":"([0-9a-f]{64})"`)
	head := headRe.FindStringSubmatch(lines[0])[1]
	other := newAuthHarness(t)
	other.must(cmdAgent, []string{"add", "bob"})
	other.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "1h"}, "")
	otherCopy := filepath.Join(dir, "other.jsonl")
	other.must(cmdOwner, []string{"log", "export", "--out", otherCopy})
	h.activate()
	objRe := regexp.MustCompile(`"object":\{.*\}\}$`) // the last field
	h.setClock(t0.Add(time.Minute))
	for name, path := range map[string]string{
		"not a log":   write("junk.jsonl", []string{"{"}),
		"empty":       write("empty.jsonl", nil),
		"head edited": write("head.jsonl", edit(0, head, strings.Repeat("0", 64))),
		"gap":         write("gap.jsonl", lines[1:]),
		"elsewhere":   otherCopy,
	} {
		r := h.runW(hu.typer(0, 0, 1), cmdOwner, []string{"rotate", "--compromised", "--log", path})
		if r.err == nil || len(h.ownerKEL().Events) != 1 || !errors.Is(r.err, ownerkey.ErrLogCopy) {
			t.Fatalf("%s: %v", name, r.err)
		}
		t.Logf("%s: %v", name, r.err)
		if _, ok := h.snapshot().PendingRotation(); ok || h.secrets.has(h.nextAccount()) {
			t.Fatalf("%s: a rotation was prepared", name)
		}
	}
	// The statement itself replaced: the chain holds, the grant is not
	// confirmed.
	changed := slices.Clone(lines)
	for i, l := range changed {
		if strings.Contains(l, `"kind":"delegation"`) {
			changed[i] = objRe.ReplaceAllString(l, `"object":{"x":1}}`)
		}
	}
	r := h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--compromised", "--log", write("changed.jsonl", changed)})
	if !strings.Contains(r.out, "NOT confirmed") || len(h.ownerKEL().Tip().Seals) != 0 {
		t.Fatalf("changed statement:\n%s", r.out)
	}
}

// Two computers that each rotated with codes of the same state fork the
// identity: the fork is reported in full and never extended (T-A10).
func TestWardedFork(t *testing.T) {
	h, hu := wardedOwner(t)
	kel0 := filepath.Join(t.TempDir(), "kel0.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})

	n := newAuthHarness(t)
	n.setClock(t0.Add(2 * time.Minute))
	n.mustW(hu.typer(0, 1, 2), cmdOwner, []string{"recover", "--kel", kel0})
	kelN := filepath.Join(t.TempDir(), "kelN.json")
	n.must(cmdOwner, []string{"kel", "export", "--out", kelN})

	h.activate()
	h.setClock(t0.Add(3 * time.Minute))
	r := h.runW(hu.typer(1, 0, 1), cmdOwner, []string{"recover", "--kel", kelN})
	if !errors.Is(r.err, ownerkey.ErrOwnerKEL) || !strings.Contains(r.err.Error(), "migrate --from-warded") ||
		!strings.Contains(r.out, "fork at sequence 1") {
		t.Fatalf("forked log: %v\n%s", r.err, r.out)
	}
	x := h.snapshot().Owner()
	if k := h.ownerKEL(); len(k.Events) != 2 || k.Report.Fork != nil {
		t.Fatalf("the fork was stored: %d events", len(k.Events))
	}
	// The way out the message names: a new identity, the grants re-issued.
	h.setClock(t0.Add(4 * time.Minute))
	r = h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	if y := h.snapshot().Owner(); y == x || !strings.HasPrefix(y, "did:warded:") || h.ownerItem().IdentityDID() != y {
		t.Fatalf("migrate --from-warded: %s\n%s", y, r.out)
	}
	if code := h.gateOK("bob", alice, t0.Add(5*time.Minute)); code != profile.CodeOK {
		t.Fatalf("gate after migrate --from-warded: %s", code)
	}
}

// Revoking under a did:warded owner after a hard rotation: the status,
// signed by the new key, revokes a grant the old key signed (T-A6).
func TestWardedRevoke(t *testing.T) {
	h, hu := wardedOwner(t)
	read := h.leaf("bob", profile.ActionRead, alice)
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"})
	at := t0.Add(2 * time.Minute)
	h.setClock(at)
	early := h.signCall("bob", read, alice, at)
	if v, code := h.verifySigned(early, read, at); v != "VALID" {
		t.Fatalf("before: %s %s", v, code)
	}
	r := h.must(cmdAgent, []string{"revoke", "bob"})
	if !strings.Contains(r.out, "Revoked bob: 1 permission") || r.codes != 1 {
		t.Fatalf("revoke:\n%s", r.out)
	}
	if v, code := h.verifySigned(early, read, at); v != "INVALID" || code != "E_REVOKED" {
		t.Fatalf("after: %s %s", v, code)
	}
	if !ownerkey.Load(h.secrets.open(h.ownerAccount()), h.ownerItem()).IsRevoked(read.ID) || !h.revokedByStatus(read.ID) {
		t.Fatal("the revocation is not recorded")
	}
	// The status was signed by the current key of the identity.
	k := h.ownerKEL()
	for _, s := range h.snapshot().Statuses {
		st, ok := ownerkey.ParseStatement(authstore.LogStatus, s.Bytes)
		if ok && slices.Contains(st.Revoked, read.ID) && st.Key != k.Current() {
			t.Fatalf("the revoking status was signed by %s, not the current key", st.Key)
		}
	}
}
