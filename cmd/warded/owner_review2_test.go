// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

// Regression tests of the second review of the did:warded owner (M5.1):
// what commands do to one another while one of them waits in a dialog, what
// an interruption leaves, and what the texts say.

// whileAsked runs f once, when the approval dialog of the command opens.
func (h *secHarness) whileAsked(f func()) func(*cli) {
	return func(c *cli) {
		ask, done := c.approve, false
		c.approve = func(ctx context.Context, title, body string) error {
			if !done {
				done = true
				f()
			}
			return ask(ctx, title, body)
		}
	}
}

// writeValue writes v to a new file and returns its path.
func writeValue(t *testing.T, v canonical.Value) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "value.json")
	if err := os.WriteFile(p, canonical.Encode(v), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeKEL writes a key event file and returns its path.
func writeKEL(t *testing.T, events ...canonical.Value) string {
	t.Helper()
	return writeValue(t, keylog.Log(events...))
}

// sealing returns the first rotation of k, which declares its first key
// compromised and keeps the statement of seal.
func sealing(k *kelChain, seal string) canonical.Value {
	p, _ := k.inc.Get("payload")
	ev := keylog.Event{Kind: keylog.KindRotation, Identity: k.x, Sequence: 1, Prev: keylog.EventID(p), Nonce: kelNonce(1),
		Key: kelDID(kelOpKey(1)), Compromised: []string{kelDID(kelOpKey(0))}, Seals: []string{seal}}
	ev.Next = keylog.Commit(ev.Nonce, 1, kelDID(kelRotKey(1)))
	return keylog.Sign(ev.Value(), kelRotKey(0), kelOpKey(1))
}

// forgetRevoked deletes the record that id is revoked, as in a database that
// an earlier version wrote.
func (h *secHarness) forgetRevoked(id string) {
	h.t.Helper()
	c, _ := h.cli()
	e, err := c.openEnv(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	defer e.close()
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		h.t.Fatal(err)
	}
	if !h.snapshot().IsRevoked(id) {
		return
	}
	if err := as.Update(context.Background(), "test: forget", func(tx *authstore.Tx) error { return tx.DeleteRevoked(id) }); err != nil {
		h.t.Fatal(err)
	}
}

// verifyRecorded verifies a request bundled with the statuses held when it
// was made and the key events held now.
func (h *secHarness) verifyRecorded(env canonical.Value, leaf agentkey.Leaf, statuses []authstore.Status, at time.Time) (string, string) {
	h.t.Helper()
	snap := h.snapshot()
	d, ok := snap.Delegation(leaf.ID)
	if !ok {
		h.t.Fatalf("delegation %s is not held", leaf.ID)
	}
	b := request.Bundle{Request: env, Delegations: []canonical.Value{mustPayload(h.t, d.Bytes)}}
	for _, s := range statuses {
		b.Revocations = append(b.Revocations, mustPayload(h.t, s.Bytes))
	}
	for _, k := range snap.KeyEvents {
		b.KeyEvents = append(b.KeyEvents, mustPayload(h.t, k.Bytes))
	}
	r, err := verifier.VerifyRequest(canonical.Encode(b.Value()), ownerkey.Timestamp(at.Add(time.Second)))
	if err != nil {
		h.t.Fatal(err)
	}
	if r.Error != nil {
		return r.Verdict, *r.Error
	}
	return r.Verdict, ""
}

// external is an owner whose key is held elsewhere: x signs with key.
type external struct {
	h   *secHarness
	x   string
	key ed25519.PrivateKey
}

// grant enrolls a permission of agent, signed elsewhere, to read chat from
// start until end, and returns its id.
func (o external) grant(agent, chat string, start, end time.Time) string {
	o.h.t.Helper()
	a, _ := o.h.snapshot().Agent(agent)
	d := authority.Delegation{Issuer: o.x, Audience: a.DID, Nonce: bytes.Repeat([]byte{4}, 16),
		Actions: []string{profile.ActionRead}, Servers: []string{o.h.gatewayDID()}, Resources: []string{"wa:" + chat},
		NotBefore: ownerkey.Timestamp(start), NotAfter: ownerkey.Timestamp(end), Check: authority.CheckStatus, MaxAge: 3600}
	o.h.must(cmdAgent, []string{"enroll", agent, writeValue(o.h.t, authority.SignDelegation(d.Value(), o.key))})
	return authority.DelegationID(d.Value())
}

// status adds a status signed elsewhere.
func (o external) status(at time.Time, active, revoked []string) {
	o.h.t.Helper()
	st := authority.Status{Issuer: o.x, IssuedAt: ownerkey.Timestamp(at), Active: active, Revoked: revoked}
	o.h.must(cmdStatus, []string{"add", writeValue(o.h.t, authority.SignStatus(st.Value(), o.key))})
}

// externalOwner returns an install whose owner is the identity of a
// did:warded owner of another computer, with agent bob, and the human who
// holds its recovery codes.
func externalOwner(t *testing.T) (external, *codeHuman) {
	t.Helper()
	h, hu := wardedOwner(t)
	x, key := h.snapshot().Owner(), ed25519.NewKeyFromSeed(h.ownerItem().Seed)
	kel := filepath.Join(t.TempDir(), "kel.json")
	h.must(cmdOwner, []string{"kel", "export", "--out", kel})
	n := newAuthHarness(t)
	n.must(cmdOwner, []string{"init", "--did", x})
	n.must(cmdOwner, []string{"kel", "import", kel})
	n.must(cmdAgent, []string{"add", "bob"})
	return external{n, x, key}, hu
}

// A key event leaves this computer only once its key is in the keychain:
// a pack written between the two would let a database restored later sign a
// second event of the same sequence, a fork.
func TestNoKeyEventLeavesBeforeItsKey(t *testing.T) {
	h, hu := wardedOwner(t)
	h.must(cmdPolicy, []string{"allow-read", alice})
	h.must(cmdPolicy, []string{"authority", "read", "require"})
	path, _, _ := h.agreementFile("Deal")
	h.must(cmdAgreement, []string{"add", path})
	h.setClock(t0.Add(time.Minute))
	hu.fault = "rotate:committed"
	if r := h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"}); !errors.Is(r.err, errCrash) {
		t.Fatalf("rotate: %v\n%s", r.err, r.out)
	}
	e1 := h.ownerKEL().Tip()
	h.setClock(t0.Add(2 * time.Minute))
	r := startRelay(t, h, "bob", true)
	if res := r.call(profile.ToolGetMessages, map[string]any{"chat_jid": alice}); res.IsError {
		t.Fatalf("get_messages: %s", resultText(res))
	}
	r.stop()
	if !h.secrets.has(h.nextAccount()) {
		t.Fatal("the ceremony is finished already")
	}
	holds := func(dir string) bool {
		t.Helper()
		found := false
		files, err := filepath.Glob(filepath.Join(dir, evidence.DirBundles, "*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			found = found || bytes.Contains(mustRead(t, f), []byte(e1.Key))
		}
		return found
	}

	// The keychain refuses the key: nothing is written.
	dir := t.TempDir()
	pack, bundle := filepath.Join(dir, "pack"), filepath.Join(dir, "deal.json")
	for _, c := range []struct {
		cmd  func(context.Context, *cli, []string) error
		args []string
		out  string
	}{{cmdEvidence, []string{"export", "--out", pack}, pack}, {cmdAgreement, []string{"bundle", "Deal", "--out", bundle}, bundle}} {
		if r := h.runC(newHuman(), h.refusing(h.ownerAccount()), c.cmd, c.args); r.err == nil {
			t.Errorf("%v while the key is not in the keychain:\n%s", c.args, r.out)
		}
		if _, err := os.Stat(c.out); err == nil {
			t.Errorf("%v wrote %s", c.args, c.out)
		}
	}
	h.must(cmdEvidence, []string{"export", "--out", pack})
	h.settled(2)
	if !holds(pack) {
		t.Fatal("the pack does not hold the key event: the test shows nothing")
	}
}

// An external owner that replaces a did:warded one does not make its last
// key event, held by the database only, disappear with a reset.
func TestReplacedOwnerKeepsItsKeyEvents(t *testing.T) {
	other := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	setup := func(t *testing.T) (*secHarness, *codeHuman, string) {
		h, hu := wardedOwner(t)
		h.setClock(t0.Add(time.Minute))
		hu.fault = "promoted"
		if r := h.runW(hu.use(0, 0, 1), cmdOwner, []string{"rotate"}); !errors.Is(r.err, errCrash) {
			t.Fatalf("rotate: %v", r.err)
		}
		hu.fault = ""
		h.setClock(t0.Add(2 * time.Minute))
		return h, hu, h.snapshot().Owner()
	}
	replace := []string{"init", "--did", other, "--replace"}
	t.Run("the file is written first", func(t *testing.T) {
		h, hu, x := setup(t)
		h.must(cmdOwner, replace)
		if r := h.must(cmdReset, nil, "delete everything"); !strings.Contains(r.out, "'warded owner init --warded' offers to reuse it") {
			t.Errorf("reset:\n%s", r.out)
		}
		h.reinstall()
		if r := h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"}); !strings.Contains(r.out, "Reusing your owner identity "+x) {
			t.Fatalf("reuse:\n%s", r.out)
		}
		h.settled(2)
		h.setClock(t0.Add(3 * time.Minute))
		h.mustW(hu.typer(1, 0, 2), cmdOwner, []string{"rotate"})
		h.settled(3)
	})
	t.Run("the file cannot be written", func(t *testing.T) {
		h, _, x := setup(t)
		unblock := h.blockKELFile()
		r := h.run(cmdOwner, replace)
		if r.err == nil || !strings.Contains(r.err.Error(), "nothing was changed") || len(r.dialogs) != 0 || h.snapshot().Owner() != x {
			t.Fatalf("replace: %v, %d dialogs, owner %s\n%s", r.err, len(r.dialogs), h.snapshot().Owner(), r.out)
		}
		unblock()
		h.must(cmdOwner, replace)
	})
	// The file is lost after the replacement: reset refuses, and what it
	// advises works.
	t.Run("the file is lost", func(t *testing.T) {
		h, _, x := setup(t)
		h.must(cmdOwner, replace)
		if err := os.Remove(h.kelPath()); err != nil {
			t.Fatal(err)
		}
		r := h.run(cmdReset, nil, "delete everything")
		if r.err == nil || !strings.Contains(r.err.Error(), "`warded owner init --warded --replace`") ||
			!strings.Contains(r.err.Error(), "nothing was deleted") {
			t.Fatalf("reset: %v\n%s", r.err, r.out)
		}
		h.setClock(t0.Add(3 * time.Minute))
		h.mustW(newHuman(), cmdOwner, []string{"init", "--warded", "--replace"})
		if h.snapshot().Owner() != x {
			t.Fatalf("owner %s, want %s", h.snapshot().Owner(), x)
		}
		h.settled(2)
		h.must(cmdReset, nil, "delete everything")
	})
}

// Discarding what `owner recover` prepared for an external owner leaves it
// external: this computer has no key for it.
func TestAbandonedRecoveryLeavesTheOwnerExternal(t *testing.T) {
	prepared := func(t *testing.T) (external, *codeHuman) {
		o, hu := externalOwner(t)
		id := o.grant("bob", alice, t0, t0.Add(2*time.Hour))
		o.status(t0, []string{id}, []string{})
		o.h.setClock(t0.Add(time.Minute))
		th := hu.typer(0, 0, 1)
		th.fault = "rotate:prepared"
		if r := o.h.runW(th, cmdOwner, []string{"recover"}); !errors.Is(r.err, errCrash) {
			t.Fatalf("recover: %v\n%s", r.err, r.out)
		}
		o.h.setClock(t0.Add(2 * time.Minute))
		return o, hu
	}
	check := func(t *testing.T, o external, hu *codeHuman) {
		t.Helper()
		if s := o.h.snapshot(); s.OwnerMode() != authstore.OwnerModeDID || s.Owner() != o.x {
			t.Fatalf("owner %s in mode %s", s.Owner(), s.OwnerMode())
		}
		o.h.setClock(t0.Add(3 * time.Minute))
		o.h.must(cmdAgent, []string{"add", "carol"})
		id := o.grant("carol", bobChat, t0, t0.Add(time.Hour))
		o.status(t0.Add(3*time.Minute), []string{id}, []string{})
		if code := o.h.gateOK("carol", bobChat, t0.Add(4*time.Minute)); code != profile.CodeOK {
			t.Errorf("gate: %s", code)
		}
		// Recovering still works, and leaves nothing behind.
		o.h.setClock(t0.Add(5 * time.Minute))
		o.h.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover"})
		o.h.settled(2)
		if _, ok := o.h.snapshot().Setting(authstore.SettingRecoverMode); ok {
			t.Error("the mode before the recovery is still recorded")
		}
	}
	t.Run("abandon", func(t *testing.T) {
		o, hu := prepared(t)
		wantIn(t, o.h.must(cmdOwner, []string{"rotate", "--abandon"}).out, "is an external owner again")
		check(t, o, hu)
	})
	t.Run("next key lost", func(t *testing.T) {
		o, hu := prepared(t)
		if err := o.h.secrets.open(o.h.nextAccount()).Delete(); err != nil {
			t.Fatal(err)
		}
		if r := o.h.run(cmdOwner, []string{"renew"}); r.err == nil || !strings.Contains(r.out, "warded owner recover") {
			t.Fatalf("renew: %v\n%s", r.err, r.out)
		}
		check(t, o, hu)
	})
	// Left in the mode of a key held here by an earlier version, or by a
	// lost keychain: `init --did` with the same DID gets out of it.
	t.Run("no key here", func(t *testing.T) {
		h, _ := wardedOwner(t)
		x, leaf := h.snapshot().Owner(), h.leaf("bob", profile.ActionRead, alice)
		args := []string{"init", "--did", x, "--replace"}
		if r := h.must(cmdOwner, args); !strings.Contains(r.out, "already the owner") || len(r.dialogs) != 0 {
			t.Fatalf("with its key here:\n%s", r.out)
		}
		if err := h.secrets.open(h.ownerAccount()).Delete(); err != nil {
			t.Fatal(err)
		}
		if r := h.must(cmdOwner, args); len(r.dialogs) != 1 || h.snapshot().OwnerMode() != authstore.OwnerModeDID {
			t.Fatalf("mode %s, %d dialogs\n%s", h.snapshot().OwnerMode(), len(r.dialogs), r.out)
		}
		if d := h.gateCheck(h.signCall("bob", leaf, alice, t0.Add(time.Minute)), alice, t0.Add(time.Minute)); !d.OK() {
			t.Errorf("gate: %s", d.Code)
		}
	})
}

// The status that `owner migrate --revoke-old` signs is written, and shown,
// even when the command stops after it is recorded.
func TestRevocationOfTheOldOwnerIsWritten(t *testing.T) {
	for _, stop := range []string{"migrate:committed", "promoted", "folder"} {
		t.Run(stop, func(t *testing.T) {
			h := newAuthHarness(t)
			h.must(cmdAgent, []string{"add", "bob"})
			h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
			leaf := h.leaf("bob", profile.ActionRead, alice)
			h.setClock(t0.Add(time.Minute))
			hu := newHuman()
			hu.fault = stop
			dir := filepath.Join(filepath.Dir(h.p.DataDir), "statuses")
			if stop == "folder" {
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out := h.runW(hu, cmdOwner, []string{"migrate", "--revoke-old"}).out
			if stop == "folder" {
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
			}
			if stop != "promoted" {
				wantIn(t, h.must(cmdStatus, nil).out, "run `warded owner renew`, which writes it")
			}
			h.setClock(t0.Add(2 * time.Minute))
			out += h.must(cmdOwner, []string{"renew"}).out
			files, _ := filepath.Glob(filepath.Join(dir, "revocation-old-owner-*.json"))
			if len(files) != 1 {
				t.Fatalf("revocation files: %v\n%s", files, out)
			}
			wantIn(t, out, "Revocation status of the old owner: "+files[0])
			if _, revoked, ok := authstore.StatusLists(mustRead(t, files[0])); !ok || !slices.Contains(revoked, leaf.ID) {
				t.Errorf("the file does not revoke the permission: %v", revoked)
			}
			if r := h.must(cmdOwner, []string{"renew"}); strings.Contains(r.out, "Revocation status") {
				t.Errorf("written again:\n%s", r.out)
			}
		})
	}
}

// Revoking an agent takes effect at once, whatever else runs. A command that
// signs for it, or that lists its permissions, and that waits in its dialog
// meanwhile, records nothing.
func TestRevokedWhileAsked(t *testing.T) {
	owners := map[string]func(*testing.T) *secHarness{
		"did:warded": func(t *testing.T) *secHarness { h, _ := wardedOwner(t); return h },
		"did:key": func(t *testing.T) *secHarness {
			h := newAuthHarness(t)
			h.must(cmdAgent, []string{"add", "bob"})
			h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
			return h
		},
	}
	for name, setup := range owners {
		for _, args := range [][]string{
			{"agent", "grant", "bob", "--read", bobChat, "--for", "1h"},
			{"agent", "grant", "bob", "--read", alice, "--for", "1h"}, // replaces the one in force
			{"agent", "grant", "carol", "--read", work, "--for", "1h"},
			{"agent", "consent", "bob", "--agreement", "Deal"},
			{"owner", "renew"},
		} {
			t.Run(name+"/"+strings.Join(args, " "), func(t *testing.T) {
				h := setup(t)
				h.must(cmdAgent, []string{"add", "carol"})
				path, _, _ := h.agreementFile("Deal")
				h.must(cmdAgreement, []string{"add", path})
				h.setClock(t0.Add(time.Minute))
				n := len(h.snapshot().Delegations)
				cmd := map[string]func(context.Context, *cli, []string) error{"agent": cmdAgent, "owner": cmdOwner}[args[0]]
				asked := false
				revoke := func() {
					asked = true
					// did:warded and did:key owners alike: the signature waits
					// for the lock, the agent is disabled now.
					_ = h.run(cmdAgent, []string{"revoke", "bob"})
				}
				r := h.runC(newHuman(), func(c *cli) {
					h.whileAsked(revoke)(c)
					if args[0] == "owner" { // it asks nothing: revoked as it opens the key
						open := c.secretStore
						c.secretStore = func(a string) keystore.SecretStore {
							if !asked && a == h.ownerAccount() {
								revoke()
							}
							return open(a)
						}
					}
				}, cmd, args[1:], "")
				if !asked {
					t.Fatalf("nothing was asked: %v\n%s", r.err, r.out)
				}
				snap := h.snapshot()
				if args[0] == "agent" && (r.err == nil || len(snap.Delegations) != n) {
					t.Errorf("%v: %v, %d delegations (were %d)\n%s", args, r.err, len(snap.Delegations), n, r.out)
				}
				if a, _ := snap.Agent("bob"); a.Status != authstore.AgentRevoked {
					t.Fatal("bob is not disabled")
				}
				for _, s := range snap.Statuses {
					active, _, _ := authstore.StatusLists(s.Bytes)
					at, _ := authstore.UnixTime(ownerkey.Timestamp(t0.Add(time.Minute)))
					for _, id := range active {
						if s.IssuedAt >= at && snap.IsRevoked(id) {
							t.Errorf("a status signed since the revocation lists %s as active", id)
						}
					}
				}
			})
		}
	}
}

// The same for `agent grant --refresh`, which signs again what a compromised
// key signed.
func TestRevokedWhileRefreshing(t *testing.T) {
	h, hu := wardedOwner(t)
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--compromised"})
	n := len(h.snapshot().Delegations)
	h.setClock(t0.Add(2 * time.Minute))
	r := h.runC(newHuman(), h.whileAsked(func() { _ = h.run(cmdAgent, []string{"revoke", "bob"}) }), cmdAgent,
		[]string{"grant", "bob", "--refresh"})
	if !errors.Is(r.err, ownerkey.ErrRaced) || len(h.snapshot().Delegations) != n {
		t.Fatalf("refresh: %v, %d delegations (were %d)\n%s", r.err, len(h.snapshot().Delegations), n, r.out)
	}
}

// `agent revoke` holds no lock while it waits for its code: a permission
// granted meanwhile is revoked with the others.
func TestRevokeSeesAGrantMadeMeanwhile(t *testing.T) {
	h, _ := wardedOwner(t)
	h.setClock(t0.Add(time.Minute))
	c, out := h.cli()
	granted := ""
	c.out = &hookWriter{w: c.out, when: "To revoke", f: func() {
		h.must(cmdAgent, []string{"grant", "bob", "--read", bobChat, "--for", "1h"}, "")
		granted = h.leaf("bob", profile.ActionRead, bobChat).ID
	}}
	if err := cmdAgent(context.Background(), c, []string{"revoke", "bob"}); err != nil {
		t.Fatalf("revoke: %v\n%s", err, out)
	}
	if granted == "" || !h.snapshot().IsRevoked(granted) || !h.revokedByStatus(granted) {
		t.Errorf("the permission granted meanwhile is not revoked: %q\n%s", granted, out)
	}
	wantIn(t, out.String(), "bob got 1 more permission or consent delegation while this command waited")
}

// hookWriter calls f once, before it writes something that contains when.
type hookWriter struct {
	w interface {
		Write([]byte) (int, error)
	}
	when string
	f    func()
}

func (w *hookWriter) Write(b []byte) (int, error) {
	if w.f != nil && bytes.Contains(b, []byte(w.when)) {
		f := w.f
		w.f = nil
		f()
	}
	return w.w.Write(b)
}

// Two `agent add` of one name at once: the second changes nothing, so that
// the first agent keeps its key and its permissions.
func TestAgentAddExcludes(t *testing.T) {
	h, _ := wardedOwner(t)
	var did string
	added := false
	r := h.runC(newHuman(), func(c *cli) {
		open := c.secretStore
		c.secretStore = func(a string) keystore.SecretStore {
			if a == h.agentAccount("dave") && !added {
				added = true
				if r := h.run(cmdAgent, []string{"add", "dave"}); r.err == nil {
					a, _ := h.snapshot().Agent("dave")
					did = a.DID
				} else if !strings.Contains(r.err.Error(), "another warded command") {
					t.Errorf("the other add: %v", r.err)
				}
			}
			return open(a)
		}
	}, cmdAgent, []string{"add", "dave"})
	if !added {
		t.Fatalf("add: %v\n%s", r.err, r.out)
	}
	a, _ := h.snapshot().Agent("dave")
	if did != "" && a.DID != did || did == "" && r.err != nil {
		t.Fatalf("the second add replaced the first (%s, now %s): %v", did, a.DID, r.err)
	}
	ag, err := agentkey.Open(h.secrets.open(h.agentAccount("dave")), "dave")
	if err != nil || ag.DID() != a.DID {
		t.Fatalf("the key of dave is not the one recorded: %v", err)
	}
}

// What a migration signs is dated when it signs it, not when it opened its
// dialogs: a permission with a short freshness limit counts afterwards.
func TestMigrateDatesWhatItSigns(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h", "--max-age", "10m"}, "")
	h.must(cmdAgent, []string{"add", "carol"})
	h.must(cmdAgent, []string{"grant", "carol", "--read", bobChat, "--for", "5m"}, "")
	h.setClock(t0.Add(time.Minute))
	at := t0.Add(13 * time.Minute)
	now := h.clock
	r := h.runC(newHuman(), func(c *cli) {
		c.now = func() time.Time { return now() }
		during(func() { now = func() time.Time { return at } })(c)
	}, cmdOwner, []string{"migrate"})
	if r.err != nil {
		t.Fatalf("migrate: %v\n%s", r.err, r.out)
	}
	wantIn(t, r.out, "Signed again: 1 permission", "Not moved: 1 permission that ended while the dialogs were open")
	h.setClock(at)
	leaf := h.leaf("bob", profile.ActionRead, alice)
	if v, code := h.verifyCall("bob", leaf, alice, at.Add(time.Second)); v != verifier.Valid {
		t.Errorf("the permission right after the move: %s %s", v, code)
	}
}

// Signing a permission again never makes it start earlier.
func TestRefreshKeepsALaterStart(t *testing.T) {
	o, hu := externalOwner(t)
	h := o.h
	start := t0.Add(time.Hour)
	id := o.grant("bob", alice, start, t0.Add(3*time.Hour))
	o.status(t0, []string{id}, []string{})
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover"})
	h.setClock(t0.Add(2 * time.Minute))
	r := h.must(cmdAgent, []string{"grant", "bob", "--refresh"})
	if len(r.dialogs) != 1 || !strings.Contains(r.dialogs[0], "from 10:00 until 12:00 today") {
		t.Errorf("dialogs: %q", r.dialogs)
	}
	check := func(when string) {
		t.Helper()
		var row *authstore.Delegation
		snap := h.snapshot()
		for i, d := range snap.Delegations {
			if d.Issuer == snap.Owner() && !snap.IsRevoked(d.ID) && d.Kind == authstore.KindResource {
				row = &snap.Delegations[i]
			}
		}
		if row == nil || row.NotBefore != start.Unix() || row.NotAfter != t0.Add(3*time.Hour).Unix() {
			t.Errorf("%s: %+v, want a start at %v", when, row, start)
		}
	}
	check("refresh")
	h.setClock(t0.Add(3 * time.Minute))
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	check("migrate")
}

// A revocation of an external owner stays one after its key is declared
// compromised, whether the status came first or was held by an install that
// did not record it.
func TestExternalRevocationOutlivesItsKey(t *testing.T) {
	for _, recorded := range []bool{true, false} {
		h := newAuthHarness(t)
		k := newKELChain()
		h.must(cmdOwner, []string{"init", "--did", k.x})
		h.must(cmdOwner, []string{"kel", "import", writeKEL(t, k.inc)})
		h.must(cmdAgent, []string{"add", "bob"})
		o := external{h, k.x, kelOpKey(0)}
		id := o.grant("bob", alice, t0, t0.Add(2*time.Hour))
		o.status(t0, []string{id}, []string{})
		leaf := h.leaf("bob", profile.ActionRead, alice)
		h.setClock(t0.Add(time.Minute))
		o.status(t0.Add(time.Minute), []string{}, []string{id})
		if !h.snapshot().IsRevoked(id) {
			t.Error("status add does not record the revocation")
		}
		if !recorded { // as an earlier version left it
			h.forgetRevoked(id)
		}
		d, _ := h.snapshot().Delegation(id)
		s, ok := ownerkey.ParseStatement(authstore.LogDelegation, d.Bytes)
		if !ok {
			t.Fatal("the delegation cannot be read")
		}
		h.setClock(t0.Add(2 * time.Minute))
		h.must(cmdOwner, []string{"kel", "import", writeKEL(t, k.inc, sealing(k, s.Seal()))})
		if !h.snapshot().IsRevoked(id) {
			t.Errorf("recorded %t: the revocation does not count any more", recorded)
		}
		// Signed again as active: the permission stays revoked here.
		o.key = kelOpKey(1)
		o.status(t0.Add(2*time.Minute), []string{id}, []string{})
		at := t0.Add(3 * time.Minute)
		if d := h.gateCheck(h.signCall("bob", leaf, alice, at), alice, at); d.Code != "E_REVOKED" && d.Code != profile.ErrReqRevoked {
			t.Errorf("recorded %t: the gate says %s", recorded, d.Code)
		}
	}
}

// `agreement list` describes the consent that counts, not one it replaced,
// and says when the key behind it was declared compromised.
func TestAgreementListShowsTheConsentThatCounts(t *testing.T) {
	h, hu := wardedOwner(t)
	path, _, _ := h.agreementFile("Deal")
	h.must(cmdAgreement, []string{"add", path})
	for _, name := range []string{"carol", "dave", "erin", "frank"} {
		h.setClock(h.clock().Add(time.Minute))
		h.must(cmdAgent, []string{"add", name})
		h.must(cmdAgent, []string{"consent", name, "--agreement", "Deal"})
		if name != "frank" {
			h.must(cmdAgent, []string{"revoke", name})
		}
	}
	if out := h.must(cmdAgreement, []string{"list"}).out; !strings.Contains(out, "consent by agent frank, in ") {
		t.Errorf("list:\n%s", out)
	}
	h.setClock(h.clock().Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--compromised"})
	if out := h.must(cmdAgreement, []string{"list"}).out; !strings.Contains(out,
		"consent by agent frank: DOES NOT COUNT ANY MORE: its key was declared compromised") {
		t.Errorf("list after the key was declared compromised:\n%s", out)
	}
}

// `owner migrate --revoke-old` revokes the consent delegations too: it says
// so, with the agreements that become invalid, before the approval.
func TestMigrateRevokeOldNamesTheAgreements(t *testing.T) {
	for _, revokeOld := range []bool{true, false} {
		h := newAuthHarness(t)
		h.must(cmdAgent, []string{"add", "bob"})
		path, _, _ := h.agreementFile("Deal")
		h.must(cmdAgreement, []string{"add", path})
		h.must(cmdAgent, []string{"consent", "bob", "--agreement", "Deal"})
		h.setClock(t0.Add(time.Minute))
		args := []string{"migrate"}
		if revokeOld {
			args = append(args, "--revoke-old")
		}
		r := h.mustW(newHuman(), cmdOwner, args)
		out := filepath.Join(t.TempDir(), "deal.json")
		h.must(cmdAgreement, []string{"bundle", "Deal", "--out", out})
		res, err := verifier.Verify(mustRead(t, out), ownerkey.Timestamp(t0.Add(2*time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		if invalid := res.Verdict == verifier.Invalid && *res.Error == "E_REVOKED"; invalid != revokeOld {
			t.Fatalf("revoke-old %t: the agreement is %s", revokeOld, res.Verdict)
		}
		dialog := r.dialogs[0]
		if revokeOld {
			wantIn(t, dialog, "1 consent delegation: they do not stay", "become INVALID (E_REVOKED)", "\n  \"Deal\" with ",
				"0 consent delegations stay")
			wantIn(t, r.out, "The agreement \"Deal\" with ", "is INVALID (E_REVOKED)", "Revoked and not signed again")
		} else {
			wantIn(t, dialog, "1 consent delegation stay")
			wantIn(t, r.out, "Stay: 1 consent delegation")
		}
		if strings.Contains(r.out, "Stay: ") == revokeOld || strings.Contains(dialog, "E_REVOKED") != revokeOld {
			t.Errorf("revoke-old %t:\n%s\n%s", revokeOld, dialog, r.out)
		}
	}
}

// What docs/EVIDENCE.md says of a bundle recorded before a rotation, once
// the owner's later key events are added to it: a hard rotation takes its
// status away, --soft and --keep-key do not.
func TestRecordedBundleAfterARotation(t *testing.T) {
	for _, tc := range []struct {
		args          []string
		verdict, code string
	}{
		{[]string{"rotate"}, verifier.Indeterminate, "E_REVOCATION_STALE"},
		{[]string{"rotate", "--compromised"}, verifier.Indeterminate, "E_KEY_COMPROMISED"},
		{[]string{"rotate", "--soft"}, verifier.Valid, ""},
		{[]string{"rotate", "--keep-key"}, verifier.Valid, ""},
	} {
		h, hu := wardedOwner(t)
		at := t0.Add(time.Minute)
		leaf := h.leaf("bob", profile.ActionRead, alice)
		signed := h.signCall("bob", leaf, alice, at)
		statuses := h.snapshot().Statuses
		h.setClock(t0.Add(2 * time.Minute))
		h.mustW(hu.use(0, 0, 1), cmdOwner, tc.args)
		if v, code := h.verifyRecorded(signed, leaf, statuses, at); v != tc.verdict || code != tc.code {
			t.Errorf("%v: %s %s, want %s %s", tc.args, v, code, tc.verdict, tc.code)
		}
	}
}

// The command that reset names for the kept identity works.
func TestResetNamesTheCommandThatReuses(t *testing.T) {
	h, _ := wardedOwner(t)
	if r := h.must(cmdReset, nil, "delete everything"); !strings.Contains(r.out, "the next 'warded owner init --warded' offers") {
		t.Errorf("did:warded owner:\n%s", r.out)
	}
	k := newAuthHarness(t)
	k.must(cmdAgent, []string{"add", "bob"})
	if r := k.must(cmdReset, nil, "delete everything"); !strings.Contains(r.out, "the next 'warded owner init' offers") {
		t.Errorf("did:key owner:\n%s", r.out)
	}
}

// A program that replaces the owner item while a command that signs waits
// in its dialog does not get the owner key in an item it can read.
func TestPlantedOwnerItemWhileAsked(t *testing.T) {
	for _, args := range [][]string{{"grant", "bob", "--read", bobChat, "--for", "1h"}, {"consent", "bob", "--agreement", "Deal"}} {
		h, _ := wardedOwner(t)
		path, _, _ := h.agreementFile("Deal")
		h.must(cmdAgreement, []string{"add", path})
		owners := map[string]string{}
		item := func(a, who string) keystore.SecretStore {
			return aclItem{SecretStore: h.secrets.open(a), account: a, who: who, owners: owners}
		}
		h.setClock(t0.Add(time.Minute))
		r := h.runC(newHuman(), func(c *cli) {
			c.secretStore = func(a string) keystore.SecretStore { return item(a, "warded") }
			h.whileAsked(func() {
				i := item(h.ownerAccount(), "another program")
				if err := errors.Join(i.Delete(), i.Store([]byte("planted"))); err != nil {
					t.Fatal(err)
				}
			})(c)
		}, cmdAgent, args, "")
		// Once the signatures are recorded, it is a note.
		if !errors.Is(r.err, ownerkey.ErrItemChanged) && !strings.Contains(r.out, ownerkey.ErrItemChanged.Error()) {
			t.Errorf("%v: %v\n%s", args, r.err, r.out)
		}
		if b, err := h.secrets.open(h.ownerAccount()).Load(); err != nil || !bytes.Equal(b, []byte("planted")) {
			t.Errorf("%v: the owner key was written into the item of %s (%v)", args, owners[h.ownerAccount()], err)
		}
	}
}
