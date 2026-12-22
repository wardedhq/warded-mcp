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

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Regression tests of the check of the second review of the did:warded
// owner (M5.1): what `warded reset` says and keeps of an earlier owner, and
// what a key declared compromised still decides.

const (
	otherOwner = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	keptLine   = "Your owner identity stays in your keychain"
)

var replaceByOther = []string{"init", "--did", otherOwner, "--replace"}

// locked is a credential item of a locked keychain.
type locked struct{ keystore.SecretStore }

func (locked) Load() ([]byte, error) { return nil, keystore.ErrUnavailable }

// lockedOwner makes the owner item unreadable.
func (h *secHarness) lockedOwner() func(*cli) {
	return func(c *cli) {
		open := c.secretStore
		c.secretStore = func(a string) keystore.SecretStore {
			if a == h.ownerAccount() {
				return locked{open(a)}
			}
			return open(a)
		}
	}
}

func (h *secHarness) loseOwnerKey() {
	h.t.Helper()
	if err := h.secrets.open(h.ownerAccount()).Delete(); err != nil {
		h.t.Fatal(err)
	}
}

func (h *secHarness) loseKELFile() {
	h.t.Helper()
	if err := os.Remove(h.kelPath()); err != nil {
		h.t.Fatal(err)
	}
}

// kept fails unless reset was refused and left the database.
func (h *secHarness) kept(r cmdResult) {
	h.t.Helper()
	if r.err == nil || !strings.Contains(r.err.Error(), "nothing was deleted") {
		h.t.Fatalf("reset: %v\n%s", r.err, r.out)
	}
	if _, err := os.Stat(h.p.DB()); err != nil {
		h.t.Fatal(err)
	}
}

// exportEarlier runs the commands that reset names to save the key events of
// the earlier owner x, and returns the file.
func (h *secHarness) exportEarlier(text, x string) string {
	h.t.Helper()
	wantIn(h.t, text, "`warded owner init --did "+x+" --replace`, then `warded owner kel export --out FILE`")
	out := filepath.Join(h.t.TempDir(), "earlier.json")
	h.must(cmdOwner, []string{"init", "--did", x, "--replace"})
	h.must(cmdOwner, []string{"kel", "export", "--out", out})
	return out
}

// Reset does not claim that the key of a replaced owner is in the keychain
// when it is not, neither to refuse nor to offer a reuse.
func TestResetReplacedOwnerWithoutItsKey(t *testing.T) {
	t.Run("key lost", func(t *testing.T) {
		h, _ := wardedOwner(t)
		h.loseOwnerKey()
		h.must(cmdOwner, replaceByOther)
		if r := h.must(cmdReset, nil, "delete everything"); strings.Contains(r.out, keptLine) || strings.Contains(r.out, "WARNING: the database holds") {
			t.Errorf("reset:\n%s", r.out)
		}
	})
	t.Run("key and file lost", func(t *testing.T) {
		h, hu := wardedOwner(t)
		x := h.snapshot().Owner()
		h.loseOwnerKey()
		h.must(cmdOwner, replaceByOther)
		h.loseKELFile()
		// The recovery codes still need the events: reset says so first, and
		// what it names saves them.
		r := h.run(cmdReset, nil, "no")
		if r.err == nil {
			t.Fatal("reset without its confirmation")
		}
		wantIn(t, r.out, "WARNING: the database holds key events of "+x)
		kel := h.exportEarlier(r.out, x)
		h.must(cmdOwner, replaceByOther)
		if r := h.must(cmdReset, nil, "delete everything"); strings.Contains(r.out, keptLine) {
			t.Errorf("reset:\n%s", r.out)
		}
		h.reinstall()
		h.setClock(t0.Add(time.Minute))
		h.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", kel})
		h.settled(2)
	})
	// The identity went on elsewhere: its newer events were imported here.
	t.Run("held elsewhere", func(t *testing.T) {
		h, hu := wardedOwner(t)
		x, dir := h.snapshot().Owner(), t.TempDir()
		kel0, kel1 := filepath.Join(dir, "0.json"), filepath.Join(dir, "1.json")
		h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
		n := newAuthHarness(t)
		n.setClock(t0.Add(time.Minute))
		n.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", kel0})
		n.must(cmdOwner, []string{"kel", "export", "--out", kel1})
		h.activate()
		h.setClock(t0.Add(2 * time.Minute))
		h.loseOwnerKey()
		h.must(cmdOwner, []string{"init", "--did", x, "--replace"})
		h.must(cmdOwner, []string{"kel", "import", kel1})
		h.must(cmdOwner, replaceByOther)
		r := h.must(cmdReset, nil, "delete everything")
		wantIn(t, r.out, "WARNING: the database holds key events of "+x)
		if strings.Contains(r.out, keptLine) {
			t.Errorf("reset:\n%s", r.out)
		}
	})
	// Its key is here, but it is not the current one any more: neither
	// `owner init --warded` nor reset can offer it.
	t.Run("key not current", func(t *testing.T) {
		h, hu := wardedOwner(t)
		x, dir := h.snapshot().Owner(), t.TempDir()
		kel0, kel1 := filepath.Join(dir, "0.json"), filepath.Join(dir, "1.json")
		h.must(cmdOwner, []string{"kel", "export", "--out", kel0})
		n := newAuthHarness(t)
		n.setClock(t0.Add(time.Minute))
		n.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", kel0})
		n.must(cmdOwner, []string{"kel", "export", "--out", kel1})
		h.activate()
		h.setClock(t0.Add(2 * time.Minute))
		h.must(cmdOwner, replaceByOther)
		h.must(cmdOwner, []string{"init", "--did", x, "--replace"})
		h.must(cmdOwner, []string{"kel", "import", kel1})
		h.must(cmdOwner, replaceByOther)
		r := h.must(cmdReset, nil, "delete everything")
		wantIn(t, r.out, "No usable key of it is in your keychain")
		if strings.Contains(r.out, keptLine) {
			t.Errorf("reset:\n%s", r.out)
		}
	})
}

// A keychain that cannot be read does not tell whether the key of a replaced
// owner is still there: reset keeps the only copy of its key events, and
// says that it does not know.
func TestResetReplacedOwnerKeychainLocked(t *testing.T) {
	h, _ := wardedOwner(t)
	x := h.snapshot().Owner()
	h.must(cmdOwner, replaceByOther)
	file := mustRead(t, h.kelPath())
	h.loseKELFile()
	r := h.runC(newHuman(), h.lockedOwner(), cmdReset, nil, "delete everything")
	h.kept(r)
	wantIn(t, r.err.Error(), "which could not be read", "Unlock your keychain")
	// The way out that it names works while the keychain is locked.
	h.exportEarlier(r.err.Error(), x)
	h.must(cmdOwner, replaceByOther)

	if err := os.WriteFile(h.kelPath(), file, 0o600); err != nil {
		t.Fatal(err)
	}
	r = h.runC(newHuman(), h.lockedOwner(), cmdReset, nil, "delete everything")
	if r.err != nil || strings.Contains(r.out, keptLine) {
		t.Fatalf("reset: %v\n%s", r.err, r.out)
	}
	wantIn(t, r.out, "Your keychain could not be read. If it still holds the key of "+x)
}

// The revocation of a replaced owner that no file holds yet survives reset:
// the key that signed it is gone.
func TestResetWritesThePendingRevocation(t *testing.T) {
	for _, args := range [][]string{nil, {"--forget-owner"}} {
		h := newAuthHarness(t)
		h.must(cmdAgent, []string{"add", "bob"})
		h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
		leaf := h.leaf("bob", profile.ActionRead, alice)
		h.setClock(t0.Add(time.Minute))
		dir := filepath.Join(filepath.Dir(h.p.DataDir), "statuses")
		if err := os.WriteFile(dir, nil, 0o600); err != nil { // it cannot be written
			t.Fatal(err)
		}
		h.mustW(newHuman(), cmdOwner, []string{"migrate", "--revoke-old"})

		r := h.run(cmdReset, args, "delete everything")
		h.kept(r)
		wantIn(t, r.err.Error(), "could not be written to "+dir)
		if _, ok := h.snapshot().Setting(authstore.SettingPendingRevocation); !ok {
			t.Fatal("the pending revocation is not recorded any more")
		}

		// An external owner replaces the new one: status still mentions it.
		h.must(cmdOwner, replaceByOther)
		wantIn(t, h.must(cmdStatus, nil).out, "was not written to a file yet: run `warded owner renew`, which writes it")

		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		r = h.must(cmdReset, args, "delete everything")
		files, _ := filepath.Glob(filepath.Join(dir, "revocation-old-owner-*.json"))
		if len(files) != 1 {
			t.Fatalf("revocation files: %v\n%s", files, r.out)
		}
		wantIn(t, r.out, "Revocation status of the old owner: "+files[0])
		b := mustRead(t, files[0])
		st, ok := ownerkey.ParseStatement(authstore.LogStatus, b)
		if _, revoked, ok2 := authstore.StatusLists(b); !ok || !ok2 || !st.Verify() || !slices.Contains(revoked, leaf.ID) {
			t.Errorf("the file does not revoke the permission: %v", revoked)
		}
	}
}

// `warded owner renew` writes it for an external owner too, as status says.
func TestPendingRevocationOfAnExternalOwner(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdAgent, []string{"add", "bob"})
	h.must(cmdAgent, []string{"grant", "bob", "--read", alice, "--for", "2h"}, "")
	h.setClock(t0.Add(time.Minute))
	dir := filepath.Join(filepath.Dir(h.p.DataDir), "statuses")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--revoke-old"})
	h.must(cmdOwner, replaceByOther)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	wantIn(t, h.must(cmdStatus, nil).out, "(and then stops, as your present owner is external)")
	r := h.run(cmdOwner, []string{"renew"})
	if files, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(files) != 1 || r.err == nil {
		t.Fatalf("renew: %v, files %v\n%s", r.err, files, r.out)
	}
	if out := h.must(cmdStatus, nil).out; strings.Contains(out, "was not written to a file yet") {
		t.Errorf("status:\n%s", out)
	}
}

// dealBetween is an agreement between two did:warded identities, "client" and
// "contact".
func dealBetween(x, y *kelChain) canonical.Value {
	return agreement.Agreement{Version: 1, Nonce: bytes.Repeat([]byte{9}, 16), CreatedAt: ownerkey.Timestamp(t0), Title: "Deal",
		Participants: []agreement.Participant{{Actor: x.x, Role: "client"}, {Actor: y.x, Role: "contact"}},
		Commitments:  []agreement.Commitment{{ID: "c1", By: x.x, Text: "Answer messages about the project"}},
		ConsentRule:  agreement.RuleUnanimous}.Value()
}

// directConsents writes dealBetween x and y, who both sign their consent
// themselves, with their first keys, and the key events evs.
func directConsents(t *testing.T, x, y *kelChain, evs ...canonical.Value) string {
	t.Helper()
	agr := dealBetween(x, y)
	sign := func(who, role string, key ed25519.PrivateKey) canonical.Value {
		return agreement.Sign(agreement.NewConsent(agr, who, role, ownerkey.Timestamp(t0)).Value(), key)
	}
	b := agreement.Bundle(agr, sign(x.x, "client", kelOpKey(0)), sign(y.x, "contact", kelOpKey(200)))
	return writeValue(t, agreement.WithKeyEvents(b, evs))
}

// A consent that a participant signed itself does not show as one that
// counts once its key is declared compromised: the owner's, and another
// participant's.
func TestAgreementListJudgesADirectConsent(t *testing.T) {
	h := newAuthHarness(t)
	x, y := newKELChain(), newKELChainAt(200)
	h.must(cmdOwner, []string{"init", "--did", x.x})
	h.must(cmdOwner, []string{"kel", "import", writeKEL(t, x.inc)})
	h.must(cmdAgreement, []string{"add", directConsents(t, x, y, x.inc, y.inc)})
	line := func(role string) string {
		t.Helper()
		for l := range strings.Lines(h.must(cmdAgreement, []string{"list"}).out) {
			if strings.HasPrefix(l, "  "+role+":") {
				return strings.TrimSpace(l)
			}
		}
		t.Fatalf("no line of %s", role)
		return ""
	}
	for _, role := range []string{"client", "contact"} {
		if l := line(role); !strings.HasSuffix(l, " consented") {
			t.Errorf("before: %s", l)
		}
	}
	h.setClock(t0.Add(time.Minute))
	h.must(cmdOwner, []string{"kel", "import", writeKEL(t, x.inc, x.rotate(x.inc, 0, 1, 0))})
	const dead = "consented: DOES NOT COUNT ANY MORE: its key was declared compromised"
	if l := line("client"); !strings.HasSuffix(l, dead) {
		t.Errorf("the owner's key is compromised: %s", l)
	}
	if l := line("contact"); !strings.HasSuffix(l, " consented") {
		t.Errorf("the key of the contact is not compromised: %s", l)
	}
	// The same for the other participant.
	n := newAuthHarness(t)
	n.must(cmdOwner, []string{"init", "--did", x.x})
	n.must(cmdOwner, []string{"kel", "import", writeKEL(t, x.inc)})
	n.must(cmdAgreement, []string{"add", directConsents(t, x, y, x.inc, y.inc,
		y.rotate(y.inc, 200, 201, 200))})
	h = n
	if l := line("contact"); !strings.HasSuffix(l, dead) {
		t.Errorf("the key of the contact is compromised: %s", l)
	}
	if l := line("client"); !strings.HasSuffix(l, " consented") {
		t.Errorf("the owner's key is not compromised: %s", l)
	}
}

// Among consents that are alike, here all revoked, `agreement list` describes
// the newest.
func TestAgreementListShowsTheNewestConsent(t *testing.T) {
	h, _ := wardedOwner(t)
	path, _, _ := h.agreementFile("Deal")
	h.must(cmdAgreement, []string{"add", path})
	seen := map[string]bool{}
	for _, c := range h.snapshot().Consents {
		seen[c.ID] = true
	}
	greatest := ""
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p"} {
		h.setClock(h.clock().Add(time.Minute))
		h.must(cmdAgent, []string{"add", name})
		h.must(cmdAgent, []string{"consent", name, "--agreement", "Deal"})
		h.must(cmdAgent, []string{"revoke", name})
		if out := h.must(cmdAgreement, []string{"list"}).out; !strings.Contains(out, "consent by agent "+name+": revoked") {
			t.Fatalf("list after the consent of %s:\n%s", name, out)
		}
		for _, c := range h.snapshot().Consents {
			if seen[c.ID] {
				continue
			}
			seen[c.ID] = true
			if c.ID < greatest { // the order of the ids says otherwise: enough
				return
			}
			greatest = c.ID
		}
	}
	t.Fatal("the newest consent always had the greatest id")
}

// A status that a stolen key signed revokes only what that key signed
// (RFC-0003 §8). It never records the revocation of another permission, which
// would be for good: neither when `status add` stores it, nor when later key
// events are imported.
func TestCompromisedKeyRevokesNothing(t *testing.T) {
	h := newAuthHarness(t)
	k := newKELChain()
	r1 := k.rotate(k.inc, 0, 1)
	r2 := k.rotate(r1, 1, 2, 1)
	h.must(cmdOwner, []string{"init", "--did", k.x})
	h.must(cmdOwner, []string{"kel", "import", writeKEL(t, k.inc)})
	h.must(cmdAgent, []string{"add", "bob"})
	o := external{h, k.x, kelOpKey(0)}
	id := o.grant("bob", alice, t0, t0.Add(2*time.Hour))
	leaf := h.leaf("bob", profile.ActionRead, alice)
	h.must(cmdOwner, []string{"kel", "import", writeKEL(t, k.inc, r1)})
	h.setClock(t0.Add(time.Minute))
	stolen := authority.Status{Issuer: k.x, IssuedAt: ownerkey.Timestamp(t0.Add(time.Minute)), Active: []string{}, Revoked: []string{id}}
	file := writeValue(t, authority.SignStatus(stolen.Value(), kelOpKey(1)))
	// The key is declared compromised while `status add` waits for its code.
	c, out := h.cli()
	imported := false
	c.out = &hookWriter{w: c.out, when: "To add this status", f: func() {
		imported = true
		h.must(cmdOwner, []string{"kel", "import", writeKEL(t, k.inc, r1, r2)})
	}}
	if err := cmdStatus(context.Background(), c, []string{"add", file}); err != nil || !imported {
		t.Fatalf("status add: %v, imported %t\n%s", err, imported, out)
	}
	if n := len(h.snapshot().Statuses); n != 1 {
		t.Fatalf("%d statuses are held", n)
	}
	if h.snapshot().IsRevoked(id) {
		t.Fatal("status add recorded the revocation of a compromised key")
	}
	h.setClock(t0.Add(2 * time.Minute))
	h.must(cmdOwner, []string{"kel", "import", writeKEL(t, k.inc, r1, r2, k.rotate(r2, 2, 3))})
	if h.snapshot().IsRevoked(id) {
		t.Fatal("kel import recorded the revocation of a compromised key")
	}
	o.key = kelOpKey(3)
	o.status(t0.Add(2*time.Minute), []string{id}, []string{})
	at := t0.Add(3 * time.Minute)
	if d := h.gateCheck(h.signCall("bob", leaf, alice, at), alice, at); !d.OK() {
		t.Errorf("gate: %s", d.Code)
	}
}

// A recovery that was finished, then a database restored from before its
// end: abandoning the rotation there does not make the owner external, since
// its key is here.
func TestAbandonOnAnOlderDatabaseKeepsTheMode(t *testing.T) {
	o, hu := externalOwner(t)
	h := o.h
	h.setClock(t0.Add(time.Minute))
	th := hu.typer(0, 0, 1)
	th.fault = "rotate:prepared"
	if r := h.runW(th, cmdOwner, []string{"recover"}); !errors.Is(r.err, errCrash) {
		t.Fatalf("recover: %v\n%s", r.err, r.out)
	}
	db := mustRead(t, h.p.DB())
	if _, ok := h.snapshot().Setting(authstore.SettingRecoverMode); !ok {
		t.Fatal("the mode before the recovery is not recorded: the test shows nothing")
	}
	h.mustW(hu.typer(0, 0, 1), cmdOwner, []string{"rotate"})
	h.settled(2)
	item := h.ownerItem()

	h.restoreDB(db)
	h.setClock(t0.Add(2 * time.Minute))
	r := h.must(cmdOwner, []string{"rotate", "--abandon"})
	wantIn(t, r.out, "Dropped the prepared rotation from this database")
	snap := h.snapshot()
	if _, pending := snap.PendingRotation(); pending || snap.OwnerMode() != authstore.OwnerModeWarded || snap.Owner() != o.x {
		t.Fatalf("owner %s in mode %s, pending %t", snap.Owner(), snap.OwnerMode(), pending)
	}
	if ownerkey.KeyOf(h.ownerItem()) != ownerkey.KeyOf(item) {
		t.Fatal("the owner item changed")
	}
	if strings.Contains(r.out, "is an external owner again") {
		t.Errorf("abandon:\n%s", r.out)
	}
}

// The same for a participant whose agent accepted for it: the key that counts
// is the one behind the delegation.
func TestAgreementListJudgesAnotherParticipantsDelegation(t *testing.T) {
	h := newAuthHarness(t)
	x, y := newKELChain(), newKELChainAt(200)
	h.must(cmdOwner, []string{"init", "--did", x.x})
	h.must(cmdOwner, []string{"kel", "import", writeKEL(t, x.inc)})
	agr := dealBetween(x, y)
	agent := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, 32))
	d := authority.Delegation{Issuer: y.x, Audience: identity.EncodeDIDKey(agent.Public().(ed25519.PublicKey)),
		Nonce: bytes.Repeat([]byte{5}, 16), Actions: []string{authority.ActionConsent}, Roles: []string{"contact"},
		Agreements: []string{agreement.VersionID(agr)}, NotBefore: ownerkey.Timestamp(t0),
		NotAfter: ownerkey.Timestamp(t0.Add(2 * time.Hour)), Check: authority.CheckNone}
	c := agreement.NewConsent(agr, y.x, "contact", ownerkey.Timestamp(t0))
	c.Authority = authority.DelegationID(d.Value())
	b := agreement.WithKeyEvents(agreement.BundleWith(agr, []canonical.Value{agreement.Sign(c.Value(), agent)},
		[]canonical.Value{authority.SignDelegation(d.Value(), kelOpKey(200))}, nil),
		[]canonical.Value{x.inc, y.inc, y.rotate(y.inc, 200, 201, 200)})
	h.must(cmdAgreement, []string{"add", writeValue(t, b)})
	wantIn(t, h.must(cmdAgreement, []string{"list"}).out, ": DOES NOT COUNT ANY MORE: its key was declared compromised")
}
