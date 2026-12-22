// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/verifier"
)

// kelChain signs key events of one did:warded identity for the tests of
// `owner kel import`: event i has the op key kelOpKey(i) and commits to
// the rotation key kelRotKey(i). The branches of a fork use other indices.
type kelChain struct {
	x   string
	inc canonical.Value // the inception envelope
}

func kelKey(kind byte, i int) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	seed[0], seed[1], seed[2] = kind, byte(i>>8), byte(i)
	return ed25519.NewKeyFromSeed(seed)
}

func kelOpKey(i int) ed25519.PrivateKey  { return kelKey(0x71, i) }
func kelRotKey(i int) ed25519.PrivateKey { return kelKey(0x72, i) }
func kelDID(k ed25519.PrivateKey) string {
	return identity.EncodeDIDKey(k.Public().(ed25519.PublicKey))
}

func kelNonce(i int) []byte {
	n := make([]byte, keylog.MinNonce)
	n[0], n[1], n[15] = byte(i>>8), byte(i), 0x3c
	return n
}

func newKELChain() *kelChain { return newKELChainAt(0) }

// newKELChainAt is newKELChain with the keys of index i: another identity.
func newKELChainAt(i int) *kelChain {
	ev := keylog.Event{Kind: keylog.KindInception, Nonce: kelNonce(i), Key: kelDID(kelOpKey(i))}
	ev.Next = keylog.Commit(ev.Nonce, 1, kelDID(kelRotKey(i)))
	return &kelChain{x: keylog.Identity(ev.Value()), inc: keylog.Sign(ev.Value(), kelOpKey(i))}
}

// rotate returns the rotation of index i after parent, the event of index
// from: signed by kelRotKey(from) and kelOpKey(i), declaring the op keys
// of the indices compromised.
func (c *kelChain) rotate(parent canonical.Value, from, i int, compromised ...int) canonical.Value {
	p, _ := parent.Get("payload")
	seq, _ := p.Get("sequence")
	ev := keylog.Event{Kind: keylog.KindRotation, Identity: c.x, Sequence: seq.Int + 1, Prev: keylog.EventID(p),
		Nonce: kelNonce(i), Key: kelDID(kelOpKey(i))}
	ev.Next = keylog.Commit(ev.Nonce, 1, kelDID(kelRotKey(i)))
	for _, k := range compromised {
		ev.Compromised = append(ev.Compromised, kelDID(kelOpKey(k)))
	}
	slices.Sort(ev.Compromised)
	return keylog.Sign(ev.Value(), kelRotKey(from), kelOpKey(i))
}

func kelEventID(env canonical.Value) string {
	p, _ := env.Get("payload")
	return keylog.EventID(p)
}

func kelShort(env canonical.Value) string { return kelEventID(env)[:len("sha256:")+8] }

// heldKeyEvents returns the ids of the key events held for x, sorted.
func (h *secHarness) heldKeyEvents(x string) []string {
	h.t.Helper()
	var out []string
	for _, k := range h.snapshot().KeyEvents {
		if k.Identity == x {
			out = append(out, k.ID)
		}
	}
	return out
}

func sortedIDs(envs ...canonical.Value) []string {
	var out []string
	for _, e := range envs {
		out = append(out, kelEventID(e))
	}
	slices.Sort(out)
	return out
}

// TestOwnerKELImportPolicy (T-A13, DID-only mode): `owner kel import`
// verifies the file's key events together with those held. It stores
// what is new after approval in a system dialog that shows the resulting
// state; refuses, with no dialog and nothing stored, a merged log that is
// not valid, a gap and an element it cannot read; and shows a fork in full,
// in the terminal and in the dialog, storing it only on approval. Every
// check then sees both branches.
func TestOwnerKELImportPolicy(t *testing.T) {
	h := newAuthHarness(t)
	k := newKELChain()
	x := k.x
	r1 := k.rotate(k.inc, 0, 1)
	r2 := k.rotate(r1, 1, 2)
	r3 := k.rotate(r2, 2, 3)
	f1 := k.rotate(k.inc, 0, 101, 0) // a second rotation from the inception: a fork
	dir := t.TempDir()
	n := 0
	write := func(envs ...canonical.Value) string {
		n++
		p := filepath.Join(dir, fmt.Sprintf("kel-%d.json", n))
		if err := os.WriteFile(p, canonical.Encode(keylog.Log(envs...)), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	h.must(cmdOwner, []string{"init", "--did", x})
	h.must(cmdAgent, []string{"add", "bob"})

	// A valid log: one dialog, which shows the state after the import.
	r := h.must(cmdOwner, []string{"kel", "import", write(k.inc, r1)})
	if len(r.dialogs) != 1 || r.codes != 0 {
		t.Fatalf("import: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.dialogs[0], "warded: import key events?\nImport 2 key events of "+x+"? They decide which keys count for your owner.",
		"After the import: sequence 1, current key "+kelDID(kelOpKey(1))+".")
	wantIn(t, r.out, "Imported 2 key events of "+x+" (verdict VALID).", "Current event: "+kelEventID(r1)+", sequence 1\n")
	if got := h.heldKeyEvents(x); !slices.Equal(got, sortedIDs(k.inc, r1)) {
		t.Fatalf("held %v", got)
	}
	// Events already held: nothing to approve.
	r = h.must(cmdOwner, []string{"kel", "import", write(k.inc)})
	if len(r.dialogs) != 0 || r.codes != 0 {
		t.Fatalf("again: %d dialogs, %d codes", len(r.dialogs), r.codes)
	}
	wantIn(t, r.out, "The key event of the file is already held; nothing was imported.\nCurrent event: "+kelEventID(r1)+", sequence 1\n")

	// Refusals: no dialog, nothing stored.
	p2, _ := r2.Get("payload")
	unreadable := canonical.Object(
		canonical.M("payload", canonical.Object(canonical.M("type", canonical.String("warded.key-event.witnessed")))),
		canonical.M("signatures", canonical.Array()))
	for _, tc := range []struct {
		name, file, want string
	}{
		{"a gap", write(r3), "the key events of your owner would have a gap (E_KEL_MISSING): event " + kelShort(r2) +
			" (sequence 2), which the rotation " + kelShort(r3) + " continues, is neither held nor in the file. " +
			"Import the missing events first; nothing was imported"},
		{"an element it cannot read", write(r2, unreadable), "the key event log holds elements this version of warded " +
			"cannot read (E_UNSUPPORTED_KEY_EVENT): upgrade warded, then import it again; nothing was imported"},
		// r2 signed by the rotation key of the inception, which r1 does
		// not commit to: valid alone, where its parent is missing, but
		// not after the held r1.
		{"not valid with the held events", write(keylog.Sign(p2, kelRotKey(0), kelOpKey(2))),
			"the key events of the file are not valid with the 2 key events held for your owner (E_KEL_AUTHORITY); " +
				"nothing was imported"},
		{"another identity", write(newKELChainOther()), "the log holds events of another identity than the owner " + x +
			"; nothing was imported"},
	} {
		r := h.run(cmdOwner, []string{"kel", "import", tc.file})
		if r.err == nil || r.err.Error() != tc.want || len(r.dialogs) != 0 {
			t.Errorf("%s: %v (%d dialogs), want %q", tc.name, r.err, len(r.dialogs), tc.want)
		}
		if got := h.heldKeyEvents(x); !slices.Equal(got, sortedIDs(k.inc, r1)) {
			t.Fatalf("%s: held %v", tc.name, got)
		}
	}

	// A permission signed by the current key works.
	bob, _ := h.snapshot().Agent("bob")
	ts := ownerkey.Timestamp
	perm := func(nonce byte, action string) authority.Delegation {
		return authority.Delegation{Issuer: x, Audience: bob.DID, Nonce: bytes.Repeat([]byte{nonce}, 16),
			Actions: []string{action}, Servers: []string{h.gatewayDID()}, Resources: []string{"wa:" + alice},
			NotBefore: ts(t0), NotAfter: ts(t0.Add(24 * time.Hour)), Check: authority.CheckStatus, MaxAge: 3600}
	}
	permFile := func(name string, d authority.Delegation, by ed25519.PrivateKey) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, canonical.Encode(authority.SignDelegation(d.Value(), by)), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	d := perm(1, profile.ActionRead)
	h.must(cmdAgent, []string{"enroll", "bob", permFile("read.json", d, kelOpKey(1))})
	st := authority.Status{Issuer: x, IssuedAt: ts(t0), Active: []string{authority.DelegationID(d.Value())}, Revoked: []string{}}
	stFile := filepath.Join(dir, "status.json")
	if err := os.WriteFile(stFile, canonical.Encode(authority.SignStatus(st.Value(), kelOpKey(1))), 0o600); err != nil {
		t.Fatal(err)
	}
	h.must(cmdStatus, []string{"add", stFile})
	leaf := h.leaf("bob", profile.ActionRead, alice)
	if v, code := h.verifyCall("bob", leaf, alice, t0.Add(time.Minute)); v != verifier.Valid {
		t.Fatalf("before the fork: %s %s", v, code)
	}

	// A fork, shown in full: the event both branches continue, then each
	// branch, its keys and the keys it declares compromised. Branches are
	// in the order of the ids of their first events.
	branches := [][]string{
		{"  sequence 1, event " + kelShort(r1) + ": key " + kelDID(kelOpKey(1)) + ", declares no key compromised"},
		{"  sequence 1, event " + kelShort(f1) + ": key " + kelDID(kelOpKey(101)) + ", declares compromised: " + kelDID(kelOpKey(0))},
	}
	if kelEventID(f1) < kelEventID(r1) {
		branches[0], branches[1] = branches[1], branches[0]
	}
	fork := append([]string{"Fork at sequence 1: 2 rotations continue event " + kelShort(k.inc) + " (sequence 0, key " +
		kelDID(kelOpKey(0)) + ").", "Branch 1:"}, branches[0]...)
	fork = append(append(fork, "Branch 2:"), branches[1]...)
	forkText := strings.Join(fork, "\n")

	// Declined: nothing is stored.
	h.approve = errors.New("declined")
	r = h.run(cmdOwner, []string{"kel", "import", write(f1)})
	if r.err == nil || len(r.dialogs) != 1 {
		t.Fatalf("declined fork: %v, %d dialogs", r.err, len(r.dialogs))
	}
	wantIn(t, r.out, "WARNING: the key events of your owner fork: two rotations or more were signed from the same state.\n"+forkText+"\n")
	wantIn(t, r.dialogs[0], "warded: import key events that fork?\nImport 1 key event of "+x+"? They decide which keys count for your owner.",
		"WARNING: two rotations or more were signed from the same state: someone holds enough recovery codes (rotation keys) "+
			"of an earlier state of this identity.\n"+forkText+"\n\nAfter the import, every check of your owner's keys sees "+
			"both branches (INDETERMINATE, E_KEL_DUPLICITY): keys introduced at the fork or after it do not count, and no key "+
			"of the identity is current any more",
		"Approve only to keep these events as evidence of the fork; decline to import nothing.")
	if got := h.heldKeyEvents(x); !slices.Equal(got, sortedIDs(k.inc, r1)) {
		t.Fatalf("declined fork: held %v", got)
	}

	// Approved: stored, as evidence that every check then sees.
	h.approve = nil
	r = h.must(cmdOwner, []string{"kel", "import", write(f1)})
	if len(r.dialogs) != 1 {
		t.Fatalf("fork: %d dialogs", len(r.dialogs))
	}
	wantIn(t, r.out, "Imported 1 key event of "+x+" (verdict INDETERMINATE, E_KEL_DUPLICITY).\n"+
		"The key events fork at sequence 1: keys introduced at the fork or after it do not count, and no key is current.\n"+
		"Last event before the fork: "+kelEventID(k.inc)+", sequence 0, keys declared compromised: "+kelDID(kelOpKey(0))+"\n")
	if got := h.heldKeyEvents(x); !slices.Equal(got, sortedIDs(k.inc, r1, f1)) {
		t.Fatalf("fork: held %v", got)
	}
	if v, code := h.verifyCall("bob", leaf, alice, t0.Add(2*time.Minute)); v != verifier.Indeterminate || code != keylog.EKELDuplicity {
		t.Fatalf("after the fork: %s %s", v, code)
	}
	h.setClock(t0.Add(time.Minute))
	if r := h.run(cmdAgent, []string{"enroll", "bob", permFile("send.json", perm(2, profile.ActionSend), kelOpKey(1))}); r.err == nil ||
		!strings.Contains(r.err.Error(), "no longer current") || len(r.dialogs) != 0 {
		t.Fatalf("enroll after the fork: %v", r.err)
	}

	// A later import shows the fork again, with the new event in its branch.
	r = h.must(cmdOwner, []string{"kel", "import", write(r2)})
	if len(r.dialogs) != 1 || !strings.HasPrefix(r.dialogs[0], "warded: import key events that fork?") {
		t.Fatalf("after the fork: %d dialogs %q", len(r.dialogs), r.dialogs)
	}
	wantIn(t, r.out, "  sequence 2, event "+kelShort(r2)+": key "+kelDID(kelOpKey(2))+", declares no key compromised\n")
	wantIn(t, r.dialogs[0], "  sequence 2, event "+kelShort(r2))
	if got := h.heldKeyEvents(x); !slices.Equal(got, sortedIDs(k.inc, r1, f1, r2)) {
		t.Fatalf("after the fork: held %v", got)
	}
}

// newKELChainOther returns the inception of another identity.
func newKELChainOther() canonical.Value {
	ev := keylog.Event{Kind: keylog.KindInception, Nonce: kelNonce(7), Key: kelDID(kelRotKey(7))}
	ev.Next = keylog.Commit(ev.Nonce, 1, kelDID(kelOpKey(7)))
	return keylog.Sign(ev.Value(), kelRotKey(7))
}

// TestOwnerKELImportChangedMeanwhile: when the owner's key events change
// while the import waits for approval, it stores nothing: its check was
// made with other events. Here the change is a second branch, which the
// import would otherwise have completed into a fork nobody was shown.
func TestOwnerKELImportChangedMeanwhile(t *testing.T) {
	h := newAuthHarness(t)
	k := newKELChain()
	r1 := k.rotate(k.inc, 0, 1)
	f1 := k.rotate(k.inc, 0, 101)
	dir := t.TempDir()
	file := filepath.Join(dir, "kel.json")
	if err := os.WriteFile(file, canonical.Encode(keylog.Log(k.inc, r1)), 0o600); err != nil {
		t.Fatal(err)
	}
	h.must(cmdOwner, []string{"init", "--did", k.x})
	h.must(cmdOwner, []string{"kel", "import", filepath.Join(dir, "kel.json")})
	r2 := k.rotate(r1, 1, 2)
	if err := os.WriteFile(file, canonical.Encode(keylog.Log(r2)), 0o600); err != nil {
		t.Fatal(err)
	}

	c, out := h.cli()
	dialogs := 0
	c.approve = func(ctx context.Context, _, _ string) error {
		dialogs++
		// Another command stores f1 meanwhile.
		other, _ := h.cli()
		e, err := other.openEnv(ctx)
		if err != nil {
			return err
		}
		defer e.close()
		as, err := authstore.New(e.st, e.audit, e.master)
		if err != nil {
			return err
		}
		return as.Update(ctx, "test: another branch", func(tx *authstore.Tx) error {
			return tx.PutKeyEvent(authstore.KeyEvent{ID: kelEventID(f1), Identity: k.x, Bytes: canonical.Encode(f1)})
		})
	}
	err := cmdOwner(context.Background(), c, []string{"kel", "import", file})
	want := "the key events held for your owner changed while this command ran; nothing was imported. Run it again"
	if err == nil || err.Error() != want || dialogs != 1 {
		t.Fatalf("import: %v (%d dialogs)\n%s", err, dialogs, out)
	}
	if got := h.heldKeyEvents(k.x); !slices.Equal(got, sortedIDs(k.inc, r1, f1)) {
		t.Fatalf("held %v", got)
	}
}

// TestResetKeepsLocalOwnerItem: `warded reset` says the owner identity
// stays in the keychain when its key is there: owner mode key (see
// TestResetAndAdoption) and warded, a did:warded whose key the gateway
// holds. It says nothing of it for an external owner.
func TestResetKeepsLocalOwnerItem(t *testing.T) {
	const kept = "Your owner identity stays in your keychain"
	for _, tc := range []struct {
		mode string
		kept bool
	}{
		{authstore.OwnerModeWarded, true},
		{authstore.OwnerModeDID, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			h := newAuthHarness(t)
			k := newKELChain()
			h.must(cmdOwner, []string{"init", "--did", k.x})
			h.must(cmdAgent, []string{"add", "bob"})
			c, _ := h.cli()
			e, err := c.openEnv(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			as, err := authstore.New(e.st, e.audit, e.master)
			if err == nil {
				err = as.Update(context.Background(), "test: owner mode", func(tx *authstore.Tx) error {
					return tx.PutSetting(authstore.SettingOwnerMode, []byte(tc.mode))
				})
			}
			e.close()
			if err != nil {
				t.Fatal(err)
			}
			r := h.must(cmdReset, nil, "delete everything")
			wantIn(t, r.out, "the key of agent bob")
			if got := strings.Contains(r.out, kept); got != tc.kept {
				t.Fatalf("owner mode %s: %q printed: %v, want %v\n%s", tc.mode, kept, got, tc.kept, r.out)
			}
		})
	}
}
