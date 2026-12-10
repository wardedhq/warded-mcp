// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

func testDID(k ed25519.PrivateKey) string {
	return identity.EncodeDIDKey(k.Public().(ed25519.PublicKey))
}

// testKey returns a fixed key: kind tells op keys from rotation keys, i
// is an index.
func testKey(kind byte, i int) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	seed[0], seed[1], seed[2] = kind, byte(i>>8), byte(i)
	return ed25519.NewKeyFromSeed(seed)
}

// kelBuilder signs key events of one did:warded identity whose event i has
// the op key op(i) and commits to the rotation key rot(i). Branches of a
// fork use other indices.
type kelBuilder struct {
	x   string
	inc canonical.Value // the inception envelope
}

func kelOp(i int) ed25519.PrivateKey  { return testKey(0x61, i) }
func kelRot(i int) ed25519.PrivateKey { return testKey(0x62, i) }

func kelNonce(i int) []byte {
	n := make([]byte, keylog.MinNonce)
	n[0], n[1], n[15] = byte(i>>8), byte(i), 0x7e
	return n
}

func newKELBuilder() *kelBuilder {
	ev := keylog.Event{Kind: keylog.KindInception, Nonce: kelNonce(0), Key: testDID(kelOp(0))}
	ev.Next = keylog.Commit(ev.Nonce, 1, testDID(kelRot(0)))
	return &kelBuilder{x: keylog.Identity(ev.Value()), inc: keylog.Sign(ev.Value(), kelOp(0))}
}

// rotate returns the envelope of the rotation of index i after the event
// of index from (whose envelope is parent): signed by rot(from) and op(i),
// declaring the op keys of the given indices compromised.
func (b *kelBuilder) rotate(parent canonical.Value, from, i int, compromised ...int) canonical.Value {
	p, _ := parent.Get("payload")
	seq, _ := p.Get("sequence")
	ev := keylog.Event{Kind: keylog.KindRotation, Identity: b.x, Sequence: seq.Int + 1, Prev: keylog.EventID(p),
		Nonce: kelNonce(i), Key: testDID(kelOp(i))}
	ev.Next = keylog.Commit(ev.Nonce, 1, testDID(kelRot(i)))
	for _, c := range compromised {
		ev.Compromised = append(ev.Compromised, testDID(kelOp(c)))
	}
	slices.Sort(ev.Compromised)
	return keylog.Sign(ev.Value(), kelRot(from), kelOp(i))
}

func kelID(env canonical.Value) string {
	p, _ := env.Get("payload")
	return keylog.EventID(p)
}

func kelFile(envs ...canonical.Value) []byte { return canonical.Encode(keylog.Log(envs...)) }

// kelHeld returns envs as rows of identity x, by id as a snapshot holds them.
func kelHeld(x string, envs ...canonical.Value) []authstore.KeyEvent {
	var out []authstore.KeyEvent
	for _, e := range envs {
		out = append(out, authstore.KeyEvent{ID: kelID(e), Identity: x, Bytes: canonical.Encode(e)})
	}
	slices.SortFunc(out, func(a, b authstore.KeyEvent) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// withAlg returns env with the algorithm of its signatures replaced: an
// element K4 marks as unsupported.
func withAlg(env canonical.Value, alg string) canonical.Value {
	p, _ := env.Get("payload")
	var sigs []keylog.Signature
	s, _ := env.Get("signatures")
	for _, sv := range s.Elems {
		sigs = append(sigs, keylog.Signature{Alg: alg, Key: strMember(sv, "key"), Value: strMember(sv, "value")})
	}
	return keylog.Envelope(p, sigs...)
}

func addedIDs(imp *kelImport) []string {
	var out []string
	for _, a := range imp.add {
		out = append(out, a.ID)
	}
	return out
}

// TestPlanKELImport checks the policy of `owner kel import`: the file's key
// events are merged with those held for the owner and verified together;
// only a VALID merged log, or one whose only defect is a fork, is ever
// stored, and only the events that are not held already.
func TestPlanKELImport(t *testing.T) {
	b := newKELBuilder()
	x := b.x
	r1 := b.rotate(b.inc, 0, 1)
	r2 := b.rotate(r1, 1, 2, 1)
	r3 := b.rotate(r2, 2, 3)
	// A fork at sequence 1: another rotation from the inception.
	f1 := b.rotate(b.inc, 0, 101, 0)

	t.Run("first import", func(t *testing.T) {
		imp, err := planKELImport(x, nil, kelFile(b.inc, r1))
		if err != nil {
			t.Fatal(err)
		}
		if imp.res.Verdict != keylog.Valid || imp.report.Fork != nil || *imp.report.Sequence != 1 {
			t.Fatalf("verdict %s, report %+v", imp.res.Verdict, imp.report)
		}
		if got := addedIDs(imp); !slices.Equal(got, []string{kelID(b.inc), kelID(r1)}) {
			t.Fatalf("added %v", got)
		}
		for _, a := range imp.add {
			if a.Identity != x {
				t.Fatalf("row of %s", a.Identity)
			}
		}
		if want := "sequence 1, current key " + testDID(kelOp(1)); imp.state() != want {
			t.Fatalf("state %q, want %q", imp.state(), want)
		}
	})

	t.Run("the next events only", func(t *testing.T) {
		// The file need not start at the inception: the held events
		// complete it.
		imp, err := planKELImport(x, kelHeld(x, b.inc, r1), kelFile(r2, r3))
		if err != nil {
			t.Fatal(err)
		}
		if imp.res.Verdict != keylog.Valid || *imp.report.Sequence != 3 || *imp.report.Tip != kelID(r3) {
			t.Fatalf("verdict %s, report %+v", imp.res.Verdict, imp.report)
		}
		if got := addedIDs(imp); !slices.Equal(got, []string{kelID(r2), kelID(r3)}) {
			t.Fatalf("added %v", got)
		}
		if !slices.Equal(imp.report.Compromised, []string{testDID(kelOp(1))}) ||
			!strings.HasSuffix(imp.state(), "; keys declared compromised: "+testDID(kelOp(1))) {
			t.Fatalf("compromised %v, state %q", imp.report.Compromised, imp.state())
		}
	})

	t.Run("already held", func(t *testing.T) {
		imp, err := planKELImport(x, kelHeld(x, b.inc, r1, r2), kelFile(r1, b.inc))
		if err != nil {
			t.Fatal(err)
		}
		if len(imp.add) != 0 || imp.inFile != 2 || *imp.report.Sequence != 2 {
			t.Fatalf("added %v, %d in the file, report %+v", addedIDs(imp), imp.inFile, imp.report)
		}
	})

	t.Run("a terminal rotation", func(t *testing.T) {
		// A rotation with no key abandons the identity.
		p, _ := r3.Get("payload")
		t4 := keylog.Sign(keylog.Event{Kind: keylog.KindRotation, Identity: x, Sequence: 4, Prev: keylog.EventID(p),
			Nonce: kelNonce(4)}.Value(), kelRot(3))
		imp, err := planKELImport(x, kelHeld(x, b.inc, r1, r2), kelFile(r3, t4))
		if err != nil {
			t.Fatal(err)
		}
		want := "sequence 4, abandoned: no key of the identity is current; keys declared compromised: " + testDID(kelOp(1))
		if imp.res.Verdict != keylog.Valid || !*imp.report.Terminal || imp.state() != want {
			t.Fatalf("verdict %s, report %+v, state %q", imp.res.Verdict, imp.report, imp.state())
		}
	})

	t.Run("a held copy that is not usable is replaced", func(t *testing.T) {
		// An earlier version stored a copy of r1 that K4 marks (an
		// unsupported algorithm). The file's copy of the same event is
		// usable: it is the one kept and stored.
		imp, err := planKELImport(x, kelHeld(x, b.inc, withAlg(r1, "Ed448")), kelFile(r1, r2))
		if err != nil {
			t.Fatal(err)
		}
		if imp.res.Verdict != keylog.Valid || *imp.report.Sequence != 2 {
			t.Fatalf("verdict %s %v, report %+v", imp.res.Verdict, imp.res.Error, imp.report)
		}
		if got := addedIDs(imp); !slices.Equal(got, []string{kelID(r1), kelID(r2)}) ||
			!bytes.Equal(imp.add[0].Bytes, canonical.Encode(r1)) {
			t.Fatalf("added %v", got)
		}
	})

	t.Run("a fork", func(t *testing.T) {
		imp, err := planKELImport(x, kelHeld(x, b.inc, r1, r2), kelFile(f1))
		if err != nil {
			t.Fatal(err)
		}
		if imp.res.Verdict != keylog.Indeterminate || resultCode(imp.res) != keylog.EKELDuplicity ||
			imp.report.Fork == nil || *imp.report.Fork != 1 || *imp.report.Tip != kelID(b.inc) {
			t.Fatalf("verdict %s %v, report %+v", imp.res.Verdict, imp.res.Error, imp.report)
		}
		if got := addedIDs(imp); !slices.Equal(got, []string{kelID(f1)}) {
			t.Fatalf("added %v", got)
		}
		// Branches are listed by the id of their first event.
		first, second := []canonical.Value{r1, r2}, []canonical.Value{f1}
		if kelID(f1) < kelID(r1) {
			first, second = second, first
		}
		line := func(env canonical.Value, i int, declares ...int) string {
			p, _ := env.Get("payload")
			seq, _ := p.Get("sequence")
			s := fmt.Sprintf("  sequence %d, event %s: key %s, ", seq.Int, shortID(kelID(env)), testDID(kelOp(i)))
			if len(declares) == 0 {
				return s + "declares no key compromised"
			}
			return s + "declares compromised: " + testDID(kelOp(declares[0]))
		}
		lines := map[string]string{kelID(r1): line(r1, 1), kelID(r2): line(r2, 2, 1), kelID(f1): line(f1, 101, 0)}
		want := []string{"Fork at sequence 1: 2 rotations continue event " + shortID(kelID(b.inc)) +
			" (sequence 0, key " + testDID(kelOp(0)) + ")."}
		for i, branch := range [][]canonical.Value{first, second} {
			want = append(want, fmt.Sprintf("Branch %d:", i+1))
			for _, env := range branch {
				want = append(want, lines[kelID(env)])
			}
		}
		if got := imp.forkLines(); !slices.Equal(got, want) {
			t.Fatalf("fork lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})

	t.Run("a fork within a branch", func(t *testing.T) {
		// Two rotations continue r1 too: the fork is still reported at its
		// smallest sequence, and the later one is shown in the branch,
		// each event that does not continue the line above naming its
		// parent.
		g2 := b.rotate(r1, 1, 202)
		imp, err := planKELImport(x, nil, kelFile(b.inc, r1, r2, g2, f1))
		if err != nil {
			t.Fatal(err)
		}
		lines := imp.forkLines()
		if *imp.report.Fork != 1 || len(lines) != 7 {
			t.Fatalf("fork %d, lines:\n%s", *imp.report.Fork, strings.Join(lines, "\n"))
		}
		var sub []string
		for _, l := range lines {
			if strings.Contains(l, "sequence 2,") {
				sub = append(sub, l)
			}
		}
		if len(sub) != 2 || strings.Contains(sub[0], "(continues") || !strings.Contains(sub[1], "(continues "+shortID(kelID(r1))+")") {
			t.Fatalf("lines of sequence 2:\n%s", strings.Join(sub, "\n"))
		}
	})

	refusals := []struct {
		name string
		held []authstore.KeyEvent
		file []byte
		want string
	}{
		{"not a log", nil, []byte(`{"type":"warded.key-event-log"}`), "the key event log is not valid (E_SCHEMA); nothing was imported"},
		{"not JSON", nil, []byte(`{`), "the key event log is not valid (E_JSON); nothing was imported"},
		{"no events", nil, kelFile(), "the file must hold a key event log of 1 to 256 events; nothing was imported"},
		{"another identity", nil, kelFile(keylog.Sign(keylog.Event{Kind: keylog.KindInception, Nonce: kelNonce(9),
			Key: testDID(kelRot(9)), Next: keylog.Commit(kelNonce(9), 1, testDID(kelOp(9)))}.Value(), kelRot(9))),
			"the log holds events of another identity than the owner " + x + "; nothing was imported"},
		{"an element of a reserved type", nil, kelFile(b.inc, canonical.Object(
			canonical.M("payload", canonical.Object(canonical.M("type", canonical.String("warded.key-event.witnessed")))),
			canonical.M("signatures", canonical.Array()))),
			"the key event log holds elements this version of warded cannot read (E_UNSUPPORTED_KEY_EVENT): upgrade warded, " +
				"then import it again; nothing was imported"},
		{"an unsupported algorithm", nil, kelFile(b.inc, withAlg(r1, "Ed448")),
			"the key event log holds elements this version of warded cannot read (E_UNSUPPORTED_ALG): upgrade warded, " +
				"then import it again; nothing was imported"},
		{"an unsupported algorithm held", kelHeld(x, b.inc, withAlg(r1, "Ed448")), kelFile(b.inc),
			"the key events held for your owner include elements this version of warded cannot read (E_UNSUPPORTED_ALG): " +
				"upgrade warded; nothing was imported"},
		{"a gap", kelHeld(x, b.inc), kelFile(r2, r3),
			"the key events of your owner would have a gap (E_KEL_MISSING): event " + shortID(kelID(r1)) +
				" (sequence 1), which the rotation " + shortID(kelID(r2)) + " continues, is neither held nor in the file. " +
				"Import the missing events first; nothing was imported"},
		{"no inception", nil, kelFile(r1),
			"the key events of your owner would have a gap (E_KEL_MISSING): its inception (sequence 0) is neither held " +
				"nor in the file. Import the missing events first; nothing was imported"},
		{"a gap below a fork", kelHeld(x, b.inc, r1), kelFile(f1, r3),
			"the key events of your owner would have a gap (E_KEL_MISSING): event " + shortID(kelID(r2)) +
				" (sequence 2), which the rotation " + shortID(kelID(r3)) + " continues, is neither held nor in the file. " +
				"Import the missing events first; nothing was imported"},
		{"not valid with the held events", kelHeld(x, b.inc, r1), kelFile(keylog.Sign(func() canonical.Value {
			// r2 signed by the rotation key of the inception, not r1's.
			p, _ := r2.Get("payload")
			return p
		}(), kelRot(0), kelOp(2))),
			"the key events of the file are not valid with the 2 key events held for your owner (E_KEL_AUTHORITY); " +
				"nothing was imported"},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			imp, err := planKELImport(x, tc.held, tc.file)
			if err == nil {
				t.Fatalf("planned %d events, want %q", len(imp.add), tc.want)
			}
			if err.Error() != tc.want {
				t.Fatalf("error:\n  %s\nwant:\n  %s", err, tc.want)
			}
		})
	}
}

// TestPlanKELImportLimit: an import never makes more than keylog.MaxEvents
// key events held for the owner, the most a check takes.
func TestPlanKELImportLimit(t *testing.T) {
	b := newKELBuilder()
	envs := []canonical.Value{b.inc}
	for i := 1; i <= keylog.MaxEvents; i++ {
		envs = append(envs, b.rotate(envs[i-1], i-1, i))
	}
	held := kelHeld(b.x, envs[:keylog.MaxEvents-1]...)
	// 255 held and one more: 256.
	imp, err := planKELImport(b.x, held, kelFile(envs[keylog.MaxEvents-1]))
	if err != nil || len(imp.add) != 1 || *imp.report.Sequence != keylog.MaxEvents-1 {
		t.Fatalf("256 events: %v", err)
	}
	// 256 held and one more: 257.
	held = kelHeld(b.x, envs[:keylog.MaxEvents]...)
	_, err = planKELImport(b.x, held, kelFile(envs[keylog.MaxEvents]))
	want := "your owner identity would have 257 key events, more than 256: this version cannot check permissions " +
		"against them; nothing was imported"
	if err == nil || err.Error() != want {
		t.Fatalf("257 events: %v", err)
	}
}
