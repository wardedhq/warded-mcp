// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
)

type detReader struct {
	n   uint64
	buf []byte
}

func (d *detReader) Read(p []byte) (int, error) {
	for len(d.buf) < len(p) {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], d.n)
		d.n++
		sum := sha256.Sum256(c[:])
		d.buf = append(d.buf, sum[:]...)
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}

// longKEL returns n key events of one identity: an inception, then
// rotations that keep the key.
func longKEL(t *testing.T, n int) (string, [][]byte) {
	t.Helper()
	r := &detReader{}
	st, err := ownerkey.NewState(r, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := ownerkey.Nonce(r)
	inc := ownerkey.SignInception(ownerkey.InceptionPayload(st, nonce), st.Seed)
	x, envs := inc.Identity, [][]byte{inc.Bytes}
	codes := st.Codes
	for len(envs) < n {
		parent, err := ownerkey.ParseEvent(envs[len(envs)-1])
		if err != nil {
			t.Fatal(err)
		}
		next, _ := ownerkey.NewState(r, 1, 1, st.Seed)
		nonce, _ := ownerkey.Nonce(r)
		e := ownerkey.SignRotation(x, ownerkey.RotationPayload(x, parent, next, nonce, nil, nil), codes, st.Seed)
		envs, codes = append(envs, e.Bytes), next.Codes
	}
	return x, envs
}

// T-A14: 128 events refuse a rotation; 96 make `status` warn; the byte
// budget (I16) refuses above 512 KiB and warns above 256 KiB.
func TestOwnerEventLimits(t *testing.T) {
	x, envs := longKEL(t, ownerkey.MaxOwnerEvents)
	full, err := ownerkey.NewKEL(x, envs)
	if err != nil || full.Check() != nil {
		t.Fatalf("128 events: %v %v", err, full.Check())
	}
	if err := checkKELRoom(full); !errors.Is(err, ownerkey.ErrKELFull) {
		t.Fatalf("128 events: %v", err)
	}
	room, _ := ownerkey.NewKEL(x, envs[:ownerkey.MaxOwnerEvents-1])
	if err := checkKELRoom(room); err != nil {
		t.Fatalf("127 events: %v", err)
	}
	warn := func(n int) string {
		snap := &authstore.Snapshot{Settings: map[string][]byte{authstore.SettingOwner: []byte(x),
			authstore.SettingOwnerMode: []byte(authstore.OwnerModeWarded)}}
		for _, b := range envs[:n] {
			ev, _ := ownerkey.ParseEvent(b)
			snap.KeyEvents = append(snap.KeyEvents, authstore.KeyEvent{ID: ev.ID, Identity: x, Bytes: b})
		}
		return strings.Join((&Env{}).wardedWarnings(snap), "\n")
	}
	if w := warn(ownerkey.WarnOwnerEvents); !strings.Contains(w, "96 key events of the 128") {
		t.Fatalf("96 events: %q", w)
	}
	if w := warn(ownerkey.WarnOwnerEvents - 1); w != "" {
		t.Fatalf("95 events: %q", w)
	}
	var out bytes.Buffer
	e := &Env{Out: &out}
	big := &ownerkey.KEL{X: x, Events: room.Events, Bytes: make([]byte, ownerkey.MaxKELBytes)}
	if err := checkKELRoom(big); !errors.Is(err, ownerkey.ErrKELFull) {
		t.Fatalf("512 KiB: %v", err)
	}
	st, _ := ownerkey.NewState(&detReader{}, 1, 1, nil)
	tip := room.Tip()
	payload := ownerkey.RotationPayload(x, tip, st, make([]byte, 16), nil, nil)
	big.Bytes = make([]byte, ownerkey.MaxKELBytes-100)
	if err := e.checkKELBytes(big, payload, st.Codes, st); !errors.Is(err, ownerkey.ErrKELFull) {
		t.Fatalf("over the budget with the new event: %v", err)
	}
	big.Bytes = make([]byte, ownerkey.WarnKELBytes+1)
	if err := e.checkKELBytes(big, payload, st.Codes, st); err != nil || !strings.Contains(out.String(), "Warning") {
		t.Fatalf("warning: %v %q", err, out.String())
	}
}

func TestCounts(t *testing.T) {
	for _, c := range []struct {
		in   counts
		n, m int
		ok   bool
	}{
		{counts{}, 3, 2, true},
		{counts{n: 5, codesSet: true}, 5, 2, true},
		{counts{n: 1, codesSet: true}, 0, 0, false},
		{counts{n: 1, m: 1, codesSet: true, thresholdSet: true}, 1, 1, true},
		{counts{n: 9, codesSet: true}, 0, 0, false},
		{counts{m: 4, thresholdSet: true}, 0, 0, false},
	} {
		n, m, err := c.in.resolve(3, 2)
		if (err == nil) != c.ok || c.ok && (n != c.n || m != c.m) {
			t.Errorf("%+v: %d %d %v", c.in, n, m, err)
		}
	}
}
