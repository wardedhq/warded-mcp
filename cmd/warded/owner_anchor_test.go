// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// The owner item records the last key event with the key: every ceremony
// moves both, together.

// putItem stores it as the owner item, as a restored keychain would.
func (h *secHarness) putItem(it ownerkey.Item) {
	h.t.Helper()
	if err := ownerkey.WriteItem(h.secrets.open(h.ownerAccount()), it); err != nil {
		h.t.Fatal(err)
	}
}

// deadStore is a keychain that dies (every call fails) after so many writes
// and deletions.
type deadStore struct {
	keystore.SecretStore
	left *int
}

func (d deadStore) die() error {
	if *d.left == 0 {
		return errCrash
	}
	*d.left--
	return nil
}

func (d deadStore) Load() ([]byte, error) {
	if *d.left == 0 {
		return nil, errCrash
	}
	return d.SecretStore.Load()
}

func (d deadStore) Store(b []byte) error {
	if err := d.die(); err != nil {
		return err
	}
	return d.SecretStore.Store(b)
}

func (d deadStore) Create(b []byte) error {
	if err := d.die(); err != nil {
		return err
	}
	return d.SecretStore.Create(b)
}

func (d deadStore) Delete() error {
	if err := d.die(); err != nil {
		return err
	}
	return d.SecretStore.Delete()
}

// Each ceremony records its event with its key, and the next command signs.
func TestItemRecordsTheLastEvent(t *testing.T) {
	h, hu := wardedOwner(t)
	h.recorded(0)
	for i, args := range [][]string{{"rotate"}, {"rotate", "--soft"}, {"rotate", "--keep-key"}, {"recover"}} {
		if args[0] == "recover" {
			if err := h.secrets.open(h.ownerAccount()).Delete(); err != nil {
				t.Fatal(err)
			}
		}
		h.setClock(t0.Add(time.Duration(i+1) * time.Minute))
		h.mustW(hu.use(int64(i), 0, 1), cmdOwner, args)
		h.settled(i + 2)
	}
	h.setClock(t0.Add(10 * time.Minute))
	h.mustW(newHuman(), cmdOwner, []string{"migrate", "--from-warded"})
	h.settled(1)
	h.must(cmdOwner, []string{"renew"})
	if code := h.gateOK("bob", alice, h.clock()); code != profile.CodeOK {
		t.Fatalf("gate: %s", code)
	}
}

// The keychain stops at any point of the promotion, once the rotation is
// recorded: the next command finishes it, and the key and its event are in
// the keychain together. The state in between is never taken for an older
// database.
func TestPromotionCrashPoints(t *testing.T) {
	for _, args := range [][]string{{"rotate"}, {"rotate", "--keep-key"}} {
		for n := range 4 { // delete main, create main, delete next, save the head
			t.Run(strings.Join(args, " ")+"/"+string(rune('0'+n)), func(t *testing.T) {
				h, hu := wardedOwner(t)
				h.setClock(t0.Add(time.Minute))
				left := -1
				r := h.runC(hu.use(0, 0, 1), func(c *cli) {
					c.secretStore = func(a string) keystore.SecretStore { return deadStore{h.secrets.open(a), &left} }
					c.fault = func(step string) error {
						if step == "rotate:committed" {
							left = n
						}
						return nil
					}
				}, cmdOwner, args)
				if n < 3 && r.err == nil {
					t.Fatalf("the rotation finished\n%s", r.out)
				}
				if h.secrets.has(h.ownerAccount()) { // the item names an event of the database, its own key's
					it := h.ownerItem()
					if k := h.ownerKEL(); !it.EventIn(k) || k.Events[it.Sequence].Key != ownerkey.KeyOf(it) {
						t.Fatalf("the item records sequence %d", it.Sequence)
					}
				}
				if s := h.must(cmdStatus, nil); strings.Contains(s.out, "older than the one recorded") {
					t.Fatalf("status:\n%s", s.out)
				}
				h.setClock(t0.Add(2 * time.Minute))
				h.must(cmdOwner, []string{"renew"})
				h.settled(2)
			})
		}
	}
}

// A database restored from before a rotation that kept the key, when the
// computer stopped before the keychain moved the signing-log head, holds the
// head and the current key of the keychain. Only the recorded event shows
// that it is an older one: every command that signs refuses, and so does the
// export of its key events.
func TestOlderDatabaseAfterKeepKey(t *testing.T) {
	h, hu := wardedOwner(t)
	db, file0 := mustRead(t, h.p.DB()), mustRead(t, h.kelPath())
	head0, _ := h.snapshot().LogHead()
	h.setClock(t0.Add(time.Minute))
	left := -1 // the keychain dies once it has the promoted item
	h.runC(hu.use(0, 0, 1), func(c *cli) {
		c.secretStore = func(a string) keystore.SecretStore { return deadStore{h.secrets.open(a), &left} }
		c.fault = func(step string) error {
			if step == "rotate:committed" {
				left = 2
			}
			return nil
		}
	}, cmdOwner, []string{"rotate", "--keep-key"})
	latest := h.ownerKEL().Bytes
	h.restoreDB(db)
	it := h.ownerItem()
	if !bytes.Equal(mustRead(t, h.kelPath()), file0) || it.Sequence != 1 || ownerkey.KeyOf(it) != h.ownerKEL().Current() ||
		!bytes.Equal(it.LogHead, head0) {
		t.Fatal("the scenario: only the event tells the database is older")
	}
	h.setClock(t0.Add(2 * time.Minute))
	out := filepath.Join(t.TempDir(), "kel.json")
	for _, args := range [][]string{{"renew"}, {"rotate"}, {"rotate", "--keep-key"}, {"rotate", "--compromised"},
		{"migrate", "--from-warded"}, {"kel", "export", "--out", out}} {
		r := h.runW(hu.typer(0, 0, 1), cmdOwner, args)
		if r.err == nil || !strings.Contains(r.err.Error(), "older than the one recorded") || len(r.dialogs) != 0 {
			t.Fatalf("%v: %v\n%s", args, r.err, r.out)
		}
	}
	if r := h.run(cmdAgent, []string{"grant", "bob", "--read", work, "--for", "1h"}, ""); r.err == nil ||
		!strings.Contains(r.err.Error(), "older than the one recorded") {
		t.Fatalf("grant: %v", r.err)
	}
	if r := h.runW(hu.typer(0, 0, 1), cmdOwner, []string{"recover"}); !errors.Is(r.err, ownerkey.ErrKeyNotCurrent) ||
		!strings.Contains(r.err.Error(), "lack the event of state 1") {
		t.Fatalf("recover: %v", r.err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("the older key events were exported")
	}
	if r := h.must(cmdStatus, nil); !strings.Contains(r.out, "older than the one recorded") {
		t.Fatalf("status:\n%s", r.out)
	}
	// The way out: start again with the latest key events, which a reset
	// needs first.
	if r := h.run(cmdReset, nil, "delete everything"); !errors.Is(r.err, errResetBehind) {
		t.Fatalf("reset with the older file: %v\n%s", r.err, r.out)
	}
	kel := filepath.Join(t.TempDir(), "latest.json")
	if err := os.WriteFile(kel, latest, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.runW(hu.typer(0, 0, 1), cmdOwner, []string{"recover", "--kel", kel}); r.err == nil ||
		!strings.Contains(r.err.Error(), "`warded reset`, then `warded owner init --warded`") {
		t.Fatalf("recover: %v", r.err)
	}
	h.must(cmdReset, nil, "delete everything")
	h.reinstall()
	h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
	h.settled(2)
}

// A keychain restored from before a rotation that kept the key still holds
// the current key: the next command records the last event again.
func TestOlderItemAfterKeepKey(t *testing.T) {
	h, hu := wardedOwner(t)
	item := h.ownerItem()
	h.setClock(t0.Add(time.Minute))
	h.mustW(hu.use(0, 0, 1), cmdOwner, []string{"rotate", "--keep-key"})
	h.putItem(item)
	if r := h.must(cmdStatus, nil); strings.Contains(r.out, "older than the one recorded") {
		t.Fatalf("status:\n%s", r.out)
	}
	h.setClock(t0.Add(2 * time.Minute))
	h.must(cmdOwner, []string{"renew"})
	h.settled(2)

	// The same when the identity is reused after a reset.
	h.putItem(item)
	h.must(cmdReset, nil, "delete everything")
	h.reinstall()
	h.mustW(newHuman(), cmdOwner, []string{"init", "--warded"})
	h.settled(2)
}

// The item of a did:key owner is unchanged.
func TestDIDKeyItemUnchanged(t *testing.T) {
	h := newAuthHarness(t)
	h.must(cmdOwner, []string{"init"})
	raw, err := h.secrets.open(h.ownerAccount()).Load()
	if err != nil || raw[0] != 1 || (len(raw)-72)%20 != 0 {
		t.Fatalf("item version %d, %d bytes, %v", raw[0], len(raw), err)
	}
}
