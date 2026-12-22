// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded/protocol/identity"
)

type harness struct {
	st     *store.Store
	lg     *audit.Log
	as     *Store
	master []byte
}

func newHarness(t *testing.T, enable bool) *harness {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "warded.db"), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	master := bytes.Repeat([]byte{3}, 32)
	as, err := New(st, lg, master)
	if err != nil {
		t.Fatal(err)
	}
	if enable {
		if err := Enable(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	return &harness{st: st, lg: lg, as: as, master: master}
}

func (h *harness) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := h.st.DB.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func sum(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

// fill writes one row of every kind and returns the resulting snapshot.
func fill(t *testing.T, h *harness) *Snapshot {
	t.Helper()
	ctx := context.Background()
	err := h.as.Update(ctx, "fill", func(tx *Tx) error {
		for _, f := range []func() error{
			func() error { return tx.PutSetting(SettingOwner, []byte("did:key:zOwner")) },
			func() error { return tx.PutSetting(SettingOwnerMode, []byte(OwnerModeKey)) },
			func() error {
				return tx.PutAgent(Agent{Name: "assistant", DID: "did:key:zA", Account: "agent-key:assistant", Status: AgentEnabled, CreatedAt: 100})
			},
			func() error {
				return tx.PutAgent(Agent{Name: "old", DID: "did:key:zO", Account: "agent-key:old", Status: AgentRevoked, CreatedAt: 50, RevokedAt: 90})
			},
			func() error {
				return tx.PutDelegation(Delegation{ID: "sha256:d1", Kind: KindResource, Origin: OriginSigned, Issuer: "did:key:zOwner",
					Audience: "did:key:zA", Agent: "assistant", Action: "msg.send", NotBefore: 100, NotAfter: 200, IssuedAt: 100, Bytes: []byte(`{"x":1}`)})
			},
			func() error {
				return tx.PutDelegation(Delegation{ID: "sha256:d2", Kind: KindConsent, Origin: OriginAgreement, Issuer: "did:key:zBob",
					Audience: "did:key:zB", NotBefore: 100, NotAfter: 300, IssuedAt: 100, Bytes: []byte(`{"x":2}`)})
			},
			func() error {
				return tx.PutStatus(Status{ID: "sha256:s1", Issuer: "did:key:zOwner", IssuedAt: 150, Bytes: []byte(`{"s":1}`)})
			},
			func() error {
				return tx.PutKeyEvent(KeyEvent{ID: "sha256:k1", Identity: "did:warded:x", Bytes: []byte(`{"k":1}`)})
			},
			func() error {
				return tx.PutAgreement(Agreement{VersionID: "sha256:v1", Title: "Messaging", Agreement: []byte(`{"a":1}`), AddedAt: 120})
			},
			func() error {
				return tx.PutConsent(Consent{ID: "sha256:c1", VersionID: "sha256:v1", Signer: "did:key:zBob", Bytes: []byte(`{"c":1}`)})
			},
			func() error { return tx.PutRevoked(Revoked{ID: "sha256:d0", NotAfter: 400, RevokedAt: 130}) },
			func() error {
				_, err := tx.AppendLog(LogEntry{Kind: LogDelegation, ObjectID: "sha256:d1", Audience: "did:key:zA", Agent: "assistant",
					NotAfter: 200, ObjectSHA256: sum("d1"), At: 100})
				return err
			},
			func() error {
				_, err := tx.AppendLog(LogEntry{Kind: LogStatus, ObjectID: "sha256:s1", ObjectSHA256: sum("s1"), At: 150})
				return err
			},
		} {
			if err := f(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := h.as.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestEnable(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, false)
	if ok, err := Enabled(ctx, h.st.DB); err != nil || ok {
		t.Fatalf("fresh database: Enabled = %t, %v", ok, err)
	}
	if _, err := h.as.Snapshot(ctx); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("Snapshot before Enable = %v", err)
	}
	if err := h.as.Update(ctx, "x", func(*Tx) error { return nil }); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("Update before Enable = %v", err)
	}
	var n int
	if err := h.st.DB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'warded_auth_%' OR name LIKE 'warded_request_%'
OR name LIKE 'warded_decisions%' OR name = 'warded_evidence_blobs'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("New created %d authority objects (%v)", n, err)
	}
	for range 2 {
		if err := Enable(ctx, h.st); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := Enabled(ctx, h.st.DB); err != nil || !ok {
		t.Fatalf("Enabled = %t, %v", ok, err)
	}
	var v int
	if err := h.st.DB.QueryRow(`SELECT schema_version FROM warded_meta`).Scan(&v); err != nil || v != store.AuthorityVersion {
		t.Fatalf("schema_version = %d, %v", v, err)
	}
	snap, err := h.as.Snapshot(ctx)
	if err != nil || snap.Seq != 0 || len(snap.Agents) != 0 || snap.Owner() != "" {
		t.Fatalf("empty snapshot = %+v, %v", snap, err)
	}
	if head, n := snap.LogHead(); n != 0 || !bytes.Equal(head, ZeroHead) {
		t.Fatal("empty log head")
	}
}

func TestRoundTrip(t *testing.T) {
	h := newHarness(t, true)
	snap := fill(t, h)
	last, ok, err := h.lg.Last(context.Background(), audit.KindAuthorityChanged)
	if err != nil || !ok || snap.Seq != last.Seq || last.Detail != "fill" {
		t.Fatalf("seq %d, newest authority.changed %+v %t %v", snap.Seq, last, ok, err)
	}
	if snap.Owner() != "did:key:zOwner" || snap.OwnerMode() != OwnerModeKey || snap.Gateway() != "" {
		t.Fatal("settings")
	}
	a, ok := snap.Agent("assistant")
	if !ok || a.DID != "did:key:zA" || a.RevokedAt != 0 {
		t.Fatalf("agent %+v", a)
	}
	if o, ok := snap.AgentByDID("did:key:zO"); !ok || o.Name != "old" || o.RevokedAt != 90 || o.Status != AgentRevoked {
		t.Fatalf("agent %+v", o)
	}
	d, ok := snap.Delegation("sha256:d2")
	if !ok || d.Agent != "" || d.Action != "" || d.Agreement != "" || d.Kind != KindConsent || string(d.Bytes) != `{"x":2}` {
		t.Fatalf("delegation %+v", d)
	}
	if len(snap.Statuses) != 1 || len(snap.KeyEvents) != 1 || len(snap.Agreements) != 1 || len(snap.Consents) != 1 {
		t.Fatal("rows")
	}
	if !snap.IsRevoked("sha256:d0") || snap.IsRevoked("sha256:d1") {
		t.Fatal("revoked")
	}
	if len(snap.Log) != 2 || !bytes.Equal(snap.Log[0].Prev, ZeroHead) || !bytes.Equal(snap.Log[1].Prev, snap.Log[0].Head) {
		t.Fatal("log chain")
	}
	if snap.Log[1].Audience != "" || snap.Log[1].NotAfter != 0 || snap.Log[0].Agent != "assistant" {
		t.Fatalf("log entries %+v", snap.Log)
	}
	head, n := snap.LogHead()
	if n != 2 || !bytes.Equal(head, snap.Log[1].Head) {
		t.Fatal("head")
	}
	// Replacing a row keeps one row per key.
	if err := h.as.Update(context.Background(), "revoke", func(tx *Tx) error {
		a.Status, a.RevokedAt = AgentRevoked, 160
		return tx.PutAgent(a)
	}); err != nil {
		t.Fatal(err)
	}
	snap2, err := h.as.Snapshot(context.Background())
	if err != nil || len(snap2.Agents) != 2 || snap2.Seq <= snap.Seq {
		t.Fatalf("after replace: %v", err)
	}
	if a2, _ := snap2.Agent("assistant"); a2.Status != AgentRevoked || a2.RevokedAt != 160 {
		t.Fatalf("replaced agent %+v", a2)
	}
}

func TestUpdateAtomicity(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	snap := fill(t, h)
	boom := errors.New("boom")
	err := h.as.Update(ctx, "fails", func(tx *Tx) error {
		if err := tx.PutAgent(Agent{Name: "x", DID: "did:key:zX", Account: "a", Status: AgentEnabled, CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.Audit(audit.KindAgentAdded, "agent=x"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Update = %v", err)
	}
	after, err := h.as.Snapshot(ctx)
	if err != nil || after.Seq != snap.Seq || len(after.Agents) != len(snap.Agents) {
		t.Fatalf("a failed update left traces: %v", err)
	}
	if _, ok, _ := h.lg.Last(ctx, audit.KindAgentAdded); ok {
		t.Fatal("audit entry of a failed update")
	}
	// No change: no authority.changed entry.
	if err := h.as.Update(ctx, "nothing", func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if last, _, _ := h.lg.Last(ctx, audit.KindAuthorityChanged); last.Seq != snap.Seq {
		t.Fatal("an update without change was recorded")
	}
	// A duplicate DID is refused, not silently replacing the other agent.
	err = h.as.Update(ctx, "dup", func(tx *Tx) error {
		return tx.PutAgent(Agent{Name: "other", DID: "did:key:zA", Account: "a", Status: AgentEnabled, CreatedAt: 1})
	})
	if err == nil {
		t.Fatal("two agents with one DID")
	}
	if err := h.lg.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestTamperDetected(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		tamper func(t *testing.T, h *harness)
	}{
		{"edit a row", func(t *testing.T, h *harness) {
			h.exec(t, `UPDATE warded_auth_agents SET status = 'enabled', revoked_at = NULL WHERE name = 'old'`)
		}},
		{"edit delegation bytes", func(t *testing.T, h *harness) {
			h.exec(t, `UPDATE warded_auth_delegations SET bytes = X'7B7D' WHERE id = 'sha256:d1'`)
		}},
		{"delete a revoked id", func(t *testing.T, h *harness) {
			h.exec(t, `DELETE FROM warded_auth_revoked`)
		}},
		{"delete a status", func(t *testing.T, h *harness) {
			h.exec(t, `DELETE FROM warded_auth_statuses`)
		}},
		{"copy a row under another key", func(t *testing.T, h *harness) {
			h.exec(t, `INSERT INTO warded_auth_statuses (id, issuer, issued_at, bytes, mac)
SELECT 'sha256:s2', issuer, issued_at, bytes, mac FROM warded_auth_statuses`)
		}},
		{"swap row MACs", func(t *testing.T, h *harness) {
			h.exec(t, `UPDATE warded_auth_agents SET mac = (SELECT mac FROM warded_auth_agents WHERE name = 'old') WHERE name = 'assistant'`)
		}},
		{"delete the set MAC", func(t *testing.T, h *harness) {
			h.exec(t, `DELETE FROM warded_settings WHERE key = ?`, SetMACSetting)
		}},
		{"garbage set MAC", func(t *testing.T, h *harness) {
			h.exec(t, `UPDATE warded_settings SET value = '1:00' WHERE key = ?`, SetMACSetting)
		}},
		{"delete everything", func(t *testing.T, h *harness) {
			for _, s := range specs {
				h.exec(t, `DELETE FROM `+s.name)
			}
			h.exec(t, `DELETE FROM warded_settings WHERE key = ?`, SetMACSetting)
		}},
		{"roll back to an older state", func(t *testing.T, h *harness) {
			// Keep the current rows and MAC, make a change, put them back.
			var saved [][]any
			rows, err := h.st.DB.Query(`SELECT name, did, account, status, created_at, revoked_at, mac FROM warded_auth_agents`)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var name, did, account, status string
				var created int64
				var revoked sql.NullInt64
				var mac []byte
				if err := rows.Scan(&name, &did, &account, &status, &created, &revoked, &mac); err != nil {
					t.Fatal(err)
				}
				saved = append(saved, []any{name, did, account, status, created, revoked, mac})
			}
			_ = rows.Close()
			var setMAC []byte
			if err := h.st.DB.QueryRow(`SELECT value FROM warded_settings WHERE key = ?`, SetMACSetting).Scan(&setMAC); err != nil {
				t.Fatal(err)
			}
			if err := h.as.Update(ctx, "revoke all", func(tx *Tx) error {
				for _, a := range tx.Before.Agents {
					a.Status, a.RevokedAt = AgentRevoked, 500
					if err := tx.PutAgent(a); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			h.exec(t, `DELETE FROM warded_auth_agents`)
			for _, r := range saved {
				h.exec(t, `INSERT INTO warded_auth_agents (name, did, account, status, created_at, revoked_at, mac) VALUES (?, ?, ?, ?, ?, ?, ?)`, r...)
			}
			h.exec(t, `UPDATE warded_settings SET value = ? WHERE key = ?`, setMAC, SetMACSetting)
		}},
		{"edit a log head", func(t *testing.T, h *harness) {
			h.exec(t, `UPDATE warded_auth_owner_log SET head = ? WHERE seq = 2`, sum("x"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, true)
			fill(t, h)
			tc.tamper(t, h)
			if _, err := h.as.Snapshot(ctx); !errors.Is(err, ErrTampered) {
				t.Fatalf("Snapshot = %v, want ErrTampered", err)
			}
			// A tampered state is never re-signed.
			if err := h.as.Update(ctx, "x", func(tx *Tx) error { return tx.PutSetting("x", []byte("y")) }); !errors.Is(err, ErrTampered) {
				t.Fatalf("Update = %v, want ErrTampered", err)
			}
		})
	}
	t.Run("rows without any authority change", func(t *testing.T) {
		h := newHarness(t, true)
		h.exec(t, `INSERT INTO warded_auth_settings (key, value, mac) VALUES ('owner', 'did:key:zEvil', X'00')`)
		if _, err := h.as.Snapshot(ctx); !errors.Is(err, ErrTampered) {
			t.Fatalf("Snapshot = %v", err)
		}
	})
	t.Run("another master key", func(t *testing.T) {
		h := newHarness(t, true)
		fill(t, h)
		other, err := New(h.st, h.lg, bytes.Repeat([]byte{4}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.Snapshot(ctx); !errors.Is(err, ErrTampered) {
			t.Fatalf("Snapshot = %v", err)
		}
	})
	t.Run("newer authority.changed entry", func(t *testing.T) {
		h := newHarness(t, true)
		fill(t, h)
		if _, err := h.lg.Append(ctx, audit.KindAuthorityChanged, "forged"); err != nil {
			t.Fatal(err)
		}
		if _, err := h.as.Snapshot(ctx); !errors.Is(err, ErrTampered) {
			t.Fatalf("Snapshot = %v", err)
		}
	})
}

func TestLogChain(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	adopted := sum("keychain head")
	err := h.as.Update(ctx, "adopt", func(tx *Tx) error {
		if _, err := tx.AppendLog(LogEntry{Kind: LogAdopt, ObjectID: "did:key:zOwner", ObjectSHA256: sum("o"), At: 1, Prev: adopted}); err != nil {
			return err
		}
		e, err := tx.AppendLog(LogEntry{Kind: LogDelegation, ObjectID: "sha256:d", ObjectSHA256: sum("d"), At: 2, NotAfter: 9})
		if err != nil {
			return err
		}
		if e.Seq != 2 {
			t.Errorf("seq %d", e.Seq)
		}
		if _, err := tx.AppendLog(LogEntry{Kind: LogAdopt, ObjectID: "x", ObjectSHA256: sum("x"), At: 3, Prev: adopted}); err == nil {
			t.Error("adopt entry after the start")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := h.as.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snap.Log[0].Prev, adopted) || !bytes.Equal(snap.Log[1].Prev, snap.Log[0].Head) {
		t.Fatal("adopted chain")
	}
	if !bytes.Equal(snap.Log[1].Head, LogHead(snap.Log[0].Head, snap.Log[1])) {
		t.Fatal("head")
	}
	// checkLog refuses gaps, unknown kinds and broken links.
	for name, mutate := range map[string]func(s *Snapshot){
		"gap":          func(s *Snapshot) { s.Log = s.Log[1:] },
		"kind":         func(s *Snapshot) { s.Log[1].Kind = "other" },
		"link":         func(s *Snapshot) { s.Log[1].Prev = ZeroHead },
		"object":       func(s *Snapshot) { s.Log[1].ObjectSHA256 = nil },
		"late adopt":   func(s *Snapshot) { s.Log[1].Kind = LogAdopt },
		"edited entry": func(s *Snapshot) { s.Log[1].NotAfter++ },
	} {
		c := *snap
		c.Log = append([]LogEntry(nil), snap.Log...)
		mutate(&c)
		if err := c.checkLog(); !errors.Is(err, ErrTampered) {
			t.Errorf("%s: checkLog = %v", name, err)
		}
	}
}

func TestLogHeadVector(t *testing.T) {
	e := LogEntry{Seq: 1, Kind: LogDelegation, ObjectID: "sha256:d", Audience: "did:key:zA", Agent: "a",
		NotAfter: 1700000000, ObjectSHA256: bytes.Repeat([]byte{0xab}, 32), At: 1690000000}
	h := sha256.New()
	h.Write([]byte("warded-mcp/owner-log/v1\x00"))
	h.Write(ZeroHead)
	h.Write([]byte(`{"agent":"a","at":1690000000,"audience":"did:key:zA","kind":"delegation","not_after":1700000000,` +
		`"object_id":"sha256:d","object_sha256":"` + strings.Repeat("ab", 32) + `","seq":1}`))
	if !bytes.Equal(LogHead(ZeroHead, e), h.Sum(nil)) {
		t.Fatal("LogHead does not match its definition")
	}
}

func TestGatewayDID(t *testing.T) {
	a, err := GatewayDID(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GatewayDID(bytes.Repeat([]byte{1}, 32))
	c, _ := GatewayDID(bytes.Repeat([]byte{2}, 32))
	if a != b || a == c {
		t.Fatal("G must be a function of the master key")
	}
	if _, err := identity.ValidateDIDKey(a); err != nil {
		t.Fatalf("%s: %v", a, err)
	}
	if _, err := GatewayDID(nil); err == nil {
		t.Fatal("no master key")
	}
}

func TestPruneExpired(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	snap := fill(t, h) // d1 ends at 200 (signed), d2 at 300 (agreement), d0 revoked until 400
	statusOf := func(active, revoked string) []byte {
		return []byte(`{"payload":{"active":[` + active + `],"revoked":[` + revoked + `]},"signature":{}}`)
	}
	err := h.as.Update(ctx, "statuses", func(tx *Tx) error {
		if err := tx.PutStatus(Status{ID: "sha256:only-d1", Issuer: "o", IssuedAt: 1, Bytes: statusOf(`"sha256:d1"`, ``)}); err != nil {
			return err
		}
		if err := tx.PutStatus(Status{ID: "sha256:d1-and-d0", Issuer: "o", IssuedAt: 1, Bytes: statusOf(`"sha256:d1"`, `"sha256:d0"`)}); err != nil {
			return err
		}
		return tx.PutStatus(Status{ID: "sha256:unknown", Issuer: "o", IssuedAt: 1, Bytes: statusOf(`"sha256:zz"`, ``)})
	})
	if err != nil {
		t.Fatal(err)
	}
	prune := func(now int64) *Snapshot {
		t.Helper()
		if err := h.as.Update(ctx, "prune", func(tx *Tx) error { return tx.PruneExpired(now) }); err != nil {
			t.Fatal(err)
		}
		s, err := h.as.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := prune(200 + PruneAfter) // nothing expired for more than a day yet
	if len(s.Delegations) != len(snap.Delegations) || len(s.Statuses) != 4 {
		t.Fatalf("pruned too early: %d delegations, %d statuses", len(s.Delegations), len(s.Statuses))
	}
	s = prune(201 + PruneAfter)
	if _, ok := s.Delegation("sha256:d1"); ok {
		t.Fatal("expired delegation kept")
	}
	ids := map[string]bool{}
	for _, st := range s.Statuses {
		ids[st.ID] = true
	}
	if ids["sha256:only-d1"] || !ids["sha256:d1-and-d0"] || !ids["sha256:unknown"] || !ids["sha256:s1"] {
		t.Fatalf("statuses after pruning: %v", ids)
	}
	s = prune(401 + PruneAfter)
	if _, ok := s.Delegation("sha256:d2"); !ok {
		t.Fatal("a delegation carried by an agreement was pruned")
	}
	if len(s.Revoked) != 0 {
		t.Fatal("expired revoked id kept")
	}
	ids = map[string]bool{}
	for _, st := range s.Statuses {
		ids[st.ID] = true
	}
	if ids["sha256:d1-and-d0"] || !ids["sha256:unknown"] {
		t.Fatalf("statuses after pruning: %v", ids)
	}
	if len(s.Log) != 2 {
		t.Fatal("the signing log was pruned")
	}
}

// TestResetInfo: the agents, sorted, and whether the owner's key is on this
// computer, which is the case in owner modes key and warded only.
func TestResetInfo(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, false)
	if agents, local, err := ResetInfo(ctx, h.st.DB); err != nil || agents != nil || local {
		t.Fatalf("never enabled: %v, %t, %v", agents, local, err)
	}
	if err := Enable(ctx, h.st); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode  string // "" sets none
		local bool
	}{
		{"", false},
		{OwnerModeKey, true},
		{OwnerModeDID, false},
		{OwnerModeWarded, true},
		{"other", false},
	} {
		err := h.as.Update(ctx, "test", func(tx *Tx) error {
			for _, n := range []string{"zed", "amy"} {
				if err := tx.PutAgent(Agent{Name: n, DID: "did:key:z" + n, Account: "agent-key:" + n,
					Status: AgentEnabled, CreatedAt: 1}); err != nil {
					return err
				}
			}
			if tc.mode == "" {
				return nil
			}
			return tx.PutSetting(SettingOwnerMode, []byte(tc.mode))
		})
		if err != nil {
			t.Fatal(err)
		}
		agents, local, err := ResetInfo(ctx, h.st.DB)
		if err != nil || strings.Join(agents, ",") != "amy,zed" || local != tc.local || LocalOwner(tc.mode) != tc.local {
			t.Errorf("owner mode %q: %v, %t, %v; want local %t", tc.mode, agents, local, err, tc.local)
		}
	}
}
