// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestSeenTransitions(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	db := h.st.DB
	const now = 1_000_000
	bind := sum("state-1")

	if err := InsertSeen(ctx, db, "r1", now+300, SeenPending, bind, "assistant", now); err != nil {
		t.Fatal(err)
	}
	// A second first presentation is a replay, in any state.
	for _, state := range []string{SeenPending, SeenClaimed, SeenConsumed} {
		if err := InsertSeen(ctx, db, "r1", now+300, state, bind, "assistant", now); !errors.Is(err, ErrReplay) {
			t.Fatalf("second presentation (%s) = %v", state, err)
		}
	}
	if err := CheckFresh(ctx, db, "r1", now+300); !errors.Is(err, ErrReplay) {
		t.Fatalf("CheckFresh = %v", err)
	}
	// A retry needs the same request state.
	if err := ClaimPending(ctx, db, "r1", sum("state-2")); !errors.Is(err, ErrReplay) {
		t.Fatalf("claim with another state = %v", err)
	}
	if err := ClaimPending(ctx, db, "r1", nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("claim without state = %v", err)
	}
	if err := ClaimPending(ctx, db, "r1", bind); err != nil {
		t.Fatal(err)
	}
	if err := ClaimPending(ctx, db, "r1", bind); !errors.Is(err, ErrReplay) {
		t.Fatalf("second claim = %v", err)
	}
	if s, _ := SeenState(ctx, db, "r1"); s != SeenClaimed {
		t.Fatalf("state %s", s)
	}
	if err := ConsumeClaimed(ctx, db, "r1"); err != nil {
		t.Fatal(err)
	}
	// Exactly one approval can consume it.
	if err := ConsumeClaimed(ctx, db, "r1"); !errors.Is(err, ErrReplay) {
		t.Fatalf("second consume = %v", err)
	}
	if err := Consume(ctx, db, "r1"); err != nil {
		t.Fatalf("Consume of a consumed request = %v", err)
	}
	if err := Consume(ctx, db, "unknown"); !errors.Is(err, ErrReplay) {
		t.Fatalf("Consume of an unknown request = %v", err)
	}
	if err := InsertSeen(ctx, db, "r2", now+300, SeenPending, nil, "", now); err == nil {
		t.Fatal("pending without binding")
	}
	if err := InsertSeen(ctx, db, "r2", now+300, "other", nil, "", now); err == nil {
		t.Fatal("unknown state")
	}
	// Claimed rows carry no binding.
	if err := InsertSeen(ctx, db, "r3", now+300, SeenClaimed, bind, "", now); err != nil {
		t.Fatal(err)
	}
	if err := ClaimPending(ctx, db, "r3", bind); !errors.Is(err, ErrReplay) {
		t.Fatal("a claimed row was claimed again")
	}
}

// TestSeenLowWaterMark checks pruning and the low-water mark, including
// after the clock steps back.
func TestSeenLowWaterMark(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	db := h.st.DB
	const now = 2_000_000
	if err := InsertSeen(ctx, db, "old", now+10, SeenConsumed, nil, "", now); err != nil {
		t.Fatal(err)
	}
	if err := InsertSeen(ctx, db, "newer", now+200, SeenConsumed, nil, "", now); err != nil {
		t.Fatal(err)
	}
	// Still inside the allowance: kept.
	if err := InsertSeen(ctx, db, "a", now+500, SeenConsumed, nil, "", now+10+seenGrace); err != nil {
		t.Fatal(err)
	}
	if s, _ := SeenState(ctx, db, "old"); s != SeenConsumed {
		t.Fatal("pruned inside the allowance")
	}
	later := int64(now + 10 + seenGrace + 1)
	if err := InsertSeen(ctx, db, "b", later+300, SeenConsumed, nil, "", later); err != nil {
		t.Fatal(err)
	}
	if s, _ := SeenState(ctx, db, "old"); s != "" {
		t.Fatal("not pruned after the allowance")
	}
	if lwm, err := LowWaterMark(ctx, db); err != nil || lwm != now+10 {
		t.Fatalf("lwm = %d, %v", lwm, err)
	}
	// The pruned request cannot come back, even with the clock stepped back.
	if err := InsertSeen(ctx, db, "old", now+10, SeenConsumed, nil, "", now-1000); !errors.Is(err, ErrReplay) {
		t.Fatalf("pruned request accepted again: %v", err)
	}
	if err := CheckFresh(ctx, db, "other", now+10); !errors.Is(err, ErrReplay) {
		t.Fatalf("request expiring at the mark = %v", err)
	}
	if err := CheckFresh(ctx, db, "other", now+11); err != nil {
		t.Fatalf("request expiring after the mark = %v", err)
	}
	// The mark is never lowered.
	if err := PruneSeen(ctx, db, now-5000); err != nil {
		t.Fatal(err)
	}
	h.exec(t, `INSERT INTO warded_request_seen (request_id, expires_at, state, created_at) VALUES ('x', 5, 'consumed', 0)`)
	if err := PruneSeen(ctx, db, later); err != nil {
		t.Fatal(err)
	}
	if lwm, _ := LowWaterMark(ctx, db); lwm != now+10 {
		t.Fatalf("lwm lowered to %d", lwm)
	}
}

// TestSeenTwoInstances checks that two connections racing on one request
// let exactly one through.
func TestSeenTwoInstances(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	const now = 3_000_000
	if err := InsertSeen(ctx, h.st.DB, "r", now+300, SeenClaimed, nil, "", now); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			tx, err := h.st.DB.BeginTx(ctx, nil)
			if err != nil {
				results <- err
				return
			}
			defer func() { _ = tx.Rollback() }()
			if err := ConsumeClaimed(ctx, tx, "r"); err != nil {
				results <- err
				return
			}
			results <- tx.Commit()
		}()
	}
	var ok, replay int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			ok++
		case errors.Is(err, ErrReplay):
			replay++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || replay != 1 {
		t.Fatalf("%d approvals went through, %d replays", ok, replay)
	}
}

func TestRecords(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	db := h.st.DB
	bundle := []byte(`{"bundle":1}`)
	key, err := PutBlob(ctx, db, bundle)
	if err != nil || key != BlobSHA256(bundle) || len(key) != 64 {
		t.Fatalf("PutBlob = %q, %v", key, err)
	}
	if again, err := PutBlob(ctx, db, bundle); err != nil || again != key {
		t.Fatal("PutBlob is not idempotent")
	}
	if b, err := Blob(ctx, db, key); err != nil || !bytes.Equal(b, bundle) {
		t.Fatalf("Blob = %s, %v", b, err)
	}
	h.exec(t, `UPDATE warded_evidence_blobs SET bytes = X'00'`)
	if _, err := Blob(ctx, db, key); err == nil {
		t.Fatal("an edited blob was returned")
	}
	if _, err := Blob(ctx, db, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("Blob(missing) = %v", err)
	}
	if _, err := PutBlob(ctx, db, bundle); err != nil {
		t.Fatal(err)
	}
	d1 := Decision{RecordID: "sha256:r1", RequestID: "sha256:q1", At: 100, Record: []byte(`{"r":1}`), BundleSHA256: key}
	d2 := Decision{RecordID: "sha256:r2", At: 200, Record: []byte(`{"r":2}`)}
	for _, d := range []Decision{d1, d2} {
		if err := PutDecision(ctx, db, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := PutDecision(ctx, db, d1); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("records are immutable: %v", err)
	}
	if err := PutDecision(ctx, db, Decision{RecordID: "x"}); err == nil {
		t.Fatal("empty record")
	}
	got, err := Decisions(ctx, db, 0)
	if err != nil || len(got) != 2 || got[0].RequestID != "sha256:q1" || got[1].RequestID != "" || got[1].BundleSHA256 != "" {
		t.Fatalf("Decisions = %+v, %v", got, err)
	}
	if got, _ := Decisions(ctx, db, 150); len(got) != 1 || got[0].RecordID != "sha256:r2" {
		t.Fatalf("Decisions since 150 = %+v", got)
	}
	salt := bytes.Repeat([]byte{5}, 16)
	if err := PutSalt(ctx, db, "sha256:q1", salt, 100); err != nil {
		t.Fatal(err)
	}
	if s, err := Salt(ctx, db, "sha256:q1"); err != nil || !bytes.Equal(s, salt) {
		t.Fatal("salt")
	}
	// Retention: the older record, its salt and its evidence go.
	if err := PruneRecords(ctx, db, 150); err != nil {
		t.Fatal(err)
	}
	if got, _ := Decisions(ctx, db, 0); len(got) != 1 || got[0].RecordID != "sha256:r2" {
		t.Fatalf("after pruning: %+v", got)
	}
	if _, err := Salt(ctx, db, "sha256:q1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("salt kept")
	}
	if _, err := Blob(ctx, db, key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("unreferenced evidence kept")
	}
}
