package audit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"

	"github.com/wardedhq/warded-mcp/internal/store"
)

// testStore opens a plain (unencrypted) SQLite database wrapped in a
// store.Store. The audit package only uses Store.DB, so this exercises the
// real SQL paths without depending on the store package's own setup.
func testStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "audit.db") +
		"?_pragma=busy_timeout(10000)&_pragma=journal_mode(wal)"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &store.Store{DB: db}
}

func randKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func newTestLog(t *testing.T) (*Log, *store.Store, []byte) {
	t.Helper()
	st := testStore(t)
	key := randKey(t)
	l, err := New(context.Background(), st, key)
	if err != nil {
		t.Fatal(err)
	}
	return l, st, key
}

func fill(t *testing.T, l *Log, n int) {
	t.Helper()
	kinds := []string{KindSendConfirmed, KindSendDeclined, KindPolicyChanged, KindPaired}
	for i := 0; i < n; i++ {
		if _, err := l.Append(context.Background(), kinds[i%len(kinds)], "sha256:deadbeef"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNewRejectsBadKey(t *testing.T) {
	st := testStore(t)
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := New(context.Background(), st, make([]byte, n)); err == nil {
			t.Errorf("key len %d: expected error", n)
		}
	}
	if _, err := New(context.Background(), nil, randKey(t)); err == nil {
		t.Error("nil store: expected error")
	}
}

func TestAppendVerify(t *testing.T) {
	l, _, _ := newTestLog(t)
	ctx := context.Background()
	if err := l.Verify(ctx); err != nil {
		t.Fatalf("empty log: %v", err)
	}
	e, err := l.Append(ctx, KindSendConfirmed, "chat=hash1 len=12")
	if err != nil {
		t.Fatal(err)
	}
	if e.Seq != 1 || len(e.MAC) != 32 || e.Kind != KindSendConfirmed {
		t.Fatalf("unexpected entry %+v", e)
	}
	fill(t, l, 9)
	if err := l.Verify(ctx); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Reopening with the same key on the same store still verifies.
	l2, err := New(ctx, l.st, l.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := l2.Verify(ctx); err != nil {
		t.Fatalf("reopen verify: %v", err)
	}
}

func TestAppendValidation(t *testing.T) {
	l, _, _ := newTestLog(t)
	ctx := context.Background()
	tests := []struct {
		name, kind, detail string
		ok                 bool
	}{
		{"known kind", KindUnpaired, "", true},
		{"max detail", KindSendFailed, strings.Repeat("a", MaxDetailLen), true},
		{"unknown kind", "send.whatever", "", false},
		{"empty kind", "", "", false},
		{"detail too long", KindSendFailed, strings.Repeat("a", MaxDetailLen+1), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := l.Append(ctx, tt.kind, tt.detail)
			if (err == nil) != tt.ok {
				t.Fatalf("err=%v, want ok=%v", err, tt.ok)
			}
		})
	}
	if err := l.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestTamperDetection(t *testing.T) {
	tests := []struct {
		name   string
		tamper func(t *testing.T, db *sql.DB)
	}{
		{"modify detail", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `UPDATE warded_audit SET detail = 'forged' WHERE seq = 3`)
		}},
		{"modify kind", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `UPDATE warded_audit SET kind = ? WHERE seq = 2`, KindPaired)
		}},
		{"modify ts", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `UPDATE warded_audit SET ts = ts + 1 WHERE seq = 4`)
		}},
		{"modify mac", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `UPDATE warded_audit SET mac = zeroblob(32) WHERE seq = 5`)
		}},
		{"delete middle row", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `DELETE FROM warded_audit WHERE seq = 3`)
		}},
		{"delete first row", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `DELETE FROM warded_audit WHERE seq = 1`)
		}},
		{"delete then renumber", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `DELETE FROM warded_audit WHERE seq = 3`)
			mustExec(t, db, `UPDATE warded_audit SET seq = seq - 1 WHERE seq > 3`)
		}},
		{"swap rows", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `UPDATE warded_audit SET seq = -2 WHERE seq = 2`)
			mustExec(t, db, `UPDATE warded_audit SET seq = 2 WHERE seq = 3`)
			mustExec(t, db, `UPDATE warded_audit SET seq = 3 WHERE seq = -2`)
		}},
		{"insert forged row", func(t *testing.T, db *sql.DB) {
			mustExec(t, db, `INSERT INTO warded_audit (seq, ts, kind, detail, mac) VALUES (6, 1, ?, 'x', zeroblob(32))`, KindPaired)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, st, _ := newTestLog(t)
			fill(t, l, 5)
			if err := l.Verify(context.Background()); err != nil {
				t.Fatal(err)
			}
			tt.tamper(t, st.DB)
			err := l.Verify(context.Background())
			if !errors.Is(err, ErrTampered) {
				t.Fatalf("got %v, want ErrTampered", err)
			}
		})
	}
}

func TestWrongKey(t *testing.T) {
	l, st, _ := newTestLog(t)
	fill(t, l, 3)
	other, err := New(context.Background(), st, randKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Verify(context.Background()); !errors.Is(err, ErrTampered) {
		t.Fatalf("got %v, want ErrTampered", err)
	}
}

func TestConcurrentAppends(t *testing.T) {
	l, st, key := newTestLog(t)
	// A second Log on the same store exercises cross-instance serialization.
	l2, err := New(context.Background(), st, key)
	if err != nil {
		t.Fatal(err)
	}
	const workers, each = 8, 15
	var wg sync.WaitGroup
	errs := make(chan error, workers*each)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			lg := l
			if w%2 == 1 {
				lg = l2
			}
			for i := 0; i < each; i++ {
				if _, err := lg.Append(context.Background(), KindSendConfirmed, "x"); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if err := l.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	n, err := l.CountSince(context.Background(), KindSendConfirmed, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if n != workers*each {
		t.Fatalf("count=%d want %d", n, workers*each)
	}
}

func TestCountSince(t *testing.T) {
	l, st, _ := newTestLog(t)
	ctx := context.Background()
	fill(t, l, 8) // 2 of each of 4 kinds
	n, err := l.CountSince(ctx, KindSendConfirmed, time.Now().Add(-time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	n, err = l.CountSince(ctx, KindSendConfirmed, time.Now().Add(time.Hour))
	if err != nil || n != 0 {
		t.Fatalf("future: n=%d err=%v", n, err)
	}
	// ts strictly greater than since.
	var ts int64
	if err := st.DB.QueryRow(`SELECT ts FROM warded_audit WHERE seq = 1`).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	n, err = l.CountSince(ctx, KindSendConfirmed, time.Unix(0, ts))
	if err != nil || n != 1 {
		t.Fatalf("boundary: n=%d err=%v", n, err)
	}
	if _, err := l.CountSince(ctx, "bogus", time.Time{}); err == nil {
		t.Fatal("unknown kind: expected error")
	}
}

func TestTail(t *testing.T) {
	l, _, _ := newTestLog(t)
	ctx := context.Background()
	fill(t, l, 5)
	tests := []struct {
		n, wantLen int
		wantFirst  int64
	}{
		{3, 3, 5},
		{0, 1, 5},
		{-4, 1, 5},
		{100, 5, 5},
		{5000, 5, 5},
	}
	for _, tt := range tests {
		got, err := l.Tail(ctx, tt.n)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != tt.wantLen || got[0].Seq != tt.wantFirst {
			t.Fatalf("n=%d: len=%d first=%d", tt.n, len(got), got[0].Seq)
		}
		for i := 1; i < len(got); i++ {
			if got[i].Seq != got[i-1].Seq-1 {
				t.Fatalf("not newest first: %v", got)
			}
		}
		if got[0].Time.IsZero() || len(got[0].MAC) != 32 {
			t.Fatalf("incomplete entry %+v", got[0])
		}
	}
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

// TestRealStore runs the chain on the real encrypted store.
func TestRealStore(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "warded.db"), randKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	l, err := New(ctx, st, randKey(t))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if _, err := l.Append(ctx, KindPolicyChanged, "write=on"); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if err := l.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := l.Tail(ctx, 50); err != nil || len(got) != 20 {
		t.Fatalf("tail len=%d err=%v", len(got), err)
	}
}

func TestCount(t *testing.T) {
	l, _, _ := newTestLog(t)
	ctx := context.Background()
	for _, want := range []int64{0, 3, 8} {
		if want > 0 {
			cur, err := l.Count(ctx)
			if err != nil {
				t.Fatal(err)
			}
			fill(t, l, int(want-cur))
		}
		got, err := l.Count(ctx)
		if err != nil || got != want {
			t.Fatalf("Count = %d, %v; want %d", got, err, want)
		}
	}
}

func TestAppendTxAndLast(t *testing.T) {
	ctx := context.Background()
	l, st, _ := newTestLog(t)
	if _, ok, err := l.Last(ctx, KindPolicyChanged); err != nil || ok {
		t.Fatalf("Last on empty log: ok=%t err=%v", ok, err)
	}
	if _, err := l.Append(ctx, KindSendApproved, "a"); err != nil {
		t.Fatal(err)
	}
	// Rolled-back transaction leaves no entry.
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AppendTx(ctx, tx, KindPolicyChanged, "rolled back"); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if _, ok, _ := l.Last(ctx, KindPolicyChanged); ok {
		t.Fatal("rolled-back entry visible")
	}
	tx, err = st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.AppendTx(ctx, tx, KindPolicyChanged, "committed")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got, ok, err := l.Last(ctx, KindPolicyChanged)
	if err != nil || !ok || got.Seq != e.Seq || got.Detail != "committed" || e.Seq != 2 {
		t.Fatalf("Last = %+v ok=%t err=%v (appended %+v)", got, ok, err, e)
	}
	if err := l.Verify(ctx); err != nil {
		t.Fatalf("chain broken by AppendTx: %v", err)
	}
	if _, err := l.AppendTx(ctx, nil, KindPolicyChanged, "x"); err == nil {
		t.Fatal("nil tx accepted")
	}
}
