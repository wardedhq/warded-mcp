// SPDX-License-Identifier: GPL-3.0-or-later

package audit

import (
	"context"
	"testing"
	"time"
)

// TestAuthorityKinds checks that the per-agent permission kinds are
// written and verified like the others, inside a caller's transaction
// too, while unknown kinds are still refused.
func TestAuthorityKinds(t *testing.T) {
	l, st, _ := newTestLog(t)
	ctx := context.Background()
	for _, k := range []string{KindAgentAdded, KindAuthorityDenied, KindAgentRevoked, KindAuthorityPreview} {
		if _, err := l.Append(ctx, k, "agent=assistant"); err != nil {
			t.Fatalf("Append(%s): %v", k, err)
		}
	}
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.AppendTx(ctx, tx, KindAuthorityChanged, "owner init")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if last, ok, err := l.Last(ctx, KindAuthorityChanged); err != nil || !ok || last.Seq != e.Seq {
		t.Fatalf("Last = %+v, %t, %v", last, ok, err)
	}
	if err := l.Verify(ctx); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if n, err := l.CountSince(ctx, KindAuthorityPreview, time.Time{}); err != nil || n != 1 {
		t.Fatalf("CountSince(%s) = %d, %v", KindAuthorityPreview, n, err)
	}
	for _, bad := range []string{"authority.whatever", "authority.previewed", "agent.deleted", "agent"} {
		if _, err := l.Append(ctx, bad, ""); err == nil {
			t.Errorf("unknown kind %q accepted", bad)
		}
	}
}
