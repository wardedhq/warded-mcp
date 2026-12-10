// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/audit"
)

// TestStatusRefusedCalls: `warded status` sums up the calls refused by
// per-agent permissions in the last hour, with what to do about the
// latest one.
func TestStatusRefusedCalls(t *testing.T) {
	h := newAuthHarness(t)
	ctx := context.Background()
	deny := func(detail string) {
		t.Helper()
		c, _ := h.cli()
		e, err := c.openEnv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer e.close()
		if _, err := e.audit.Append(ctx, audit.KindAuthorityDenied, detail); err != nil {
			t.Fatal(err)
		}
	}
	h.must(cmdAgent, []string{"add", "bob"})
	if r := h.must(cmdStatus, nil); strings.Contains(r.out, "refused") {
		t.Fatalf("status without refusals:\n%s", r.out)
	}
	h.secrets.clearLoads()
	for _, tc := range []struct{ detail, want string }{
		{"code=E_SCOPE tool=get_messages agent=bob phase=first request=r1 record=x1",
			"Warning:    1 refused call in the last hour (latest: E_SCOPE from bob)\n"},
		{"code=E_REQ_MISSING tool=list_chats agent=- phase=first request=- record=x2",
			"Warning:    2 refused calls in the last hour (latest: E_REQ_MISSING from an AI app without an agent key — " +
				"start it with `warded agent run NAME`)\n"},
		{"code=E_REQ_RECIPIENT tool=send_message agent=bob phase=first request=r3 record=x3",
			"Warning:    3 refused calls in the last hour (latest: E_REQ_RECIPIENT from bob — run `warded agent grant bob --refresh`)\n"},
		{"code=E_REVOCATION_STALE tool=list_chats agent=bob phase=first request=r4 record=- capped=1",
			"Warning:    4 refused calls in the last hour (latest: E_REVOCATION_STALE from bob — run `warded owner renew`)\n"},
		{"code=E_REQ_RECIPIENT tool=send_message agent=- phase=first request=r5 record=x5",
			"Warning:    5 refused calls in the last hour (latest: E_REQ_RECIPIENT — run `warded agent grant NAME --refresh`)\n"},
		// Whatever a detail holds, only a code and an agent name are shown.
		{"code=E_\x1b[2J agent=../../x phase=first",
			"Warning:    6 refused calls in the last hour\n"},
		{"code=E_REVOKED agent=Bob\x1b[2J phase=first",
			"Warning:    7 refused calls in the last hour (latest: E_REVOKED)\n"},
	} {
		deny(tc.detail)
		r := h.must(cmdStatus, nil)
		if !strings.Contains(r.out, tc.want) || strings.Count(r.out, "refused") != 1 {
			t.Fatalf("status after %q:\n%s", tc.detail, r.out)
		}
	}
	if n := h.secrets.loaded(h.ownerAccount()); n != 0 {
		t.Fatalf("status loaded the owner key %d times", n)
	}
}
