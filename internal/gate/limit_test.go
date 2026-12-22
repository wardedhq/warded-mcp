// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Refusals (require mode) and observations (preview mode) share the limit
// of an agent, but not their counts: what was only counted is reported on
// the next entry of the same kind and of the same kind of call, because
// `warded status` sums up each of them from its own entries.
func TestSuppressedCountsStayApart(t *testing.T) {
	e := newTEnv(t)
	ctx := context.Background()
	denied := func(tool string, at time.Time) *Decision {
		d := e.check(Call{Tool: tool, Chat: chatA, To: chatA, Text: "x", Meta: nil}, at) // no request: E_REQ_MISSING
		if d.OK() {
			t.Fatalf("%s without a request is allowed", tool)
		}
		return d
	}
	last := func(kind string) string {
		t.Helper()
		en := e.entries(kind)
		if len(en) == 0 {
			t.Fatalf("no %s entry", kind)
		}
		return en[len(en)-1]
	}
	refuse := func(tool string, at time.Time) {
		t.Helper()
		if err := e.g.Refuse(ctx, denied(tool, at)); err != nil {
			t.Fatal(err)
		}
	}
	observe := func(tool string, at time.Time) {
		t.Helper()
		if err := e.g.Observe(ctx, denied(tool, at)); err != nil {
			t.Fatal(err)
		}
	}

	// A flood of refused sends: 7 are only counted.
	for range deniedPerWindow + 1 + 7 {
		refuse(profile.ToolSendMessage, t0)
	}
	// The next window starts with calls of the other classes: none of them
	// may carry that count.
	at := t0.Add(deniedWindow)
	observe(profile.ToolGetMessages, at)
	if d := last(audit.KindAuthorityPreview); strings.Contains(d, "suppressed=") {
		t.Errorf("a preview entry reports refused sends: %s", d)
	}
	observe(profile.ToolSendMessage, at)
	if d := last(audit.KindAuthorityPreview); strings.Contains(d, "suppressed=") {
		t.Errorf("a preview entry reports refused sends: %s", d)
	}
	refuse(profile.ToolGetMessages, at)
	if d := last(audit.KindAuthorityDenied); strings.Contains(d, "suppressed=") {
		t.Errorf("the entry of a refused read reports refused sends: %s", d)
	}
	// The next refused send does, even a window later, and once.
	at = at.Add(2 * deniedWindow)
	refuse(profile.ToolSendMessage, at)
	if d := last(audit.KindAuthorityDenied); !strings.Contains(d, "suppressed=7") {
		t.Errorf("the next refused send does not report the 7 that were only counted: %s", d)
	}
	refuse(profile.ToolSendMessage, at)
	if d := last(audit.KindAuthorityDenied); strings.Contains(d, "suppressed=") {
		t.Errorf("reported twice: %s", d)
	}
}
