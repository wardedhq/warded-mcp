// SPDX-License-Identifier: GPL-3.0-or-later

package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Preview mode. Where require mode checks a call, preview mode runs the
// same check and records it (Gate.Observe), once per call, and changes
// nothing else: the call runs under the off-mode rules, its result carries
// no decision, and the instructions and dialogs are those of off mode. The
// observation is held in its own variable (pv); no require branch ever
// reads it, and the require decision (d) stays nil. Any failure of the
// check or of its record is logged and counted, and the call goes on.

// previewCheckFn and previewObserveFn are the gate's check and the record
// of an observation; tests inject failures through them.
var (
	previewCheckFn   = (*gate.Gate).Check
	previewObserveFn = (*gate.Gate).Observe
)

// previewCheck runs require mode's check of a first presentation for
// preview mode. It returns nil, once that is logged and counted, when the
// call could not be checked.
func (h *handlers) previewCheck(ctx context.Context, req *mcp.CallToolRequest, c gate.Call) (pv *gate.Decision) {
	defer func() {
		if r := recover(); r != nil {
			pv = nil
			h.unchecked(ctx, c.Tool, fmt.Errorf("the check failed: %v", r))
		}
	}()
	if h.d.Gate == nil {
		h.unchecked(ctx, c.Tool, errors.New("per-agent permissions are unavailable"))
		return nil
	}
	if req != nil && req.Params != nil {
		c.Meta = req.Params.Meta
	}
	c.Phase = gate.PhaseFirst
	return previewCheckFn(h.d.Gate, ctx, c, h.clock())
}

// previewRecord records the observation pv, where require mode would have
// acted on its decision. Nothing it finds is returned, or logged: the
// server's log, which the AI app may read, says what it says in off mode
// (failures aside).
func (h *handlers) previewRecord(ctx context.Context, pv *gate.Decision) {
	if pv == nil {
		return
	}
	tool := pv.Tool
	defer func() {
		if r := recover(); r != nil {
			h.unchecked(ctx, tool, fmt.Errorf("the record failed: %v", r))
		}
	}()
	actx, cancel := detached(ctx, bookkeepingTimeout)
	defer cancel()
	if err := previewObserveFn(h.d.Gate, actx, pv); err != nil {
		h.unchecked(ctx, tool, err)
	}
}

// observe is preview mode for a read: the check and its record, at the
// point where require mode checks. The caller then runs the off-mode path.
func (h *handlers) observe(ctx context.Context, req *mcp.CallToolRequest, c gate.Call) {
	h.previewRecord(ctx, h.previewCheck(ctx, req, c))
}

// uncheckedEvery is the least time between two authority.preview entries
// that count calls preview mode could not check.
const uncheckedEvery = time.Minute

// uncheckedCounter counts the calls that preview mode could not check
// since the last entry that reported them.
type uncheckedCounter struct {
	mu   sync.Mutex
	last time.Time
	n    int
}

// add counts one call at now and returns the number to report, 0 when an
// entry was written less than uncheckedEvery ago (or the clock went
// back): the count then waits for the next one.
func (u *uncheckedCounter) add(now time.Time) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.n++
	if !u.last.IsZero() && now.Sub(u.last) < uncheckedEvery && !now.Before(u.last) {
		return 0
	}
	n := u.n
	u.n, u.last = 0, now
	return n
}

// restore gives back n calls whose entry could not be written.
func (u *uncheckedCounter) restore(n int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.n += n
}

// unchecked logs a call that preview mode could not check, which goes on
// under the off-mode rules, and counts it for `warded status`: an
// authority.preview entry with unchecked=N, at most one a minute, N being
// the calls since the previous entry.
func (h *handlers) unchecked(ctx context.Context, tool string, err error) {
	h.d.Log.Error().Err(err).Str("tool", tool).Msg("preview could not check this call; it runs under the off-mode rules")
	n := h.unchecks.add(time.Now())
	if n == 0 {
		return
	}
	detail := fmt.Sprintf("code=%s tool=%s agent=- phase=%s request=- record=- unchecked=%d",
		profile.ErrReqInternal, tool, gate.PhaseFirst, n)
	if h.appendAudit(ctx, audit.KindAuthorityPreview, detail) != nil {
		h.unchecks.restore(n)
	}
}
