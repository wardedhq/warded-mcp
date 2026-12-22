// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"strconv"
	"sync"
	"time"

	"github.com/wardedhq/warded-mcp/internal/profile"
)

// Refusals before any human was asked, and preview observations that are
// not OK, are recorded (audit entry and decision record) at most
// deniedPerWindow times per agent and window, together; the next one is
// written marked capped=1, and the rest of the window is only counted. A
// flood of refused calls therefore cannot fill the audit log or the
// database.
//
// What was only counted is reported as suppressed=N on the agent's first
// entry of the same class in a later window: `warded status` sums up
// refusals and observations apart, and observations by kind of call, from
// these entries, so a count must not move from one to another.
const (
	deniedPerWindow = 30
	deniedWindow    = time.Minute
	// maxBuckets bounds the limiter's memory: the buckets are the enrolled
	// agents and one for everything else, so it is only reached by a
	// database with that many agents.
	maxBuckets = 1024
)

type limiter struct {
	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int // refusals in the window starting at start
	// Refusals counted and not recorded, by class: those of this window,
	// and those of the earlier ones that no entry reported yet.
	dropped, unreported map[string]int
}

func newLimiter() *limiter { return &limiter{m: map[string]*bucket{}} }

// limitClass is the class of the audit entry of kind for d.
func limitClass(kind string, d *Decision) string {
	if d.Tool == profile.ToolSendMessage {
		return kind + " send"
	}
	return kind + " read"
}

// allow counts a refusal of key at now, whose entry would be of class, and
// reports whether to record it, and the mark to add to its audit entry.
func (l *limiter) allow(key, class string, now time.Time) (bool, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil || now.Sub(b.start) >= deniedWindow || now.Before(b.start) {
		if b == nil && len(l.m) >= maxBuckets {
			for k, old := range l.m {
				if now.Sub(old.start) >= deniedWindow {
					delete(l.m, k)
				}
			}
		}
		next := &bucket{start: now, dropped: map[string]int{}, unreported: map[string]int{}}
		if b != nil {
			next.unreported = b.unreported
			for c, n := range b.dropped {
				next.unreported[c] += n
			}
		}
		b = next
		l.m[key] = b
	}
	b.n++
	switch {
	case b.n <= deniedPerWindow:
		n := b.unreported[class]
		if n == 0 {
			return true, ""
		}
		delete(b.unreported, class)
		return true, "suppressed=" + strconv.Itoa(n)
	case b.n == deniedPerWindow+1:
		return true, "capped=1"
	}
	b.dropped[class]++
	return false, ""
}
