// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"strconv"
	"sync"
	"time"
)

// Refusals before any human was asked are recorded (audit entry and
// decision record) at most deniedPerWindow times per agent and window;
// the next one is written marked capped=1, and the rest of the window is
// only counted, then reported as suppressed=N on the first entry of the
// agent's next window. A flood of refused calls therefore cannot fill the
// audit log or the database.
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
}

func newLimiter() *limiter { return &limiter{m: map[string]*bucket{}} }

// allow counts a refusal of key at now and reports whether to record it,
// and the mark to add to its audit entry.
func (l *limiter) allow(key string, now time.Time) (bool, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	mark := ""
	if b == nil || now.Sub(b.start) >= deniedWindow || now.Before(b.start) {
		if b != nil && b.n > deniedPerWindow+1 {
			mark = "suppressed=" + strconv.Itoa(b.n-deniedPerWindow-1)
		}
		if b == nil && len(l.m) >= maxBuckets {
			for k, old := range l.m {
				if now.Sub(old.start) >= deniedWindow {
					delete(l.m, k)
				}
			}
		}
		b = &bucket{start: now}
		l.m[key] = b
	}
	b.n++
	switch {
	case b.n <= deniedPerWindow:
		return true, mark
	case b.n == deniedPerWindow+1:
		return true, "capped=1"
	}
	return false, ""
}
