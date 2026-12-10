// SPDX-License-Identifier: GPL-3.0-or-later

package relay

import (
	"errors"
	"os"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
)

// leafSet is the agent's permissions as its leaves file lists them,
// re-read whenever the file changes (the command line rewrites it after
// each grant or revocation).
type leafSet struct {
	path     string
	loaded   bool
	modTime  time.Time
	size     int64
	leaves   []agentkey.Leaf
	tampered bool
}

// refresh re-reads the file if it changed since the last read. A missing
// file is no permission; an unreadable or modified one is no permission
// either (the requests are then missing, which the gateway refuses).
func (s *leafSet) refresh(ag *agentkey.Agent, logf func(string, ...any)) {
	if s.path == "" {
		return
	}
	fi, err := os.Stat(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		s.loaded, s.leaves, s.tampered = true, nil, false
		s.modTime, s.size = time.Time{}, 0
		return
	case err != nil:
		s.leaves = nil
		return
	}
	if s.loaded && fi.ModTime().Equal(s.modTime) && fi.Size() == s.size {
		return
	}
	s.loaded, s.modTime, s.size = true, fi.ModTime(), fi.Size()
	leaves, err := ag.ReadLeaves(s.path)
	if err != nil {
		if !s.tampered {
			logf("the permission list is unreadable or was modified (%v): no request is signed until it is rewritten", err)
		}
		s.leaves, s.tampered = nil, true
		return
	}
	s.leaves, s.tampered = leaves, false
}

// pick returns the permission a request names (agentkey.Pick), from the
// leaves file as it is now. It reports false when the agent holds no
// permission at all.
func (s *leafSet) pick(ag *agentkey.Agent, action, resource string, now time.Time, logf func(string, ...any)) (agentkey.Leaf, bool) {
	s.refresh(ag, logf)
	return agentkey.Pick(s.leaves, action, resource, now)
}
