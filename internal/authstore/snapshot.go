// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"bytes"
	"crypto/sha256"
)

// Snapshot is a verified, consistent copy of the authority data.
type Snapshot struct {
	// Seq is the authority.changed audit entry the data is bound to (0:
	// never changed).
	Seq         int64
	Settings    map[string][]byte
	Agents      []Agent      // by name
	Delegations []Delegation // by id
	Statuses    []Status     // by id
	KeyEvents   []KeyEvent   // by id
	Agreements  []Agreement  // by version id
	Consents    []Consent    // by id
	Log         []LogEntry   // by seq
	Revoked     []Revoked    // by id
}

// Setting returns an authority setting.
func (s *Snapshot) Setting(key string) (string, bool) {
	v, ok := s.Settings[key]
	return string(v), ok
}

// Owner returns the pinned owner DID, "" when none is pinned.
func (s *Snapshot) Owner() string {
	v, _ := s.Setting(SettingOwner)
	return v
}

// OwnerMode returns the owner mode (OwnerModeKey, OwnerModeDID or
// OwnerModeWarded), "" when no owner is pinned.
func (s *Snapshot) OwnerMode() string {
	v, _ := s.Setting(SettingOwnerMode)
	return v
}

// Gateway returns the cached gateway DID.
func (s *Snapshot) Gateway() string {
	v, _ := s.Setting(SettingGateway)
	return v
}

// Agent returns the agent named name.
func (s *Snapshot) Agent(name string) (Agent, bool) {
	for _, a := range s.Agents {
		if a.Name == name {
			return a, true
		}
	}
	return Agent{}, false
}

// AgentByDID returns the agent whose DID is did.
func (s *Snapshot) AgentByDID(did string) (Agent, bool) {
	for _, a := range s.Agents {
		if a.DID == did {
			return a, true
		}
	}
	return Agent{}, false
}

// Delegation returns the delegation with id.
func (s *Snapshot) Delegation(id string) (Delegation, bool) {
	for _, d := range s.Delegations {
		if d.ID == id {
			return d, true
		}
	}
	return Delegation{}, false
}

// KeyEventsOf returns the key events held for the did:warded identity x,
// by id.
func (s *Snapshot) KeyEventsOf(x string) []KeyEvent {
	var out []KeyEvent
	for _, k := range s.KeyEvents {
		if k.Identity == x {
			out = append(out, k)
		}
	}
	return out
}

// PendingRotation returns the payload of the rotation of the owner that is
// prepared and not yet committed, and whether there is one.
func (s *Snapshot) PendingRotation() ([]byte, bool) {
	v, ok := s.Settings[SettingPendingRotation]
	return v, ok
}

// IsRevoked reports whether this install revoked id.
func (s *Snapshot) IsRevoked(id string) bool {
	for _, r := range s.Revoked {
		if r.ID == id {
			return true
		}
	}
	return false
}

// LogHead returns the head and length of the owner signing log (ZeroHead
// and 0 when it is empty).
func (s *Snapshot) LogHead() ([]byte, int64) {
	if len(s.Log) == 0 {
		return bytes.Clone(ZeroHead), 0
	}
	last := s.Log[len(s.Log)-1]
	return bytes.Clone(last.Head), last.Seq
}

// checkLog verifies the owner signing-log chain: contiguous sequence
// numbers from 1, each entry chained onto the previous head (an adopt
// entry, first only, onto an adopted head), and each head recomputed.
func (s *Snapshot) checkLog() error {
	prev := ZeroHead
	for i, e := range s.Log {
		if e.Seq != int64(i+1) || len(e.ObjectSHA256) != sha256.Size {
			return ErrTampered
		}
		switch {
		case e.Kind == LogAdopt && i == 0:
			if len(e.Prev) != sha256.Size {
				return ErrTampered
			}
		case e.Kind == LogDelegation || e.Kind == LogStatus || e.Kind == LogKeyEvent:
			if !bytes.Equal(e.Prev, prev) {
				return ErrTampered
			}
		default:
			return ErrTampered
		}
		if !bytes.Equal(e.Head, LogHead(e.Prev, e)) {
			return ErrTampered
		}
		prev = e.Head
	}
	return nil
}
