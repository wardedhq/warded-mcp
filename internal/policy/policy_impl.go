package policy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/store"
)

// settingKey is the store settings key holding the JSON-encoded policy.
const settingKey = "policy"

// Validation bounds.
const (
	minPerHour       = 1
	maxPerHourLimit  = 60
	maxPerDayLimit   = 500
	maxRetentionDays = 3650
	maxJIDUserLen    = 64
)

func defaultPolicy() Policy {
	return Policy{
		WriteEnabled:  false,
		ReadAll:       false,
		ReadAllow:     []string{},
		WriteAllow:    []string{},
		Confirm:       ConfirmAuto,
		MaxPerHour:    10,
		MaxPerDay:     30,
		RetentionDays: 0,
	}
}

// load reads the stored policy. A missing policy yields Default; anything
// stored but unreadable or invalid is an error (fail closed) so that a
// corrupted record can never silently widen or reset permissions.
func load(ctx context.Context, st *store.Store) (Policy, error) {
	if st == nil {
		return Policy{}, errors.New("policy: nil store")
	}
	raw, err := st.GetSetting(ctx, settingKey)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultPolicy(), nil
	}
	if err != nil {
		return Policy{}, fmt.Errorf("policy: load: %w", err)
	}
	p, err := decode(raw)
	if err != nil {
		return Policy{}, err
	}
	return p, nil
}

// decode strictly parses a stored policy. Fields absent from the JSON keep
// their safe default values; unknown fields and trailing data are rejected.
func decode(raw []byte) (Policy, error) {
	p := defaultPolicy()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("policy: stored policy is corrupted: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Policy{}, errors.New("policy: stored policy is corrupted: trailing data")
	}
	p = p.normalize()
	if err := p.validate(); err != nil {
		return Policy{}, fmt.Errorf("policy: stored policy is invalid: %w", err)
	}
	return p, nil
}

// save normalizes (trims and dedupes allowlists), validates and stores p.
func save(ctx context.Context, st *store.Store, p Policy) error {
	if st == nil {
		return errors.New("policy: nil store")
	}
	p = p.normalize()
	if err := p.validate(); err != nil {
		return err
	}
	raw, err := encodePolicy(p)
	if err != nil {
		return err
	}
	if err := st.PutSetting(ctx, settingKey, raw); err != nil {
		return fmt.Errorf("policy: save: %w", err)
	}
	return nil
}

func encodePolicy(p Policy) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("policy: encode: %w", err)
	}
	return raw, nil
}

// normalize returns a copy of p with trimmed, deduplicated allowlists
// (first occurrence order preserved) and non-nil slices.
func (p Policy) normalize() Policy {
	p.ReadAllow = dedupe(p.ReadAllow)
	p.WriteAllow = dedupe(p.WriteAllow)
	p.Authority = normalizeAuthority(p.Authority)
	return p
}

// normalizeAuthority returns a new value with "off" modes written as
// absent, and nil when both modes are off, so that a policy without
// per-agent permission checks encodes exactly as before they existed.
// Invalid modes are kept for validate to refuse.
func normalizeAuthority(a *AuthorityModes) *AuthorityModes {
	if a == nil {
		return nil
	}
	norm := func(m AuthorityMode) AuthorityMode {
		if m == AuthorityOff {
			return ""
		}
		return m
	}
	n := AuthorityModes{Send: norm(a.Send), Read: norm(a.Read)}
	if n.Send == "" && n.Read == "" {
		return nil
	}
	return &n
}

func dedupe(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func (p Policy) validate() error {
	switch p.Confirm {
	case ConfirmAuto, ConfirmElicitation, ConfirmOSDialog:
	default:
		return fmt.Errorf("policy: invalid confirm channel %q (want auto, elicitation or os-dialog)", string(p.Confirm))
	}
	if p.MaxPerHour < minPerHour || p.MaxPerHour > maxPerHourLimit {
		return fmt.Errorf("policy: max_per_hour must be between %d and %d", minPerHour, maxPerHourLimit)
	}
	if p.MaxPerDay < p.MaxPerHour || p.MaxPerDay > maxPerDayLimit {
		return fmt.Errorf("policy: max_per_day must be between max_per_hour (%d) and %d", p.MaxPerHour, maxPerDayLimit)
	}
	if p.RetentionDays < 0 || p.RetentionDays > maxRetentionDays {
		return fmt.Errorf("policy: retention_days must be between 0 and %d", maxRetentionDays)
	}
	if a := p.Authority; a != nil {
		for _, m := range []AuthorityMode{a.Send, a.Read} {
			switch m {
			case "", AuthorityOff, AuthorityPreview, AuthorityRequire:
			default:
				return fmt.Errorf("policy: invalid per-agent permission mode %q (want off, preview or require)", string(m))
			}
		}
	}
	// Error messages deliberately do not echo JIDs (logs must not contain them).
	for i, j := range p.ReadAllow {
		if !IsChatJID(j) {
			return fmt.Errorf("policy: read_allow entry #%d is not a WhatsApp chat JID", i+1)
		}
	}
	for i, j := range p.WriteAllow {
		if !IsChatJID(j) {
			return fmt.Errorf("policy: write_allow entry #%d is not a WhatsApp chat JID", i+1)
		}
	}
	return nil
}

// IsChatJID reports whether s looks like a WhatsApp chat JID that warded may
// expose: a user chat (digits@s.whatsapp.net), a group (digits or
// digits-digits @g.us) or a hidden-identity user (digits@lid). Status
// updates, broadcast lists, newsletters, device-qualified JIDs and anything
// else are rejected.
func IsChatJID(s string) bool {
	user, server, ok := strings.Cut(s, "@")
	if !ok || user == "" || len(user) > maxJIDUserLen {
		return false
	}
	switch server {
	case "s.whatsapp.net", "lid":
		return allDigits(user)
	case "g.us":
		a, b, hasDash := strings.Cut(user, "-")
		if !hasDash {
			return allDigits(a)
		}
		return allDigits(a) && allDigits(b)
	default:
		return false
	}
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (p Policy) canRead(chatJID string) bool {
	// Status updates, broadcasts and newsletters are never readable, even
	// with ReadAll: IsChatJID rejects them.
	if !IsChatJID(chatJID) {
		return false
	}
	return p.ReadAll || contains(p.ReadAllow, chatJID)
}

func (p Policy) checkSend(chatJID string, sentLastHour, sentLastDay int) error {
	if !p.WriteEnabled {
		return ErrReadOnly
	}
	if !IsChatJID(chatJID) || !contains(p.WriteAllow, chatJID) {
		return ErrNotAllowed
	}
	if sentLastHour >= p.MaxPerHour || sentLastDay >= p.MaxPerDay {
		return ErrRateLimited
	}
	return nil
}
