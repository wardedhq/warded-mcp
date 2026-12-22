// SPDX-License-Identifier: GPL-3.0-or-later

// Package evidence is the record format of the gate's decisions
// (warded-mcp.decision version 1): one canonical JSON object per decision,
// written once and never changed, next to the exact bundle bytes the
// decision was verified on. A record is the gateway's declaration of what
// it decided; only the bundle bytes are signed, and anyone can run
// VerifyRequest on them at the record's time to reproduce the result
// (RFC-0007 §11.8).
package evidence

import (
	"errors"
	"fmt"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
)

// Record identity.
const (
	RecordType    = "warded-mcp.decision"
	RecordVersion = 1
	// TagRecordID is the hash tag of record ids.
	TagRecordID = "warded-mcp/v1/decision-id"
)

// Outcomes a record declares.
const (
	OutcomeRefused  = "refused"  // refused before any human was asked
	OutcomePending  = "pending"  // waiting for the human's answer (multi round trip)
	OutcomeDeclined = "declined" // the human did not approve
	OutcomeNotSent  = "not_sent" // approved, then refused at re-verification
	OutcomeExecuted = "executed" // the gateway executed the operation
	// OutcomeObserved is the outcome of every preview record: the decision
	// did not affect the call, which ran under the off-mode rules. What
	// happened to it is in the audit log (send.* entries name the record).
	OutcomeObserved = "observed"
)

// Modes records are written in.
const (
	// ModeRequire: the gateway acted on the decision.
	ModeRequire = "require"
	// ModePreview: the gateway checked the call as require mode would
	// and recorded the decision without acting on it.
	ModePreview = "preview"
)

// Record is one decision. Empty strings are written as null.
type Record struct {
	At           time.Time // the gateway clock (the at of VerifyRequest), to the second
	Gateway      string    // this gateway's DID at that time
	Owner        string    // the pinned owner at that time
	Agent        string    // the request's issuer
	Tool         string
	Mode         string
	Phase        string // first, retry or pre-execute
	RequestID    string
	BundleSHA256 string // lowercase hex of the exact bytes verified
	Verdict      string // VALID, INVALID or INDETERMINATE
	Error        string // the verifier's code
	GatewayCode  string // the gateway's code (E_REQ_…)
	Outcome      string
}

func optString(s string) canonical.Value {
	if s == "" {
		return canonical.Null()
	}
	return canonical.String(s)
}

// Timestamp renders t as an RFC-0006 timestamp (UTC, to the second).
func Timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Value returns the record as a canonical object (its canonical bytes
// sort the members).
func (r Record) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(
		M("type", S(RecordType)),
		M("version", canonical.Int(RecordVersion)),
		M("at", S(Timestamp(r.At))),
		M("gateway", optString(r.Gateway)),
		M("owner", optString(r.Owner)),
		M("agent", optString(r.Agent)),
		M("tool", S(r.Tool)),
		M("mode", S(r.Mode)),
		M("phase", S(r.Phase)),
		M("request_id", optString(r.RequestID)),
		M("bundle_sha256", optString(r.BundleSHA256)),
		M("verdict", optString(r.Verdict)),
		M("error", optString(r.Error)),
		M("gateway_code", optString(r.GatewayCode)),
		M("outcome", S(r.Outcome)),
	)
}

// Encode returns the canonical bytes of the record.
func (r Record) Encode() []byte { return canonical.Encode(r.Value()) }

// ID returns the record id: hashref("warded-mcp/v1/decision-id", record).
func (r Record) ID() string { return canonical.HashRef(TagRecordID, r.Value()) }

// ErrRecord means bytes are not a decision record of this version.
var ErrRecord = errors.New("evidence: not a warded-mcp.decision record")

// ErrInconsistent means a record's members contradict each other: its mode
// is neither require nor preview, or its outcome is observed while its
// mode is not preview, or the reverse.
var ErrInconsistent = errors.New("evidence: inconsistent decision record")

// Consistent returns an error wrapping ErrInconsistent when the record's
// mode and outcome do not go together: a record is written in mode require
// or preview, and its outcome is observed if and only if its mode is
// preview.
func (r Record) Consistent() error {
	switch r.Mode {
	case ModeRequire, ModePreview:
	default:
		return fmt.Errorf("%w: mode %q", ErrInconsistent, r.Mode)
	}
	if (r.Mode == ModePreview) != (r.Outcome == OutcomeObserved) {
		return fmt.Errorf("%w: mode %s with outcome %s", ErrInconsistent, r.Mode, r.Outcome)
	}
	return nil
}

// Code returns the code of the decision a record declares: the gateway's
// code, else the verifier's ("" for a decision that let the call proceed).
func (r Record) Code() string {
	if r.GatewayCode != "" {
		return r.GatewayCode
	}
	return r.Error
}

// PreviewText describes a preview record for a person: what require mode
// would have done with the call.
func (r Record) PreviewText() string {
	switch code := r.Code(); {
	case code != "":
		return "preview: would refuse (" + code + ")"
	case r.Verdict == "VALID":
		return "preview: would allow"
	}
	return "preview: would refuse"
}

var recordMembers = []string{"type", "version", "at", "gateway", "owner", "agent", "tool", "mode", "phase",
	"request_id", "bundle_sha256", "verdict", "error", "gateway_code", "outcome"}

// ParseRecord parses the canonical bytes of a record. It accepts only
// bytes that Encode would produce for the record it returns. A record
// whose members contradict each other (Consistent) is returned with an
// error wrapping ErrInconsistent.
func ParseRecord(b []byte) (Record, error) {
	v, err := canonical.Parse(b)
	if err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrRecord, err)
	}
	if v.Kind != canonical.KindObject || len(v.Members) != len(recordMembers) {
		return Record{}, ErrRecord
	}
	str := func(name string, nullable bool) (string, bool) {
		m, ok := v.Get(name)
		switch {
		case !ok:
			return "", false
		case m.Kind == canonical.KindNull && nullable:
			return "", true
		case m.Kind == canonical.KindString && m.Str != "":
			return m.Str, true
		}
		return "", false
	}
	var r Record
	var ok bool
	if t, _ := str("type", false); t != RecordType {
		return Record{}, ErrRecord
	}
	if n, found := v.Get("version"); !found || n.Kind != canonical.KindNumber || n.Int != RecordVersion {
		return Record{}, ErrRecord
	}
	at, _ := str("at", false)
	if !canonical.IsTimestamp(at) {
		return Record{}, ErrRecord
	}
	if r.At, err = time.Parse(time.RFC3339, at); err != nil {
		return Record{}, ErrRecord
	}
	fields := []struct {
		name     string
		dst      *string
		nullable bool
	}{
		{"gateway", &r.Gateway, true}, {"owner", &r.Owner, true}, {"agent", &r.Agent, true},
		{"tool", &r.Tool, false}, {"mode", &r.Mode, false}, {"phase", &r.Phase, false},
		{"request_id", &r.RequestID, true}, {"bundle_sha256", &r.BundleSHA256, true}, {"verdict", &r.Verdict, true},
		{"error", &r.Error, true}, {"gateway_code", &r.GatewayCode, true}, {"outcome", &r.Outcome, false},
	}
	for _, f := range fields {
		if *f.dst, ok = str(f.name, f.nullable); !ok {
			return Record{}, ErrRecord
		}
	}
	if string(r.Encode()) != string(b) {
		return Record{}, ErrRecord
	}
	if err := r.Consistent(); err != nil {
		return r, err
	}
	return r, nil
}
