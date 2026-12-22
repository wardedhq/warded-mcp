// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/gate/gatetest"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// recordByID returns the record whose id is id.
func (e *tenv) recordByID(id string) evidence.Record {
	e.T.Helper()
	for _, r := range e.records() {
		if r.ID() == id {
			return r
		}
	}
	e.T.Fatalf("no record %s", id)
	return evidence.Record{}
}

// TestObserve: a preview observation is recorded as require mode would
// record the same check, with mode preview, phase first and outcome
// observed; an OK one consumes its request, any other appends an
// authority.preview entry instead of authority.denied.
func TestObserve(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)

	// OK: consumed and recorded, with no audit entry.
	c, id := e.call(readCall(profile.ToolGetMessages, chatA))
	pv := e.check(c, t0)
	if err := e.g.Observe(ctx, pv); err != nil {
		t.Fatal(err)
	}
	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("%d records", len(recs))
	}
	r := recs[0]
	want := e.g.record(&Decision{Code: profile.CodeOK, Tool: profile.ToolGetMessages, Phase: PhaseFirst, At: t0,
		RequestID: id, AgentDID: e.Agent("assistant").DID, Owner: e.Owner, Bundle: pv.Bundle, Result: pv.Result,
		Mode: evidence.ModePreview}, evidence.OutcomeObserved)
	if r != want || r.Mode != evidence.ModePreview || r.Phase != "first" || r.Outcome != evidence.OutcomeObserved ||
		r.Verdict != "VALID" || r.GatewayCode != "" || r.Error != "" || pv.RecordID != r.ID() || pv.Mode != evidence.ModePreview {
		t.Fatalf("record %+v, want %+v", r, want)
	}
	if r.PreviewText() != "preview: would allow" {
		t.Fatal(r.PreviewText())
	}
	if e.state(id) != authstore.SeenConsumed {
		t.Fatal("an OK observation did not consume its request")
	}
	if got := e.entries(audit.KindAuthorityPreview); len(got) != 0 {
		t.Fatalf("authority.preview for an OK observation: %q", got)
	}
	blob, err := authstore.Blob(ctx, e.Store.DB, r.BundleSHA256)
	if err != nil || string(blob) != string(pv.Bundle) {
		t.Fatalf("bundle: %v", err)
	}

	// The same request again: E_REQ_REPLAY, from the check itself.
	again := e.check(c, t0.Add(time.Second))
	if again.Code != profile.ErrReqReplay {
		t.Fatalf("second check: %s", again.Code)
	}
	if err := e.g.Observe(ctx, again); err != nil {
		t.Fatal(err)
	}
	// And presented under require mode: refused as already used.
	if d := e.check(c, t0.Add(2*time.Second)); d.Code != profile.ErrReqReplay {
		t.Fatalf("require after preview: %s", d.Code)
	}

	// A verifier refusal: nothing consumed, authority.preview written.
	c, id = e.call(readCall(profile.ToolGetMessages, chatB))
	pv = e.check(c, t0)
	if err := e.g.Observe(ctx, pv); err != nil {
		t.Fatal(err)
	}
	r = e.recordByID(pv.RecordID)
	if r.Verdict != "INVALID" || r.Error != "E_SCOPE" || r.Outcome != evidence.OutcomeObserved || r.Mode != evidence.ModePreview ||
		r.RequestID != id || r.PreviewText() != "preview: would refuse (E_SCOPE)" {
		t.Fatalf("record %+v", r)
	}
	if r := e.recordByID(again.RecordID); r.GatewayCode != profile.ErrReqReplay || r.Outcome != evidence.OutcomeObserved {
		t.Fatalf("replay record %+v", r)
	}
	if e.state(id) != "" {
		t.Fatal("a refused observation consumed its request")
	}
	got := e.entries(audit.KindAuthorityPreview)
	if len(got) != 2 || got[0] != "code=E_REQ_REPLAY tool=get_messages agent=assistant phase=first request="+again.RequestID+
		" record="+again.RecordID || got[1] != "code=E_SCOPE tool=get_messages agent=assistant phase=first request="+id+" record="+r.ID() {
		t.Fatalf("authority.preview %q", got)
	}
	if n := len(e.entries(audit.KindAuthorityDenied)); n != 0 {
		t.Fatalf("%d authority.denied entries in preview", n)
	}

	// Narrowed by the caller: the recipient, the lifetime.
	c, id = e.call(sendCall(chatA, "hi"))
	pv = e.check(c, t0).With(profile.ErrReqRecipient)
	if err := e.g.Observe(ctx, pv); err != nil {
		t.Fatal(err)
	}
	if r := e.recordByID(pv.RecordID); r.Verdict != "VALID" || r.GatewayCode != profile.ErrReqRecipient ||
		r.PreviewText() != "preview: would refuse (E_REQ_RECIPIENT)" || e.state(id) != "" {
		t.Fatalf("recipient: %+v %q", r, e.state(id))
	}
	c, id = e.call(sendCall(chatA, "late"))
	pv = e.check(c, t0.Add(4*time.Minute+30*time.Second)).With(profile.ErrReqLifetime)
	if err := e.g.Observe(ctx, pv); err != nil || e.state(id) != authstore.SeenConsumed {
		t.Fatalf("lifetime: %v %q", err, e.state(id))
	}
	if r := e.recordByID(pv.RecordID); r.GatewayCode != profile.ErrReqLifetime || r.Outcome != evidence.OutcomeObserved {
		t.Fatalf("lifetime record %+v", r)
	}

	// Only first presentations are observed.
	c, _ = e.call(sendCall(chatA, "retry"))
	c.Phase, c.State = PhaseRetry, "st"
	if err := e.g.Observe(ctx, e.check(c, t0)); err == nil {
		t.Fatal("a retry observed")
	}
	if err := e.g.Observe(ctx, nil); err == nil {
		t.Fatal("nil observed")
	}
}

// TestObserveConcurrentUse: a request that another presentation used
// between the check and the observation is observed as E_REQ_REPLAY.
func TestObserveConcurrentUse(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	c, id := e.call(readCall(profile.ToolListChats, ""))
	pv := e.check(c, t0)
	if !pv.OK() {
		t.Fatal(pv.Code)
	}
	if err := e.g.Execute(ctx, e.check(c, t0)); err != nil { // a require call used it first
		t.Fatal(err)
	}
	if err := e.g.Observe(ctx, pv); err != nil {
		t.Fatal(err)
	}
	r := e.recordByID(pv.RecordID)
	if pv.Code != profile.ErrReqReplay || r.GatewayCode != profile.ErrReqReplay || r.Outcome != evidence.OutcomeObserved ||
		r.RequestID != id {
		t.Fatalf("%s %+v", pv.Code, r)
	}
	if got := e.entries(audit.KindAuthorityPreview); len(got) != 1 || !strings.HasPrefix(got[0], "code=E_REQ_REPLAY ") {
		t.Fatalf("authority.preview %q", got)
	}
}

// TestObserveCap: observations that are not OK share the refusals' cap
// (30 a minute per agent bucket, then one entry marked capped=1, then
// nothing until the next window reports what was dropped); OK
// observations are always recorded, each with the request it consumed.
func TestObserveCap(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	missing := func(now time.Time) *Decision {
		return e.check(Call{Tool: profile.ToolListChats, Meta: map[string]any{}}, now)
	}
	// Refusals in require mode and observations in preview count together.
	for i := range 10 {
		if err := e.g.Refuse(ctx, missing(t0.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	for i := 10; i < deniedPerWindow+5; i++ {
		if err := e.g.Observe(ctx, missing(t0.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	denied, observed := e.entries(audit.KindAuthorityDenied), e.entries(audit.KindAuthorityPreview)
	if len(denied) != 10 || len(observed) != deniedPerWindow+1-10 {
		t.Fatalf("%d authority.denied, %d authority.preview", len(denied), len(observed))
	}
	for i, d := range observed {
		if capped := strings.HasSuffix(d, " capped=1"); capped != (i == len(observed)-1) {
			t.Fatalf("entry %d: %q", i, d)
		}
	}
	if n := len(e.records()); n != deniedPerWindow+1 {
		t.Fatalf("%d records", n)
	}
	// OK observations of the same bucket are never capped.
	for i := range 3 {
		c, id := e.call(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatA, At: t0.Add(time.Duration(i) * time.Second)})
		pv := e.check(c, t0.Add(40*time.Second))
		if err := e.g.Observe(ctx, pv); err != nil || pv.RecordID == "" || e.state(id) != authstore.SeenConsumed {
			t.Fatalf("OK observation %d: %v", i, err)
		}
	}
	// The next window reports what was dropped.
	if err := e.g.Observe(ctx, missing(t0.Add(2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	observed = e.entries(audit.KindAuthorityPreview)
	if !strings.HasSuffix(observed[len(observed)-1], " suppressed=4") {
		t.Fatalf("next window: %q", observed[len(observed)-1])
	}
	// A capped lifetime observation still uses its request up. The
	// agent's own bucket is capped this time.
	at := t0.Add(4*time.Minute + 30*time.Second)
	for i := range deniedPerWindow + 1 {
		c, _ := e.call(gatetest.Call{Tool: profile.ToolGetMessages, Chat: chatB, At: t0.Add(time.Duration(i) * time.Second)})
		if pv := e.check(c, at); pv.Code != "E_SCOPE" || e.g.Observe(ctx, pv) != nil || pv.RecordID == "" {
			t.Fatalf("flood %d: %s", i, pv.Code)
		}
	}
	c, id := e.call(sendCall(chatA, "late"))
	pv := e.check(c, at).With(profile.ErrReqLifetime)
	before := len(e.records())
	if err := e.g.Observe(ctx, pv); err != nil || e.state(id) != authstore.SeenConsumed || pv.RecordID != "" ||
		len(e.records()) != before {
		t.Fatalf("capped lifetime: %v %q %q", err, e.state(id), pv.RecordID)
	}
	// An OK observation of the capped agent is still recorded.
	c, id = e.call(sendCall(chatA, "ok"))
	if pv := e.check(c, at); e.g.Observe(ctx, pv) != nil || pv.RecordID == "" || e.state(id) != authstore.SeenConsumed {
		t.Fatalf("OK after the cap: %+v", pv)
	}
}
