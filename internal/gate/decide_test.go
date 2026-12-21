// SPDX-License-Identifier: GPL-3.0-or-later

package gate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/gate/gatetest"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// records returns the decision records written, oldest first.
func (e *tenv) records() []evidence.Record {
	e.T.Helper()
	ds, err := authstore.Decisions(context.Background(), e.Store.DB, 0)
	if err != nil {
		e.T.Fatal(err)
	}
	var out []evidence.Record
	for _, d := range ds {
		r, err := evidence.ParseRecord(d.Record)
		if err != nil {
			e.T.Fatal(err)
		}
		if r.ID() != d.RecordID || r.RequestID != d.RequestID || r.BundleSHA256 != d.BundleSHA256 {
			e.T.Fatalf("record row %+v", d)
		}
		out = append(out, r)
	}
	return out
}

// entries returns the details of the audit entries of kind, oldest first.
func (e *tenv) entries(kind string) []string {
	e.T.Helper()
	all, err := e.Audit.Tail(context.Background(), 1000)
	if err != nil {
		e.T.Fatal(err)
	}
	var out []string
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Kind == kind {
			out = append(out, all[i].Detail)
		}
	}
	return out
}

func (e *tenv) state(id string) string {
	e.T.Helper()
	s, err := authstore.SeenState(context.Background(), e.Store.DB, id)
	if err != nil {
		e.T.Fatal(err)
	}
	return s
}

func TestRefuseRecords(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)

	// Undecodable: nothing about the request is known.
	d := e.check(Call{Tool: profile.ToolListChats, Meta: map[string]any{profile.MetaRequest: "x"}}, t0)
	if err := e.g.Refuse(ctx, d); err != nil {
		t.Fatal(err)
	}
	recs := e.records()
	// The database is not read before the request decodes: no owner either.
	want := evidence.Record{At: t0, Gateway: e.Gateway, Tool: profile.ToolListChats, Mode: evidence.ModeRequire,
		Phase: "first", GatewayCode: profile.ErrReqDecode, Outcome: evidence.OutcomeRefused}
	if len(recs) != 1 || recs[0] != want || d.RecordID != want.ID() {
		t.Fatalf("records %+v", recs)
	}
	if got := e.entries(audit.KindAuthorityDenied); len(got) != 1 ||
		got[0] != "code=E_REQ_DECODE tool=list_chats agent=- phase=first request=- record="+d.RecordID {
		t.Fatalf("audit %q", got)
	}

	// A verifier refusal keeps the exact bytes verified, and names the
	// agent whose signature it carries even though the verdict is INVALID.
	c, id := e.call(readCall(profile.ToolGetMessages, chatB))
	d = e.check(c, t0)
	if err := e.g.Refuse(ctx, d); err != nil {
		t.Fatal(err)
	}
	r := e.records()
	last := r[len(r)-1]
	if last.Verdict != "INVALID" || last.Error != "E_SCOPE" || last.GatewayCode != "" || last.RequestID != id ||
		last.Agent != e.Agent("assistant").DID || last.BundleSHA256 != authstore.BlobSHA256(d.Bundle) {
		t.Fatalf("record %+v", last)
	}
	blob, err := authstore.Blob(ctx, e.Store.DB, last.BundleSHA256)
	if err != nil || string(blob) != string(d.Bundle) {
		t.Fatalf("blob: %v", err)
	}
	if got := e.entries(audit.KindAuthorityDenied); got[1] != "code=E_SCOPE tool=get_messages agent=assistant phase=first request="+id+
		" record="+d.RecordID {
		t.Fatalf("audit %q", got[1])
	}
	if d.Reason() != "the user has not allowed assistant to read this chat" {
		t.Fatalf("reason %q", d.Reason())
	}
	// A refusal before a human records no use of the request.
	if e.state(id) != "" {
		t.Fatal("refused request recorded as used")
	}

	// An agent's signature over a request it did not make is still not
	// the agent: a tampered request names nobody.
	d = e.check(tamperPayload(c), t0)
	if d.Agent != "" || d.Code != "E_SIGNATURE" {
		t.Fatalf("tampered: agent %q code %s", d.Agent, d.Code)
	}
	// Its record's agent is only the issuer the request names, which only
	// a VALID verdict establishes (docs/EVIDENCE.md).
	if err := e.g.Refuse(ctx, d); err != nil {
		t.Fatal(err)
	}
	r = e.records()
	if last := r[len(r)-1]; last.Agent != e.Agent("assistant").DID || last.Verdict != "INVALID" || last.Error != "E_SIGNATURE" {
		t.Fatalf("tampered record %+v", last)
	}
	if got := e.entries(audit.KindAuthorityDenied); !strings.Contains(got[len(got)-1], " agent=- ") {
		t.Fatalf("audit %q", got[len(got)-1])
	}
}

func TestRefuseCap(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	missing := func(now time.Time) *Decision {
		return e.check(Call{Tool: profile.ToolSendMessage, Meta: map[string]any{}}, now)
	}
	for i := range deniedPerWindow + 5 {
		if err := e.g.Refuse(ctx, missing(t0.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	got := e.entries(audit.KindAuthorityDenied)
	if len(got) != deniedPerWindow+1 {
		t.Fatalf("%d entries", len(got))
	}
	for i, d := range got {
		if capped := strings.HasSuffix(d, " capped=1"); capped != (i == deniedPerWindow) {
			t.Fatalf("entry %d: %q", i, d)
		}
	}
	if n := len(e.records()); n != deniedPerWindow+1 {
		t.Fatalf("%d records", n)
	}
	// Another agent is not capped by this flood.
	c, _ := e.call(readCall(profile.ToolGetMessages, chatB))
	if err := e.g.Refuse(ctx, e.check(c, t0.Add(40*time.Second))); err != nil {
		t.Fatal(err)
	}
	if got := e.entries(audit.KindAuthorityDenied); strings.Contains(got[len(got)-1], "capped") ||
		!strings.Contains(got[len(got)-1], "agent=assistant") {
		t.Fatalf("other agent: %q", got[len(got)-1])
	}
	// The next window reports what was dropped.
	if err := e.g.Refuse(ctx, missing(t0.Add(2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	got = e.entries(audit.KindAuthorityDenied)
	if !strings.HasSuffix(got[len(got)-1], " suppressed=4") {
		t.Fatalf("next window: %q", got[len(got)-1])
	}
	// Identical refusals in one second are one record.
	before := len(e.records())
	for range 3 {
		if err := e.g.Refuse(ctx, missing(t0.Add(3*time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(e.records()); n != before+1 {
		t.Fatalf("identical refusals: %d records", n-before)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter()
	for i := range deniedPerWindow + 3 {
		ok, mark := l.allow("a", "x", t0)
		switch {
		case i < deniedPerWindow && (!ok || mark != ""):
			t.Fatalf("%d: %v %q", i, ok, mark)
		case i == deniedPerWindow && (!ok || mark != "capped=1"):
			t.Fatalf("%d: %v %q", i, ok, mark)
		case i > deniedPerWindow && ok:
			t.Fatalf("%d: allowed", i)
		}
	}
	if ok, mark := l.allow("b", "x", t0); !ok || mark != "" {
		t.Fatal("another key")
	}
	// A clock stepped back starts a new window too.
	if ok, mark := l.allow("a", "x", t0.Add(-time.Hour)); !ok || mark != "suppressed=2" {
		t.Fatalf("clock back: %v %q", ok, mark)
	}
	if ok, mark := l.allow("a", "x", t0); !ok || mark != "" {
		t.Fatalf("after: %v %q", ok, mark)
	}
	// Memory stays bounded by the live buckets.
	for i := range maxBuckets + 10 {
		l.allow(strings.Repeat("k", i%40)+string(rune('a'+i%26))+time.Duration(i).String(), "x", t0)
	}
	l.allow("late", "x", t0.Add(2*deniedWindow))
	if len(l.m) > maxBuckets+1 {
		t.Fatalf("%d buckets", len(l.m))
	}
}

func TestTransitions(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	// outcome returns the outcome of the newest record of the request id.
	var id string
	outcome := func() string {
		out := ""
		for _, r := range e.records() {
			if r.RequestID == id {
				out = r.Outcome
			}
		}
		return out
	}

	// A read: consumed and recorded at once.
	c, id := e.call(readCall(profile.ToolListChats, ""))
	d := e.check(c, t0)
	if err := e.g.Execute(ctx, d); err != nil || e.state(id) != authstore.SeenConsumed || outcome() != evidence.OutcomeExecuted ||
		d.RecordID == "" {
		t.Fatalf("execute: %v", err)
	}
	if err := e.g.Execute(ctx, d); !errors.Is(err, authstore.ErrReplay) {
		t.Fatalf("second execute: %v", err)
	}

	// Pending, then declined.
	c, id = e.call(sendCall(chatA, "a"))
	d = e.check(c, t0)
	if err := e.g.Pend(ctx, d, "st"); err != nil || e.state(id) != authstore.SeenPending || outcome() != evidence.OutcomePending {
		t.Fatalf("pend: %v", err)
	}
	if err := e.g.Declined(ctx, d); err != nil || e.state(id) != authstore.SeenConsumed || outcome() != evidence.OutcomeDeclined {
		t.Fatalf("declined: %v", err)
	}

	// Claimed, then not sent: uncapped authority.denied.
	for range deniedPerWindow + 2 {
		_ = e.g.Refuse(ctx, e.check(Call{Tool: profile.ToolSendMessage, Meta: map[string]any{}}, t0))
	}
	c, id = e.call(sendCall(chatA, "b"))
	d = e.check(c, t0)
	if err := e.g.Claim(ctx, d); err != nil || e.state(id) != authstore.SeenClaimed {
		t.Fatalf("claim: %v", err)
	}
	pre := e.g.Recheck(ctx, d, c, t0.Add(time.Hour)) // the request expired meanwhile
	if pre.Code != "E_REQUEST_EXPIRED" || !pre.Claimed() {
		t.Fatalf("recheck: %s", pre.Code)
	}
	n := len(e.entries(audit.KindAuthorityDenied))
	if err := e.g.NotSent(ctx, pre); err != nil || e.state(id) != authstore.SeenConsumed || outcome() != evidence.OutcomeNotSent {
		t.Fatalf("not sent: %v", err)
	}
	got := e.entries(audit.KindAuthorityDenied)
	if len(got) != n+1 || got[n] != "code=E_REQUEST_EXPIRED tool=send_message agent=assistant phase=pre-execute request="+id+
		" record="+pre.RecordID {
		t.Fatalf("not sent audit %q", got[n:])
	}

	// A lifetime refusal uses the request up.
	c, id = e.call(sendCall(chatA, "c"))
	d = e.check(c, t0.Add(4*time.Minute+30*time.Second)).With(profile.ErrReqLifetime)
	if err := e.g.Refuse(ctx, d); err != nil || e.state(id) != authstore.SeenConsumed {
		t.Fatalf("lifetime: %v %q", err, e.state(id))
	}
	if d := e.check(c, t0.Add(4*time.Minute+31*time.Second)); d.Code != profile.ErrReqReplay {
		t.Fatalf("after lifetime: %s", d.Code)
	}

	// A claimed request refused by the caller's own checks is ended.
	c, id = e.call(sendCall(chatA, "d"))
	d = e.check(c, t0)
	if err := e.g.Claim(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Abandon(ctx, d); err != nil || e.state(id) != authstore.SeenConsumed || outcome() != evidence.OutcomeRefused {
		t.Fatalf("abandon: %v %q %q", err, e.state(id), outcome())
	}
	if err := e.g.Abandon(ctx, e.check(c, t0)); err != nil {
		t.Fatal("abandon of an unclaimed request writes")
	}
	// And so is one refused by the gate itself after its claim.
	c, id = e.call(sendCall(chatA, "e"))
	d = e.check(c, t0)
	if err := e.g.Pend(ctx, d, "st"); err != nil {
		t.Fatal(err)
	}
	c.Phase, c.State = PhaseRetry, "st"
	rd := e.check(c, t0.Add(time.Second))
	if err := e.g.Refuse(ctx, rd.With(profile.ErrReqRecipient)); err != nil || e.state(id) != authstore.SeenConsumed {
		t.Fatalf("refused after claim: %v %q", err, e.state(id))
	}
}

func TestApprove(t *testing.T) {
	ctx := context.Background()
	e := newTEnv(t)
	c, id := e.call(sendCall(chatA, "hello"))
	d := e.check(c, t0)
	if err := e.g.Claim(ctx, d); err != nil {
		t.Fatal(err)
	}
	pre := e.g.Recheck(ctx, d, c, t0.Add(20*time.Second))
	if !pre.OK() {
		t.Fatal(pre.Code)
	}

	// The audit entry cannot be written: nothing of the approval stays.
	long := strings.Repeat("x", audit.MaxDetailLen+1)
	if err := e.g.Approve(ctx, pre, func(string) string { return long }); err == nil {
		t.Fatal("approval with an unwritable audit entry")
	}
	if e.state(id) != authstore.SeenClaimed || len(e.entries(audit.KindSendApproved)) != 0 || pre.RecordID != "" {
		t.Fatal("a failed approval left traces")
	}
	if s, err := authstore.Salt(ctx, e.Store.DB, id); err == nil && s != nil {
		t.Fatal("salt kept")
	}

	var seen string
	if err := e.g.Approve(ctx, pre, func(rid string) string { seen = rid; return "request=" + id + " record=" + rid }); err != nil {
		t.Fatal(err)
	}
	r := e.records()
	last := r[len(r)-1]
	if last.Outcome != evidence.OutcomeExecuted || last.Phase != "pre-execute" || last.Verdict != "VALID" || last.ID() != seen ||
		pre.RecordID != seen {
		t.Fatalf("record %+v", last)
	}
	if got := e.entries(audit.KindSendApproved); len(got) != 1 || got[0] != "request="+id+" record="+seen {
		t.Fatalf("send.approved %q", got)
	}
	salt, err := authstore.Salt(ctx, e.Store.DB, id)
	if err != nil || profile.EncodeSalt(salt) != c.Meta[profile.MetaArgsSalt] {
		t.Fatalf("salt: %v", err)
	}
	if e.state(id) != authstore.SeenConsumed {
		t.Fatal("not consumed")
	}

	// Another path consumed the request first: nothing is sent.
	c2, id2 := e.call(sendCall(chatA, "again"))
	d2 := e.check(c2, t0)
	if err := e.g.Claim(ctx, d2); err != nil {
		t.Fatal(err)
	}
	pre2 := e.g.Recheck(ctx, d2, c2, t0.Add(time.Second))
	if _, err := e.Store.DB.Exec(`UPDATE warded_request_seen SET state = 'consumed' WHERE request_id = ?`, id2); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Approve(ctx, pre2, func(string) string { return "x" }); !errors.Is(err, authstore.ErrReplay) {
		t.Fatalf("conflict: %v", err)
	}
	if len(e.entries(audit.KindSendApproved)) != 1 {
		t.Fatal("send.approved written on a conflict")
	}
}

// TestRecheckSeesChanges: the re-verification uses the objects held at
// its time, not those of the first check.
func TestRecheckSeesChanges(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(e *tenv){
		"E_REVOKED":            func(e *tenv) { e.Renew(t0.Add(10*time.Second), e.send.ID) },
		profile.ErrReqAgent:    func(e *tenv) { e.DisableAgent("assistant") },
		profile.ErrReqInternal: func(e *tenv) { e.exec(`UPDATE warded_auth_statuses SET issued_at = issued_at + 1`) },
		profile.ErrReqOwner: func(e *tenv) {
			e.PinOwner(gatetest.DIDOf(e.NewKey()), authstore.OwnerModeKey, e.OwnerKey)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTEnv(t)
			c, _ := e.call(sendCall(chatA, "hello"))
			d := e.check(c, t0)
			if err := e.g.Claim(ctx, d); err != nil {
				t.Fatal(err)
			}
			change(e)
			pre := e.g.Recheck(ctx, d, c, t0.Add(30*time.Second))
			if pre.Code != name || !pre.Claimed() {
				t.Fatalf("code %s", pre.Code)
			}
			if err := e.g.NotSent(ctx, pre); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("permission ended", func(t *testing.T) {
		e := newTEnv(t)
		c, _ := e.call(gatetest.Call{Tool: profile.ToolSendMessage, To: chatA, Text: "x", At: t0.Add(time.Hour - time.Minute)})
		d := e.check(c, t0.Add(time.Hour-time.Minute))
		if err := e.g.Claim(ctx, d); err != nil {
			t.Fatal(err)
		}
		if pre := e.g.Recheck(ctx, d, c, t0.Add(time.Hour)); pre.Code != "E_AUTHORITY_EXPIRED" {
			t.Fatalf("code %s", pre.Code)
		}
	})
}
