// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/keylog"
)

// PolicyAuthority runs `warded policy authority send|read
// off|preview|require`. Leaving require widens what AI apps can do,
// whatever the new mode (native dialog). Every other change takes a
// terminal code: turning require on narrows, and preview refuses nothing
// before or after the change, which the audit log records.
func (e *Env) PolicyAuthority(ctx context.Context, args []string) error {
	if len(args) != 2 || (args[0] != "send" && args[0] != "read") || !slices.Contains(authorityModes, args[1]) {
		return usagef("usage: warded policy authority send|read off|preview|require")
	}
	kind, mode := args[0], policy.AuthorityMode(args[1])
	p, version, err := policy.LoadSignedVersion(ctx, e.Store, e.Audit, e.PolicyKey)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	send, read := p.SendMode(), p.ReadMode()
	cur := &send
	label, tools := "sends", "send to your allowlisted chats"
	if kind == "read" {
		cur, label, tools = &read, "reads", "read your allowlisted chats"
	}
	from := *cur
	if from == mode {
		e.printf("No change: per-agent permissions for %s are already %s.\n", label, mode)
		return nil
	}
	*cur = mode
	one := strings.TrimSuffix(label, "s")
	switch {
	case from == policy.AuthorityRequire:
		ask := fmt.Sprintf("Turn off per-agent permission checks for %s? Any AI app connected to warded can then ask to %s", label, tools)
		if mode == policy.AuthorityPreview {
			ask = fmt.Sprintf("Stop refusing %s that per-agent permissions do not allow? Any AI app connected to warded can then ask to %s",
				label, tools)
		}
		if kind == "send" {
			ask += " (each message still needs your approval)."
		} else {
			ask += "."
		}
		if mode == policy.AuthorityPreview {
			ask += " Calls will only be recorded."
		}
		if err := e.Approve(ctx, "warded: approve this security change?", ask); err != nil {
			return err
		}
	case mode == policy.AuthorityRequire:
		// From preview exactly as from off, after what preview saw.
		if from == policy.AuthorityPreview {
			for _, l := range e.previewSummary(ctx, kind) {
				e.printf("%s\n", l)
			}
		}
		e.printf("Per-agent permissions for %s: %s → require. Every %s must then carry a signed request from an "+
			"enrolled agent: configure your AI app to start `warded agent run NAME`.\n", label, from, one)
		if n, err := e.agentsHolding(ctx, kind); err == nil && n == 0 {
			e.printf("WARNING: no agent holds a permission to %s yet, so every such call will be refused.\n", kind)
		}
		if err := e.ConfirmCode("To confirm"); err != nil {
			return err
		}
		if err := authstore.Enable(ctx, e.Store); err != nil {
			return err
		}
	case mode == policy.AuthorityPreview:
		e.printf("Per-agent permissions for %s: off → preview. Each %s is checked as require mode would check it and "+
			"the decision is recorded, but nothing is refused and the AI app is told nothing: `warded status` "+
			"shows what require mode would have refused.\n", label, one)
		if err := e.ConfirmCode("To confirm"); err != nil {
			return err
		}
		if err := authstore.Enable(ctx, e.Store); err != nil {
			return err
		}
	default: // preview -> off
		e.printf("Per-agent permissions for %s: preview → off. Calls are no longer checked or recorded.\n", label)
		if err := e.ConfirmCode("To confirm"); err != nil {
			return err
		}
	}
	err = policy.SaveSignedIf(ctx, e.Store, e.Audit, e.PolicyKey, p.WithAuthority(send, read),
		fmt.Sprintf("authority %s %s", kind, mode), version)
	if err != nil {
		return fmt.Errorf("save policy: %w", err)
	}
	e.printf("Policy saved: per-agent permissions for %s are %s. A running server applies it on the next tool call.\n",
		label, ModeText(mode))
	return nil
}

// authorityModes are the arguments of `warded policy authority`.
var authorityModes = []string{string(policy.AuthorityOff), string(policy.AuthorityPreview), string(policy.AuthorityRequire)}

// ModeText renders a per-agent permission mode for people.
func ModeText(m policy.AuthorityMode) string {
	if m == policy.AuthorityPreview {
		return "preview (nothing is refused)"
	}
	return string(m)
}

// agentsHolding counts the enabled agents holding a permission of kind
// that counts.
func (e *Env) agentsHolding(ctx context.Context, kind string) (int, error) {
	as, err := e.authStore()
	if err != nil {
		return 0, err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return 0, err
	}
	action := profile.ActionSend
	if kind == "read" {
		action = profile.ActionRead
	}
	n, judge := 0, newKeyJudge(snap)
	for _, a := range snap.Agents {
		if a.Status != authstore.AgentEnabled {
			continue
		}
		for _, p := range judge.counting(agentPerms(snap, a, e.now())) {
			if p.Row.Action == action {
				n++
				break
			}
		}
	}
	return n, nil
}

// StatusLines prints the `warded status` additions. It prints nothing
// when the install never turned per-agent permissions on, so that the
// output is unchanged for everyone else.
func (e *Env) StatusLines(ctx context.Context, w io.Writer, p policy.Policy) {
	enabled, err := authstore.Enabled(ctx, e.Store.DB)
	if err != nil || !enabled {
		return
	}
	fmt.Fprintf(w, "Per-agent permissions: sends %s, reads %s\n", ModeText(p.SendMode()), ModeText(p.ReadMode()))
	var previewed []string
	if p.SendMode() == policy.AuthorityPreview {
		previewed = append(previewed, "send")
	}
	if p.ReadMode() == policy.AuthorityPreview {
		previewed = append(previewed, "read")
	}
	if len(previewed) > 0 {
		for _, l := range e.previewSummary(ctx, previewed...) {
			fmt.Fprintln(w, l)
		}
	}
	as, err := e.authStore()
	if err != nil {
		fmt.Fprintf(w, "Owner:      unknown (%v)\n", err)
		return
	}
	snap, err := as.Snapshot(ctx)
	if err != nil {
		fmt.Fprintf(w, "Owner:      INTEGRITY CHECK FAILED (%v) - a running server refuses every call that needs a permission\n",
			explainTamper(err))
		return
	}
	g, _ := e.gateway()
	owner := snap.Owner()
	if owner == "" {
		owner = "none"
	}
	fmt.Fprintf(w, "Owner:      %s        Gateway: %s\n", shortDID(owner), shortDID(g))
	for _, l := range e.wardedWarnings(snap) {
		fmt.Fprintf(w, "Warning:    %s\n", l)
	}
	if note := interruptedMigration(snap); note != "" {
		fmt.Fprintf(w, "Warning:    %s\n", note)
	}
	now, judge := e.now(), newKeyJudge(snap)
	var agents []string
	for _, a := range snap.Agents {
		if a.Status != authstore.AgentEnabled {
			continue
		}
		s := a.Name + " (enabled"
		perms := agentPerms(snap, a, now)
		if end, ok := latestEnd(judge.counting(perms)); ok {
			s += ", " + e.until(end)
		} else if len(perms) > 0 {
			s += ", no permission that counts"
		} else {
			s += ", no permission"
		}
		agents = append(agents, s+")")
	}
	if len(agents) == 0 {
		agents = []string{"none"}
	}
	fmt.Fprintf(w, "Agents:     %s\n", strings.Join(agents, ", "))
	for _, a := range snap.Agents {
		if a.Status != authstore.AgentEnabled {
			continue
		}
		e.deadLines(w, snap, judge, a, agentPerms(snap, a, now))
		if missing := e.missingAliases(snap, a, now); len(missing) > 0 && heldFork(snap) == nil {
			fmt.Fprintf(w, "Warning:    %s now has another identifier that the permissions of %s do not list — "+
				"run `warded agent grant %s --refresh`\n", strings.Join(e.chatLabels(missing), ", "), a.Name, a.Name)
		}
	}
	if due, _, ok := renewalDue(snap, now); ok && heldFork(snap) != nil {
		fmt.Fprintf(w, "Renewal:    none possible: a permission goes stale %s\n", due.In(e.loc()).Format("2006-01-02 15:04"))
	} else if ok {
		fmt.Fprintf(w, "Renewal:    due %s — run `warded owner renew` before then\n",
			due.In(e.loc()).Format("2006-01-02 15:04"))
	}
	if c := snap.Gateway(); c != "" && c != g {
		fmt.Fprintf(w, "Warning:    the stored gateway identity %s is not this install's (%s)\n", shortDID(c), shortDID(g))
	}
	if line := e.refusedLine(ctx); line != "" {
		fmt.Fprintf(w, "Warning:    %s\n", line)
	}
}

// refusedLine sums up the calls that per-agent permissions refused in the
// last hour, with what to do about the latest one ("" when there were
// none). A running server writes at most 31 such audit entries a minute
// per agent, so the count is a lower bound under a flood.
func (e *Env) refusedLine(ctx context.Context) string {
	// The audit log stamps its entries with the system clock.
	n, err := e.Audit.CountSince(ctx, audit.KindAuthorityDenied, time.Now().Add(-time.Hour))
	if err != nil || n == 0 {
		return ""
	}
	line := fmt.Sprintf("%d refused calls in the last hour", n)
	if n == 1 {
		line = "1 refused call in the last hour"
	}
	last, ok, err := e.Audit.Last(ctx, audit.KindAuthorityDenied)
	if err != nil || !ok {
		return line
	}
	code, agent := detailField(last.Detail, "code"), detailField(last.Detail, "agent")
	if !validCode(code) {
		return line
	}
	if !keystore.ValidAgentName(agent) {
		agent = ""
	}
	latest := code
	if agent != "" {
		latest += " from " + agent
	}
	hint := e.refusalHintFor(ctx, code, agent)
	switch {
	case code == profile.ErrReqMissing:
		latest += " from an AI app without an agent key — " + hint
	case hint != "":
		latest += " — " + hint
	}
	return line + " (latest: " + latest + ")"
}

// validCode reports whether code looks like an error code (E_ and capital
// letters), so that it is safe to print.
func validCode(code string) bool {
	return strings.HasPrefix(code, "E_") && !strings.ContainsFunc(code, func(r rune) bool { return (r < 'A' || r > 'Z') && r != '_' })
}

// refusalHintFor is refusalHint, without the commands that a blocked owner
// refuses: `warded status` names the way out.
func (e *Env) refusalHintFor(ctx context.Context, code, agent string) string {
	if code != profile.ErrReqMissing {
		if as, err := e.authStore(); err == nil {
			if snap, err := as.Snapshot(ctx); err == nil && heldFork(snap) != nil {
				return ""
			}
		}
	}
	return refusalHint(code, agent)
}

// refusalHint is what to do about a refusal, or a call preview mode says
// would be refused, with code from agent ("" for an unknown agent): ""
// when nothing in particular.
func refusalHint(code, agent string) string {
	switch code {
	case profile.ErrReqMissing:
		return "start it with `warded agent run NAME`"
	case "E_REVOCATION_STALE":
		return "run `warded owner renew`"
	case profile.ErrReqRecipient, keylog.EKeyCompromised:
		if agent == "" {
			agent = "NAME"
		}
		hint := "run `warded agent grant " + agent + " --refresh`"
		if code == keylog.EKeyCompromised {
			hint = "check the agent, then " + hint
		}
		return hint
	}
	return ""
}

// previewTools are the tools whose calls preview mode checks, by kind.
var previewTools = map[string][]string{
	"send": {profile.ToolSendMessage},
	"read": {profile.ToolListChats, profile.ToolGetMessages, profile.ToolSearchMessages},
}

// previewSummary sums up what preview mode saw of the calls of kinds
// ("send", "read") in the last 24 hours: the calls it checked (its
// decision records), those require mode would have refused, by code
// (its authority.preview entries), and the calls it could not check. The
// counts are lower bounds: a running server writes at most 31 entries a
// minute per agent, and counts the calls it could not check at most once
// a minute.
func (e *Env) previewSummary(ctx context.Context, kinds ...string) []string {
	tools := map[string]bool{}
	for _, k := range kinds {
		for _, t := range previewTools[k] {
			tools[t] = true
		}
	}
	checked := 0
	ds, err := authstore.Decisions(ctx, e.Store.DB, e.now().Add(-24*time.Hour).Unix())
	if err != nil {
		return []string{"Preview (last 24 h): unknown (" + err.Error() + ")"}
	}
	for _, d := range ds {
		if r, err := evidence.ParseRecord(d.Record); err == nil && r.Mode == evidence.ModePreview && tools[r.Tool] {
			checked++
		}
	}
	// The audit log stamps its entries with the system clock.
	entries, err := e.Audit.Since(ctx, audit.KindAuthorityPreview, time.Now().Add(-24*time.Hour))
	if err != nil {
		return []string{"Preview (last 24 h): unknown (" + err.Error() + ")"}
	}
	type byCode struct {
		code   string
		n      int
		agents []string
	}
	var (
		codes                          []*byCode
		refused, unrecorded, unchecked int
		latest                         time.Time
	)
	count := func(detail, key string) int {
		n, err := strconv.Atoi(detailField(detail, key))
		if err != nil || n < 0 {
			return 0
		}
		return n
	}
	for _, en := range entries {
		if en.Kind != audit.KindAuthorityPreview || !tools[detailField(en.Detail, "tool")] {
			continue
		}
		if detailField(en.Detail, "unchecked") != "" {
			unchecked += count(en.Detail, "unchecked")
			continue
		}
		refused++
		unrecorded += count(en.Detail, "suppressed")
		latest = en.Time
		code, agent := detailField(en.Detail, "code"), detailField(en.Detail, "agent")
		if !validCode(code) {
			continue
		}
		i := slices.IndexFunc(codes, func(c *byCode) bool { return c.code == code })
		if i < 0 {
			i = len(codes)
			codes = append(codes, &byCode{code: code})
		}
		codes[i].n++
		if keystore.ValidAgentName(agent) && !slices.Contains(codes[i].agents, agent) {
			codes[i].agents = append(codes[i].agents, agent)
		}
	}
	checked += unrecorded
	refused += unrecorded
	var line string
	switch {
	case checked == 0:
		line = "Preview (last 24 h): no call checked."
	case refused == 0:
		line = fmt.Sprintf("Preview (last 24 h): %s checked, none would have been refused.", calls(checked))
	default:
		slices.SortStableFunc(codes, func(a, b *byCode) int { return cmp.Or(b.n-a.n, strings.Compare(a.code, b.code)) })
		var parts []string
		for _, c := range codes {
			part := fmt.Sprintf("%s ×%d", c.code, c.n)
			name := ""
			if len(c.agents) == 1 {
				name = c.agents[0]
			}
			who := strings.Join(c.agents, ", ")
			if c.code == profile.ErrReqMissing {
				who = "an AI app without an agent key"
			}
			if hint := e.refusalHintFor(ctx, c.code, name); hint != "" {
				who = strings.TrimPrefix(who+" — "+hint, " — ")
			}
			if who != "" {
				part += " (" + who + ")"
			}
			parts = append(parts, part)
		}
		if unrecorded > 0 {
			parts = append(parts, fmt.Sprintf("%d more not recorded (over 30 a minute)", unrecorded))
		}
		line = fmt.Sprintf("Preview (last 24 h): %s checked, at least %d would have been refused: %s", calls(checked), refused,
			strings.Join(parts, ", "))
		if !latest.IsZero() {
			line += "; latest " + e.clock(latest)
		}
		line += "."
	}
	out := []string{line}
	if unchecked > 0 {
		out = append(out, fmt.Sprintf("Warning:    preview could not check at least %s in the last 24 h; they ran under the "+
			"off-mode rules (the log of `warded serve` says why)", calls(unchecked)))
	}
	return out
}

// calls renders "1 call" or "N calls".
func calls(n int) string {
	if n == 1 {
		return "1 call"
	}
	return strconv.Itoa(n) + " calls"
}

// detailField returns the value of key=value in an audit detail ("" when
// absent).
func detailField(detail, key string) string {
	for _, f := range strings.Fields(detail) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}

// PermissionsUsed reports whether the install of dataDir has, or had, an
// owner or agents, from its files alone. The agents folder is not enough:
// an owner can be pinned or recovered before the first agent is added.
func PermissionsUsed(dataDir string) bool {
	for _, p := range []string{agentkey.Dir(dataDir), OwnerLockPath(dataDir), KELPath(dataDir)} {
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	return false
}

// DeleteAgentItems deletes the credential items of the named agents, the
// agents' directory and, when forgetOwner, the owner identity. It is the
// last step of `warded reset`, which lists them first.
func DeleteAgentItems(secret func(string) keystore.SecretStore, dataDir string, platformDefault bool, names []string,
	forgetOwner bool) []error {
	var errs []error
	for _, n := range names {
		account := keystore.AgentAccountFor(dataDir, platformDefault, n)
		if err := agentkey.Delete(secret(account)); err != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", account, err))
		}
	}
	if err := os.RemoveAll(agentkey.Dir(dataDir)); err != nil {
		errs = append(errs, err)
	}
	if forgetOwner {
		if err := ownerkey.Forget(secret(keystore.OwnerAccountFor(dataDir, platformDefault))); err != nil {
			errs = append(errs, fmt.Errorf("delete the owner identity: %w", err))
		}
		if err := ownerkey.Forget(secret(keystore.OwnerNextAccountFor(dataDir, platformDefault))); err != nil {
			errs = append(errs, fmt.Errorf("delete the next owner key: %w", err))
		}
		if err := os.Remove(KELPath(dataDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errs
}
