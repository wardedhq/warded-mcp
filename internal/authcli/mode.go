// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

// PolicyAuthority runs `warded policy authority send|read require|off`.
// Turning a check on narrows what AI apps can do (terminal code); turning
// it off widens it (native dialog).
func (e *Env) PolicyAuthority(ctx context.Context, args []string) error {
	if len(args) != 2 || (args[0] != "send" && args[0] != "read") ||
		(args[1] != string(policy.AuthorityRequire) && args[1] != string(policy.AuthorityOff)) {
		return usagef("usage: warded policy authority send|read require|off")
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
	if *cur == mode {
		e.printf("No change: per-agent permissions for %s are already %s.\n", label, mode)
		return nil
	}
	*cur = mode
	if mode == policy.AuthorityRequire {
		e.printf("Per-agent permissions for %s: off → require. Every %s must then carry a signed request from an "+
			"enrolled agent: configure your AI app to start `warded agent run NAME`.\n", label, strings.TrimSuffix(label, "s"))
		if n, err := e.agentsHolding(ctx, kind); err == nil && n == 0 {
			e.printf("WARNING: no agent holds a permission to %s yet, so every such call will be refused.\n", kind)
		}
		if err := e.ConfirmCode("To confirm"); err != nil {
			return err
		}
		if err := authstore.Enable(ctx, e.Store); err != nil {
			return err
		}
	} else {
		body := fmt.Sprintf("Turn off per-agent permission checks for %s? Any AI app connected to warded can then ask to %s", label, tools)
		if kind == "send" {
			body += " (each message still needs your approval)."
		} else {
			body += "."
		}
		if err := e.Approve(ctx, "warded: approve this security change?", body); err != nil {
			return err
		}
	}
	err = policy.SaveSignedIf(ctx, e.Store, e.Audit, e.PolicyKey, p.WithAuthority(send, read),
		fmt.Sprintf("authority %s %s", kind, mode), version)
	if err != nil {
		return fmt.Errorf("save policy: %w", err)
	}
	e.printf("Policy saved: per-agent permissions for %s are %s. A running server applies it on the next tool call.\n", label, mode)
	return nil
}

// agentsHolding counts the enabled agents holding a permission of kind.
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
	n := 0
	for _, a := range snap.Agents {
		if a.Status != authstore.AgentEnabled {
			continue
		}
		for _, p := range agentPerms(snap, a, e.now()) {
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
	fmt.Fprintf(w, "Per-agent permissions: sends %s, reads %s\n", p.SendMode(), p.ReadMode())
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
	now := e.now()
	var agents []string
	for _, a := range snap.Agents {
		if a.Status != authstore.AgentEnabled {
			continue
		}
		s := a.Name + " (enabled"
		if end, ok := latestEnd(agentPerms(snap, a, now)); ok {
			s += ", " + e.until(end)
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
		if missing := e.missingAliases(snap, a, now); len(missing) > 0 {
			fmt.Fprintf(w, "Warning:    %s now has another identifier that the permissions of %s do not list — "+
				"run `warded agent grant %s --refresh`\n", strings.Join(e.chatLabels(missing), ", "), a.Name, a.Name)
		}
	}
	if due, _, ok := renewalDue(snap, now); ok {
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
	if !strings.HasPrefix(code, "E_") || strings.ContainsFunc(code, func(r rune) bool { return (r < 'A' || r > 'Z') && r != '_' }) {
		return line
	}
	if !keystore.ValidAgentName(agent) {
		agent = ""
	}
	latest := code
	if agent != "" {
		latest += " from " + agent
	}
	name := agent
	if name == "" {
		name = "NAME"
	}
	switch code {
	case profile.ErrReqMissing:
		latest += " from an AI app without an agent key — start it with `warded agent run NAME`"
	case "E_REVOCATION_STALE":
		latest += " — run `warded owner renew`"
	case profile.ErrReqRecipient:
		latest += " — run `warded agent grant " + name + " --refresh`"
	}
	return line + " (latest: " + latest + ")"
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
	}
	return errs
}
