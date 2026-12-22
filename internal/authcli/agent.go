// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/keylog"
)

func checkName(name string) error {
	if !keystore.ValidAgentName(name) {
		return usagef("%q is not a valid agent name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter", name)
	}
	return nil
}

// AgentAdd runs `warded agent add NAME`.
func (e *Env) AgentAdd(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usagef("usage: warded agent add NAME")
	}
	name := args[0]
	if err := checkName(name); err != nil {
		return err
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	// It creates the owner too when there is none, and replaces whatever key
	// the keychain holds under this name: two of them must not run at once.
	release, err := e.lockOwner()
	if err != nil {
		return err
	}
	defer release()
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	if a, ok := snap.Agent(name); ok {
		if a.Status == authstore.AgentRevoked {
			return fmt.Errorf("agent %s was revoked; choose another name", name)
		}
		return fmt.Errorf("agent %s already exists", name)
	}
	g, err := e.gateway()
	if err != nil {
		return err
	}
	lead := "To add agent " + name
	owner := snap.Owner()
	if owner == "" {
		// Local mode: create the owner first, under the same code.
		o, err := e.ensureLocalOwner(ctx, as, snap, g, false, lead)
		if err != nil {
			return err
		}
		owner = o.Issuer()
	} else if err := e.ConfirmCode(lead); err != nil {
		return err
	}
	if err := agentkey.EnsureDir(e.DataDir); err != nil {
		return err
	}
	ss := e.agentSecret(name)
	// A key left by an earlier install under this name is not this
	// database's agent: replace it.
	if err := agentkey.Delete(ss); err != nil {
		return fmt.Errorf("clear an old key of agent %s: %w", name, err)
	}
	ag, err := agentkey.Create(ss, name, owner, g, e.Rand)
	if err != nil {
		return fmt.Errorf("create the key of agent %s: %w", name, err)
	}
	err = as.Update(ctx, "agent added: "+name, func(tx *authstore.Tx) error {
		if _, ok := tx.Before.Agent(name); ok {
			return fmt.Errorf("agent %s was added meanwhile; nothing was changed", name)
		}
		if err := tx.PutAgent(authstore.Agent{Name: name, DID: ag.DID(), Account: keystore.AgentAccountFor(e.DataDir,
			e.PlatformDefault, name), Status: authstore.AgentEnabled, CreatedAt: e.now().Unix()}); err != nil {
			return err
		}
		return tx.Audit(audit.KindAgentAdded, "agent="+name)
	})
	if err != nil {
		_ = agentkey.Delete(ss)
		return explainTamper(err)
	}
	e.printf("Agent %s added (%s). It can do nothing until you grant it permissions:\n", name, ag.DID())
	e.printf("  warded agent grant %s --read CHAT --send CHAT --for 1h\n", name)
	exe := e.Exe
	if exe == "" {
		exe = "warded"
	}
	e.println("Then make your AI app start it instead of `warded serve`, for example:")
	e.printf("  claude mcp add warded -- %s agent run %s\n", exe, name)
	e.println(profile.SameUserSentence)
	return nil
}

// AgentList runs `warded agent list`.
func (e *Env) AgentList(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return usagef("agent list takes no arguments")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	if len(snap.Agents) == 0 {
		e.println("No agents. Add one with `warded agent add NAME`.")
		return nil
	}
	now, judge := e.now(), newKeyJudge(snap)
	tw := tabwriter.NewWriter(e.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tPERMISSIONS\tENDS")
	for _, a := range snap.Agents {
		if a.Status == authstore.AgentRevoked {
			fmt.Fprintf(tw, "%s\t%s\t—\trevoked %s\n", a.Name, a.Status, unixTime(a.RevokedAt).In(e.loc()).Format("2006-01-02 15:04"))
			continue
		}
		perms := agentPerms(snap, a, now)
		alive := judge.counting(perms)
		ends, what := "—", e.summary(alive)
		if end, ok := latestEnd(alive); ok {
			ends = e.ends(end)
		}
		if code, n := judge.dead(perms); n > 0 {
			what += fmt.Sprintf(" (%d more, not counting: %s)", n, notCounting(code, n))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, a.Status, what, ends)
	}
	return tw.Flush()
}

// AgentShow runs `warded agent show NAME`.
func (e *Env) AgentShow(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usagef("usage: warded agent show NAME")
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	a, ok := snap.Agent(args[0])
	if !ok {
		return fmt.Errorf("no agent named %s", args[0])
	}
	now := e.now()
	e.printf("Agent:   %s (%s)\n", a.Name, a.Status)
	e.printf("DID:     %s\n", a.DID)
	e.printf("Added:   %s\n", unixTime(a.CreatedAt).In(e.loc()).Format("2006-01-02 15:04"))
	if a.Status == authstore.AgentRevoked {
		e.printf("Revoked: %s\n", unixTime(a.RevokedAt).In(e.loc()).Format("2006-01-02 15:04"))
		return nil
	}
	perms := agentPerms(snap, a, now)
	if len(perms) == 0 {
		e.println("Permissions: none")
		return nil
	}
	e.println("Permissions:")
	judge := newKeyJudge(snap)
	// A permission that is not revoked can still count for nothing: the
	// gate refuses it.
	noteDead := func(p perm) {
		code := judge.code(authstore.LogDelegation, p.Row.Bytes)
		if code == "" {
			return
		}
		e.printf("      DOES NOT COUNT ANY MORE: %s", notCounting(code, 1))
		if snap.OwnerMode() == authstore.OwnerModeWarded && code == keylog.EKeyCompromised && heldFork(snap) == nil {
			for _, c := range againCommands(snap, []authstore.Delegation{p.Row}) {
				e.printf("; sign it again with `%s`", c)
			}
		}
		e.println()
	}
	for _, p := range perms {
		if p.Row.Kind == authstore.KindConsent {
			e.printf("  %s  accept %s for you\n", shortID(p.Row.ID), agreementLabel(snap, p.Row.Agreement))
			e.printf("      from %s %s; ends %s; must be renewed every %s\n",
				unixTime(p.Row.NotBefore).In(e.loc()).Format("2006-01-02 15:04"), originLabel(p.Row.Origin), e.ends(p.end()),
				FormatDuration(durSecs(p.MaxAge)))
			noteDead(p)
			continue
		}
		var chats []string
		for _, r := range p.Resources {
			jid := strings.TrimPrefix(r, "wa:")
			if l := e.chatLabel(r); l != jid {
				chats = append(chats, l+" ("+jid+")")
			} else {
				chats = append(chats, jid)
			}
		}
		bound := ""
		if p.Row.Agreement != "" {
			bound = ", under your agreement " + agreementLabel(snap, p.Row.Agreement)
		}
		e.printf("  %s  %s %s%s\n", shortID(p.Row.ID), verb(p.Row.Action), strings.Join(chats, ", "), bound)
		e.printf("      from %s %s; ends %s; must be renewed every %s\n",
			unixTime(p.Row.NotBefore).In(e.loc()).Format("2006-01-02 15:04"), originLabel(p.Row.Origin), e.ends(p.end()),
			FormatDuration(durSecs(p.MaxAge)))
		noteDead(p)
	}
	return nil
}

func originLabel(origin string) string {
	if origin == authstore.OriginEnrolled {
		return "(signed elsewhere)"
	}
	return "(signed here)"
}

// writeLeaves rewrites the agent's leaves file from what is held. A
// missing agent key is reported, not fatal: the relay cannot start then.
func (e *Env) writeLeaves(ctx context.Context, as *authstore.Store, name string) error {
	snap, err := as.Snapshot(ctx)
	if err != nil {
		return explainTamper(err)
	}
	a, ok := snap.Agent(name)
	if !ok {
		return nil
	}
	ag, err := agentkey.Open(e.agentSecret(name), name)
	if errors.Is(err, agentkey.ErrNoAgent) {
		e.printf("Note: the key of agent %s is not in your keychain, so its relay cannot use these permissions.\n", name)
		return nil
	}
	if err != nil {
		return err
	}
	return ag.WriteLeaves(agentkey.LeavesPath(e.DataDir, name), leavesOf(agentPerms(snap, a, e.now())), e.Rand)
}
