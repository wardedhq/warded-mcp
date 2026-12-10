// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/authcli"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// Per-agent permission commands (warded/0.7 resource delegations). They
// are the only way authority enters warded: no MCP tool can obtain,
// change, enroll or revoke it.

// platformSecret opens a platform credential-store item. Tests replace it,
// so that no test can open a real keychain item.
var platformSecret = keystore.NewSecretFor

// secretFor opens the credential-store item of a variable-length secret
// (owner and agent keys).
func (c *cli) secretFor(account string) keystore.SecretStore {
	if c.secretStore == nil {
		return platformSecret(account)
	}
	return c.secretStore(account)
}

// confirmCodeLead shows a random code after lead and requires the human to
// retype it ("<lead>, type the code NNNN: ").
func (c *cli) confirmCodeLead(lead string) error {
	code, err := randomCode()
	if err != nil {
		return err
	}
	got, err := c.prompt(fmt.Sprintf("%s, type the code %s: ", lead, code))
	if err != nil {
		return err
	}
	if got != code {
		return errors.New("code did not match; nothing was changed")
	}
	return nil
}

// offerCode is confirmCodeLead where an empty answer skips.
func (c *cli) offerCode(lead string) (bool, error) {
	code, err := randomCode()
	if err != nil {
		return false, err
	}
	got, err := c.prompt(fmt.Sprintf("%s, type the code %s (or press Enter to skip): ", lead, code))
	if err != nil {
		return false, err
	}
	switch got {
	case "":
		return false, nil
	case code:
		return true, nil
	}
	return false, errors.New("code did not match; nothing more was changed")
}

// authEnv returns the environment of the per-agent permission commands.
func (c *cli) authEnv(e *env) *authcli.Env {
	ctx := context.Background()
	exe, err := os.Executable()
	if err != nil {
		exe = ""
	}
	return &authcli.Env{
		Exe:             exe,
		Out:             c.out,
		Now:             c.clock,
		Loc:             c.loc,
		Rand:            c.random(),
		Secret:          c.secretFor,
		DataDir:         e.paths.DataDir,
		PlatformDefault: e.paths.IsPlatformDefault(),
		Store:           e.st,
		Audit:           e.audit,
		Master:          e.master,
		PolicyKey:       e.policyKey,
		Approve:         c.approveTitled,
		ConfirmCode:     c.confirmCodeLead,
		OfferCode:       c.offerCode,
		Secrets:         &cliSecrets{c: c},
		Fault:           c.fault,
		ChatName: func(jid string) string {
			ch, err := e.st.GetChat(ctx, jid)
			if err != nil {
				return ""
			}
			return ch.Name
		},
		Aliases: func(jid string) []string {
			if other, ok := lidPairs(ctx, e.st.DB)[jid]; ok {
				return []string{other}
			}
			return nil
		},
		FindChats: func(name string) []string { return chatsNamed(ctx, e.st, name) },
	}
}

// chatsNamed returns the identifiers of the chats whose name is exactly name.
func chatsNamed(ctx context.Context, st *store.Store, name string) []string {
	if name == "" {
		return nil
	}
	chats, err := st.ListChats(ctx, store.ListChatsOpts{Query: name, Limit: 200})
	if err != nil {
		return nil
	}
	var out []string
	for _, ch := range chats {
		if ch.Name == name && !slices.Contains(out, ch.JID) {
			out = append(out, ch.JID)
		}
	}
	return out
}

// runAuth opens the install and runs fn with the permission commands'
// environment. Every such command needs a terminal.
func (c *cli) runAuth(ctx context.Context, fn func(*authcli.Env) error) error {
	if err := c.requireTerminal(); err != nil {
		return err
	}
	e, err := c.openEnv(ctx)
	if err != nil {
		return err
	}
	defer e.close()
	return authErr(fn(c.authEnv(e)))
}

// authErr maps the usage errors of authcli to this command's.
func authErr(err error) error {
	if err != nil && authcli.IsUsage(err) {
		return usageError{msg: err.Error()}
	}
	return err
}

func cmdOwner(ctx context.Context, c *cli, args []string) error {
	if len(args) == 0 {
		return usagef("missing owner subcommand; one of:\n  %s", strings.Join(authcli.OwnerUsage, "\n  "))
	}
	// Argument errors do not need a terminal.
	if err := authcli.ParseOnly("owner "+args[0], args[1:]); err != nil {
		return authErr(err)
	}
	return c.runAuth(ctx, func(a *authcli.Env) error { return a.Owner(ctx, args) })
}

func cmdAgent(ctx context.Context, c *cli, args []string) error {
	if len(args) == 0 {
		return usagef("missing agent subcommand; one of:\n  %s", strings.Join(authcli.AgentUsage, "\n  "))
	}
	if args[0] == "run" {
		// Started by an AI app: no terminal, no database.
		return cmdAgentRun(ctx, c, args[1:])
	}
	switch args[0] {
	case "grant", "consent", "revoke":
		// Argument errors do not need a terminal.
		if err := authcli.ParseOnly("agent "+args[0], args[1:]); err != nil {
			return authErr(err)
		}
	}
	return c.runAuth(ctx, func(a *authcli.Env) error { return a.Agent(ctx, args) })
}

// cmdEvidence runs `warded evidence export|verify`. verify reads only the
// pack: no database, no key, no terminal needed.
func cmdEvidence(ctx context.Context, c *cli, args []string) error {
	if len(args) == 0 {
		return usagef("missing evidence subcommand: export or verify")
	}
	switch args[0] {
	case "verify":
		code, err := authcli.EvidenceVerify(c.out, c.loc, args[1:])
		if err != nil {
			return authErr(err)
		}
		if code != exitOK {
			return exitStatus{code: code, err: errors.New("the pack was not fully reproduced (see above)")}
		}
		return nil
	case "export":
		return c.runAuth(ctx, func(a *authcli.Env) error { return a.EvidenceExport(ctx, args[1:]) })
	}
	return usagef("unknown evidence subcommand %q: export or verify", args[0])
}

func cmdAgreement(ctx context.Context, c *cli, args []string) error {
	return c.runAuth(ctx, func(a *authcli.Env) error { return a.Agreement(ctx, args) })
}

func cmdStatusAdd(ctx context.Context, c *cli, args []string) error {
	return c.runAuth(ctx, func(a *authcli.Env) error { return a.StatusAdd(ctx, args) })
}

func cmdPolicyAuthority(ctx context.Context, c *cli, args []string) error {
	return c.runAuth(ctx, func(a *authcli.Env) error { return a.PolicyAuthority(ctx, args) })
}
