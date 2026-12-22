// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import "context"

// OwnerUsage and AgentUsage are the usage lines of the subcommands.
var (
	OwnerUsage = []string{
		"owner init [--did DID]            create (or pin) the identity that signs agent permissions",
		"owner show                        show the owner, this gateway's identity and the signing log",
		"owner renew                       re-sign the status that keeps permissions fresh",
		"owner log export --out FILE       copy the owner signing log off this computer",
		"owner kel import FILE             import the key events of a did:warded owner (DID-only mode)",
	}
	AgentUsage = []string{
		"agent add NAME                    create a key for an AI agent",
		"agent list | show NAME            list agents, their permissions and when they end",
		"agent grant NAME ...              let an agent read or message named chats, for a time",
		"agent enroll NAME FILE            enroll a permission signed elsewhere (DID-only mode)",
		"agent consent NAME --agreement A  let an agent accept an agreement for you",
		"agent revoke NAME                 revoke everything an agent holds, at once",
		"agent run NAME                    relay for your AI app's configuration (instead of serve)",
		"agreement add|list|remove|bundle  manage Warded agreements",
		"status add FILE                   add a revocation status signed elsewhere (DID-only mode)",
		"policy authority send|read off|preview|require   per-agent permission checks: none, recorded only, or enforced",
		"evidence export|verify            export or re-check decision records",
	}
)

// Owner runs `warded owner SUBCOMMAND`.
func (e *Env) Owner(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("usage: warded owner init|show|renew|log export|kel import")
	}
	switch args[0] {
	case "init":
		return e.OwnerInit(ctx, args[1:])
	case "show":
		return e.OwnerShow(ctx, args[1:])
	case "renew":
		return e.OwnerRenew(ctx, args[1:])
	case "log":
		if len(args) > 1 && args[1] == "export" {
			return e.OwnerLogExport(ctx, args[2:])
		}
	case "kel":
		if len(args) > 1 && args[1] == "import" {
			return e.OwnerKELImport(ctx, args[2:])
		}
	}
	return usagef("unknown owner subcommand %q", args[0])
}

// Agent runs `warded agent SUBCOMMAND`.
func (e *Env) Agent(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("usage: warded agent add|list|show|grant|enroll|consent|revoke|run")
	}
	switch args[0] {
	case "add":
		return e.AgentAdd(ctx, args[1:])
	case "list":
		return e.AgentList(ctx, args[1:])
	case "show":
		return e.AgentShow(ctx, args[1:])
	case "grant":
		return e.AgentGrant(ctx, args[1:])
	case "enroll":
		return e.AgentEnroll(ctx, args[1:])
	case "consent":
		return e.AgentConsent(ctx, args[1:])
	case "revoke":
		return e.AgentRevoke(ctx, args[1:])
	}
	return usagef("unknown agent subcommand %q", args[0])
}

// ParseOnly checks the arguments of a command without running it, so that
// argument errors are reported before a terminal or a database is needed.
func ParseOnly(cmd string, args []string) error {
	var err error
	switch cmd {
	case "agent grant":
		_, err = parseGrant(args)
	case "agent consent":
		_, err = parseConsent(args)
	case "agent revoke":
		_, err = parseRevoke(args)
	}
	return err
}
