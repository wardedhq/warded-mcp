package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/wardedhq/warded-mcp/internal/authcli"
)

// Exit codes.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// usageError makes run exit with exitUsage.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{msg: fmt.Sprintf(format, a...)} }

// exitStatus makes run exit with code (the status of the gateway that
// `warded agent run` fronted, or of `evidence verify`).
type exitStatus struct {
	code int
	err  error
}

func (e exitStatus) Error() string { return e.err.Error() }

func (e exitStatus) Unwrap() error { return e.err }

type command struct {
	name    string
	args    string
	summary string
	run     func(ctx context.Context, c *cli, args []string) error
}

func commands() []command {
	return []command{
		{"serve", "", "run the MCP server over stdio (started by your MCP client)", cmdServe},
		{"setup", "", "first-time setup: create the key, pair WhatsApp (terminal only)", cmdSetup},
		{"policy", "<subcommand>", "show or change the security policy (changes: terminal only)", cmdPolicy},
		{"chats", "[query]", "list chats and their IDs to build allowlists (terminal only)", cmdChats},
		{"status", "", "show configuration and health (no message contents)", cmdStatus},
		{"audit", "[n]", "show the last n audit log entries (terminal only)", cmdAudit},
		{"owner", "<subcommand>", "the identity that signs agent permissions (terminal only)", cmdOwner},
		{"agent", "<subcommand>", "AI agent keys and their permissions (terminal only, except agent run)", cmdAgent},
		{"agreement", "<subcommand>", "Warded agreements your agents may accept or act under (terminal only)", cmdAgreement},
		{"evidence", "<subcommand>", "export or re-check the gateway's decision records", cmdEvidence},
		{"logout", "", "unlink this device from WhatsApp (terminal only)", cmdLogout},
		{"reset", "", "delete the database and the master key (terminal only)", cmdReset},
		{"version", "", "print the version", cmdVersion},
		{"help", "", "show this help", nil},
	}
}

func lookupCommand(name string) (command, bool) {
	for _, c := range commands() {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "warded %s - a secure-by-default MCP server for WhatsApp\n\n", version)
	fmt.Fprintln(w, "Usage: warded <command> [arguments]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	for _, c := range commands() {
		name := c.name
		if c.args != "" {
			name += " " + c.args
		}
		fmt.Fprintf(w, "  %-22s %s\n", name, c.summary)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Policy subcommands:")
	for _, l := range policyUsageLines {
		fmt.Fprintf(w, "  warded policy %s\n", l)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Per-agent permissions (optional; off unless you turn them on):")
	for _, l := range append(slices.Clone(authcli.OwnerUsage), authcli.AgentUsage...) {
		fmt.Fprintf(w, "  %s\n", l)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "With no command and a non-terminal stdin, warded runs `serve`.")
}

// run dispatches args and returns the process exit code.
func run(ctx context.Context, c *cli, args []string) int {
	if len(args) == 0 {
		if c.stdinTTY {
			// A human typed `warded`: show help rather than speaking JSON-RPC.
			printUsage(c.errOut)
			return exitUsage
		}
		args = []string{"serve"}
	}
	name := args[0]
	switch name {
	case "help", "-h", "-help", "--help":
		printUsage(c.out)
		return exitOK
	case "-v", "-version", "--version":
		name = "version"
	}
	cmd, ok := lookupCommand(name)
	if !ok || cmd.run == nil {
		fmt.Fprintf(c.errOut, "warded: unknown command %q\n\n", name)
		printUsage(c.errOut)
		return exitUsage
	}
	err := cmd.run(ctx, c, args[1:])
	if err == nil {
		return exitOK
	}
	fmt.Fprintf(c.errOut, "warded %s: %v\n", name, err)
	var ue usageError
	if errors.As(err, &ue) {
		return exitUsage
	}
	var es exitStatus
	if errors.As(err, &es) && es.code != exitOK {
		return es.code
	}
	return exitError
}

func cmdVersion(_ context.Context, c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("version takes no arguments")
	}
	fmt.Fprintf(c.out, "warded %s\n", version)
	return nil
}
