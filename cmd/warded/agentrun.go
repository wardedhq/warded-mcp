// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/relay"
)

// agentRunStart starts the gateway that `warded agent run` fronts: this
// executable's `serve`, with the same environment. Tests replace it with
// an in-process server.
var agentRunStart = func(c *cli) (*relay.Child, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return startProcess(c.errOut, exe, "serve")
}

// startProcess starts exe with args, its standard error passed through to
// stderr, as the child of a relay.
func startProcess(stderr io.Writer, exe string, args ...string) (*relay.Child, error) {
	cmd := exec.Command(exe, args...)
	cmd.Stderr = stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &relay.Child{Stdin: in, Stdout: out, Wait: cmd.Wait, Signal: cmd.Process.Signal}, nil
}

// cmdAgentRun runs `warded agent run NAME`: the relay of agent NAME, which
// an AI app starts instead of `warded serve`. It needs no terminal. It
// loads the agent's key and nothing else: never the owner key or the
// master key, and it never opens the database (the `serve` it starts
// does, as always).
func cmdAgentRun(_ context.Context, c *cli, args []string) error {
	if len(args) != 1 {
		return usagef("usage: warded agent run NAME")
	}
	name := args[0]
	if !keystore.ValidAgentName(name) {
		return usagef("%q is not a valid agent name", name)
	}
	p, err := resolvePaths()
	if err != nil {
		return err
	}
	ag, err := agentkey.Open(c.secretFor(keystore.AgentAccountFor(p.DataDir, p.IsPlatformDefault(), name)), name)
	if errors.Is(err, agentkey.ErrNoAgent) {
		return fmt.Errorf("agent %s does not exist or was revoked", name)
	}
	if err != nil {
		return fmt.Errorf("load the key of agent %s: %w", name, err)
	}
	// The process ends when the gateway does: signals go to it (it shuts
	// down cleanly), and the relay then exits with its status.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	err = relay.Run(relay.Config{
		Agent:      ag,
		LeavesPath: agentkey.LeavesPath(p.DataDir, name),
		Start:      func() (*relay.Child, error) { return agentRunStart(c) },
		In:         c.in,
		Out:        c.out,
		Log:        c.errOut,
		Signals:    sigs,
		Now:        c.clock,
		Rand:       c.random(),
	})
	var ee *relay.ExitError
	if errors.As(err, &ee) {
		code := exitError
		var xe *exec.ExitError
		if errors.As(ee.Err, &xe) && xe.ExitCode() > 0 {
			code = xe.ExitCode()
		}
		return exitStatus{code: code, err: err}
	}
	return err
}
