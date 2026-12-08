// Command warded is a secure-by-default MCP server for WhatsApp.
//
// Run `warded setup` once in a terminal, then let your MCP client start
// `warded serve` over stdio. Policy changes are made only with `warded policy`
// from a real terminal.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, newOSCLI(), os.Args[1:])
	stop()
	os.Exit(code)
}
