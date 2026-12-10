// Package mcpserver exposes warded over MCP (stdio only).
//
// Tools: list_chats, get_messages, search_messages (read-only, filtered by
// the read policy) and send_message (only when the policy enables writing;
// every call goes through human confirmation). No tool reads or changes the
// policy, pairs devices or exports data.
package mcpserver

import (
	"context"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog"
	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// Deps are the server's collaborators.
type Deps struct {
	Store     *store.Store
	WA        wa.Client // may be nil or disconnected: read tools still work
	Confirmer *confirm.Confirmer
	Audit     *audit.Log
	// Policy returns the current policy (re-read on each call so CLI
	// changes apply without restart).
	Policy  func(ctx context.Context) (policy.Policy, error)
	Log     zerolog.Logger
	Version string
	// Transport, when set, replaces the stdin/stdout transport. warded
	// serve passes a private duplicate of the original stdout so that no
	// stray write to os.Stdout by a dependency can corrupt the JSON-RPC
	// stream.
	Transport mcp.Transport
	// Gate checks the calls that per-agent permissions gate (require mode
	// only). When the policy requires signed requests and Gate is nil,
	// every gated call is refused.
	Gate *gate.Gate
	// Now is the gateway clock that requests are verified at; nil means
	// time.Now.
	Now func() time.Time
}

// Run serves MCP over stdin/stdout (or d.Transport) until ctx is done or
// the client disconnects. Nothing else may write to stdout.
func Run(ctx context.Context, d Deps) error { return run(ctx, d) }
