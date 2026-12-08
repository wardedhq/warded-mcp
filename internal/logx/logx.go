// Package logx configures logging. Logs go to stderr only (stdout carries
// MCP JSON-RPC), default level warn, and never contain message bodies, keys
// or raw JIDs: use Redact for identifiers.
package logx

import (
	"io"

	"github.com/rs/zerolog"
)

// New returns a logger writing to w at level (debug enables whatsmeow debug
// logs and prints a privacy warning).
func New(w io.Writer, level string) zerolog.Logger { return newLogger(w, level) }

// Redact returns a short keyed hash (HMAC-SHA256 under the key given to
// SetKey) of an identifier (JID, phone number) suitable for logs. Every
// logger built by New also redacts JIDs found in its output.
func Redact(id string) string { return redact(id) }
