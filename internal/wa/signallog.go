package wa

import signallog "go.mau.fi/libsignal/logger"

// libsignal (used by whatsmeow for end-to-end decryption) logs through a
// package-level logger whose default implementation prints with
// fmt.Println, that is to stdout. In `warded serve`, stdout is the MCP
// JSON-RPC stream: a decryption warning (stale session, bad MAC), which any
// WhatsApp user can trigger by sending a malformed message, would inject a
// non-JSON line into it. warded installs a logger that discards these
// diagnostics (they can also carry identifiers); whatsmeow reports the
// failures itself through warded's stderr logger.
type discardSignalLogger struct{}

func (discardSignalLogger) Debug(string, string)   {}
func (discardSignalLogger) Info(string, string)    {}
func (discardSignalLogger) Warning(string, string) {}
func (discardSignalLogger) Error(string, string)   {}
func (discardSignalLogger) Configure(string)       {}

func init() {
	var l signallog.Loggable = discardSignalLogger{}
	signallog.Setup(&l)
}
