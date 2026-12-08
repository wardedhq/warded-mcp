package logx

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/rs/zerolog"
)

// ParseLevel maps a level name to a zerolog level. Empty or unknown names
// yield the default, warn.
func ParseLevel(level string) zerolog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "trace":
		return zerolog.TraceLevel
	case "debug":
		return zerolog.DebugLevel
	case "info":
		return zerolog.InfoLevel
	case "warn", "warning":
		return zerolog.WarnLevel
	case "error":
		return zerolog.ErrorLevel
	case "fatal":
		return zerolog.FatalLevel
	case "panic":
		return zerolog.PanicLevel
	case "disabled", "off", "none":
		return zerolog.Disabled
	default:
		return zerolog.WarnLevel
	}
}

func newLogger(w io.Writer, level string) zerolog.Logger {
	if w == nil {
		w = io.Discard
	}
	lvl := ParseLevel(level)
	l := zerolog.New(RedactingWriter(w)).Level(lvl).With().Timestamp().Logger()
	if lvl <= zerolog.DebugLevel {
		l.Warn().Msg("debug logging enabled: logs may include metadata about your WhatsApp activity; do not share them")
	}
	return l
}

// redactKey is the HMAC key behind Redact and Digest. It starts as a
// random per-process key (identifiers can then be correlated within one
// run only) and is replaced by a per-install key derived from the master
// key through SetKey.
var redactKey atomic.Pointer[[]byte]

func init() {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("logx: no randomness for the redaction key")
	}
	redactKey.Store(&k)
}

// SetKey sets the secret key used by Redact and Digest (derive it with
// keystore.SubKey(master, "log")). Without a secret, a phone-number JID
// could be recovered from its hash by enumerating the number range.
func SetKey(key []byte) {
	if len(key) == 0 {
		return
	}
	k := append([]byte(nil), key...)
	redactKey.Store(&k)
}

func mac(purpose, data string) []byte {
	m := hmac.New(sha256.New, *redactKey.Load())
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write([]byte(data))
	return m.Sum(nil)
}

func redact(id string) string {
	return hex.EncodeToString(mac("warded-log", id))[:10]
}

// Digest returns a keyed, purpose-separated 16-hex-digit digest of data
// (e.g. of a message text for the audit log). Like Redact it cannot be
// checked against guesses without the key.
func Digest(purpose, data string) string {
	return hex.EncodeToString(mac("warded-digest/"+purpose, data))[:16]
}

// jidRe matches WhatsApp JIDs (user, device, LID, group, broadcast...) and
// '+'-prefixed phone numbers anywhere in a log line.
var jidRe = regexp.MustCompile(`[0-9A-Za-z._:\-]+@(?:s\.whatsapp\.net|c\.us|g\.us|lid|hosted\.lid|hosted|broadcast|newsletter|bot|msgr|interop)\b|\+[0-9][0-9 ]{5,18}[0-9]`)

// RedactingWriter wraps w so that every JID or '+'-prefixed phone number
// in what is written (including whatsmeow's own log lines and error texts)
// is replaced by its Redact hash.
func RedactingWriter(w io.Writer) io.Writer { return redactingWriter{w} }

type redactingWriter struct{ w io.Writer }

func (r redactingWriter) Write(p []byte) (int, error) {
	out := jidRe.ReplaceAllFunc(p, func(m []byte) []byte {
		return []byte("<redacted:" + redact(string(m)) + ">")
	})
	if _, err := r.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}
