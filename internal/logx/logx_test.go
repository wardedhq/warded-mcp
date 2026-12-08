package logx

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func TestParseLevel(t *testing.T) {
	tests := []struct {
		in   string
		want zerolog.Level
	}{
		{"", zerolog.WarnLevel},
		{"bogus", zerolog.WarnLevel},
		{"debug", zerolog.DebugLevel},
		{"DEBUG", zerolog.DebugLevel},
		{" info ", zerolog.InfoLevel},
		{"warn", zerolog.WarnLevel},
		{"warning", zerolog.WarnLevel},
		{"error", zerolog.ErrorLevel},
		{"trace", zerolog.TraceLevel},
		{"off", zerolog.Disabled},
	}
	for _, tt := range tests {
		if got := ParseLevel(tt.in); got != tt.want {
			t.Errorf("ParseLevel(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestNewJSONWithTimestampAndLevel(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "")
	l.Info().Msg("hidden")
	if buf.Len() != 0 {
		t.Fatalf("info logged at default warn level: %q", buf.String())
	}
	l.Warn().Str("k", "v").Msg("shown")
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("not JSON: %v (%q)", err, buf.String())
	}
	if rec["level"] != "warn" || rec["message"] != "shown" || rec["k"] != "v" {
		t.Errorf("unexpected record: %v", rec)
	}
	if _, ok := rec["time"]; !ok {
		t.Errorf("missing timestamp: %v", rec)
	}
}

func TestNewInvalidLevelIsWarn(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "loud")
	if got := l.GetLevel(); got != zerolog.WarnLevel {
		t.Fatalf("level = %v, want warn", got)
	}
}

func TestNewDebugWarnsAboutPrivacy(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "debug")
	if l.GetLevel() != zerolog.DebugLevel {
		t.Fatalf("level = %v", l.GetLevel())
	}
	if !bytes.Contains(buf.Bytes(), []byte("debug logging enabled")) {
		t.Errorf("no privacy warning: %q", buf.String())
	}
}

func TestRedact(t *testing.T) {
	id := "15550000001@s.whatsapp.net"
	a, b := Redact(id), Redact(id)
	if a != b {
		t.Fatalf("not stable: %q vs %q", a, b)
	}
	if !regexp.MustCompile(`^[0-9a-f]{10}$`).MatchString(a) {
		t.Fatalf("bad format: %q", a)
	}
	if a == Redact("15550000002@s.whatsapp.net") {
		t.Fatalf("collision on distinct ids")
	}
	if bytes.Contains([]byte(a), []byte("1555")) {
		t.Fatalf("leaks id: %q", a)
	}
	// Regression: the hash is keyed, so it is not the public, enumerable
	// SHA-256 of the identifier.
	sum := sha256.Sum256([]byte("warded-log:" + id))
	if unkeyed := hex.EncodeToString(sum[:])[:10]; a == unkeyed {
		t.Fatalf("Redact is the unkeyed hash %q", a)
	}
}

func TestSetKeyChangesRedactAndDigest(t *testing.T) {
	id := "15550000001@s.whatsapp.net"
	SetKey(bytes.Repeat([]byte{1}, 32))
	a, da := Redact(id), Digest("audit-text", "ok")
	SetKey(bytes.Repeat([]byte{2}, 32))
	b, db := Redact(id), Digest("audit-text", "ok")
	if a == b || da == db {
		t.Fatalf("output does not depend on the key")
	}
	SetKey(bytes.Repeat([]byte{1}, 32))
	if Redact(id) != a || Digest("audit-text", "ok") != da {
		t.Fatalf("not stable for a given key")
	}
	if Digest("audit-text", "ok") == Digest("other", "ok") {
		t.Fatalf("digest purposes not separated")
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(da) {
		t.Fatalf("bad digest format %q", da)
	}
}

// Regression: whatsmeow's own warn/error lines (and error texts) carry raw
// JIDs; the logger must redact them.
func TestLoggerRedactsJIDs(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "")
	l.Warn().Str("component", "whatsmeow").Msg("Error decrypting message 3EB0AA from 15550000001:3@s.whatsapp.net in 120363000000000001@g.us")
	l.Warn().Msg("No LID found for 15550000002@s.whatsapp.net / 99990000000001@lid, phone +1 555 000 0003")
	l.Error().Err(errors.New("send to 15550000004@s.whatsapp.net failed")).Msg("send failed")
	out := buf.String()
	for _, leak := range []string{"15550000001", "120363000000000001", "15550000002", "99990000000001", "555 000 0003", "15550000004"} {
		if strings.Contains(out, leak) {
			t.Errorf("log leaks %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "<redacted:") || !strings.Contains(out, "3EB0AA") {
		t.Errorf("unexpected output:\n%s", out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Errorf("redaction broke JSON: %v (%q)", err, line)
		}
	}
}
