//go:build darwin

package confirm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression: the dialog program was looked up through PATH, so a process
// controlling warded's environment could put a fake osascript first, read
// the code from the script on its stdin and approve without any window.
func TestOsascriptIgnoresPATH(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "osascript")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ncat >/dev/null\necho 000000\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DYLD_INSERT_LIBRARIES", filepath.Join(dir, "evil.dylib"))

	const code = "424242"
	script, err := dialogScript("body\n\nTo continue, type the code: "+code, DialogTitle, "Send", "Don't send")
	if err != nil {
		t.Fatal(err)
	}
	cmd := osascriptCommand(context.Background(), script)
	if cmd.Path != "/usr/bin/osascript" {
		t.Fatalf("dialog program = %q, want /usr/bin/osascript", cmd.Path)
	}
	if strings.Join(cmd.Env, "\n") != dialogPathEnv {
		t.Fatalf("dialog environment inherited from the caller: %q", cmd.Env)
	}
	if strings.Contains(strings.Join(cmd.Args, " "), code) {
		t.Fatalf("code in argv: %q", cmd.Args)
	}
}

// The secret dialogs put the secret in the script, which goes on stdin:
// never on osascript's command line.
func TestSecretScriptOnStdin(t *testing.T) {
	const secret = "WR1-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-YZA2"
	script, err := secretScript("Recovery code 1 of 3\n\n"+secret, "warded", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, secret) || !strings.Contains(script, WrittenDownLabel) ||
		strings.Contains(script, "defaultAnswer") {
		t.Fatalf("show script: %s", script)
	}
	entry, err := secretScript("Type recovery code 1 of 3", "warded", true)
	if err != nil || !strings.Contains(entry, `"hiddenAnswer":true`) || !strings.Contains(entry, "res.textReturned") {
		t.Fatalf("entry script: %v %s", err, entry)
	}
	cmd := osascriptCommand(context.Background(), script)
	if strings.Contains(strings.Join(cmd.Args, " "), secret) || strings.Join(cmd.Env, "\n") != dialogPathEnv {
		t.Fatalf("secret in argv or environment: %q %q", cmd.Args, cmd.Env)
	}
}
