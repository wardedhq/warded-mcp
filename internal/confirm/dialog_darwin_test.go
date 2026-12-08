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
