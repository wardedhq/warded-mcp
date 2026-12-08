//go:build unix

package confirm

import (
	"os"
	"path/filepath"
	"testing"
)

// Regression: dialog helpers were found through PATH (exec.LookPath), so a
// fake "zenity" earlier in PATH received the code on its stdin.
func TestFindTrustedToolIgnoresUserDirs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "true"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if got := findTrustedTool([]string{dir}, []string{"true"}); got != "" {
		t.Fatalf("user-writable tool accepted: %q", got)
	}
	sys := ""
	for _, d := range []string{"/usr/bin", "/bin"} {
		if trustedFile(filepath.Join(d, "true")) {
			sys = d
			break
		}
	}
	if sys == "" {
		t.Skip("no root-owned true(1) on this system")
	}
	if got := findTrustedTool([]string{dir, sys}, []string{"true"}); got != filepath.Join(sys, "true") {
		t.Fatalf("got %q, want the system tool", got)
	}
	if got := findTrustedTool([]string{dir}, []string{"definitely-not-a-tool"}); got != "" {
		t.Fatalf("got %q", got)
	}
}
