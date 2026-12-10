// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded-mcp/internal/demo"
)

func TestMain(m *testing.M) {
	time.Local = time.UTC // as main does
	os.Exit(m.Run())
}

func runDemo(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestRun: the transcript, --check, --out, and usage errors.
func TestRun(t *testing.T) {
	code, out, errOut := runDemo(t)
	if code != 0 || out != string(demo.Golden) || errOut != "" {
		t.Fatalf("plain run: exit %d, stderr %q, transcript equal to the golden: %v", code, errOut, out == string(demo.Golden))
	}

	dir := filepath.Join(t.TempDir(), "files")
	code, out, errOut = runDemo(t, "--check", "--out", dir)
	if code != 0 || out != "warded-demo: the transcript is the expected one.\n" || errOut != "" {
		t.Fatalf("--check: exit %d, %q, %q", code, out, errOut)
	}
	for _, f := range []string{demo.FileChecks, demo.FileAccepted, demo.FileSendRevoked, filepath.Join(demo.DirPack, "README.txt")} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("--out: %v", err)
		}
	}
	// The files are never overwritten.
	code, _, errOut = runDemo(t, "--out", dir)
	if code != 1 || !strings.Contains(errOut, "not empty") {
		t.Fatalf("--out into a full directory: exit %d, %q", code, errOut)
	}

	for _, args := range [][]string{{"extra"}, {"--nope"}, {"--out"}} {
		if code, _, errOut := runDemo(t, args...); code != 2 || errOut == "" {
			t.Errorf("%q: exit %d, %q", args, code, errOut)
		}
	}
}

// TestCompare: the first differing line is reported.
func TestCompare(t *testing.T) {
	if err := compare([]byte("a\nb\n"), []byte("a\nb\n")); err != nil {
		t.Fatal(err)
	}
	err := compare([]byte("a\nb\nc\n"), []byte("a\nB\nc\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2:") || !strings.Contains(err.Error(), `"B"`) {
		t.Fatalf("%v", err)
	}
	if err := compare([]byte("a\n"), []byte("a\nb\n")); err == nil || !strings.Contains(err.Error(), "line 2:") {
		t.Fatalf("%v", err)
	}
	if err := compare([]byte("a\r\n"), []byte("a\n")); err == nil {
		t.Fatal("a CR not reported")
	}
}
