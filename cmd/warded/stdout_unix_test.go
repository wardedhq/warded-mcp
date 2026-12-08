//go:build unix

package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// Regression: writes to stdout by a dependency went into the MCP stream.
func TestIsolateFDs(t *testing.T) {
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	mcpOut, err := isolateFDs(int(outW.Fd()), int(errW.Fd()))
	if err != nil {
		t.Skip("not supported here:", err)
	}
	_, _ = outW.Write([]byte("stray library output\n")) // what fmt.Println would do
	_, _ = mcpOut.Write([]byte(`{"jsonrpc":"2.0"}` + "\n"))
	_ = outW.Close()
	_ = mcpOut.Close()
	_ = errW.Close()
	gotOut, _ := io.ReadAll(outR)
	gotErr, _ := io.ReadAll(errR)
	if string(gotOut) != `{"jsonrpc":"2.0"}`+"\n" {
		t.Errorf("MCP stream = %q", gotOut)
	}
	if !strings.Contains(string(gotErr), "stray library output") {
		t.Errorf("stray output not redirected to stderr: %q", gotErr)
	}
}
