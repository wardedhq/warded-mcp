//go:build unix

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// isolateStdout gives the MCP transport a private duplicate of the
// process's stdout and points file descriptor 1 at stderr, so that
// anything else writing to stdout (os.Stdout, fmt.Println in a library)
// ends up in the logs instead of the JSON-RPC stream.
func isolateStdout() (*os.File, error) {
	return isolateFDs(int(os.Stdout.Fd()), int(os.Stderr.Fd()))
}

// isolateFDs duplicates stdoutFD into a new close-on-exec descriptor,
// returned as a file, then makes stdoutFD a copy of stderrFD.
func isolateFDs(stdoutFD, stderrFD int) (*os.File, error) {
	dup, err := unix.Dup(stdoutFD)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(dup)
	if err := unix.Dup2(stderrFD, stdoutFD); err != nil {
		_ = unix.Close(dup)
		return nil, err
	}
	return os.NewFile(uintptr(dup), "mcp-stdout"), nil
}
