//go:build !unix

package main

import (
	"errors"
	"os"
)

// isolateStdout is not implemented on this platform: the MCP transport
// uses stdout directly.
func isolateStdout() (*os.File, error) {
	return nil, errors.New("stdout isolation is not supported on this platform")
}
