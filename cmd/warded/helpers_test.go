package main

import (
	"io"
	"regexp"
)

func ioPipe() (*io.PipeReader, *io.PipeWriter) { return io.Pipe() }

// codeEcho plays the human: when the code prompt is written, it types the
// code back on the pipe.
type codeEcho struct {
	w     io.Writer
	reply *io.PipeWriter
}

var codeRe = regexp.MustCompile(`type the code (\d{4})`)

func (c *codeEcho) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if m := codeRe.FindSubmatch(p); m != nil {
		go func() { _, _ = c.reply.Write(append(m[1], '\n')) }()
	}
	return n, err
}
