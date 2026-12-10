// SPDX-License-Identifier: GPL-3.0-or-later

// Command warded-demo runs the offline scenario of per-agent permissions
// (Warded) and prints its transcript: a fake messaging backend, in-memory
// keychain items, keys from fixed seeds and a fixed clock, so that every
// run prints the same transcript. It never touches a real keychain,
// dialog, network or messaging account. See docs/demo.md.
//
//	warded-demo                 print the transcript
//	warded-demo --out DIR       also keep the scenario's files in DIR (new or empty)
//	warded-demo --check         compare the transcript with the expected one
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/demo"
)

func main() {
	// The demo clock is UTC; every time in the transcript is shown in it.
	time.Local = time.UTC
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("warded-demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	check := fs.Bool("check", false, "compare the transcript with the expected one (internal/demo/testdata/transcript.golden) instead of printing it")
	out := fs.String("out", "", "keep the scenario's files (agreements, revocation status, bundles, evidence pack, checks.tsv) in `DIR`, a new or empty directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: warded-demo [--check] [--out DIR]")
		return 2
	}
	var buf bytes.Buffer
	if err := demo.Run(ctx, demo.Options{Out: &buf, Dir: *out}); err != nil {
		fmt.Fprintln(stderr, "warded-demo:", err)
		return 1
	}
	if *check {
		if err := compare(buf.Bytes(), demo.Golden); err != nil {
			fmt.Fprintln(stderr, "warded-demo: the transcript differs from the expected one:", err)
			return 1
		}
		fmt.Fprintln(stdout, "warded-demo: the transcript is the expected one.")
		return 0
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		fmt.Fprintln(stderr, "warded-demo:", err)
		return 1
	}
	return 0
}

// compare reports the first line where got differs from want.
func compare(got, want []byte) error {
	if bytes.Equal(got, want) {
		return nil
	}
	g, w := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	for i := 0; i < len(g) || i < len(w); i++ {
		var gl, wl string
		if i < len(g) {
			gl = g[i]
		}
		if i < len(w) {
			wl = w[i]
		}
		if gl != wl {
			return fmt.Errorf("line %d:\n  got:  %q\n  want: %q", i+1, gl, wl)
		}
	}
	return errors.New("the files differ in their last line ending")
}
