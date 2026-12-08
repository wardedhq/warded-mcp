//go:build darwin

package confirm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// osascriptPath is the system's osascript. It is run by absolute path,
// never looked up through PATH: whoever starts warded controls PATH (an AI
// agent with a shell, an MCP client config), and a fake osascript earlier
// in PATH would receive the dialog script, code included, on its stdin and
// could answer it without any window ever being shown.
const osascriptPath = "/usr/bin/osascript"

// dialogPathEnv is the only environment the dialog helper gets.
const dialogPathEnv = "PATH=/usr/bin:/bin:/usr/sbin:/sbin"

// helperToolAvailable: macOS always has /usr/bin/osascript.
func helperToolAvailable() bool { return true }

// nativeDialog shows a native macOS dialog through /usr/bin/osascript. The
// script, with the text and the code, is passed on stdin, never as a
// process argument.
func nativeDialog(ctx context.Context, title, body, code string) (bool, error) {
	okLabel, cancelLabel := dialogLabels(title)
	script, err := dialogScript(body+"\n\nTo continue, type the code: "+code, title, okLabel, cancelLabel)
	if err != nil {
		return false, err
	}
	cmd := osascriptCommand(ctx, script)
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return false, ctx.Err()
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return false, nil // Cancel
	case errors.As(err, &ee):
		return false, fmt.Errorf("confirm: dialog failed (osascript status %d)", ee.ExitCode())
	case err != nil:
		return false, fmt.Errorf("%w: %v", ErrDialogUnavailable, err)
	}
	return codeMatches(strings.TrimRight(out.String(), "\r\n"), code), nil
}

// osascriptCommand prepares /usr/bin/osascript (absolute path, minimal
// environment) to run a JavaScript for Automation script read from stdin.
func osascriptCommand(ctx context.Context, script string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, osascriptPath, "-l", "JavaScript")
	cmd.Env = []string{dialogPathEnv}
	cmd.Stdin = strings.NewReader(script)
	return cmd
}

// dialogScript returns a JXA script showing text with an entry field and
// two buttons. It prints the typed text and exits 0 on OK, exits 1 on
// Cancel. Every value is embedded as a JSON (hence JavaScript) string.
func dialogScript(text, title, okLabel, cancelLabel string) (string, error) {
	opts, err := json.Marshal(map[string]any{
		"defaultAnswer": "",
		"withTitle":     title,
		"buttons":       []string{cancelLabel, okLabel},
		"defaultButton": 2,
		"cancelButton":  1,
	})
	if err != nil {
		return "", err
	}
	t, err := json.Marshal(text)
	if err != nil {
		return "", err
	}
	return `ObjC.import('stdlib')
var app = Application.currentApplication()
app.includeStandardAdditions = true
app.activate()
var res
try {
  res = app.displayDialog(` + string(t) + `, ` + string(opts) + `)
} catch (e) {
  if (e.errorNumber === -128) $.exit(1)
  $.exit(2)
}
res.textReturned
`, nil
}
