package confirm

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// toolRunner runs a zenity-compatible helper with args, feeding stdin, and
// returns its standard output and exit code. err is set only when the
// helper could not be run at all.
type toolRunner func(ctx context.Context, args []string, stdin string) (stdout string, exitCode int, err error)

// execDialog shows body and the code in a text-info window whose content is
// read from stdin, then asks for the code in an entry window. Nothing
// sensitive is ever passed as a process argument.
func execDialog(ctx context.Context, run toolRunner, title, body, code string) (bool, error) {
	okLabel, cancelLabel := dialogLabels(title)
	text := body + "\n\nCode: " + code + "\n\nClick Continue, then type this code in the next window."
	_, rc, err := run(ctx, []string{
		"--text-info", "--title", title, "--width", "640", "--height", "560",
		"--ok-label", "Continue", "--cancel-label", cancelLabel,
	}, text)
	switch {
	case err != nil:
		return false, fmt.Errorf("%w: %v", ErrDialogUnavailable, err)
	case rc == 1:
		return false, nil
	case rc != 0:
		return false, fmt.Errorf("confirm: dialog helper exited with status %d", rc)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	out, rc, err := run(ctx, []string{
		"--entry", "--title", title,
		"--text", "Type the code shown in the previous window.",
		"--ok-label", okLabel, "--cancel-label", cancelLabel,
	}, "")
	switch {
	case err != nil:
		return false, err
	case rc == 1:
		return false, nil
	case rc != 0:
		return false, errors.New("confirm: dialog helper failed")
	}
	return codeMatches(strings.TrimRight(out, "\r\n"), code), nil
}
