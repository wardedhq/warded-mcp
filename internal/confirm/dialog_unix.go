//go:build !darwin && !windows

package confirm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// trustedToolDirs are the only directories a dialog helper is taken from.
var trustedToolDirs = []string{"/usr/bin", "/bin", "/usr/local/bin"}

// helperToolAvailable reports whether a trusted dialog helper is installed.
func helperToolAvailable() bool { return findDialogTool() != "" }

// nativeDialog runs the zenity-compatible helper directly instead of
// through zenity.Entry, which would put the whole summary (recipient,
// number, message text) and the code on the helper's command line, where
// every local user can read it (ps, /proc/<pid>/cmdline).
func nativeDialog(ctx context.Context, title, body, code string) (bool, error) {
	tool := findDialogTool()
	if tool == "" {
		return false, fmt.Errorf("%w: install zenity (or qarma/matedialog) in /usr/bin", ErrDialogUnavailable)
	}
	return execDialog(ctx, execRunner(tool), title, body, code)
}

// findDialogTool mirrors zenity's lookup order, but only in root-owned
// system directories, never through PATH (see findTrustedTool).
func findDialogTool() string {
	return findTrustedTool(trustedToolDirs, []string{"qarma", "zenity", "matedialog"})
}

// dialogEnvKeys are the only variables passed to the dialog helper: what a
// GUI program needs to reach the user's display and session bus. Loader
// and toolkit variables (LD_PRELOAD, GTK_MODULES, GTK_PATH, QT_PLUGIN_PATH,
// GIO_EXTRA_MODULES...) are dropped, so whoever started warded cannot
// load code into the helper that sees the code.
var dialogEnvKeys = []string{
	"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
	"XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "HOME", "LANG", "LANGUAGE", "LC_ALL", "LC_MESSAGES", "LC_CTYPE",
}

// dialogEnv returns the helper's environment built from getenv.
func dialogEnv(getenv func(string) string) []string {
	env := []string{"PATH=/usr/bin:/bin"}
	for _, k := range dialogEnvKeys {
		if v := getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func execRunner(tool string) toolRunner {
	return func(ctx context.Context, args []string, stdin string) (string, int, error) {
		cmd := exec.CommandContext(ctx, tool, args...)
		cmd.Env = dialogEnv(os.Getenv)
		cmd.Stdin = strings.NewReader(stdin)
		var out bytes.Buffer
		cmd.Stdout = &out
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.String(), ee.ExitCode(), nil
		}
		if err != nil {
			return "", -1, err
		}
		return out.String(), 0, nil
	}
}

func showSecretDialog(ctx context.Context, title, body, secret string) (bool, error) {
	tool := findDialogTool()
	if tool == "" {
		return false, fmt.Errorf("%w: install zenity (or qarma/matedialog) in /usr/bin", ErrDialogUnavailable)
	}
	return execShowSecret(ctx, execRunner(tool), title, body, secret)
}

func enterSecretDialog(ctx context.Context, title, body string) (string, bool, error) {
	tool := findDialogTool()
	if tool == "" {
		return "", false, fmt.Errorf("%w: install zenity (or qarma/matedialog) in /usr/bin", ErrDialogUnavailable)
	}
	return execEnterSecret(ctx, execRunner(tool), title, body)
}
