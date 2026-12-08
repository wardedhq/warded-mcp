package confirm

import (
	"context"
	"crypto/subtle"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

func newConfirmer() *Confirmer {
	return &Confirmer{dialog: zenityDialog, now: time.Now}
}

// dialogAvailable reports whether a native dialog can be shown at all. On
// Linux and other Unixes it needs a display server and one of the helper
// programs (qarma, zenity, matedialog) installed in a root-owned system
// directory; on macOS and Windows it is always available.
func dialogAvailable() error {
	switch runtime.GOOS {
	case "darwin", "windows":
		return nil
	}
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return fmt.Errorf("%w: no DISPLAY or WAYLAND_DISPLAY", ErrDialogUnavailable)
	}
	if !helperToolAvailable() {
		return fmt.Errorf("%w: install zenity (or qarma/matedialog) in /usr/bin", ErrDialogUnavailable)
	}
	return nil
}

// DialogAvailable reports (nil) whether a native dialog can be shown on
// this machine, or why not (an error wrapping ErrDialogUnavailable).
func DialogAvailable() error { return dialogAvailable() }

// dialogLabels returns the OK and Cancel button labels for a dialog title.
func dialogLabels(title string) (ok, cancel string) {
	if title == DialogTitle {
		return "Send", "Don't send"
	}
	return "Approve", "Cancel"
}

// zenityDialog shows body and asks the human to retype code. Only an exact
// match of the typed code counts as acceptance.
func zenityDialog(ctx context.Context, title, body, code string) (bool, error) {
	if err := dialogAvailable(); err != nil {
		return false, err
	}
	return nativeDialog(ctx, title, body, code)
}

func codeMatches(entry, code string) bool {
	entry = strings.TrimSpace(entry)
	return code != "" && subtle.ConstantTimeCompare([]byte(entry), []byte(code)) == 1
}
