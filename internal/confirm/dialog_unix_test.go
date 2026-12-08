//go:build !darwin && !windows

package confirm

import (
	"strings"
	"testing"
)

// Regression: the dialog helper inherited the caller's environment, so
// LD_PRELOAD or GTK_MODULES could load code into the process that is
// handed the code.
func TestDialogEnvDropsLoaderVariables(t *testing.T) {
	env := map[string]string{
		"DISPLAY": ":0", "LD_PRELOAD": "/tmp/evil.so", "GTK_MODULES": "evil",
		"PATH": "/tmp/evil", "LD_LIBRARY_PATH": "/tmp", "GTK_PATH": "/tmp", "QT_PLUGIN_PATH": "/tmp",
	}
	got := strings.Join(dialogEnv(func(k string) string { return env[k] }), "\n")
	for _, bad := range []string{"LD_", "GTK_", "QT_", "/tmp"} {
		if strings.Contains(got, bad) {
			t.Errorf("helper environment contains %q: %q", bad, got)
		}
	}
	if !strings.Contains(got, "DISPLAY=:0") || !strings.Contains(got, "PATH=/usr/bin:/bin") {
		t.Errorf("helper environment lacks DISPLAY or a fixed PATH: %q", got)
	}
}
