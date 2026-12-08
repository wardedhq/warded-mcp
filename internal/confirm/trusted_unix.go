//go:build unix

package confirm

import (
	"os"
	"path/filepath"
	"syscall"
)

// trustedToolDirs are the only directories a dialog helper is taken from.
var trustedToolDirs = []string{"/usr/bin", "/bin", "/usr/local/bin"}

// findTrustedTool returns the first names[i] found in dirs (in that order
// of preference) that is a regular executable file which, like every
// directory above it, is owned by root and not writable by group or
// others. The caller's PATH is never consulted: whoever starts warded
// controls it, and a fake helper would receive the code on its stdin.
func findTrustedTool(dirs, names []string) string {
	for _, n := range names {
		for _, d := range dirs {
			if p := filepath.Join(d, n); trustedFile(p) {
				return p
			}
		}
	}
	return ""
}

func trustedFile(p string) bool {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	fi, err := os.Stat(real)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 || !rootOwnedReadOnly(fi) {
		return false
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		fi, err := os.Stat(dir)
		if err != nil || !rootOwnedReadOnly(fi) {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

// rootOwnedReadOnly reports a file owned by root that neither its group
// nor others may write.
func rootOwnedReadOnly(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}
