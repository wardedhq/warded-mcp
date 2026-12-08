// Package paths resolves where warded keeps its configuration and data.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Paths holds the directories warded uses. Both are created with mode 0700.
type Paths struct {
	// ConfigDir holds non-sensitive settings (config.toml).
	ConfigDir string
	// DataDir holds the encrypted database and the instance lock.
	DataDir string
}

// Default returns the platform default locations, overridable with the
// WARDED_HOME environment variable (both dirs then live under it).
func Default() (Paths, error) {
	if home := os.Getenv("WARDED_HOME"); home != "" {
		return Paths{ConfigDir: home, DataDir: filepath.Join(home, "data")}, nil
	}
	return Platform()
}

// Platform returns the platform default locations, ignoring WARDED_HOME.
func Platform() (Paths, error) {
	cfg, err := os.UserConfigDir()
	if err != nil {
		return Paths{}, fmt.Errorf("locate user config dir: %w", err)
	}
	base := filepath.Join(cfg, "warded")
	return Paths{ConfigDir: base, DataDir: filepath.Join(base, "data")}, nil
}

// Ensure creates both directories with mode 0700 and tightens them if they
// already exist with looser permissions.
func (p Paths) Ensure() error {
	for _, d := range []string{p.ConfigDir, p.DataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return fmt.Errorf("chmod %s: %w", d, err)
		}
	}
	return nil
}

// DB is the encrypted SQLite database (WhatsApp session, messages, policy, audit).
func (p Paths) DB() string { return filepath.Join(p.DataDir, "warded.db") }

// Lock is the single-instance lock file.
func (p Paths) Lock() string { return filepath.Join(p.DataDir, "warded.lock") }

// InUse is the "database in use" lock: every server holds it shared while
// the database is open; reset, logout and setup take it exclusively.
func (p Paths) InUse() string { return filepath.Join(p.DataDir, "warded.inuse") }

// IsPlatformDefault reports whether p's data directory is the platform
// default one (not moved with WARDED_HOME), comparing canonical paths.
func (p Paths) IsPlatformDefault() bool {
	def, err := Platform()
	if err != nil {
		return false
	}
	return Canonical(p.DataDir) == Canonical(def.DataDir)
}

// Canonical returns one spelling for every way of naming the directory dir:
// absolute, cleaned, with symbolic links resolved (/tmp and /private/tmp,
// a symlinked home) and, on case-insensitive file systems, each component
// spelled with its on-disk case. For a path that does not exist (yet), it
// returns the cleaned absolute path.
func Canonical(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	abs = filepath.Clean(abs)
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs
	}
	return onDiskCase(filepath.Clean(real))
}

// onDiskCase rewrites every component of the existing absolute path p with
// the name stored in its parent directory when p's spelling differs only
// in letter case (case-insensitive file systems: macOS, Windows).
func onDiskCase(p string) string {
	vol := filepath.VolumeName(p)
	sep := string(filepath.Separator)
	cur := vol + sep
	for _, part := range strings.Split(strings.Trim(p[len(vol):], sep), sep) {
		if part == "" {
			continue
		}
		name := part
		if entries, err := os.ReadDir(cur); err == nil {
			var folded []string
			exact := false
			for _, e := range entries {
				if e.Name() == part {
					exact = true
					break
				}
				if strings.EqualFold(e.Name(), part) {
					folded = append(folded, e.Name())
				}
			}
			if !exact && len(folded) == 1 {
				name = folded[0]
			}
		}
		cur = filepath.Join(cur, name)
	}
	return cur
}

// Config is the non-sensitive TOML settings file.
func (p Paths) Config() string { return filepath.Join(p.ConfigDir, "config.toml") }
