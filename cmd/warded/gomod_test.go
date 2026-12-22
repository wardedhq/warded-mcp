// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// directRequires are the direct module requirements before M5. M5 adds
// only the stdlib-only Warded protocol module; any other new runtime
// module needs its own pull request and justification.
var directRequires = []string{
	"github.com/gofrs/flock",
	"github.com/keybase/go-keychain",
	"github.com/mdp/qrterminal/v3",
	"github.com/modelcontextprotocol/go-sdk",
	"github.com/ncruces/go-sqlite3",
	"github.com/ncruces/zenity",
	"github.com/pelletier/go-toml/v2",
	"github.com/rs/zerolog",
	"github.com/zalando/go-keyring",
	"go.mau.fi/libsignal",
	"go.mau.fi/whatsmeow",
	"golang.org/x/sys",
	"golang.org/x/term",
	"google.golang.org/protobuf",
}

// protocolModule is the Warded protocol reference module.
const protocolModule = "github.com/wardedhq/warded/protocol"

// goModRequires returns the direct and indirect module paths required by
// the module's go.mod.
func goModRequires(t *testing.T) (direct, indirect []string) {
	direct, indirect, _ = goModRequirements(t)
	return direct, indirect
}

// goModRequirements returns the direct and indirect module paths required
// by the module's go.mod, and the version of each.
func goModRequirements(t *testing.T) (direct, indirect []string, versions map[string]string) {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	inBlock := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		var spec string
		switch {
		case line == "require (":
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case inBlock:
			spec = line
		case strings.HasPrefix(line, "require "):
			spec = strings.TrimPrefix(line, "require ")
		default:
			continue
		}
		fields := strings.Fields(spec)
		if len(fields) < 2 {
			continue
		}
		if versions == nil {
			versions = map[string]string{}
		}
		versions[fields[0]] = fields[1]
		if strings.Contains(spec, "// indirect") {
			indirect = append(indirect, fields[0])
		} else {
			direct = append(direct, fields[0])
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return direct, indirect, versions
}

// TestGoModRequireSet checks that the direct requirements are those of the
// build before M5 plus the Warded protocol module.
func TestGoModRequireSet(t *testing.T) {
	direct, indirect := goModRequires(t)
	want := append(slices.Clone(directRequires), protocolModule)
	slices.Sort(want)
	slices.Sort(direct)
	if !slices.Equal(direct, want) {
		t.Errorf("direct requirements:\n  got  %v\n  want %v", direct, want)
	}
	if slices.Contains(indirect, protocolModule) {
		t.Error("the protocol module is required as indirect")
	}
}

// TestCIProtocolCommit checks that the commit of wardedhq/warded the CI
// cross-check checks out (WARDED_COMMIT in .github/workflows/ci.yml) is
// the one go.mod pins, when go.mod pins a pseudo-version: it ends with
// the commit's first 12 hex digits. A release version vX.Y.Z names the
// commit through the tag protocol/vX.Y.Z, which the CI job checks.
func TestCIProtocolCommit(t *testing.T) {
	ci, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s+WARDED_COMMIT: ([0-9a-f]+)\s*$`).FindAllSubmatch(ci, -1)
	if len(m) != 1 || (len(m[0][1]) != 40 && len(m[0][1]) != 64) {
		t.Fatalf("ci.yml must set WARDED_COMMIT once, to a full commit hash: %q", m)
	}
	commit := string(m[0][1])
	_, _, versions := goModRequirements(t)
	pin := versions[protocolModule]
	pseudo := regexp.MustCompile(`[.-][0-9]{14}-([0-9a-f]{12})$`).FindStringSubmatch(pin)
	switch {
	case pseudo != nil:
		if pseudo[1] != commit[:12] {
			t.Errorf("go.mod pins %s, ci.yml checks out %s", pin, commit)
		}
	case !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`).MatchString(pin):
		t.Errorf("go.mod pins %q, neither a pseudo-version nor a release of the protocol module", pin)
	}
}
