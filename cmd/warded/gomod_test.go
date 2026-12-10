// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"os"
	"path/filepath"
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
		if strings.Contains(spec, "// indirect") {
			indirect = append(indirect, fields[0])
		} else {
			direct = append(direct, fields[0])
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return direct, indirect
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
