// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/authcli"
)

const modulePath = "github.com/wardedhq/warded-mcp"

// goFile is one Go file of the module, parsed for its imports only.
type goFile struct {
	dir     string // module-relative directory, slash-separated
	name    string // file name
	pkg     string // package clause
	test    bool
	imports []string
}

// moduleFiles parses every Go file of the module, whatever its build
// constraints (go/parser ignores them), outside testdata and hidden
// directories.
func moduleFiles(t *testing.T) []goFile {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []goFile
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		g := goFile{dir: filepath.ToSlash(rel), name: filepath.Base(path), pkg: f.Name.Name, test: strings.HasSuffix(path, "_test.go")}
		for _, im := range f.Imports {
			p, err := strconv.Unquote(im.Path.Value)
			if err != nil {
				return err
			}
			g.imports = append(g.imports, p)
		}
		files = append(files, g)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 50 {
		t.Fatalf("found only %d Go files: wrong module root?", len(files))
	}
	return files
}

// importGraph returns, for each package of the module (import path), the
// module packages its non-test files import.
func importGraph(files []goFile) map[string][]string {
	g := map[string][]string{}
	for _, f := range files {
		from := modulePath + "/" + f.dir
		if _, ok := g[from]; !ok {
			g[from] = nil
		}
		if f.test {
			continue
		}
		for _, im := range f.imports {
			if strings.HasPrefix(im, modulePath+"/") && !slices.Contains(g[from], im) {
				g[from] = append(g[from], im)
			}
		}
	}
	return g
}

// reachable returns the packages reachable from root, with the path that
// reaches each one.
func reachable(g map[string][]string, root string) map[string][]string {
	seen := map[string][]string{root: {root}}
	queue := []string{root}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		for _, q := range g[p] {
			if _, ok := seen[q]; !ok {
				seen[q] = append(slices.Clone(seen[p]), q)
				queue = append(queue, q)
			}
		}
	}
	return seen
}

// TestImportGraph enforces the import rules of per-agent permissions:
//   - nothing reachable from the server side (mcpserver, gate, relay,
//     authstore, agentkey, evidence, profile) imports ownerkey or authcli,
//     and neither do the files of `warded serve` and `warded agent run`
//     (the binary links that code for the terminal commands; runtime tests
//     check that serve and the relay never open the owner key);
//   - cmd/warded does not import demo;
//   - every import outside the module and the standard library comes from
//     a module that go.mod required before M5, or from the protocol module
//     (test files included: no test-only modules either).
func TestImportGraph(t *testing.T) {
	files := moduleFiles(t)
	g := importGraph(files)
	forbidden := []string{modulePath + "/internal/ownerkey", modulePath + "/internal/ownerkey/recovery",
		modulePath + "/internal/authcli"}
	checked := 0
	for _, r := range []string{"mcpserver", "gate", "relay", "authstore", "agentkey", "evidence", "profile"} {
		root := modulePath + "/internal/" + r
		if _, ok := g[root]; !ok {
			continue // not written yet: the rule applies as soon as it is
		}
		checked++
		for p, path := range reachable(g, root) {
			if slices.Contains(forbidden, p) {
				t.Errorf("%s reaches %s: %s", root, p, strings.Join(path, " -> "))
			}
		}
	}
	if checked < 4 {
		t.Fatalf("only %d server-side packages found", checked)
	}
	// `warded serve` and `warded agent run` share the binary with the
	// terminal commands, which link that code: their own files import none
	// of it (runtime tests check what they open).
	commandFiles := 0
	for _, f := range files {
		if f.dir != "cmd/warded" || f.test || f.name != "serve.go" && f.name != "agentrun.go" {
			continue
		}
		commandFiles++
		for _, im := range f.imports {
			if slices.Contains(forbidden, im) {
				t.Errorf("cmd/warded/%s imports %s", f.name, im)
			}
		}
	}
	if commandFiles != 2 {
		t.Fatalf("found %d of the files of serve and agent run", commandFiles)
	}
	// The relay never opens the database: it holds the agent's key only.
	for p, path := range reachable(g, modulePath+"/internal/relay") {
		for _, db := range []string{"internal/store", "internal/authstore", "internal/audit", "internal/policy"} {
			if p == modulePath+"/"+db {
				t.Errorf("the relay reaches %s: %s", p, strings.Join(path, " -> "))
			}
		}
	}
	if p, ok := reachable(g, modulePath+"/cmd/warded")[modulePath+"/internal/demo"]; ok {
		t.Errorf("cmd/warded imports demo: %s", strings.Join(p, " -> "))
	}

	allowed := append(slices.Clone(directRequires), protocolModule)
	for _, f := range files {
		for _, im := range f.imports {
			first, _, _ := strings.Cut(im, "/")
			if !strings.Contains(first, ".") || im == modulePath || strings.HasPrefix(im, modulePath+"/") {
				continue // standard library or this module
			}
			if !slices.ContainsFunc(allowed, func(m string) bool { return im == m || strings.HasPrefix(im, m+"/") }) {
				t.Errorf("%s (%s) imports %s, from a module outside the allowed set", f.dir, f.pkg, im)
			}
		}
	}
}

// TestGateImports enforces the "may import" rules of the gate, of the
// record codec and of the relay: the gate imports only the authority
// store, the audit log, the profile, the chat identifiers, the record
// codec, the protocol and the standard library; evidence only the
// authority store, the protocol and the standard library; the relay only
// the agent key, the profile, the chat identifiers, the protocol and the
// standard library. The gate's test fixtures (gatetest) are imported by
// tests only.
func TestGateImports(t *testing.T) {
	allowed := map[string][]string{
		"internal/gate":     {"internal/authstore", "internal/audit", "internal/profile", "internal/chatid", "internal/evidence"},
		"internal/evidence": {"internal/authstore"},
		"internal/relay":    {"internal/agentkey", "internal/profile", "internal/chatid"},
	}
	seen := map[string]bool{}
	for _, f := range moduleFiles(t) {
		for _, im := range f.imports {
			if im == modulePath+"/internal/gate/gatetest" && !f.test {
				t.Errorf("%s (%s) imports the test fixtures %s", f.dir, f.pkg, im)
			}
		}
		allow, ok := allowed[f.dir]
		if !ok || f.test {
			continue
		}
		seen[f.dir] = true
		for _, im := range f.imports {
			first, _, _ := strings.Cut(im, "/")
			switch {
			case !strings.Contains(first, "."):
				// standard library
			case strings.HasPrefix(im, protocolModule+"/"):
			case strings.HasPrefix(im, modulePath+"/") && slices.Contains(allow, strings.TrimPrefix(im, modulePath+"/")):
			default:
				t.Errorf("%s imports %s", f.dir, im)
			}
		}
	}
	if len(seen) != len(allowed) {
		t.Fatalf("checked %v, want every one of %v", seen, allowed)
	}
}

// TestImportGraphDetects checks the checker on a synthetic graph.
func TestImportGraphDetects(t *testing.T) {
	g := map[string][]string{
		"a": {"b"},
		"b": {"c"},
		"c": nil,
	}
	if p, ok := reachable(g, "a")["c"]; !ok || strings.Join(p, ">") != "a>b>c" {
		t.Fatalf("reachable: %v %v", p, ok)
	}
	if _, ok := reachable(g, "b")["a"]; ok {
		t.Fatal("reachable follows edges backwards")
	}
}

// TestNoWhatsAppInNewNames: no binary, package or command name contains
// "WhatsApp" (descriptions may).
func TestNoWhatsAppInNewNames(t *testing.T) {
	bad := func(s string) bool { return strings.Contains(strings.ToLower(s), "whatsapp") }
	for _, f := range moduleFiles(t) {
		if bad(f.pkg) || bad(f.dir) {
			t.Errorf("package %s in %s", f.pkg, f.dir)
		}
	}
	bins, err := os.ReadDir(filepath.Join("..", "..", "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bins {
		if bad(b.Name()) {
			t.Errorf("binary %s", b.Name())
		}
	}
	for _, c := range commands() {
		if bad(c.name) {
			t.Errorf("command %s", c.name)
		}
	}
	for _, l := range append(slices.Clone(authcli.OwnerUsage), authcli.AgentUsage...) {
		// The command words come before the first double space.
		name, _, _ := strings.Cut(l, "  ")
		if bad(name) {
			t.Errorf("subcommand %q", name)
		}
	}
}
