// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/profile"
)

// bannedWords are the words per-agent permissions are never described
// with (the copy rule): they are least authority, expiry and revocation,
// and a decision record is a declaration next to signed bytes.
var bannedWords = regexp.MustCompile(`(?i)isolat|proof that the gateway enforced|proves that the gateway enforced`)

// sameUserDocs must quote profile.SameUserSentence verbatim.
var sameUserDocs = []string{
	"README.md", "THREAT_MODEL.md",
	"docs/authority.md", "docs/profile.md", "docs/EVIDENCE.md", "docs/demo.md",
}

// copyExempt are the texts allowed to contain a banned word, with why.
var copyExempt = map[string]string{
	// Messages older than per-agent permissions, about the MCP transport's
	// file descriptor, not about agents.
	"stdout isolation is not supported on this platform": "cmd/warded/stdout_other.go",
	"cannot isolate stdout; using it directly for MCP":   "cmd/warded/serve.go",
}

// moduleRoot returns the module's root directory.
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at %s: %v", root, err)
	}
	return root
}

// quoteMarker is a Markdown quote marker at the start of a line.
var quoteMarker = regexp.MustCompile(`(?m)^[ \t]*>[ \t]?`)

// oneLine drops Markdown quote markers and collapses every run of white
// space into one space.
func oneLine(s string) string {
	return strings.Join(strings.Fields(quoteMarker.ReplaceAllString(s, "")), " ")
}

// banned returns the banned words in text, once the same-user sentence
// is taken out.
func banned(text string) []string {
	return bannedWords.FindAllString(strings.ReplaceAll(oneLine(text), profile.SameUserSentence, ""), -1)
}

// TestCopyRuleDocs: the docs, the scripts and the demo transcript never
// use a banned word outside the same-user sentence, and the docs that
// describe per-agent permissions quote that sentence verbatim.
func TestCopyRuleDocs(t *testing.T) {
	root := moduleRoot(t)
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".md", ".sh", ".txt", ".golden":
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, f)
		rel = filepath.ToSlash(rel)
		found[rel] = true
		text := string(b)
		if rel == "CONTRIBUTING.md" {
			// It states the rule, quoting the words.
			text = strings.NewReplacer("`isolation`", "", "`proof that the gateway enforced`", "").Replace(text)
		}
		if w := banned(text); len(w) > 0 {
			t.Errorf("%s uses %q (the copy rule: only inside the same-user sentence)", rel, w)
		}
	}
	for _, want := range []string{"README.md", "internal/demo/testdata/transcript.golden", "scripts/demo-crosscheck.sh"} {
		if !found[want] {
			t.Errorf("%s was not scanned", want)
		}
	}
	for _, doc := range sameUserDocs {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(doc)))
		if err != nil {
			t.Error(err)
			continue
		}
		if !strings.Contains(oneLine(string(b)), profile.SameUserSentence) {
			t.Errorf("%s does not quote the same-user sentence verbatim", doc)
		}
	}
}

// TestCopyRuleStrings: no string literal of the module's code (the CLI's
// messages, the gateway's texts, the evidence pack's README) uses a banned
// word, except within the same-user sentence.
func TestCopyRuleStrings(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(node ast.Node) bool {
			lit, ok := node.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Errorf("%s: %v", fset.Position(lit.Pos()), err)
				return true
			}
			n++
			if _, ok := copyExempt[s]; ok {
				return true
			}
			if strings.Contains(profile.SameUserSentence, s) {
				return true // a part of the sentence itself
			}
			if w := banned(s); len(w) > 0 {
				t.Errorf("%s: %q uses %q", fset.Position(lit.Pos()), s, w)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 1000 {
		t.Fatalf("scanned only %d string literals", n)
	}
}

// TestCopyRuleDetects checks the checker.
func TestCopyRuleDetects(t *testing.T) {
	for _, tc := range []struct {
		text string
		bad  bool
	}{
		{profile.SameUserSentence, false},
		{"> " + strings.Replace(profile.SameUserSentence, " least ", "\n> least ", 1), false},
		{"Per-agent permissions give Isolation.", true},
		{"agents run isolated", true},
		{"A record is proof that the gateway enforced the grant.", true},
		{"A record is a declaration.", false},
	} {
		if got := len(banned(tc.text)) > 0; got != tc.bad {
			t.Errorf("%q: banned %v, want %v", tc.text, got, tc.bad)
		}
	}
}

// mdLink is a Markdown link target: a relative path, an anchor, or both.
var mdLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// slug returns the anchor GitHub gives a heading.
func slug(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(heading)) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		}
	}
	return b.String()
}

// anchors returns the anchors of the headings of a Markdown file.
func anchors(t *testing.T, path string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a := map[string]bool{}
	fence := false
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "```") {
			fence = !fence
		}
		if !fence && strings.HasPrefix(l, "#") {
			a[slug(strings.TrimLeft(l, "#"))] = true
		}
	}
	return a
}

// TestDocLinks: every relative link of the docs names a file that exists
// and, with an anchor, a heading of that file.
func TestDocLinks(t *testing.T) {
	root := moduleRoot(t)
	docs, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"README.md", "THREAT_MODEL.md", "SECURITY.md", "CONTRIBUTING.md"} {
		docs = append(docs, filepath.Join(root, f))
	}
	checked := 0
	for _, doc := range docs {
		b, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range mdLink.FindAllStringSubmatch(string(b), -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			file, anchor, _ := strings.Cut(target, "#")
			path := doc
			if file != "" {
				path = filepath.Join(filepath.Dir(doc), filepath.FromSlash(file))
				if _, err := os.Stat(path); err != nil {
					t.Errorf("%s: link to %s: %v", filepath.Base(doc), target, err)
					continue
				}
			}
			if anchor != "" && strings.HasSuffix(path, ".md") && !anchors(t, path)[anchor] {
				t.Errorf("%s: link to %s: no such heading", filepath.Base(doc), target)
			}
			checked++
		}
	}
	if checked < 20 {
		t.Fatalf("checked only %d links", checked)
	}
}

// TestEvidenceDocLimits: docs/EVIDENCE.md says what a record does not
// show (RFC-0007 §11.8): that the gateway acted on its decision, that a
// request was executed only once, and, unless the verdict is VALID, who
// signed the request (a record's agent is the issuer the request names).
func TestEvidenceDocLimits(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(moduleRoot(t), "docs", "EVIDENCE.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := oneLine(string(b))
	for _, want := range []string{
		"the issuer the request names (`p.issuer`), or null if the request could not be read. Only a VALID verdict establishes that this key signed the request",
		"**That the gateway acted on its decision, or executed a request only once.**",
		"Single use rests on the gateway's own records, which no verifier can check",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/EVIDENCE.md does not say %q", want)
		}
	}
}
