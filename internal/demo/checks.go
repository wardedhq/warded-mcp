// SPDX-License-Identifier: GPL-3.0-or-later

package demo

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/verifier"

	"github.com/wardedhq/warded-mcp/internal/evidence"
)

type mcpResult = mcp.CallToolResult

// check is one line of checks.tsv: what both reference verifiers must
// answer on one of the scenario's files.
type check struct {
	kind          string // verify or verify-request
	at            string
	owner, server string // verify-request only
	file          string // relative to the directory of the files, slash-separated
	verdict       string
	code          string // the error code, "" for none
}

// writeChecks writes checks.tsv: every agreement file and every bundle of
// the scenario, with the answer of the protocol module's verifier, for
// scripts/demo-crosscheck.sh to compare with both reference verifiers.
func (w *world) writeChecks() error {
	var b strings.Builder
	b.WriteString("# warded-demo: the answers the reference verifiers must give (scripts/demo-crosscheck.sh).\n")
	b.WriteString("# kind\tat\towner\tserver\tfile\tverdict\terror\n")
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	for _, c := range w.checks {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.kind, c.at, dash(c.owner), dash(c.server), c.file, c.verdict, dash(c.code))
	}
	return writeFile(w.path(FileChecks), []byte(b.String()))
}

// verifyAgreement verifies one of Alice's agreement files at at (RFC-0004)
// and records the check.
func (w *world) verifyAgreement(name string, at time.Time) (verifier.Result, error) {
	b, err := os.ReadFile(w.path(name))
	if err != nil {
		return verifier.Result{}, err
	}
	ts := evidence.Timestamp(at)
	res, err := verifier.Verify(b, ts)
	if err != nil {
		return verifier.Result{}, err
	}
	w.checks = append(w.checks, check{kind: "verify", at: ts, file: name, verdict: res.Verdict, code: deref(res.Error)})
	return res, nil
}

// verifyRequest verifies a request bundle at at (RFC-0007), as relying
// parties do with the expected owner and server, and records the check.
func (w *world) verifyRequest(name string, at time.Time, owner, server string) (verifier.RequestResult, error) {
	b, err := os.ReadFile(w.path(name))
	if err != nil {
		return verifier.RequestResult{}, err
	}
	ts := evidence.Timestamp(at)
	res, err := verifier.VerifyRequest(b, ts)
	if err != nil {
		return verifier.RequestResult{}, err
	}
	w.checks = append(w.checks, check{kind: "verify-request", at: ts, owner: owner, server: server, file: filepath.ToSlash(name),
		verdict: res.Verdict, code: deref(res.Error)})
	return res, nil
}

// addStatus writes dst: the bundle src with a revocation status added to
// its revocations, as a relying party who received the status does.
func (w *world) addStatus(src, dst string, status []byte) error {
	b, err := os.ReadFile(w.path(src))
	if err != nil {
		return err
	}
	v, err := canonical.Parse(b)
	if err != nil || v.Kind != canonical.KindObject {
		return fmt.Errorf("demo: %s is not a canonical JSON object", src)
	}
	sv, err := canonical.Parse(status)
	if err != nil {
		return err
	}
	revs, _ := v.Get("revocations")
	elems := slices.Clone(revs.Elems)
	// A status already held is not added twice (E_DUPLICATE_REVOCATION).
	sp, _ := sv.Get("payload")
	if !slices.ContainsFunc(elems, func(e canonical.Value) bool {
		p, _ := e.Get("payload")
		return authority.StatusID(p) == authority.StatusID(sp)
	}) {
		elems = append(elems, sv)
	}
	v.Set("revocations", canonical.Array(elems...))
	return writeFile(w.path(dst), canonical.Encode(v))
}

// checkPack records a check of every bundle of the pack: the reference
// verifiers must reproduce each decision record.
func (w *world) checkPack(pack string) error {
	entries, err := os.ReadDir(filepath.Join(pack, evidence.DirRecords))
	if err != nil {
		return err
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(pack, evidence.DirRecords, e.Name()))
		if err != nil {
			return err
		}
		rec, err := evidence.ParseRecord(b)
		if err != nil {
			return err
		}
		if rec.BundleSHA256 == "" {
			continue
		}
		file := filepath.ToSlash(filepath.Join(DirPack, evidence.DirBundles, rec.BundleSHA256+".json"))
		c := check{kind: "verify-request", at: evidence.Timestamp(rec.At), owner: rec.Owner, server: rec.Gateway, file: file,
			verdict: rec.Verdict, code: rec.Error}
		if !slices.Contains(w.checks, c) {
			w.checks = append(w.checks, c)
		}
	}
	return nil
}

// packRecord returns the file name and the record of the first record of
// the pack for tool with outcome.
func packRecord(pack, tool, outcome string) (string, evidence.Record, error) {
	entries, err := os.ReadDir(filepath.Join(pack, evidence.DirRecords))
	if err != nil {
		return "", evidence.Record{}, err
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(pack, evidence.DirRecords, e.Name()))
		if err != nil {
			return "", evidence.Record{}, err
		}
		rec, err := evidence.ParseRecord(b)
		if err == nil && rec.Tool == tool && rec.Outcome == outcome {
			return e.Name(), rec, nil
		}
	}
	return "", evidence.Record{}, fmt.Errorf("demo: no %s record of %s in the pack", outcome, tool)
}

// flipSignature changes one character of the first signature value after
// marker in b.
func flipSignature(b []byte, marker string) ([]byte, error) {
	i := bytes.Index(b, []byte(marker))
	if i < 0 {
		return nil, fmt.Errorf("demo: no %s in the bundle", marker)
	}
	j := bytes.Index(b[i:], []byte(`"value":"`))
	if j < 0 {
		return nil, errors.New("demo: no signature in the bundle")
	}
	k := i + j + len(`"value":"`) + 2
	out := bytes.Clone(b)
	if out[k] == 'A' {
		out[k] = 'B'
	} else {
		out[k] = 'A'
	}
	return out, nil
}

// changeDigit changes the last decimal digit of id in b.
func changeDigit(b []byte, id string) ([]byte, error) {
	i := bytes.Index(b, []byte(id))
	if i < 0 {
		return nil, errors.New("demo: the record does not name its request")
	}
	out := bytes.Clone(b)
	for k := i + len(id) - 1; k >= i; k-- {
		if c := out[k]; c >= '0' && c <= '9' {
			out[k] = '0' + (c-'0'+1)%10
			return out, nil
		}
	}
	return nil, errors.New("demo: no digit in the request id")
}

// chatNames returns the names of the chats a list_chats result lists.
func chatNames(res *mcp.CallToolResult) ([]string, error) {
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return nil, err
	}
	var out chatsJSON
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	var names []string
	for _, c := range out.Chats {
		names = append(names, c.Name.Untrusted)
	}
	return names, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// verdictOf renders a verdict and its code: "INVALID E_REVOKED".
func verdictOf(verdict string, code *string) string {
	if code == nil || *code == "" {
		return verdict
	}
	return verdict + " " + *code
}
