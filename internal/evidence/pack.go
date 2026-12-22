// SPDX-License-Identifier: GPL-3.0-or-later

package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

// An evidence pack is a directory anyone can check without warded's
// database or keys:
//
//	README.txt                    what the pack is and is not
//	pins.json                     {"owner", "gateway", "agents"}: declarations of the install
//	records/NNNN-<hex>.json       decision records, in order (<hex>: the record id without "sha256:")
//	bundles/<sha256>.json         the exact bytes each decision was verified on
//	audit.jsonl                   the send.* outcome entries of the records (declarations)
//	args/<hex>.json               disclosed arguments objects (only when asked for)
const (
	FileReadme  = "README.txt"
	FilePins    = "pins.json"
	DirRecords  = "records"
	DirBundles  = "bundles"
	FileAudit   = "audit.jsonl"
	DirArgs     = "args"
	idPrefix    = "sha256:"
	maxPackFile = 16 << 20
)

// Texts printed by the commands that write and check packs.
const (
	// ExportWarning is printed by every export.
	ExportWarning = "The pack names chats (phone numbers, group IDs) from permissions and requests. It contains no message text."
	// Footer ends every check of a pack.
	Footer = "Times, outcomes and completeness are the gateway's declarations; only the bundle bytes are signed. " +
		"A revocation added later can make these results INVALID."
	// RetroLabel labels the results of a check with added statuses.
	RetroLabel = "retroactive check: not what the gateway held at the time"
)

// Readme is the README.txt of a pack.
const Readme = `This is a warded evidence pack: the decisions a warded gateway made on
requests signed by AI agents, with the exact bytes each decision was
verified on.

What it is:
- records/: one decision record per file (warded-mcp.decision version 1).
  A record is the gateway's declaration: its time, outcome and
  completeness are not signed by anyone.
- bundles/: the request bundles (RFC-0007), byte for byte as the gateway
  verified them. Their signatures are the agents' and the owner's.
- pins.json: the owner and gateway identities this install had pinned when
  the pack was made (declarations).
- audit.jsonl: the gateway's audit entries on the outcome of each message
  (declarations).
- args/: arguments objects the owner chose to disclose, if any.

What it is not: a record of everything the gateway did, or of what was
delivered. It does not show that the gateway acted on its decisions, nor
that a request was executed only once. A record's agent is the issuer the
request names: only a VALID result shows that this key signed it. A
revocation published later can make a result INVALID.
Records with mode preview were not enforced: the call ran under off-mode
rules whatever the verdict.

How to check it:
- warded evidence verify DIR
- with the reference verifiers, for each bundle:
  warded-verify verify-request --at <record at> --owner <owner> --server <gateway> bundles/<file>
  node interop/ts-verifier/src/cli.ts verify-request --at <record at> --owner <owner> --server <gateway> bundles/<file>
`

// Pins are the identities an install had pinned when it made a pack, and
// the names of its agents (all declarations).
type Pins struct {
	Owner   string            `json:"owner"`
	Gateway string            `json:"gateway"`
	Agents  map[string]string `json:"agents,omitempty"` // DID → name
}

// Pack is the content of an evidence pack.
type Pack struct {
	Pins    Pins
	Records [][]byte                   // canonical record bytes, in order
	Bundles map[string][]byte          // lowercase hex SHA-256 → bytes
	Audit   [][]byte                   // one JSON object per line
	Args    map[string]canonical.Value // record id → disclosed arguments object
}

// FileID returns the file name part of a record id: its hex digest.
func FileID(recordID string) string { return strings.TrimPrefix(recordID, idPrefix) }

// WritePack writes p to dir, which must not exist or be empty. Files are
// readable by their owner only.
func WritePack(dir string, p Pack) error {
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s is not empty: name a new directory", dir)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, d := range []string{dir, filepath.Join(dir, DirRecords), filepath.Join(dir, DirBundles)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	write := func(name string, b []byte) error {
		return os.WriteFile(filepath.Join(dir, name), b, 0o600)
	}
	if err := write(FileReadme, []byte(Readme)); err != nil {
		return err
	}
	pins, err := json.MarshalIndent(p.Pins, "", "  ")
	if err != nil {
		return err
	}
	if err := write(FilePins, append(pins, '\n')); err != nil {
		return err
	}
	for i, r := range p.Records {
		// An inconsistent record is written as it is: checking the pack
		// reports it.
		rec, err := ParseRecord(r)
		if err != nil && !errors.Is(err, ErrInconsistent) {
			return err
		}
		if err := write(filepath.Join(DirRecords, fmt.Sprintf("%04d-%s.json", i+1, FileID(rec.ID()))), r); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(p.Bundles))
	for k := range p.Bundles {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if err := write(filepath.Join(DirBundles, k+".json"), p.Bundles[k]); err != nil {
			return err
		}
	}
	var audit bytes.Buffer
	for _, l := range p.Audit {
		audit.Write(l)
		audit.WriteByte('\n')
	}
	if err := write(FileAudit, audit.Bytes()); err != nil {
		return err
	}
	if len(p.Args) > 0 {
		if err := os.MkdirAll(filepath.Join(dir, DirArgs), 0o700); err != nil {
			return err
		}
		for id, a := range p.Args {
			if err := write(filepath.Join(DirArgs, FileID(id)+".json"), canonical.Encode(a)); err != nil {
				return err
			}
		}
	}
	return nil
}

// VerifyOptions are the options of Verify.
type VerifyOptions struct {
	// Owner and Server replace the pins of the pack ("": the pins).
	Owner, Server string
	// AddStatuses are signed revocation status envelopes added to every
	// bundle for a retroactive check.
	AddStatuses [][]byte
}

// Check is the check of one record of a pack.
type Check struct {
	File     string // records/<name>
	Record   Record // zero when the record is unreadable
	RecordID string
	// Problems say why the record is not reproduced (none: reproduced).
	Problems []string
	// Result is VerifyRequest's result on the bundle at the record's time,
	// nil when there is no bundle to verify.
	Result *verifier.RequestResult
	// Inconsistent: the record's mode and outcome contradict each other
	// (Record.Consistent); it is not checked further.
	Inconsistent bool
	// PinMismatch: the result's owner or server differs from the pins.
	PinMismatch bool
	// Uncompared: there was no owner pin to compare the result with.
	Uncompared bool
	// Args is set when arguments were disclosed: whether the bundle with
	// them gives args "verified" and an otherwise identical result.
	Args *bool
	// Retro is the result with the added statuses (VerifyOptions).
	Retro *verifier.RequestResult
}

// Reproduced reports whether the check found nothing wrong.
func (c Check) Reproduced() bool { return len(c.Problems) == 0 }

// Report is the check of a pack.
type Report struct {
	Pins          Pins
	Owner, Server string // compared with (the pins or the options)
	Checks        []Check
}

// Exit codes of a check (consistent with warded-verify).
const (
	ExitOK             = 0
	ExitNotReproduced  = 1
	ExitPinnedMismatch = 3
)

// ExitCode returns 3 when an executed record's owner or server differs
// from the pins, else 1 when something was not reproduced or a record is
// inconsistent, else 0. A preview record (outcome observed) never gives 3:
// nothing was executed on its decision.
func (r Report) ExitCode() int {
	code := ExitOK
	for _, c := range r.Checks {
		if c.PinMismatch && c.Record.Outcome == OutcomeExecuted {
			return ExitPinnedMismatch
		}
		if !c.Reproduced() || (c.Args != nil && !*c.Args) {
			code = ExitNotReproduced
		}
	}
	return code
}

func readSmall(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxPackFile {
		return nil, fmt.Errorf("%s is not a regular file of at most 16 MiB", path)
	}
	return os.ReadFile(path)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// withMembers returns the bundle bytes with args set and statuses added.
// A status the bundle already holds (the same status_id) is not added
// again: the verifier refuses a bundle that holds one twice
// (E_DUPLICATE_REVOCATION), and a decision made after a revocation was
// verified with it already.
func withMembers(b []byte, args *canonical.Value, statuses [][]byte) ([]byte, error) {
	v, err := canonical.Parse(b)
	if err != nil || v.Kind != canonical.KindObject {
		return nil, errors.New("the bundle is not a canonical JSON object")
	}
	if args != nil {
		v.Set("args", *args)
	}
	if len(statuses) > 0 {
		revs, _ := v.Get("revocations")
		elems := slices.Clone(revs.Elems)
		held := map[string]bool{}
		for _, e := range elems {
			if p, ok := e.Get("payload"); ok {
				held[authority.StatusID(p)] = true
			}
		}
		for _, s := range statuses {
			sv, err := canonical.Parse(s)
			if err != nil {
				return nil, fmt.Errorf("an added status is not canonical JSON: %w", err)
			}
			if p, ok := sv.Get("payload"); ok {
				id := authority.StatusID(p)
				if held[id] {
					continue
				}
				held[id] = true
			}
			elems = append(elems, sv)
		}
		v.Set("revocations", canonical.Array(elems...))
	}
	return canonical.Encode(v), nil
}

// sameResult compares the members of two results that disclosing the
// arguments must not change.
func sameResult(a, b verifier.RequestResult) bool {
	return a.Verdict == b.Verdict && deref(a.Error) == deref(b.Error) && deref(a.RequestID) == deref(b.RequestID) &&
		deref(a.Owner) == deref(b.Owner) && deref(a.Server) == deref(b.Server) && deref(a.Agent) == deref(b.Agent) &&
		deref(a.Action) == deref(b.Action) && deref(a.Resource) == deref(b.Resource)
}

// Verify checks the pack in dir: each record against its file name and
// its bundle's SHA-256, then VerifyRequest on the bundle at the record's
// time, compared with the record and with the pins.
func Verify(dir string, opts VerifyOptions) (Report, error) {
	var rep Report
	raw, err := readSmall(filepath.Join(dir, FilePins))
	if err != nil {
		return rep, fmt.Errorf("%s is not an evidence pack: %w", dir, err)
	}
	if err := json.Unmarshal(raw, &rep.Pins); err != nil {
		return rep, fmt.Errorf("%s: %w", FilePins, err)
	}
	rep.Owner, rep.Server = rep.Pins.Owner, rep.Pins.Gateway
	if opts.Owner != "" {
		rep.Owner = opts.Owner
	}
	if opts.Server != "" {
		rep.Server = opts.Server
	}
	entries, err := os.ReadDir(filepath.Join(dir, DirRecords))
	if err != nil {
		return rep, fmt.Errorf("%s is not an evidence pack: %w", dir, err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		c := Check{File: DirRecords + "/" + name}
		rep.Checks = append(rep.Checks, checkRecord(dir, name, c, rep, opts))
	}
	return rep, nil
}

func checkRecord(dir, name string, c Check, rep Report, opts VerifyOptions) Check {
	problem := func(format string, a ...any) Check {
		c.Problems = append(c.Problems, fmt.Sprintf(format, a...))
		return c
	}
	b, err := readSmall(filepath.Join(dir, DirRecords, name))
	if err != nil {
		return problem("unreadable: %v", err)
	}
	rec, err := ParseRecord(b)
	switch {
	case errors.Is(err, ErrInconsistent):
		c.Record, c.RecordID, c.Inconsistent = rec, rec.ID(), true
		return problem("%s", strings.TrimPrefix(err.Error(), ErrInconsistent.Error()+": "))
	case err != nil:
		return problem("not a decision record of version 1")
	}
	c.Record, c.RecordID = rec, rec.ID()
	if _, hexID, ok := strings.Cut(strings.TrimSuffix(name, ".json"), "-"); !ok || hexID != FileID(c.RecordID) {
		problem("the record's id does not match its file name")
	}
	if rec.BundleSHA256 == "" {
		return c // a declaration only: no bundle was built
	}
	bundle, err := readSmall(filepath.Join(dir, DirBundles, rec.BundleSHA256+".json"))
	if err != nil {
		return problem("its bundle is missing")
	}
	sum := sha256.Sum256(bundle)
	if hex.EncodeToString(sum[:]) != rec.BundleSHA256 {
		return problem("the bundle's bytes do not match the record's bundle_sha256")
	}
	at := Timestamp(rec.At)
	res, err := verifier.VerifyRequest(bundle, at)
	if err != nil {
		return problem("the bundle cannot be verified: %v", err)
	}
	c.Result = &res
	if rec.Verdict != "" {
		if res.Verdict != rec.Verdict {
			problem("verdict %s, the record says %s", res.Verdict, rec.Verdict)
		}
		if deref(res.Error) != rec.Error {
			problem("code %q, the record says %q", deref(res.Error), rec.Error)
		}
	}
	// The request id: the result's, or (an INVALID result names none) the
	// hash of the bundle's request payload.
	if rec.RequestID != "" {
		id := deref(res.RequestID)
		if id == "" {
			id = bundleRequestID(bundle)
		}
		if id != rec.RequestID {
			problem("request %s, the record says %s", id, rec.RequestID)
		}
	}
	if rep.Owner == "" {
		c.Uncompared = true
	} else if res.Owner != nil && *res.Owner != rep.Owner {
		c.PinMismatch = true
	}
	if rep.Server != "" && res.Server != nil && *res.Server != rep.Server {
		c.PinMismatch = true
	}
	// Disclosed arguments: "verified", and nothing else changes.
	if args, err := readSmall(filepath.Join(dir, DirArgs, FileID(c.RecordID)+".json")); err == nil {
		ok := false
		if av, err := canonical.Parse(args); err == nil {
			if with, err := withMembers(bundle, &av, nil); err == nil {
				if r2, err := verifier.VerifyRequest(with, at); err == nil {
					ok = deref(r2.Args) == "verified" && sameResult(r2, res)
				}
			}
		}
		c.Args = &ok
	}
	if len(opts.AddStatuses) > 0 {
		if with, err := withMembers(bundle, nil, opts.AddStatuses); err == nil {
			if r2, err := verifier.VerifyRequest(with, at); err == nil {
				c.Retro = &r2
			}
		}
	}
	return c
}

// bundleRequestID returns the request id of a bundle's request payload
// ("" when there is none).
func bundleRequestID(bundle []byte) string {
	v, err := canonical.Parse(bundle)
	if err != nil {
		return ""
	}
	env, _ := v.Get("request")
	payload, ok := env.Get("payload")
	if !ok || payload.Kind != canonical.KindObject {
		return ""
	}
	return request.RequestID(payload)
}
