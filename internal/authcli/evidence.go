// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/request"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/evidence"
	"github.com/wardedhq/warded-mcp/internal/profile"
)

const (
	exportUsage = "usage: warded evidence export --out DIR [--since DUR] [--disclose-args RECORD_ID]... [--text-file FILE]"
	verifyUsage = "usage: warded evidence verify DIR [--owner DID] [--server DID] [--add-status FILE]..."
)

type exportArgs struct {
	out      string
	since    time.Duration
	disclose []string
	textFile string
}

func parseExport(args []string) (exportArgs, error) {
	var x exportArgs
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--out", "--since", "--disclose-args", "--text-file":
		default:
			return x, usagef(exportUsage)
		}
		if i+1 >= len(args) || args[i+1] == "" {
			return x, usagef("%s needs a value; %s", a, exportUsage)
		}
		i++
		v := args[i]
		switch a {
		case "--out":
			x.out = v
		case "--since":
			d, err := ParseDuration(v)
			if err != nil {
				return x, err
			}
			x.since = d
		case "--disclose-args":
			if !strings.HasPrefix(v, "sha256:") {
				v = "sha256:" + v
			}
			x.disclose = append(x.disclose, v)
		case "--text-file":
			x.textFile = v
		}
	}
	if x.out == "" {
		return x, usagef("--out is required; %s", exportUsage)
	}
	if x.textFile != "" && len(x.disclose) == 0 {
		return x, usagef("--text-file goes with --disclose-args")
	}
	return x, nil
}

// EvidenceExport runs `warded evidence export`: the decision records, the
// exact bundles they were verified on, the matching outcome entries and
// the pins, in a directory anyone can check (no message text unless
// --disclose-args, which needs a terminal code).
func (e *Env) EvidenceExport(ctx context.Context, args []string) error {
	x, err := parseExport(args)
	if err != nil {
		return err
	}
	as, err := e.authStore()
	if err != nil {
		return err
	}
	snap, _, err := e.snapshot(ctx, as)
	if err != nil {
		return err
	}
	// The bundles carry the owner's key events (W1).
	snap, release, err := e.releasable(ctx, as, snap)
	if err != nil {
		return err
	}
	defer release()
	var since int64
	if x.since > 0 {
		since = e.now().Add(-x.since).Unix()
	}
	recs, err := authstore.Decisions(ctx, e.Store.DB, since)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		e.println("There are no decision records to export.")
		return nil
	}
	g, err := e.gateway()
	if err != nil {
		return err
	}
	pack := evidence.Pack{Pins: evidence.Pins{Owner: snap.Owner(), Gateway: g, Agents: map[string]string{}},
		Bundles: map[string][]byte{}, Args: map[string]canonical.Value{}}
	for _, a := range snap.Agents {
		pack.Pins.Agents[a.DID] = a.Name
	}
	ids := map[string]authstore.Decision{}
	for _, d := range recs {
		pack.Records = append(pack.Records, d.Record)
		ids[d.RecordID] = d
		if d.BundleSHA256 != "" && pack.Bundles[d.BundleSHA256] == nil {
			b, err := authstore.Blob(ctx, e.Store.DB, d.BundleSHA256)
			if err != nil {
				return fmt.Errorf("the bundle of record %s: %w", shortID(d.RecordID), err)
			}
			pack.Bundles[d.BundleSHA256] = b
		}
	}
	// The outcome entries of the messages these records are about.
	if e.Audit != nil {
		entries, err := e.Audit.Since(ctx, "send.", time.Unix(recs[0].At, 0).Add(-time.Minute))
		if err != nil {
			return err
		}
		for _, en := range entries {
			for _, f := range strings.Fields(en.Detail) {
				if id, ok := strings.CutPrefix(f, "record="); ok && ids[id].RecordID != "" {
					line, _ := json.Marshal(map[string]any{"seq": en.Seq, "time": en.Time.UTC().Format(time.RFC3339Nano),
						"kind": en.Kind, "detail": en.Detail})
					pack.Audit = append(pack.Audit, line)
				}
			}
		}
	}
	for _, id := range x.disclose {
		d, ok := ids[id]
		if !ok {
			return fmt.Errorf("no record %s is in this export", id)
		}
		args, err := e.rebuildArgs(ctx, d, pack.Bundles[d.BundleSHA256], x.textFile)
		if err != nil {
			return fmt.Errorf("the arguments of record %s cannot be rebuilt: %w", shortID(id), err)
		}
		pack.Args[id] = args
	}
	e.println(evidence.ExportWarning)
	if len(x.disclose) > 0 {
		e.printf("With --disclose-args, the pack also holds the arguments of %s, the text of messages included.\n",
			plural(len(x.disclose), "record", "records"))
		if err := e.ConfirmCode("To include them"); err != nil {
			return err
		}
	}
	if err := evidence.WritePack(x.out, pack); err != nil {
		return err
	}
	e.printf("Exported %s and %s to %s.\n", plural(len(pack.Records), "decision record", "decision records"),
		plural(len(pack.Bundles), "bundle", "bundles"), x.out)
	e.printf("Check it with: warded evidence verify %s\n", x.out)
	return nil
}

// rebuildArgs returns the arguments object of a record's request: for a
// read, from the request itself; for a send, from the stored salt and the
// text (a message the owner's account sent in that chat, or --text-file),
// whichever matches the request's digest exactly.
func (e *Env) rebuildArgs(ctx context.Context, d authstore.Decision, bundle []byte, textFile string) (canonical.Value, error) {
	if bundle == nil {
		return canonical.Value{}, errors.New("no bundle was built for it")
	}
	b, err := canonical.Parse(bundle)
	if err != nil {
		return canonical.Value{}, err
	}
	env, _ := b.Get("request")
	payload, _ := env.Get("payload")
	digest := strMember(payload, "args")
	jid, _ := chatid.JIDOf(strMember(payload, "resource"))
	var candidates []canonical.Value
	if strMember(payload, "action") == profile.ActionSend {
		salt, err := authstore.Salt(ctx, e.Store.DB, d.RequestID)
		if errors.Is(err, sql.ErrNoRows) {
			if r, perr := evidence.ParseRecord(d.Record); perr == nil && r.Mode == evidence.ModePreview {
				return canonical.Value{}, errors.New("preview mode keeps no salt for a message")
			}
			return canonical.Value{}, errors.New("its salt is no longer stored")
		} else if err != nil {
			return canonical.Value{}, err
		}
		var texts []string
		if textFile != "" {
			t, err := os.ReadFile(textFile)
			if err != nil {
				return canonical.Value{}, err
			}
			texts = append(texts, string(t), strings.TrimSuffix(string(t), "\n"))
		}
		if e.Store != nil && jid != "" {
			msgs, err := e.Store.GetMessages(ctx, jid, time.Unix(d.At, 0).Add(24*time.Hour), 500)
			if err == nil {
				for _, m := range msgs {
					if m.FromMe {
						texts = append(texts, m.Text)
					}
				}
			}
		}
		for _, t := range texts {
			if v, err := profile.SendMessageArgs(salt, t); err == nil {
				candidates = append(candidates, v)
			}
		}
	} else {
		candidates = append(candidates, profile.ListChatsArgs())
		if v, err := profile.SearchMessagesArgs(""); err == nil {
			candidates = append(candidates, v)
		}
		if jid != "" {
			for _, f := range []func(string) (canonical.Value, error){profile.GetMessagesArgs, profile.SearchMessagesArgs} {
				if v, err := f(jid); err == nil {
					candidates = append(candidates, v)
				}
			}
		}
	}
	for _, c := range candidates {
		if request.ArgsDigest(c) == digest {
			return c, nil
		}
	}
	return canonical.Value{}, errors.New("nothing matches its digest exactly (for a message, give its text with --text-file)")
}

type verifyArgs struct {
	dir           string
	owner, server string
	statuses      []string
}

func parseVerify(args []string) (verifyArgs, error) {
	var v verifyArgs
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--owner", "--server", "--add-status":
			if i+1 >= len(args) || args[i+1] == "" {
				return v, usagef("%s needs a value; %s", a, verifyUsage)
			}
			i++
			switch a {
			case "--owner":
				v.owner = args[i]
			case "--server":
				v.server = args[i]
			default:
				v.statuses = append(v.statuses, args[i])
			}
		default:
			if strings.HasPrefix(a, "-") || v.dir != "" {
				return v, usagef(verifyUsage)
			}
			v.dir = a
		}
	}
	if v.dir == "" {
		return v, usagef(verifyUsage)
	}
	return v, nil
}

// EvidenceVerify runs `warded evidence verify`: it needs no database and
// no key, only the pack. It returns the exit code (0, 1 or 3).
func EvidenceVerify(out io.Writer, loc *time.Location, args []string) (int, error) {
	v, err := parseVerify(args)
	if err != nil {
		return 0, err
	}
	var statuses [][]byte
	for _, f := range v.statuses {
		b, err := readEnvelope(f)
		if err != nil {
			return 0, err
		}
		statuses = append(statuses, b)
	}
	rep, err := evidence.Verify(v.dir, evidence.VerifyOptions{Owner: v.owner, Server: v.server, AddStatuses: statuses})
	if err != nil {
		return 0, err
	}
	if loc == nil {
		loc = time.Local
	}
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(out, format, a...) }
	name := func(did string) string {
		if n := rep.Pins.Agents[did]; n != "" {
			return display(n)
		}
		if did == "" {
			return "-"
		}
		return shortDID(did)
	}
	p("Pack %s: %s.\n", v.dir, plural(len(rep.Checks), "decision record", "decision records"))
	if rep.Owner == "" {
		p("Owner: none pinned; results are not compared with any owner.\n")
	} else {
		p("Owner: %s%s\n", rep.Owner, map[bool]string{true: " (given)", false: " (pinned)"}[v.owner != ""])
	}
	if rep.Server != "" {
		p("Gateway: %s%s\n", rep.Server, map[bool]string{true: " (given)", false: " (pinned)"}[v.server != ""])
	}
	p("\n")
	for _, c := range rep.Checks {
		r := c.Record
		verdict := r.Verdict
		if r.Error != "" {
			verdict += " " + r.Error
		}
		if r.GatewayCode != "" && r.GatewayCode != r.Error {
			verdict = strings.TrimSpace(verdict + " " + r.GatewayCode)
		}
		state, outcome := "reproduced", r.Outcome
		if r.Mode == evidence.ModePreview && !c.Inconsistent {
			outcome = r.PreviewText() // its decision was not enforced
		}
		switch {
		case c.Inconsistent:
			state = "INCONSISTENT: " + strings.Join(c.Problems, "; ")
		case !c.Reproduced():
			state = "NOT REPRODUCED: " + strings.Join(c.Problems, "; ")
		case c.Result == nil:
			state = "no bundle (a declaration only)"
		case c.PinMismatch:
			state = "reproduced, but its owner or gateway is not the one compared with"
		case c.Uncompared:
			state = "reproduced, not compared with any owner"
		}
		if c.Args != nil {
			state += map[bool]string{true: "; arguments verified", false: "; DISCLOSED ARGUMENTS DO NOT MATCH"}[*c.Args]
		}
		if r.At.IsZero() {
			p("%s  %s\n", c.File, state)
			continue
		}
		p("%s  %-12s  %-15s  %-28s  %-9s  %s\n", r.At.In(loc).Format("15:04:05"), name(r.Agent), r.Tool,
			strings.TrimSpace(verdict), outcome, state)
	}
	if len(statuses) > 0 {
		p("\nWith the added statuses (%s):\n", evidence.RetroLabel)
		for _, c := range rep.Checks {
			if c.Retro == nil {
				continue
			}
			code := ""
			if c.Retro.Error != nil {
				code = " " + *c.Retro.Error
			}
			p("%s  %-12s  %-15s  %s%s\n", c.Record.At.In(loc).Format("15:04:05"), name(c.Record.Agent), c.Record.Tool,
				c.Retro.Verdict, code)
		}
	}
	var lines []string
	for _, c := range rep.Checks {
		if c.Result == nil || !c.Reproduced() {
			continue
		}
		f := filepath.ToSlash(filepath.Join(evidence.DirBundles, c.Record.BundleSHA256+".json"))
		opts := "--at " + evidence.Timestamp(c.Record.At)
		if rep.Owner != "" {
			opts += " --owner " + rep.Owner
		}
		if rep.Server != "" {
			opts += " --server " + rep.Server
		}
		for _, l := range []string{"warded-verify verify-request " + opts + " " + f,
			"node interop/ts-verifier/src/cli.ts verify-request " + opts + " " + f} {
			if !slices.Contains(lines, l) {
				lines = append(lines, l)
			}
		}
	}
	if len(lines) > 0 {
		p("\nThe same checks with the reference verifiers (run in the pack's directory):\n")
		for _, l := range lines {
			p("  %s\n", l)
		}
	}
	p("\n%s\n", evidence.Footer)
	code := rep.ExitCode()
	switch code {
	case evidence.ExitNotReproduced:
		inconsistent, other := false, false
		for _, c := range rep.Checks {
			switch {
			case c.Inconsistent:
				inconsistent = true
			case !c.Reproduced() || (c.Args != nil && !*c.Args):
				other = true
			}
		}
		if other || !inconsistent {
			p("Something was not reproduced: see above.\n")
		}
		if inconsistent {
			p("A record's mode and outcome contradict each other: see above.\n")
		}
	case evidence.ExitPinnedMismatch:
		p("An executed request was authorized by another owner or for another gateway than the one compared with.\n")
	}
	return code, nil
}
