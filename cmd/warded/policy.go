package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/authcli"
	"github.com/wardedhq/warded-mcp/internal/policy"
)

var policyUsageLines = []string{
	"show",
	"write on|off",
	"read-all on|off",
	"allow-read <chat>      (chat = JID from 'warded chats', or a phone number)",
	"deny-read <chat>",
	"allow-write <chat>",
	"deny-write <chat>",
	"confirm auto|elicitation|os-dialog",
	"limits <per-hour> <per-day>",
	"retention <days>       (0 keeps everything)",
}

func cmdPolicy(ctx context.Context, c *cli, args []string) error {
	if len(args) == 0 {
		return usagef("missing policy subcommand; one of:\n  %s", strings.Join(policyUsageLines, "\n  "))
	}
	if args[0] == "authority" {
		return cmdPolicyAuthority(ctx, c, args[1:])
	}
	if args[0] == "show" {
		if len(args) != 1 {
			return usagef("policy show takes no arguments")
		}
		e, err := c.openEnv(ctx)
		if err != nil {
			return err
		}
		defer e.close()
		p, err := e.loadPolicy(ctx)
		if err != nil {
			return fmt.Errorf("load policy: %w", err)
		}
		renderPolicy(c.out, p)
		return nil
	}

	// Parse first (with a dummy policy) so argument errors do not need a TTY.
	if _, _, err := applyPolicyArgs(policy.Default(), args); err != nil {
		return err
	}
	if err := c.requireTerminal(); err != nil {
		return err
	}
	e, err := c.openEnv(ctx)
	if err != nil {
		return err
	}
	defer e.close()

	before, version, err := e.loadPolicyVersion(ctx)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	after, desc, err := applyPolicyArgs(before, args)
	if err != nil {
		return err
	}
	var unmapped []string
	if args[0] == "deny-read" || args[0] == "deny-write" {
		jid, _ := normalizeJID(args[1])
		after, unmapped = denyEquivalents(ctx, e.st.DB, args[0], jid, after)
	}
	if err := after.Validate(); err != nil {
		return err
	}
	diff := diffPolicy(before, after)
	if len(diff) == 0 {
		if len(unmapped) > 0 {
			fmt.Fprintln(c.out, "No entry for that chat was found, but the allowlist still contains chat IDs "+
				"warded cannot match to a phone number yet:")
			for _, j := range unmapped {
				fmt.Fprintln(c.out, "  "+j)
			}
			fmt.Fprintf(c.out, "If one of them is the same contact, remove it with: warded policy %s <that ID>\n", args[0])
			return nil
		}
		fmt.Fprintln(c.out, "No change: the policy already says that.")
		return nil
	}
	fmt.Fprintln(c.out, "Policy change:")
	for _, l := range diff {
		fmt.Fprintln(c.out, "  "+l)
	}
	if len(unmapped) > 0 {
		fmt.Fprintln(c.out, "\nNote: the allowlist also contains chat IDs warded cannot match to a phone number yet: "+
			strings.Join(unmapped, ", "))
	}
	widening := wideningChanges(before, after, chatDescriber(ctx, e.st))
	if after.ReadAll && !before.ReadAll {
		fmt.Fprintln(c.out, "\nWARNING: read-all exposes EVERY chat to the AI model and its provider.")
	}
	if after.WriteEnabled && !before.WriteEnabled {
		fmt.Fprintln(c.out, "\nNote: each message will still need your explicit confirmation before it is sent.")
	}
	if len(widening) > 0 {
		body := "This change gives the AI more access:\n\n  " + strings.Join(widening, "\n  ") +
			"\n\nOnly approve it if you asked for it yourself, just now."
		if err := c.approveWidening(ctx, body); err != nil {
			return err
		}
	} else if err := c.confirmWithCode(); err != nil {
		return err
	}
	// Saved only if no other change was saved while this one waited for
	// approval: the diff and the dialog were computed against `before`.
	if err := e.savePolicyIf(ctx, after, desc, version); err != nil {
		return fmt.Errorf("save policy: %w", err)
	}
	fmt.Fprintln(c.out, "Policy saved. A running server applies it on the next tool call.")
	return nil
}

// wideningChanges lists the parts of a policy change that give the AI more
// access than before. Those need approval in a native dialog, out of reach
// of a process driving the terminal. describe (may be nil) renders a chat
// JID so the human can recognise the chat (kind, number, name and where
// the name comes from) instead of approving an opaque ID.
func wideningChanges(a, b policy.Policy, describe func(jid string) string) []string {
	chat := func(jid string) string {
		if describe == nil {
			return jid
		}
		return jid + "\n      (" + describe(jid) + ")"
	}
	var out []string
	if b.WriteEnabled && !a.WriteEnabled {
		out = append(out, "sending messages: off -> on")
	}
	if b.ReadAll && !a.ReadAll {
		out = append(out, "read ALL chats: off -> on")
	}
	for _, v := range b.ReadAllow {
		if !slices.Contains(a.ReadAllow, v) {
			out = append(out, "AI may read chat "+chat(v))
		}
	}
	for _, v := range b.WriteAllow {
		if !slices.Contains(a.WriteAllow, v) {
			out = append(out, "AI may write to chat "+chat(v))
		}
	}
	if b.Confirm != a.Confirm && b.Confirm != policy.ConfirmOSDialog {
		out = append(out, fmt.Sprintf("confirmation channel: %s -> %s", a.Confirm, b.Confirm))
	}
	if b.MaxPerHour > a.MaxPerHour || b.MaxPerDay > a.MaxPerDay {
		out = append(out, fmt.Sprintf("send limits: %d/h %d/day -> %d/h %d/day",
			a.MaxPerHour, a.MaxPerDay, b.MaxPerHour, b.MaxPerDay))
	}
	if keepsLonger(a.RetentionDays, b.RetentionDays) {
		out = append(out, fmt.Sprintf("message retention: %s -> %s days", retention(a.RetentionDays), retention(b.RetentionDays)))
	}
	// Leaving require widens, whatever the new mode (preview refuses
	// nothing).
	if a.SendMode() == policy.AuthorityRequire && b.SendMode() != policy.AuthorityRequire {
		out = append(out, "per-agent permission checks for sends: require -> "+string(b.SendMode()))
	}
	if a.ReadMode() == policy.AuthorityRequire && b.ReadMode() != policy.AuthorityRequire {
		out = append(out, "per-agent permission checks for reads: require -> "+string(b.ReadMode()))
	}
	return out
}

// keepsLonger reports whether retention b keeps messages longer than a
// (0 keeps everything).
func keepsLonger(a, b int) bool {
	switch {
	case a == 0:
		return false
	case b == 0:
		return true
	default:
		return b > a
	}
}

// lidMapper is the part of *sql.DB used to look up phone-number/LID pairs.
type lidMapper interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// denyEquivalents also removes, from the list a deny-* command edits, the
// other form of the denied contact: WhatsApp addresses a person either by
// phone number (@s.whatsapp.net) or by an opaque LID (@lid), and a deny
// given in one form must not leave the other one allowed. It returns the
// @lid entries still in that list that cannot be matched to a phone number.
func denyEquivalents(ctx context.Context, db lidMapper, sub, denied string, p policy.Policy) (policy.Policy, []string) {
	list := &p.ReadAllow
	if sub == "deny-write" {
		list = &p.WriteAllow
	}
	pairs := lidPairs(ctx, db)
	if other, ok := pairs[denied]; ok {
		*list = remove(*list, other)
	}
	var unmapped []string
	for _, j := range *list {
		if strings.HasSuffix(j, "@lid") {
			if _, ok := pairs[j]; !ok {
				unmapped = append(unmapped, j)
			}
		}
	}
	return p, unmapped
}

// lidPairs reads the phone-number/LID pairs WhatsApp has told the client
// about, in both directions (JID -> other form). It returns an empty map
// when none are stored yet (never paired, or an older database).
func lidPairs(ctx context.Context, db lidMapper) map[string]string {
	out := map[string]string{}
	if db == nil {
		return out
	}
	rows, err := db.QueryContext(ctx, `SELECT lid, pn FROM whatsmeow_lid_map`)
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var lid, pn string
		if rows.Scan(&lid, &pn) != nil || lid == "" || pn == "" {
			continue
		}
		l, n := lid+"@lid", pn+"@s.whatsapp.net"
		out[l], out[n] = n, l
	}
	return out
}

// applyPolicyArgs applies one mutating policy subcommand to a copy of p and
// returns the new policy plus a compact description for the audit log.
func applyPolicyArgs(p policy.Policy, args []string) (policy.Policy, string, error) {
	p.ReadAllow = slices.Clone(p.ReadAllow)
	p.WriteAllow = slices.Clone(p.WriteAllow)
	if len(args) == 0 {
		return p, "", usagef("missing policy subcommand")
	}
	sub, rest := args[0], args[1:]
	want := func(n int, form string) error {
		if len(rest) != n {
			return usagef("usage: warded policy %s", form)
		}
		return nil
	}
	switch sub {
	case "write", "read-all":
		if err := want(1, sub+" on|off"); err != nil {
			return p, "", err
		}
		on, err := parseOnOff(rest[0])
		if err != nil {
			return p, "", err
		}
		if sub == "write" {
			p.WriteEnabled = on
		} else {
			p.ReadAll = on
		}
		return p, sub + " " + onOff(on), nil
	case "allow-read", "deny-read", "allow-write", "deny-write":
		if err := want(1, sub+" <chat>"); err != nil {
			return p, "", err
		}
		jid, err := normalizeJID(rest[0])
		if err != nil {
			return p, "", err
		}
		switch sub {
		case "allow-read":
			p.ReadAllow = addUnique(p.ReadAllow, jid)
		case "deny-read":
			p.ReadAllow = remove(p.ReadAllow, jid)
		case "allow-write":
			p.WriteAllow = addUnique(p.WriteAllow, jid)
		case "deny-write":
			p.WriteAllow = remove(p.WriteAllow, jid)
		}
		return p, sub + " " + jid, nil
	case "confirm":
		if err := want(1, "confirm auto|elicitation|os-dialog"); err != nil {
			return p, "", err
		}
		ch, err := parseConfirmChannel(rest[0])
		if err != nil {
			return p, "", err
		}
		p.Confirm = ch
		return p, "confirm " + string(ch), nil
	case "limits":
		if err := want(2, "limits <per-hour> <per-day>"); err != nil {
			return p, "", err
		}
		h, err := parseNonNegative("per-hour", rest[0])
		if err != nil {
			return p, "", err
		}
		d, err := parseNonNegative("per-day", rest[1])
		if err != nil {
			return p, "", err
		}
		p.MaxPerHour, p.MaxPerDay = h, d
		return p, fmt.Sprintf("limits %d/h %d/day", h, d), nil
	case "retention":
		if err := want(1, "retention <days>"); err != nil {
			return p, "", err
		}
		n, err := parseNonNegative("days", rest[0])
		if err != nil {
			return p, "", err
		}
		p.RetentionDays = n
		return p, fmt.Sprintf("retention %d days", n), nil
	default:
		return p, "", usagef("unknown policy subcommand %q; one of:\n  %s", sub, strings.Join(policyUsageLines, "\n  "))
	}
}

func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on", "true", "yes":
		return true, nil
	case "off", "false", "no":
		return false, nil
	}
	return false, usagef("expected on or off, got %q", s)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func parseConfirmChannel(s string) (policy.ConfirmChannel, error) {
	switch ch := policy.ConfirmChannel(strings.ToLower(s)); ch {
	case policy.ConfirmAuto, policy.ConfirmElicitation, policy.ConfirmOSDialog:
		return ch, nil
	}
	return "", usagef("confirmation channel must be auto, elicitation or os-dialog, got %q", s)
}

func parseNonNegative(name, s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, usagef("%s must be a non-negative integer, got %q", name, s)
	}
	return n, nil
}

var (
	phoneRe   = regexp.MustCompile(`^\+?[0-9][0-9 ().-]{4,30}$`)
	jidUserRe = regexp.MustCompile(`^[0-9A-Za-z._:-]+$`)
	jidServer = map[string]bool{
		"s.whatsapp.net": true, "g.us": true, "lid": true, "newsletter": true, "broadcast": true,
	}
)

// normalizeJID accepts a chat JID (as printed by `warded chats`) or a phone
// number in international format and returns a JID.
func normalizeJID(s string) (string, error) {
	s = strings.TrimSpace(s)
	if user, server, ok := strings.Cut(s, "@"); ok {
		server = strings.ToLower(server)
		if user == "" || !jidUserRe.MatchString(user) || !jidServer[server] {
			return "", usagef("%q is not a valid WhatsApp chat ID; use the ID shown by 'warded chats'", s)
		}
		return user + "@" + server, nil
	}
	if phoneRe.MatchString(s) {
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, s)
		if len(digits) >= 6 && len(digits) <= 15 {
			return digits + "@s.whatsapp.net", nil
		}
	}
	return "", usagef("%q is neither a chat ID (see 'warded chats') nor a phone number in international format", s)
}

func addUnique(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func remove(list []string, v string) []string {
	return slices.DeleteFunc(list, func(x string) bool { return x == v })
}

// diffPolicy renders the differences between two policies, one per line.
func diffPolicy(a, b policy.Policy) []string {
	var out []string
	field := func(name, x, y string) {
		if x != y {
			out = append(out, fmt.Sprintf("%s: %s -> %s", name, x, y))
		}
	}
	field("write", onOff(a.WriteEnabled), onOff(b.WriteEnabled))
	field("read-all", onOff(a.ReadAll), onOff(b.ReadAll))
	listDiff := func(name string, x, y []string) {
		for _, v := range y {
			if !slices.Contains(x, v) {
				out = append(out, fmt.Sprintf("%s: + %s", name, v))
			}
		}
		for _, v := range x {
			if !slices.Contains(y, v) {
				out = append(out, fmt.Sprintf("%s: - %s", name, v))
			}
		}
	}
	listDiff("read allowlist", a.ReadAllow, b.ReadAllow)
	listDiff("write allowlist", a.WriteAllow, b.WriteAllow)
	field("confirm", string(a.Confirm), string(b.Confirm))
	field("max per hour", strconv.Itoa(a.MaxPerHour), strconv.Itoa(b.MaxPerHour))
	field("max per day", strconv.Itoa(a.MaxPerDay), strconv.Itoa(b.MaxPerDay))
	field("retention days", retention(a.RetentionDays), retention(b.RetentionDays))
	field("per-agent permissions for sends", string(a.SendMode()), string(b.SendMode()))
	field("per-agent permissions for reads", string(a.ReadMode()), string(b.ReadMode()))
	return out
}

func retention(d int) string {
	if d == 0 {
		return "0 (keep everything)"
	}
	return strconv.Itoa(d)
}

func renderList(l []string) string {
	if len(l) == 0 {
		return "(none)"
	}
	return strings.Join(l, ", ")
}

// renderPolicy prints the full policy for `warded policy show`.
func renderPolicy(w io.Writer, p policy.Policy) {
	fmt.Fprintf(w, "write:            %s\n", onOff(p.WriteEnabled))
	fmt.Fprintf(w, "read-all:         %s\n", onOff(p.ReadAll))
	fmt.Fprintf(w, "read allowlist:   %s\n", renderList(p.ReadAllow))
	fmt.Fprintf(w, "write allowlist:  %s\n", renderList(p.WriteAllow))
	fmt.Fprintf(w, "confirm:          %s\n", p.Confirm)
	fmt.Fprintf(w, "limits:           %d per hour, %d per day\n", p.MaxPerHour, p.MaxPerDay)
	fmt.Fprintf(w, "retention days:   %s\n", retention(p.RetentionDays))
	// Shown only when on, so the output is unchanged for everyone else.
	if p.SendMode() != policy.AuthorityOff || p.ReadMode() != policy.AuthorityOff {
		fmt.Fprintf(w, "per-agent permissions: sends %s, reads %s\n", authcli.ModeText(p.SendMode()), authcli.ModeText(p.ReadMode()))
	}
}

// policySummary is a one-line, identifier-free summary for `warded status`.
func policySummary(p policy.Policy) string {
	read := fmt.Sprintf("%d allowed chat(s)", len(p.ReadAllow))
	if p.ReadAll {
		read = "ALL chats"
	}
	return fmt.Sprintf("write %s; read %s; write allowlist %d chat(s); confirm %s; limits %d/h %d/day; retention %s",
		onOff(p.WriteEnabled), read, len(p.WriteAllow), p.Confirm, p.MaxPerHour, p.MaxPerDay, retention(p.RetentionDays))
}
