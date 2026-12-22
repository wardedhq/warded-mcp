// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// A permission can be unexpired, unrevoked and dead: the key that signed it
// was declared compromised, or the key events of its did:warded issuer
// fork or are missing. The gate refuses it (RFC-0002 §7), so every command
// that shows, renews or moves permissions asks this judge first.

// keyJudge says whether the statements of an owner count, given its key
// events. The zero judge (a did:key owner) says yes: that key is the owner.
type keyJudge struct {
	x      string
	warded bool
	k      *ownerkey.KEL // nil: key events that cannot be read
}

// newKeyJudge returns the judge of the owner of snap.
func newKeyJudge(snap *authstore.Snapshot) keyJudge { return newKeyJudgeOf(snap, snap.Owner()) }

// newKeyJudgeOf returns the judge of the statements of x.
func newKeyJudgeOf(snap *authstore.Snapshot, x string) keyJudge {
	if !identity.IsDIDWarded(x) {
		return keyJudge{x: x}
	}
	k, err := ownerkey.HeldKEL(snap, x)
	if err != nil {
		k = nil
	}
	return keyJudge{x: x, warded: true, k: k}
}

// code returns the code of the key that signed a statement of the owner
// (kind authstore.LogDelegation or LogStatus): "" when the statement
// counts.
func (j keyJudge) code(kind string, envelope []byte) string {
	if !j.warded {
		return ""
	}
	s, ok := ownerkey.ParseStatement(kind, envelope)
	if !ok {
		return "unreadable"
	}
	return j.keyCode(s.Key, s.Seal)
}

// consentCode is code for a consent that the identity of the judge signed.
func (j keyJudge) consentCode(envelope []byte) string {
	if !j.warded {
		return ""
	}
	p, ok := payloadOf(envelope)
	if !ok {
		return "unreadable"
	}
	return j.keyCode(sigKey(envelope), func() string { return keylog.Seal(agreement.TagConsent, p) })
}

// keyCode returns the code of key, for a statement with that seal.
func (j keyJudge) keyCode(key string, seal func() string) string {
	switch {
	case j.k == nil || j.k.State == nil:
		return keylog.EKEL
	case j.k.State.Code != "":
		return j.k.State.Code
	}
	return j.k.State.KeyState(j.x, key, seal).Code
}

// counting keeps the permissions whose key counts.
func (j keyJudge) counting(perms []perm) []perm {
	return slices.DeleteFunc(slices.Clone(perms), func(p perm) bool {
		return j.code(authstore.LogDelegation, p.Row.Bytes) != ""
	})
}

// dead returns the first code among the permissions that do not count, and
// how many they are.
func (j keyJudge) dead(perms []perm) (code string, n int) {
	for _, p := range perms {
		if c := j.code(authstore.LogDelegation, p.Row.Bytes); c != "" {
			code = cmp.Or(code, c)
			n++
		}
	}
	return code, n
}

// notCounting says why n statements with the key code code do not count.
func notCounting(code string, n int) string {
	switch code {
	case keylog.EKeyCompromised:
		if n > 1 {
			return "their key was declared compromised"
		}
		return "its key was declared compromised"
	case keylog.EKELDuplicity:
		return "the key events of your owner fork"
	case keylog.EKELMissing:
		return "the key events of your owner are missing here"
	}
	return "the signing key does not count: " + code
}

// heldDelegations returns the delegations of x held here, by id.
func heldDelegations(snap *authstore.Snapshot, x string) map[string]ownerkey.Statement {
	out := map[string]ownerkey.Statement{}
	for _, d := range snap.Delegations {
		if d.Issuer != x {
			continue
		}
		if s, ok := ownerkey.ParseStatement(authstore.LogDelegation, d.Bytes); ok {
			out[s.ID] = s
		}
	}
	return out
}

// declaredStatements returns the statements held here that a key of
// declared signed and that still matter at now: those of the local signing
// log (unexpired delegations, and statuses), then the other unexpired
// delegations of x (signed elsewhere and enrolled here).
func declaredStatements(snap *authstore.Snapshot, x string, declared []string, now int64) []ownerkey.Statement {
	var out []ownerkey.Statement
	seen := map[string]bool{}
	add := func(s ownerkey.Statement) {
		if s.Issuer != x || !slices.Contains(declared, s.Key) || seen[s.ID] ||
			s.Kind == authstore.LogDelegation && s.NotAfter < now {
			return
		}
		seen[s.ID] = true
		out = append(out, s)
	}
	for _, s := range ownerkey.LogStatements(snap) {
		add(s)
	}
	held := heldDelegations(snap, x)
	for _, id := range slices.Sorted(maps.Keys(held)) {
		add(held[id])
	}
	return out
}

func statementLine(s ownerkey.Statement) string {
	if s.Kind == authstore.LogStatus {
		return "status " + shortID(s.ID)
	}
	return fmt.Sprintf("permission %s (ends %s)", shortID(s.ID), ownerkey.Timestamp(unixTime(s.NotAfter)))
}

// printDeclared lists, before the human confirms, the statements of the
// keys a `rotate --compromised` declares, and what becomes of each. cp is
// the off-host copy of the signing log (nil: none), sealed what the
// rotation seals.
func (e *Env) printDeclared(snap *authstore.Snapshot, x string, declared []string, cp *logCopy,
	sealed []ownerkey.Statement, revokedHere func(string) bool, now int64) {
	list := declaredStatements(snap, x, declared, now)
	e.printf("This rotation declares %s compromised:\n", plural(len(declared), "key", "keys"))
	for _, k := range declared {
		e.printf("  %s\n", k)
	}
	if len(list) == 0 {
		e.println("No statement of those keys held on this computer still matters.")
		return
	}
	e.println("Statements of those keys held on this computer:")
	for _, s := range list {
		mark := "NOT confirmed by a copy of the log"
		if cp != nil && cp.ids[s.ID] {
			mark = "confirmed"
		}
		switch {
		case slices.ContainsFunc(sealed, func(x ownerkey.Statement) bool { return x.ID == s.ID }):
			mark += ": it keeps counting (sealed)"
		case s.Kind == authstore.LogStatus:
			mark += ": not sealed, the new status replaces it"
		case revokedHere(s.ID):
			mark += ": not sealed, it is revoked"
		default:
			mark += ": it stops counting"
		}
		e.printf("  %s: %s\n", statementLine(s), mark)
	}
}

// deadPermissions returns the permissions and consent delegations of the
// owner held here, unexpired and not revoked, that do not count.
func deadPermissions(snap *authstore.Snapshot, now time.Time) []authstore.Delegation {
	j := newKeyJudge(snap)
	revoked := revokedIDs(snap)
	var out []authstore.Delegation
	for _, d := range snap.Delegations {
		if d.Issuer == j.x && d.NotAfter >= now.Unix() && !revoked[d.ID] &&
			j.code(authstore.LogDelegation, d.Bytes) != "" {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b authstore.Delegation) int {
		return cmp.Or(cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// printStopped lists the permissions that a rotation or a recovery just
// left without a key that counts, with the commands that sign them again.
// It prints nothing when every permission in force keeps counting.
func (e *Env) printStopped(snap *authstore.Snapshot) {
	dead := deadPermissions(snap, e.now())
	if len(dead) == 0 {
		return
	}
	e.println("These permissions stop counting (signed with a key declared compromised, and not sealed):")
	for _, d := range dead {
		what := "permission"
		if d.Kind == authstore.KindConsent {
			what = "consent delegation"
		}
		of := ""
		if a, ok := snap.AgentByDID(d.Audience); ok {
			of = " of " + a.Name
		}
		e.printf("  %s %s%s (ends %s)\n", what, shortID(d.ID), of, ownerkey.Timestamp(unixTime(d.NotAfter)))
	}
	if cmds := againCommands(snap, dead); len(cmds) > 0 {
		e.println("Check each agent, then sign its permissions again:")
		for _, c := range cmds {
			e.printf("  %s\n", c)
		}
	}
}

// againCommands returns the commands that sign delegations of enabled
// agents again.
func againCommands(snap *authstore.Snapshot, ds []authstore.Delegation) []string {
	var out []string
	for _, d := range ds {
		a, ok := snap.AgentByDID(d.Audience)
		if !ok || a.Status != authstore.AgentEnabled || d.Origin == authstore.OriginAgreement {
			continue
		}
		cmd := "warded agent grant " + a.Name + " --refresh"
		if d.Kind == authstore.KindConsent {
			cmd = "warded agent consent " + a.Name + " --agreement " + shortID(d.Agreement)
		}
		if !slices.Contains(out, cmd) {
			out = append(out, cmd)
		}
	}
	return out
}

// deadLines prints the `warded status` warnings about the permissions of
// agent a that do not count.
func (e *Env) deadLines(w io.Writer, snap *authstore.Snapshot, j keyJudge, a authstore.Agent, perms []perm) {
	code, n := j.dead(perms)
	if n == 0 {
		return
	}
	verb := "do"
	if n == 1 {
		verb = "does"
	}
	fmt.Fprintf(w, "Warning:    %s of %s %s not count any more (%s)", plural(n, "permission", "permissions"), a.Name,
		verb, notCounting(code, n))
	switch {
	case snap.OwnerMode() == authstore.OwnerModeWarded && code == keylog.EKELDuplicity:
		fmt.Fprint(w, " — run `warded owner migrate --from-warded`")
	case snap.OwnerMode() == authstore.OwnerModeWarded:
		var ds []authstore.Delegation
		for _, p := range perms {
			if j.code(authstore.LogDelegation, p.Row.Bytes) != "" {
				ds = append(ds, p.Row)
			}
		}
		for i, c := range againCommands(snap, ds) {
			sep := " — check the agent, then run"
			if i > 0 {
				sep = " and"
			}
			fmt.Fprintf(w, "%s `%s`", sep, c)
		}
	case code == keylog.EKELMissing:
		fmt.Fprint(w, " — run `warded owner kel import FILE`")
	default:
		fmt.Fprintf(w, " — sign new ones with your own tool, then `warded agent enroll %s FILE`", a.Name)
	}
	fmt.Fprintln(w)
}
