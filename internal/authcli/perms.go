// SPDX-License-Identifier: GPL-3.0-or-later

package authcli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/wardedhq/warded-mcp/internal/agentkey"
	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/chatid"
	"github.com/wardedhq/warded-mcp/internal/profile"
	"github.com/wardedhq/warded/protocol/canonical"
)

// parsed holds the members of a stored delegation envelope the commands
// show and check.
type parsed struct {
	Issuer, Audience string
	Actions          []string
	Servers          []string
	Resources        []string
	Agreements       []string
	Counterparties   []string
	Delegate         int64
	Parent           string
	NotBefore        string
	NotAfter         string
	Check            string
	MaxAge           int64
	Spec             string
	Type             string
}

func strList(v canonical.Value, name string) []string {
	a, ok := v.Get(name)
	if !ok || a.Kind != canonical.KindArray {
		return nil
	}
	out := []string{}
	for _, e := range a.Elems {
		if e.Kind == canonical.KindString {
			out = append(out, e.Str)
		}
	}
	return out
}

func strMember(v canonical.Value, name string) string {
	s, ok := v.Get(name)
	if !ok || s.Kind != canonical.KindString {
		return ""
	}
	return s.Str
}

func intMember(v canonical.Value, name string) int64 {
	s, ok := v.Get(name)
	if !ok || s.Kind != canonical.KindNumber {
		return 0
	}
	return s.Int
}

// payloadOf returns the payload of a signed envelope.
func payloadOf(envelope []byte) (canonical.Value, bool) {
	v, err := canonical.Parse(envelope)
	if err != nil {
		return canonical.Value{}, false
	}
	p, ok := v.Get("payload")
	return p, ok && p.Kind == canonical.KindObject
}

func parseDelegation(envelope []byte) (parsed, bool) {
	p, ok := payloadOf(envelope)
	if !ok {
		return parsed{}, false
	}
	d := parsed{
		Type: strMember(p, "type"), Spec: strMember(p, "spec"), Issuer: strMember(p, "issuer"),
		Audience: strMember(p, "audience"), Actions: strList(p, "actions"), Servers: strList(p, "servers"),
		Resources: strList(p, "resources"), Agreements: strList(p, "agreements"), Counterparties: strList(p, "counterparties"),
		Delegate: intMember(p, "delegate"), Parent: strMember(p, "parent"),
	}
	if v, ok := p.Get("validity"); ok {
		d.NotBefore, d.NotAfter = strMember(v, "not_before"), strMember(v, "not_after")
	}
	if r, ok := p.Get("revocation"); ok {
		d.Check, d.MaxAge = strMember(r, "check"), intMember(r, "max_age")
	}
	return d, true
}

// perm is a permission held for an agent.
type perm struct {
	Row       authstore.Delegation
	Resources []string
	MaxAge    int64
}

func (p perm) end() time.Time { return unixTime(p.Row.NotAfter) }

// revokedIDs returns the ids revoked here or by a held status of the owner.
func revokedIDs(snap *authstore.Snapshot) map[string]bool {
	out := map[string]bool{}
	for _, r := range snap.Revoked {
		out[r.ID] = true
	}
	owner := snap.Owner()
	for _, s := range snap.Statuses {
		if s.Issuer != owner {
			continue
		}
		if _, revoked, ok := authstore.StatusLists(s.Bytes); ok {
			for _, id := range revoked {
				out[id] = true
			}
		}
	}
	return out
}

// agentPerms returns the unexpired, unrevoked permissions held for the
// agent (signed here or enrolled; never those carried by agreements), most
// recently issued first.
func agentPerms(snap *authstore.Snapshot, a authstore.Agent, now time.Time) []perm {
	revoked := revokedIDs(snap)
	var out []perm
	for _, d := range snap.Delegations {
		if d.Origin == authstore.OriginAgreement || d.Audience != a.DID || d.Issuer != snap.Owner() ||
			revoked[d.ID] || d.NotAfter < now.Unix() {
			continue
		}
		p, ok := parseDelegation(d.Bytes)
		if !ok {
			continue
		}
		out = append(out, perm{Row: d, Resources: p.Resources, MaxAge: p.MaxAge})
	}
	// Newest first; then reads before sends, then by id, so that the
	// output does not depend on the order of the rows.
	slices.SortFunc(out, func(a, b perm) int {
		return cmp.Or(cmp.Compare(b.Row.IssuedAt, a.Row.IssuedAt), cmp.Compare(a.Row.Action, b.Row.Action),
			cmp.Compare(a.Row.ID, b.Row.ID))
	})
	return out
}

// leavesOf returns the leaves file content of the permissions.
func leavesOf(perms []perm) []agentkey.Leaf {
	var out []agentkey.Leaf
	for _, p := range perms {
		if p.Row.Kind != authstore.KindResource {
			continue
		}
		out = append(out, agentkey.Leaf{ID: p.Row.ID, Action: p.Row.Action, Resources: slices.Clone(p.Resources),
			NotBefore: p.Row.NotBefore, NotAfter: p.Row.NotAfter, IssuedAt: p.Row.IssuedAt, Agreement: p.Row.Agreement})
	}
	return out
}

// chatLabel renders a resource for humans: the chat's name, or its
// identifier.
func (e *Env) chatLabel(resource string) string {
	jid, ok := chatid.JIDOf(resource)
	if !ok {
		return resource
	}
	if e.ChatName != nil {
		if n := display(e.ChatName(jid)); n != "" {
			return n
		}
	}
	return jid
}

// chatLabels renders the distinct chats of resources (aliases of one chat
// collapse to one label).
func (e *Env) chatLabels(resources []string) []string {
	var out []string
	for _, r := range resources {
		if l := e.chatLabel(r); !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

func verb(action string) string {
	if action == profile.ActionSend {
		return "send"
	}
	return "read"
}

// agreementLabel renders an agreement version: its title when it is held.
func agreementLabel(snap *authstore.Snapshot, versionID string) string {
	for _, a := range snap.Agreements {
		if a.VersionID == versionID {
			return fmt.Sprintf("%q", display(a.Title))
		}
	}
	return "agreement " + shortID(versionID)
}

// summary renders permissions as "read Bob; send Bob" (consent
// delegations as "accepts an agreement").
func (e *Env) summary(perms []perm) string {
	var parts []string
	for _, p := range perms {
		if p.Row.Kind != authstore.KindResource {
			if !slices.Contains(parts, "accepts an agreement") {
				parts = append(parts, "accepts an agreement")
			}
			continue
		}
		s := verb(p.Row.Action) + " " + strings.Join(e.chatLabels(p.Resources), ", ")
		if !slices.Contains(parts, s) {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, "; ")
}

// latestEnd returns the latest end of the permissions.
func latestEnd(perms []perm) (time.Time, bool) {
	var end int64
	for _, p := range perms {
		end = max(end, p.Row.NotAfter)
	}
	return unixTime(end), end != 0
}

// renewalDue returns the earliest time a held permission that counts stops
// being fresh before it ends (the newest status of the owner listing it
// active, plus its max_age), and the agent it belongs to.
func renewalDue(snap *authstore.Snapshot, now time.Time) (time.Time, string, bool) {
	owner, judge := snap.Owner(), newKeyJudge(snap)
	newest := map[string]int64{}
	for _, s := range snap.Statuses {
		if s.Issuer != owner || s.IssuedAt > now.Unix() || judge.code(authstore.LogStatus, s.Bytes) != "" {
			continue
		}
		if active, _, ok := authstore.StatusLists(s.Bytes); ok {
			for _, id := range active {
				newest[id] = max(newest[id], s.IssuedAt)
			}
		}
	}
	var (
		due   int64
		agent string
	)
	for _, a := range snap.Agents {
		if a.Status != authstore.AgentEnabled {
			continue
		}
		for _, p := range judge.counting(agentPerms(snap, a, now)) {
			at, ok := newest[p.Row.ID]
			if !ok || p.MaxAge == 0 {
				continue
			}
			if d := at + p.MaxAge; d < p.Row.NotAfter && (due == 0 || d < due) {
				due, agent = d, a.Name
			}
		}
	}
	return unixTime(due), agent, due != 0
}

// missingAliases returns, for the permissions of a signed here, the
// resources of the chats they name that they do not list yet (an alias
// that appeared after the grant; `agent grant --refresh` adds them). Those
// that do not count any more are reported apart (deadLines).
func (e *Env) missingAliases(snap *authstore.Snapshot, a authstore.Agent, now time.Time) []string {
	var out []string
	for _, p := range newKeyJudge(snap).counting(agentPerms(snap, a, now)) {
		if p.Row.Kind != authstore.KindResource || p.Row.Origin != authstore.OriginSigned {
			continue
		}
		for _, r := range e.resourcesOf(jidsOf(p.Resources)) {
			if !slices.Contains(p.Resources, r) && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}
