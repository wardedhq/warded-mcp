// SPDX-License-Identifier: GPL-3.0-or-later

// Package chatid normalizes the chat identifiers named in per-agent
// permissions: a phone number or a chat JID becomes the one JID that the
// gateway sends to and reads, and a JID becomes the resource identifier
// "wa:<JID>" of the warded-mcp profile. It is stdlib-only and applies the
// exact rules of the gateway's own recipient parsing (internal/wa), which
// a differential test pins: a permission names exactly the chat a tool
// call reaches.
package chatid

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Chat servers a permission may name.
const (
	ServerUser   = "s.whatsapp.net" // phone-number users
	ServerHidden = "lid"            // hidden-identity users
	ServerGroup  = "g.us"           // groups
	serverLegacy = "c.us"           // legacy user server, read as ServerUser
)

// Scheme is the resource scheme of the warded-mcp profile.
const Scheme = "wa"

// Errors returned by Normalize.
var (
	ErrEmpty       = errors.New("chatid: empty chat or phone number")
	ErrPhone       = errors.New("chatid: invalid phone number (expected 7 to 15 digits, optional leading +)")
	ErrJID         = errors.New("chatid: invalid chat JID")
	ErrUnsupported = errors.New("chatid: status, broadcast lists and channels are not supported")
)

// Normalize turns a chat JID (user@s.whatsapp.net, group@g.us, lid@lid,
// legacy c.us) or a phone number in international format (digits with an
// optional leading '+'; spaces, dashes, dots and parentheses ignored; 7 to
// 15 digits, no leading 0) into the canonical chat JID, without the device
// part. Broadcast, status and newsletter targets are refused, as is any
// other server. It makes no network call.
func Normalize(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ErrEmpty
	}
	if strings.ContainsRune(s, '@') {
		return normalizeJID(s)
	}
	return normalizePhone(s)
}

func normalizePhone(s string) (string, error) {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '+' && i == 0:
		case r == ' ' || r == '-' || r == '.' || r == '(' || r == ')':
		default:
			return "", ErrPhone
		}
	}
	digits := b.String()
	if len(digits) < 7 || len(digits) > 15 || digits[0] == '0' {
		return "", ErrPhone
	}
	return digits + "@" + ServerUser, nil
}

// normalizeJID splits user@server the way the gateway's JID parser does
// (only the first two '@'-separated parts count; a device part is
// user.agent:device or user:device and must be numeric), then applies the
// gateway's checks.
func normalizeJID(s string) (string, error) {
	parts := strings.Split(s, "@")
	user, server := parts[0], parts[1]
	switch {
	case strings.ContainsRune(user, '.'):
		up := strings.Split(user, ".")
		if len(up) != 2 {
			return "", ErrJID
		}
		user = up[0]
		ad := strings.Split(up[1], ":")
		if len(ad) > 2 || !isAtoi(ad[0]) || (len(ad) == 2 && !isAtoi(ad[1])) {
			return "", ErrJID
		}
	case strings.ContainsRune(user, ':'):
		up := strings.Split(user, ":")
		if len(up) != 2 || !isAtoi(up[1]) {
			return "", ErrJID
		}
		user = up[0]
	}
	if server == serverLegacy {
		server = ServerUser
	}
	switch server {
	case "broadcast", "newsletter":
		return "", ErrUnsupported
	case ServerUser, ServerHidden, ServerGroup:
	default:
		return "", ErrJID
	}
	if !validUser(user, server) {
		return "", ErrJID
	}
	return user + "@" + server, nil
}

// isAtoi reports whether strconv.Atoi accepts s.
func isAtoi(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

// validUser checks the user part: digits for phone numbers and LIDs,
// digits with at most one inner '-' for (legacy) group IDs.
func validUser(u, server string) bool {
	if u == "" || len(u) > 64 {
		return false
	}
	dashes := 0
	for i, r := range u {
		switch {
		case r >= '0' && r <= '9':
		case r == '-' && server == ServerGroup && i > 0 && i < len(u)-1:
			dashes++
		default:
			return false
		}
	}
	return dashes <= 1
}

// IsGroup reports whether the normalized JID names a group.
func IsGroup(jid string) bool { return strings.HasSuffix(jid, "@"+ServerGroup) }

// IsCanonical reports whether jid is already a normalized chat JID.
func IsCanonical(jid string) bool {
	n, err := Normalize(jid)
	return err == nil && n == jid && strings.ContainsRune(jid, '@')
}

// Resource returns the resource identifier of a normalized chat JID:
// "wa:<JID>".
func Resource(jid string) string { return Scheme + ":" + jid }

// JIDOf returns the chat JID of a warded-mcp resource identifier, and
// whether r is one ("wa:" followed by a normalized chat JID).
func JIDOf(r string) (string, bool) {
	jid, ok := strings.CutPrefix(r, Scheme+":")
	if !ok || !IsCanonical(jid) {
		return "", false
	}
	return jid, true
}

// resourceRe is the resource identifier syntax of RFC-0007 §4.1.
var resourceRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}:[!-~]{1,256}$`)

// ValidResource reports whether r matches the resource identifier syntax
// of RFC-0007 §4.1 (any scheme).
func ValidResource(r string) bool { return resourceRe.MatchString(r) }
