package wa

import (
	"errors"
	"strings"

	"go.mau.fi/whatsmeow/types"
)

// Errors returned by Resolve for unusable input.
var (
	errEmptyTarget       = errors.New("wa: empty chat or phone number")
	errInvalidPhone      = errors.New("wa: invalid phone number (expected 7 to 15 digits, optional leading +)")
	errInvalidJID        = errors.New("wa: invalid chat JID")
	errUnsupportedTarget = errors.New("wa: status, broadcast lists and channels are not supported")
)

// parseChatOrPhone turns user input into a chat JID without any network
// call. It accepts a JID (user@s.whatsapp.net, group@g.us, lid@lid, legacy
// c.us) or a phone number in international format: digits with an optional
// leading '+', spaces, dashes, dots and parentheses being ignored.
// Broadcast, status and newsletter JIDs are rejected.
func parseChatOrPhone(s string) (types.JID, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return types.JID{}, errEmptyTarget
	}
	if strings.ContainsRune(s, '@') {
		return parseChatJID(s)
	}
	return parsePhone(s)
}

// parsePhone parses a phone number into a user JID.
func parsePhone(s string) (types.JID, error) {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '+' && i == 0:
		case r == ' ' || r == '-' || r == '.' || r == '(' || r == ')':
		default:
			return types.JID{}, errInvalidPhone
		}
	}
	digits := b.String()
	if len(digits) < 7 || len(digits) > 15 || digits[0] == '0' {
		return types.JID{}, errInvalidPhone
	}
	return types.NewJID(digits, types.DefaultUserServer), nil
}

// parseChatJID parses and validates a chat JID, dropping any device part.
func parseChatJID(s string) (types.JID, error) {
	j, err := types.ParseJID(s)
	if err != nil {
		return types.JID{}, errInvalidJID
	}
	if j.Server == types.LegacyUserServer {
		j.Server = types.DefaultUserServer
	}
	switch j.Server {
	case types.BroadcastServer, types.NewsletterServer:
		return types.JID{}, errUnsupportedTarget
	}
	if isIgnoredChat(j) {
		return types.JID{}, errInvalidJID
	}
	if !validUser(j) {
		return types.JID{}, errInvalidJID
	}
	return j.ToNonAD(), nil
}

// validUser checks the user part: digits for phone numbers and LIDs,
// digits with at most one '-' for (legacy) group IDs.
func validUser(j types.JID) bool {
	u := j.User
	if u == "" || len(u) > 64 {
		return false
	}
	dashes := 0
	for i, r := range u {
		switch {
		case r >= '0' && r <= '9':
		case r == '-' && j.Server == types.GroupServer && i > 0 && i < len(u)-1:
			dashes++
		default:
			return false
		}
	}
	return dashes <= 1
}
