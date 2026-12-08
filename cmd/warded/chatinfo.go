package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wardedhq/warded-mcp/internal/store"
	"github.com/wardedhq/warded-mcp/internal/untrusted"
)

// maxShownName caps third-party names printed by the CLI.
const maxShownName = 48

// displayText makes third-party text safe to print on one terminal line or
// in a dialog: invisible, bidirectional and control characters removed
// (untrusted.Sanitize), every run of white space collapsed to one space,
// capped.
func displayText(s string) string {
	s = strings.Join(strings.FieldsFunc(untrusted.Sanitize(s), unicode.IsSpace), " ")
	if utf8.RuneCountInString(s) > maxShownName {
		s = string([]rune(s)[:maxShownName]) + "…"
	}
	return s
}

// Where a chat's displayed name comes from.
const (
	srcAddressBook = "saved contact"
	srcContact     = "chosen by the contact (not verified)"
	srcGroup       = "group name (chosen by its members)"
	srcNone        = "no name known"
)

// chatInfo is what a human needs to recognise a chat.
type chatInfo struct {
	JID     string
	IsGroup bool
	Known   bool   // warded has stored this chat
	Phone   string // digits, direct chats when known
	Name    string // display-safe
	Source  string // one of the src* labels
}

// addressBookName returns the name the user saved for one of jids in their
// own address book (whatsmeow's synced contacts), "" when none.
func addressBookName(ctx context.Context, db *sql.DB, jids ...string) string {
	if db == nil {
		return ""
	}
	for _, j := range jids {
		if j == "" {
			continue
		}
		var full, first sql.NullString
		err := db.QueryRowContext(ctx,
			`SELECT full_name, first_name FROM whatsmeow_contacts WHERE their_jid = ? LIMIT 1`, j).Scan(&full, &first)
		if err != nil {
			continue // no such contact, or no contact table yet
		}
		for _, n := range []string{full.String, first.String} {
			if n = displayText(n); n != "" {
				return n
			}
		}
	}
	return ""
}

// lookupChat gathers chatInfo for jid from the local database only.
func lookupChat(ctx context.Context, st *store.Store, pairs map[string]string, jid string) chatInfo {
	ci := chatInfo{JID: jid, IsGroup: strings.HasSuffix(jid, "@g.us"), Source: srcNone}
	if st == nil {
		return ci
	}
	alt := pairs[jid]
	for _, j := range []string{jid, alt} {
		if user, ok := strings.CutSuffix(j, "@s.whatsapp.net"); ok && user != "" {
			ci.Phone = user
		}
	}
	stored, err := st.GetChat(ctx, jid)
	if err != nil && alt != "" {
		stored, err = st.GetChat(ctx, alt)
	}
	ci.Known = err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		ci.Known = false
	}
	if !ci.IsGroup {
		if n := addressBookName(ctx, st.DB, jid, alt); n != "" {
			ci.Name, ci.Source = n, srcAddressBook
			return ci
		}
	}
	if n := displayText(stored.Name); ci.Known && n != "" {
		ci.Name, ci.Source = n, srcContact
		if ci.IsGroup {
			ci.Source = srcGroup
		}
	}
	return ci
}

// describe renders ci on one line for the approval dialog.
func (ci chatInfo) describe() string {
	parts := []string{"direct chat"}
	if ci.IsGroup {
		parts[0] = "GROUP: every member's messages"
	}
	if ci.Phone != "" {
		parts = append(parts, "number +"+ci.Phone)
	}
	if ci.Name != "" {
		parts = append(parts, fmt.Sprintf("%s: \"%s\"", ci.Source, ci.Name))
	} else {
		parts = append(parts, srcNone)
	}
	if !ci.Known {
		parts = append(parts, "WARNING: warded has never seen this chat, check the ID with 'warded chats'")
	}
	return strings.Join(parts, ", ")
}

// chatDescriber returns a function describing a chat JID for the approval
// dialog, from the local database.
func chatDescriber(ctx context.Context, st *store.Store) func(string) string {
	var pairs map[string]string
	if st != nil {
		pairs = lidPairs(ctx, st.DB)
	}
	return func(jid string) string { return lookupChat(ctx, st, pairs, jid).describe() }
}
