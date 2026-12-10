package confirm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/untrusted"
)

// MaxTextRunes is the longest message text (in Unicode code points) that
// Confirm accepts.
const MaxTextRunes = 4096

// ErrInvalidDraft is returned (wrapped) by Confirm when the draft is empty,
// too long or not valid UTF-8. No human is asked in that case.
var ErrInvalidDraft = errors.New("confirm: invalid draft")

// Channel names recorded in ConfirmedDraft.Channel.
const (
	ChannelElicitation = "elicitation"
	ChannelOSDialog    = "os-dialog"
)

// DialogTitle is the title of the native confirmation dialog.
const DialogTitle = "warded: send this WhatsApp message?"

// ErrDialogUnavailable is returned (possibly wrapped) by a DialogFunc, before
// anything is shown, when no native dialog can be displayed. Confirm then
// reports ErrNoChannel.
var ErrDialogUnavailable = errors.New("confirm: native dialog unavailable")

// maxNameRunes caps the third-party display name shown in the summary.
const maxNameRunes = 64

// identityWarningWindow is how long after a security code change the
// summary keeps warning about it.
const identityWarningWindow = 30 * 24 * time.Hour

// Thresholds above which a run of blank characters is shown shortened.
const (
	maxBlankLines = 3  // line breaks in one run of white space
	maxBlankRun   = 16 // other white-space characters in one run
)

// Delimiters of the message area of the summary. Every line of the message
// itself is prefixed with messagePrefix, so no part of the text can look
// like one of these lines or like any other line warded writes (a fake end
// of message followed by a fake warded note or a fake header).
const (
	messagePrefix = "│ "
	messageOpen   = "┌──────────── message start"
	messageClose  = "└──────────── message end"
)

// summary renders the confirmation text. Trusted, server-derived fields
// (chat ID, kind, number) come first; the third-party display name is
// flattened to one short line and labelled by where it comes from, so it
// cannot forge or push down the trusted lines. The message follows with
// every line prefixed, and the recipient is repeated after it for a human
// who scrolled past the header.
func summary(d Draft) string {
	text := untrusted.Sanitize(d.Text)
	shown, shortened := shortenBlankRuns(text)
	shown, oddSpaces := markUnusualSpaces(shown)
	runes := utf8.RuneCountInString(d.Text)
	lines := strings.Count(d.Text, "\n") + 1
	number := formatPhone(d)
	chatID := untrusted.Sanitize(oneLine(d.ChatJID, 0))

	var b strings.Builder
	b.WriteString("Send this WhatsApp message?\n\n")
	if d.Authority != nil {
		b.WriteString(authorityLine(*d.Authority))
		b.WriteString("\n\n")
	}
	fmt.Fprintf(&b, "Chat ID: %s\n", chatID)
	if strings.HasSuffix(d.ChatJID, "@g.us") {
		b.WriteString("Kind: GROUP (every member receives it)\n")
	} else {
		b.WriteString("Kind: direct chat\n")
	}
	fmt.Fprintf(&b, "Number: %s\n", number)
	switch name := displayName(d.ChatName); {
	case name == "":
		b.WriteString("Name: (unknown)\n")
	case d.NameFromAddressBook:
		fmt.Fprintf(&b, "Saved contact (name from your own address book): \"%s\"\n", name)
	default:
		fmt.Fprintf(&b, "Name (chosen by the contact or group, not verified): \"%s\"\n", name)
	}
	if !d.IdentityChangedAt.IsZero() && time.Since(d.IdentityChangedAt) < identityWarningWindow {
		fmt.Fprintf(&b, "WARNING: this contact's WhatsApp security code changed on %s. "+
			"If you did not expect it, the number may now belong to someone else: do not send.\n",
			d.IdentityChangedAt.UTC().Format("2006-01-02 15:04 MST"))
	}
	fmt.Fprintf(&b, "Length: %d characters\n", runes)
	fmt.Fprintf(&b, "Lines: %d\n", lines)
	if text != d.Text {
		b.WriteString("Note: the text contains invisible or control characters that are hidden or altered below.\n")
	}
	if shortened {
		b.WriteString("Note: long runs of blank space are shown shortened as ⟦…⟧ below; the length above counts every character.\n")
	}
	if oddSpaces {
		b.WriteString("Note: the text contains spaces other than ordinary spaces; they are shown as ⟦U+XXXX⟧ below.\n")
	}
	fmt.Fprintf(&b, "\nMessage (every line of it starts with \"%s\"; nothing else is part of it):\n", strings.TrimSpace(messagePrefix))
	b.WriteString(messageOpen + "\n")
	for _, l := range strings.Split(shown, "\n") {
		b.WriteString(messagePrefix)
		b.WriteString(l)
		b.WriteString("\n")
	}
	b.WriteString(messageClose + "\n")
	fmt.Fprintf(&b, "Recipient (repeated): %s, chat ID %s; %d characters, %d line(s).", number, chatID, runes, lines)
	return b.String()
}

// authorityLine renders the trusted line of a send gated by per-agent
// permissions: "Requested by assistant · allowed by you until 10:00 ·
// under your agreement "…" with Bob · this request expires in 4 min 50 s".
func authorityLine(a Authority) string {
	parts := []string{"Requested by " + displayName(a.Agent)}
	if !a.Until.IsZero() {
		parts = append(parts, "allowed by you until "+clockAt(a.Until, a.Now))
	}
	if a.Agreement != "" {
		s := fmt.Sprintf("under your agreement \"%s\"", displayName(a.Agreement))
		if a.With != "" {
			s += " with " + displayName(a.With)
		}
		parts = append(parts, s)
	}
	if !a.Expires.IsZero() {
		parts = append(parts, "this request expires in "+remaining(a.Expires.Sub(a.Now)))
	}
	return strings.Join(parts, " · ")
}

// clockAt renders t in local time: the time of day when it is the same
// day as now, the date and time otherwise.
func clockAt(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04")
	}
	return t.Format("2006-01-02 15:04")
}

// remaining renders a short duration: "4 min 50 s", "4 min", "50 s".
func remaining(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	m, s := int(d/time.Minute), int(d%time.Minute/time.Second)
	switch {
	case m > 0 && s > 0:
		return fmt.Sprintf("%d min %d s", m, s)
	case m > 0:
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d s", s)
}

// elicitationMessage renders the summary for an MCP elicitation. Clients
// may render that message as Markdown (or HTML), where comments, link
// definitions or link syntax in the text would be hidden while WhatsApp
// sends them: the whole summary is put in a fenced code block whose fence
// is longer than any run of backticks in it, so it is shown literally.
func elicitationMessage(d Draft) string {
	s := summary(d)
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	return fence + "text\n" + s + "\n" + fence
}

// markUnusualSpaces replaces every white-space character other than the
// ordinary space and the line feed by a visible ⟦U+XXXX⟧ token.
func markUnusualSpaces(s string) (string, bool) {
	if !untrusted.HasUnusualSpaces(s) {
		return s, false
	}
	var b strings.Builder
	for _, r := range s {
		if r != ' ' && r != '\n' && (unicode.IsSpace(r) || unicode.Is(unicode.Zs, r)) {
			fmt.Fprintf(&b, "⟦U+%04X⟧", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), true
}

// displayName returns the sanitized chat name on a single line (every run
// of white space, line breaks included, becomes one space), capped at
// maxNameRunes.
func displayName(name string) string {
	return oneLine(untrusted.Sanitize(name), maxNameRunes)
}

// oneLine collapses every run of white space to one space and trims; when
// max > 0 the result is capped at max runes (an ellipsis marks the cut).
func oneLine(s string, max int) string {
	s = strings.Join(strings.FieldsFunc(s, unicode.IsSpace), " ")
	if max > 0 && utf8.RuneCountInString(s) > max {
		r := []rune(s)
		s = string(r[:max]) + "…"
	}
	return s
}

// shortenBlankRuns replaces long runs of white space (which could push
// the rest of a message out of view) by a visible marker.
func shortenBlankRuns(s string) (string, bool) {
	var b strings.Builder
	shortened := false
	rs := []rune(s)
	for i := 0; i < len(rs); {
		if !unicode.IsSpace(rs[i]) {
			b.WriteRune(rs[i])
			i++
			continue
		}
		j, lines := i, 0
		for j < len(rs) && unicode.IsSpace(rs[j]) {
			if rs[j] == '\n' {
				lines++
			}
			j++
		}
		run := j - i
		if lines > maxBlankLines || run-lines > maxBlankRun {
			shortened = true
			fmt.Fprintf(&b, "\n⟦… %d blank characters, %d line breaks …⟧\n", run, lines)
		} else {
			b.WriteString(string(rs[i:j]))
		}
		i = j
	}
	return b.String(), shortened
}

func formatPhone(d Draft) string {
	if d.Phone != "" {
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, d.Phone)
		if digits != "" {
			return "+" + digits
		}
	}
	if strings.HasSuffix(d.ChatJID, "@g.us") {
		return "group"
	}
	return "(unknown number)"
}

func validateDraft(d Draft) error {
	switch {
	case strings.TrimSpace(d.ChatJID) == "":
		return fmt.Errorf("%w: empty recipient", ErrInvalidDraft)
	case d.Text == "":
		return fmt.Errorf("%w: empty text", ErrInvalidDraft)
	case !utf8.ValidString(d.Text):
		return fmt.Errorf("%w: text is not valid UTF-8", ErrInvalidDraft)
	case utf8.RuneCountInString(d.Text) > MaxTextRunes:
		return fmt.Errorf("%w: text longer than %d characters", ErrInvalidDraft, MaxTextRunes)
	case untrusted.HasHiddenChars(d.Text):
		// The human approves the sanitized rendering; refuse text whose
		// raw bytes would differ from what they saw.
		return fmt.Errorf("%w: text contains invisible, control or formatting characters", ErrInvalidDraft)
	case untrusted.HasUnusualSpaces(d.Text):
		// No-break, thin, ideographic... spaces and tabs look like an
		// ordinary space: a model could hide data in the choice of space.
		return fmt.Errorf("%w: text contains spaces other than ordinary spaces and line breaks", ErrInvalidDraft)
	}
	return nil
}

func (c *Confirmer) clock() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *Confirmer) confirm(ctx context.Context, ch policy.ConfirmChannel, d Draft, elicit ElicitFunc) (ConfirmedDraft, error) {
	if c == nil {
		return ConfirmedDraft{}, ErrNoChannel
	}
	if err := validateDraft(d); err != nil {
		return ConfirmedDraft{}, err
	}

	var channel string
	switch ch {
	case policy.ConfirmAuto:
		if elicit != nil {
			channel = ChannelElicitation
		} else {
			channel = ChannelOSDialog
		}
	case policy.ConfirmElicitation:
		channel = ChannelElicitation
	case policy.ConfirmOSDialog:
		channel = ChannelOSDialog
	default:
		return ConfirmedDraft{}, fmt.Errorf("%w: unknown confirmation channel %q", ErrNoChannel, string(ch))
	}
	if channel == ChannelElicitation && elicit == nil {
		return ConfirmedDraft{}, fmt.Errorf("%w: the MCP client does not support elicitation", ErrNoChannel)
	}
	if channel == ChannelOSDialog && c.dialog == nil {
		return ConfirmedDraft{}, fmt.Errorf("%w: no native dialog configured", ErrNoChannel)
	}

	ctx, cancel := context.WithTimeout(ctx, TTL)
	defer cancel()

	var ask func(context.Context) (bool, error)
	if channel == ChannelElicitation {
		body := elicitationMessage(d)
		ask = func(ctx context.Context) (bool, error) { return elicit(ctx, body) }
	} else {
		body := summary(d)
		code, err := newCode()
		if err != nil {
			return ConfirmedDraft{}, fmt.Errorf("%w: %v", ErrNoChannel, err)
		}
		ask = func(ctx context.Context) (bool, error) { return c.dialog(ctx, DialogTitle, body, code) }
	}

	accepted, err := runAsk(ctx, ask)
	// Exactly one channel is asked; whatever happens, there is no fallback.
	switch {
	case errors.Is(err, ErrDialogUnavailable):
		return ConfirmedDraft{}, fmt.Errorf("%w: %v", ErrNoChannel, err)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return ConfirmedDraft{}, ErrExpired
	case err != nil:
		return ConfirmedDraft{}, fmt.Errorf("%w: %w", ErrDeclined, err)
	case ctx.Err() != nil:
		return ConfirmedDraft{}, fmt.Errorf("%w: %w", ErrDeclined, ctx.Err())
	case !accepted:
		return ConfirmedDraft{}, ErrDeclined
	}

	return ConfirmedDraft{
		chatJID: d.ChatJID,
		text:    d.Text,
		textSum: sha256.Sum256([]byte(d.Text)),
		at:      c.clock(),
		channel: channel,
	}, nil
}

// runAsk runs ask and stops waiting when ctx is done, even if ask ignores ctx.
func runAsk(ctx context.Context, ask func(context.Context) (bool, error)) (bool, error) {
	type result struct {
		ok  bool
		err error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		defer func() {
			if p := recover(); p != nil {
				r = result{err: fmt.Errorf("confirmation channel panicked: %v", p)}
			}
			done <- r
		}()
		r.ok, r.err = ask(ctx)
	}()
	select {
	case r := <-done:
		return r.ok, r.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// newCode returns a uniformly random 6-digit code from crypto/rand.
func newCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func (c ConfirmedDraft) valid() bool {
	if c.chatJID == "" || c.text == "" || c.at.IsZero() || c.channel == "" {
		return false
	}
	age := time.Since(c.at)
	if age < 0 || age > TTL {
		return false
	}
	sum := sha256.Sum256([]byte(c.text))
	return subtle.ConstantTimeCompare(sum[:], c.textSum[:]) == 1
}

func (c *Confirmer) approveWithDialog(ctx context.Context, title, body string) error {
	if c == nil || c.dialog == nil {
		return fmt.Errorf("%w: no native dialog configured", ErrNoChannel)
	}
	code, err := newCode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoChannel, err)
	}
	ctx, cancel := context.WithTimeout(ctx, TTL)
	defer cancel()
	ok, err := runAsk(ctx, func(ctx context.Context) (bool, error) { return c.dialog(ctx, title, body, code) })
	switch {
	case errors.Is(err, ErrDialogUnavailable):
		return fmt.Errorf("%w: %v", ErrNoChannel, err)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return ErrExpired
	case err != nil:
		return fmt.Errorf("%w: %w", ErrDeclined, err)
	case !ok:
		return ErrDeclined
	}
	return nil
}
