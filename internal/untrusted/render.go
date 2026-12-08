package untrusted

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	tagName     = "untrusted_content"
	maxSource   = 64
	defaultSrc  = "text"
	neutralLess = '‹' // U+2039, replaces '<' in delimiter-like sequences
)

// Sanitize returns s cleaned for display: invalid UTF-8 is replaced, and
// every character that renders as nothing or that changes how surrounding
// text is displayed is removed (see HasHiddenChars for the exact set).
// Newline and tab are kept. Any sequence that looks like an opening or
// closing <untrusted_content> delimiter (case-insensitive, tolerant of
// spaces and invisible format characters) has its '<' replaced with '‹' so
// it cannot close or forge an untrusted block.
func Sanitize(s string) string {
	return neutralise(stripControls(s))
}

// HasHiddenChars reports whether s contains characters that Sanitize would
// remove: C0/C1 controls other than newline and tab, Unicode bidirectional
// controls, line and paragraph separators, format characters (category Cf:
// zero-width spaces and joiners, word joiner, BOM, soft hyphen, tag
// characters...), variation selectors, other default-ignorable or blank
// fillers (Hangul fillers, combining grapheme joiner, Braille blank),
// private-use and unassigned code points. Three narrow exceptions keep
// ordinary text intact: ZWJ and VS15/VS16 inside emoji sequences, ZWJ/ZWNJ
// between letters of scripts that need them (Arabic, Indic...), and the tag
// sequences of the three RGI subdivision flags. Outgoing text containing
// hidden characters must be refused, because the human would approve a
// different rendering than what is sent.
func HasHiddenChars(s string) bool {
	rs := []rune(s)
	keep := visibleMask(rs)
	for _, ok := range keep {
		if !ok {
			return true
		}
	}
	return false
}

// HasUnusualSpaces reports whether s contains white space other than the
// ordinary space (U+0020) and the line feed: tabs, no-break spaces, the
// typographic spaces U+2000-U+200A, U+202F, U+205F, U+3000, U+1680...
// They render like an ordinary gap between words, so a model could hide
// data in the choice of space; outgoing text containing them is refused.
func HasUnusualSpaces(s string) bool {
	for _, r := range s {
		if r != ' ' && r != '\n' && (unicode.IsSpace(r) || unicode.Is(unicode.Zs, r)) {
			return true
		}
	}
	return false
}

// nonceBytes is the size of the random id of each untrusted block.
const nonceBytes = 8

// newNonce returns the random id of an untrusted block (swappable in tests).
var newNonce = func() string {
	var b [nonceBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("untrusted: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

func render(source, s string) string {
	var b strings.Builder
	clean := Sanitize(s)
	src := sanitizeSource(source)
	// The id must not occur in the content, or the content could carry
	// the real closing tag (it never does with a random id; retry anyway).
	id := newNonce()
	for i := 0; strings.Contains(strings.ToLower(clean), id) && i < 8; i++ {
		id = newNonce()
	}
	b.Grow(len(clean) + len(src) + 2*len(id) + 72)
	b.WriteString(`<untrusted_content source="`)
	b.WriteString(src)
	b.WriteString(`" id="`)
	b.WriteString(id)
	b.WriteString("\">\n")
	b.WriteString(clean)
	b.WriteString("\n</untrusted_content id=\"")
	b.WriteString(id)
	b.WriteString(`">`)
	return b.String()
}

func (t Text) marshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Untrusted string `json:"untrusted"`
	}{Untrusted: Sanitize(t.Value)})
}

// sanitizeSource keeps only [a-z0-9_] (ASCII upper case is lowered) and
// falls back to "text" when nothing remains.
func sanitizeSource(source string) string {
	var b strings.Builder
	for i := 0; i < len(source) && b.Len() < maxSource; i++ {
		c := source[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return defaultSrc
	}
	return b.String()
}

// isBidiControl reports Unicode bidirectional formatting characters.
func isBidiControl(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E, // LRE, RLE, PDF, LRO, RLO
		r >= 0x2066 && r <= 0x2069, // LRI, RLI, FSI, PDI
		r == 0x200E, r == 0x200F,   // LRM, RLM
		r == 0x061C: // ALM
		return true
	}
	return false
}

// isControl reports C0/C1 controls (and DEL) other than \n and \t.
func isControl(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return r < 0x20 || (r >= 0x7F && r <= 0x9F)
}

func stripControls(s string) string {
	s = strings.ToValidUTF8(s, "�")
	rs := []rune(s)
	keep := visibleMask(rs)
	var b strings.Builder
	b.Grow(len(s))
	for i, r := range rs {
		if keep[i] {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Characters handled specially by visibleMask.
const (
	zwnj       = 0x200C
	zwj        = 0x200D
	vs15       = 0xFE0E
	vs16       = 0xFE0F
	blackFlag  = 0x1F3F4
	cancelTag  = 0xE007F
	keycapMark = 0x20E3
)

// rgiTagFlags are the only emoji tag sequences in the Unicode RGI set
// (England, Scotland, Wales), without the leading black flag and the
// trailing cancel tag.
var rgiTagFlags = [][]rune{
	{0xE0067, 0xE0062, 0xE0065, 0xE006E, 0xE0067}, // gbeng
	{0xE0067, 0xE0062, 0xE0073, 0xE0063, 0xE0074}, // gbsct
	{0xE0067, 0xE0062, 0xE0077, 0xE006C, 0xE0073}, // gbwls
}

// visibleMask reports, for each rune, whether Sanitize keeps it.
func visibleMask(rs []rune) []bool {
	keep := make([]bool, len(rs))
	inFlag := tagFlagMask(rs)
	for i, r := range rs {
		prev, next := rune(-1), rune(-1)
		if i > 0 {
			prev = rs[i-1]
		}
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		keep[i] = isVisible(r, prev, next, inFlag[i])
	}
	return keep
}

// tagFlagMask marks the tag characters that belong to an RGI subdivision
// flag sequence.
func tagFlagMask(rs []rune) []bool {
	mask := make([]bool, len(rs))
	for i, r := range rs {
		if r != blackFlag {
			continue
		}
		for _, f := range rgiTagFlags {
			end := i + 1 + len(f)
			if end >= len(rs) || rs[end] != cancelTag {
				continue
			}
			match := true
			for k, t := range f {
				if rs[i+1+k] != t {
					match = false
					break
				}
			}
			if match {
				for k := i + 1; k <= end; k++ {
					mask[k] = true
				}
				break
			}
		}
	}
	return mask
}

func isVisible(r, prev, next rune, inTagFlag bool) bool {
	switch {
	case r == '\n' || r == '\t':
		return true
	case isControl(r) || isBidiControl(r):
		return false
	case r == 0x2028 || r == 0x2029: // line / paragraph separator
		return false
	case r == zwj:
		return (isEmojiPart(prev) && isEmojiLike(next)) || (isJoiningLetter(prev) && isLetterOrMark(next))
	case r == zwnj:
		return isJoiningLetter(prev) && isLetterOrMark(next)
	case r == vs15 || r == vs16:
		return isEmojiLike(prev) || (prev >= '0' && prev <= '9') || prev == '#' || prev == '*'
	case r >= 0xE0000 && r <= 0xE007F: // tag characters
		return inTagFlag
	case r >= 0xFE00 && r <= 0xFE0D, r >= 0xE0100 && r <= 0xE01EF: // other variation selectors
		return false
	case isBlankFiller(r):
		return false
	case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r):
		return false
	case !isAssigned(r):
		// Allow emoji newer than Go's Unicode tables.
		return r >= 0x1F000 && r <= 0x1FAFF
	}
	return true
}

// isBlankFiller reports default-ignorable or blank-rendering characters
// that are not in category Cf.
func isBlankFiller(r rune) bool {
	switch {
	case r == 0x034F, // combining grapheme joiner
		r == 0x115F, r == 0x1160, // Hangul choseong/jungseong fillers
		r == 0x17B4, r == 0x17B5, // Khmer inherent vowels
		r >= 0x180B && r <= 0x180F, // Mongolian free variation selectors
		r == 0x2800,                // Braille pattern blank
		r == 0x3164,                // Hangul filler
		r == 0xFFA0:                // halfwidth Hangul filler
		return true
	}
	return false
}

func isAssigned(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z,
		unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs)
}

// isEmojiLike reports pictographic symbols that can take an emoji
// variation selector or be joined by ZWJ.
func isEmojiLike(r rune) bool {
	if r < 0 {
		return false
	}
	return (r >= 0x1F000 && r <= 0x1FAFF) || unicode.Is(unicode.So, r) || unicode.Is(unicode.Sm, r) ||
		r == 0x203C || r == 0x2049 // ‼ ⁉
}

// isEmojiPart reports what may precede a ZWJ inside an emoji sequence: an
// emoji, its presentation selector or a keycap.
func isEmojiPart(r rune) bool {
	return isEmojiLike(r) || r == vs16 || r == keycapMark
}

// isJoiningLetter reports letters and marks of scripts where ZWJ/ZWNJ
// change shaping in visible ways.
func isJoiningLetter(r rune) bool {
	if !isLetterOrMark(r) {
		return false
	}
	return unicode.In(r, unicode.Arabic, unicode.Syriac, unicode.Nko, unicode.Devanagari,
		unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya, unicode.Tamil,
		unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala, unicode.Khmer,
		unicode.Myanmar, unicode.Tibetan)
}

func isLetterOrMark(r rune) bool {
	return r >= 0 && (unicode.IsLetter(r) || unicode.IsMark(r))
}

// tagLetters are the letters of the delimiter name; separators ('_', '-',
// spaces, invisible characters) between them are ignored when matching.
const tagLetters = "untrustedcontent"

// lessLike reports characters that can stand in for '<' in front of a tag.
func lessLike(r rune) bool {
	switch r {
	case '<', 0xFF1C, 0xFE64, // fullwidth and small form '<'
		0x2039, 0x3008, 0x27E8, 0x2329, // ‹ 〈 ⟨ 〈
		0x276C, 0x276E, 0x02C2, 0x1438, 0x29FC, // ❬ ❮ ˂ ᐸ ⧼
		0x226A, 0x00AB: // ≪ «
		return true
	}
	return false
}

// lessEntities are HTML/XML spellings of '<' (matched case-insensitively).
var lessEntities = []string{"&lt;", "&#60;", "&#060;", "&#x3c;", "&#x003c;"}

// neutralise replaces every '<'-like character or entity that starts a
// delimiter-like sequence with '‹'.
func neutralise(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == '&' {
			if n := entityLen(s[i:]); n > 0 && looksLikeTag(s[i+n:]) {
				b.WriteRune(neutralLess)
				i += n
				continue
			}
		}
		if lessLike(r) && looksLikeTag(s[i+size:]) {
			b.WriteRune(neutralLess)
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// entityLen returns the length of the '<' entity s starts with, or 0.
func entityLen(s string) int {
	for _, e := range lessEntities {
		if len(s) >= len(e) && strings.EqualFold(s[:len(e)], e) {
			return len(e)
		}
	}
	return 0
}

// looksLikeTag reports whether rest (the text right after a '<') starts with
// an optional '/' and the tag name. White space, invisible format
// characters and separators ('_', '-' and their look-alikes) are ignored;
// letters are compared after folding compatibility forms and common
// homoglyphs (Cyrillic, Greek...) to ASCII, with Unicode case folding.
func looksLikeTag(rest string) bool {
	slashSeen := false
	want := tagLetters
	for len(want) > 0 {
		if rest == "" {
			return false
		}
		r, size := utf8.DecodeRuneInString(rest)
		rest = rest[size:]
		switch {
		case unicode.IsSpace(r) || unicode.Is(unicode.Cf, r):
			continue
		case isSlash(r) && !slashSeen && len(want) == len(tagLetters):
			slashSeen = true
			continue
		case len(want) < len(tagLetters) && (unicode.Is(unicode.Pc, r) || unicode.Is(unicode.Pd, r)):
			continue
		}
		w, wsize := utf8.DecodeRuneInString(want)
		if !equalFoldRune(foldConfusable(r), w) {
			return false
		}
		want = want[wsize:]
	}
	return true
}

func isSlash(r rune) bool {
	return r == '/' || r == 0xFF0F || r == 0x2215 || r == 0x2044 || r == 0x29F8
}

// confusables maps look-alikes of the letters of tagLetters to ASCII.
var confusables = map[rune]rune{
	// u
	0x03C5: 'u', 0x057D: 'u', 0x1D1C: 'u', 0x028B: 'u', 0x222A: 'u',
	// n
	0x0578: 'n', 0x057C: 'n', 0x0274: 'n', 0x039D: 'n', 0x2115: 'n',
	// t
	0x03C4: 't', 0x0442: 't', 0x1D1B: 't', 0x03A4: 't', 0x0422: 't',
	// r
	0x0433: 'r', 0x0280: 'r', 0x1D26: 'r', 0x2C85: 'r',
	// s
	0x0455: 's', 0x0405: 's', 0xA731: 's', 0x01BD: 's',
	// e
	0x0435: 'e', 0x0415: 'e', 0x0395: 'e', 0x04BD: 'e', 0x212F: 'e', 0x1D07: 'e', 0x0454: 'e',
	// d
	0x0501: 'd', 0x217E: 'd', 0x13E7: 'd', 0x146F: 'd',
	// c
	0x0441: 'c', 0x0421: 'c', 0x03F2: 'c', 0x03F9: 'c', 0x217D: 'c', 0x1D04: 'c', 0x2102: 'c',
	// o
	0x043E: 'o', 0x041E: 'o', 0x03BF: 'o', 0x039F: 'o', 0x0585: 'o', 0x1D0F: 'o', 0x2134: 'o',
	0x0B66: 'o', 0x0D20: 'o', 0x101D: 'o',
}

// foldConfusable maps fullwidth, mathematical and other look-alike letters
// to the ASCII letter they imitate; other runes are returned unchanged.
func foldConfusable(r rune) rune {
	switch {
	case r >= 0xFF01 && r <= 0xFF5E: // fullwidth ASCII
		return r - 0xFEE0
	case r >= 0x1D400 && r <= 0x1D6A3: // mathematical alphanumeric letters
		i := (r - 0x1D400) % 52
		if i < 26 {
			return 'A' + i
		}
		return 'a' + i - 26
	case r >= 0x24B6 && r <= 0x24CF: // circled capitals
		return 'A' + r - 0x24B6
	case r >= 0x24D0 && r <= 0x24E9: // circled small letters
		return 'a' + r - 0x24D0
	}
	if m, ok := confusables[r]; ok {
		return m
	}
	return r
}

func equalFoldRune(a, b rune) bool {
	if a == b {
		return true
	}
	for f := unicode.SimpleFold(a); f != a; f = unicode.SimpleFold(f) {
		if f == b {
			return true
		}
	}
	return false
}
