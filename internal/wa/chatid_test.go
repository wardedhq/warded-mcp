// SPDX-License-Identifier: GPL-3.0-or-later

package wa

import (
	"errors"
	"testing"

	"github.com/wardedhq/warded-mcp/internal/chatid"
)

// compareChatID checks that the permission normalizer (internal/chatid)
// and the gateway's recipient parser accept the same inputs, give the
// same JID and fail for the same reason.
func compareChatID(t *testing.T, s string) {
	t.Helper()
	j, werr := parseChatOrPhone(s)
	c, cerr := chatid.Normalize(s)
	pairs := []struct{ wa, chatid error }{
		{errEmptyTarget, chatid.ErrEmpty},
		{errInvalidPhone, chatid.ErrPhone},
		{errInvalidJID, chatid.ErrJID},
		{errUnsupportedTarget, chatid.ErrUnsupported},
	}
	switch {
	case werr == nil && cerr == nil:
		if j.String() != c {
			t.Fatalf("%q: gateway %q, chatid %q", s, j.String(), c)
		}
	case werr != nil && cerr != nil:
		for _, p := range pairs {
			if errors.Is(werr, p.wa) != errors.Is(cerr, p.chatid) {
				t.Fatalf("%q: gateway error %v, chatid error %v", s, werr, cerr)
			}
		}
	default:
		t.Fatalf("%q: gateway (%q, %v), chatid (%q, %v)", s, j.String(), werr, c, cerr)
	}
}

func TestChatIDAgreesWithGateway(t *testing.T) {
	for _, s := range chatIDCorpus {
		compareChatID(t, s)
	}
}

func FuzzChatIDAgreesWithGateway(f *testing.F) {
	for _, s := range chatIDCorpus {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { compareChatID(t, s) })
}

var chatIDCorpus = []string{
	"", " ", "+", "+15550000001", " +1 (555) 000-0001 ", "1.555.000.0001", "123456", "1234567", "123456789012345",
	"1234567890123456", "+0123456789", "1+555", "++1555000000", "١٢٣٤٥٦٧", "\xff\xfe", "1555 0000001",
	"15550000001@s.whatsapp.net", "15550000001@c.us", "15550000001:12@s.whatsapp.net", "15550000001.0:12@s.whatsapp.net",
	"15550000001.1@s.whatsapp.net", "1.2.3@s.whatsapp.net", "1:2:3@s.whatsapp.net", "1.0:1:2@s.whatsapp.net",
	"1.x@s.whatsapp.net", "1:x@s.whatsapp.net", "1.+1:-2@s.whatsapp.net", "1.99999999999999999999@s.whatsapp.net",
	"123@lid", "123:1@lid", "120363000000000001@g.us", "1-2@g.us", "1-2-3@g.us", "-1@g.us", "1-@g.us",
	"1-2@s.whatsapp.net", "1-2@lid", "status@broadcast", "123@broadcast", "123@newsletter", "1@S.WHATSAPP.NET",
	"1@example.com", "1@bot", "1@hosted", "@s.whatsapp.net", "1@", "@", "1@s.whatsapp.net@x", "a@g.us",
	"0123@s.whatsapp.net", "1234567890123456789012345678901234567890123456789012345678901234@lid",
	"12345678901234567890123456789012345678901234567890123456789012345@lid",
}
