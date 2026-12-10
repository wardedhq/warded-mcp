// SPDX-License-Identifier: GPL-3.0-or-later

package profile

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
)

func TestArgsGolden(t *testing.T) {
	salt := make([]byte, SaltSize)
	for i := range salt {
		salt[i] = byte(i)
	}
	get, err := GetMessagesArgs("15550000001@s.whatsapp.net")
	if err != nil {
		t.Fatal(err)
	}
	all, err := SearchMessagesArgs("")
	if err != nil {
		t.Fatal(err)
	}
	one, err := SearchMessagesArgs("120363000000000001@g.us")
	if err != nil {
		t.Fatal(err)
	}
	send, err := SendMessageArgs(salt, "see you at 6")
	if err != nil {
		t.Fatal(err)
	}
	// Digests checked independently: printf 'warded/v1/request-args\0<bytes>' | shasum -a 256.
	for _, tc := range []struct {
		v             canonical.Value
		bytes, digest string
	}{
		{ListChatsArgs(), `{"tool":"list_chats"}`, "sha256:512e6f54e7b496e9a081c89f641322b2fb416cefa2aad7515020c0012087d332"},
		{get, `{"chat":"15550000001@s.whatsapp.net","tool":"get_messages"}`, "sha256:3735c7af548e57caa9f7738a0e1cd3f89481daaa642fa13e96d550540997455f"},
		{all, `{"tool":"search_messages"}`, "sha256:208f2c46ec9165c854c3a6a551ab548c7ea6ec313a36ab721bec14a9b8739774"},
		{one, `{"chat":"120363000000000001@g.us","tool":"search_messages"}`, "sha256:00a46527c8f0f9d9380b41295ef035fb080b5fce6b50c46a80b9a980be0bbe2d"},
		{send, `{"salt":"AAECAwQFBgcICQoLDA0ODw","text":"see you at 6","tool":"send_message"}`, "sha256:0ddf172d7ad3d37214c25d8c8e9a88800963614847554ca41d031f859fa57fdf"},
	} {
		if got := string(canonical.Encode(tc.v)); got != tc.bytes {
			t.Errorf("bytes = %s, want %s", got, tc.bytes)
		}
		if got := ArgsDigest(tc.v); got != tc.digest {
			t.Errorf("digest of %s = %s, want %s", tc.bytes, got, tc.digest)
		}
	}
}

func TestArgsRefused(t *testing.T) {
	salt := make([]byte, SaltSize)
	for _, text := range []string{"bad \xff utf-8", "noncharacter ﷐", "noncharacter ￿", "\U0010fffe"} {
		if _, err := SendMessageArgs(salt, text); !errors.Is(err, ErrArgs) {
			t.Errorf("SendMessageArgs(%q) = %v, want ErrArgs", text, err)
		}
	}
	for _, text := range []string{"", "line\nbreak \"quotes\" \\ \u0000   é 😀"} {
		if _, err := SendMessageArgs(salt, text); err != nil {
			t.Errorf("SendMessageArgs(%q): %v", text, err)
		}
	}
	for _, n := range []int{0, 15, 17} {
		if _, err := SendMessageArgs(make([]byte, n), "x"); !errors.Is(err, ErrArgs) {
			t.Errorf("salt of %d bytes accepted", n)
		}
	}
	for _, chat := range []string{"+15550000001", "15550000001@c.us", "15550000001:1@s.whatsapp.net", "x"} {
		if _, err := GetMessagesArgs(chat); !errors.Is(err, ErrArgs) {
			t.Errorf("GetMessagesArgs(%q) accepted a chat that is not normalized", chat)
		}
		if _, err := SearchMessagesArgs(chat); !errors.Is(err, ErrArgs) {
			t.Errorf("SearchMessagesArgs(%q) accepted a chat that is not normalized", chat)
		}
	}
	if s, err := DecodeSalt(EncodeSalt(make([]byte, SaltSize))); err != nil || len(s) != SaltSize {
		t.Fatalf("salt round trip: %v", err)
	}
	for _, bad := range []string{"", "AAECAwQFBgcICQoLDA0ODw==", "AAECAwQFBgcICQoLDA0O", "AAECAwQFBgcICQoLDA0ODw+", "AAECAwQFBgcICQoLDA0ODwAA"} {
		if _, err := DecodeSalt(bad); err == nil {
			t.Errorf("DecodeSalt(%q) accepted", bad)
		}
	}
}

func TestActionsAndResources(t *testing.T) {
	for tool, want := range map[string]string{
		ToolListChats: ActionRead, ToolGetMessages: ActionRead, ToolSearchMessages: ActionRead, ToolSendMessage: ActionSend,
	} {
		if got, ok := ActionOf(tool); !ok || got != want {
			t.Errorf("ActionOf(%s) = %s, %t", tool, got, ok)
		}
	}
	if _, ok := ActionOf("reset"); ok {
		t.Error("unknown tool has an action")
	}
	if r, err := ResourceFor("+1 555 000 0001"); err != nil || r != "wa:15550000001@s.whatsapp.net" {
		t.Errorf("ResourceFor = %q, %v", r, err)
	}
	if _, err := ResourceFor("status@broadcast"); err == nil {
		t.Error("broadcast resource accepted")
	}
}

func TestCaps(t *testing.T) {
	if WindowCap(ActionSend) != 7*24*time.Hour || WindowCap(ActionRead) != 30*24*time.Hour {
		t.Error("grant window caps (D4)")
	}
	if RequestLifetime != 300*time.Second || MinLifetimeForPrompt != 60*time.Second || ReplayAllowance != 60*time.Second {
		t.Error("request lifetime caps")
	}
	if MaxReadSet != 64 || MaxRequestSize != 8192 || MaxRequiredStatuses != 32 || SaltSize != 16 {
		t.Error("size caps")
	}
	if DemoGrantWindow != time.Hour || ConsentMaxAge != 7*24*time.Hour || MinGrantWindow != 5*time.Minute {
		t.Error("windows")
	}
}

// TestRefusalText checks the refusal format and that no reason names a
// command: the model reads it and must not be told what to run.
func TestRefusalText(t *testing.T) {
	got := Refusal(ErrReqMissing, Reason(ErrReqMissing, ReasonInput{}))
	want := "NOT ALLOWED (E_REQ_MISSING): this AI app did not send a signed request, and the user requires one. " +
		"Nothing was sent and no confirmation was shown. Only the user can change this, from a terminal. " +
		"Do not retry and do not run warded commands."
	if got != want {
		t.Fatalf("Refusal =\n%s\nwant\n%s", got, want)
	}
	end := time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)
	codes := append([]string{
		"E_SCOPE", "E_REVOKED", "E_AUTHORITY_EXPIRED", "E_AUTHORITY_NOT_YET_VALID", "E_AUTHORITY_MISSING",
		"E_REVOCATION_STALE", "E_REQUEST_EXPIRED", "E_REQUEST_NOT_YET_VALID", "E_AGREEMENT", "E_AGREEMENT_UNCONFIRMED",
		"E_SIGNATURE", "E_SCHEMA", "E_SOMETHING_NEW",
	}, GatewayCodes...)
	for _, code := range codes {
		for _, in := range []ReasonInput{{}, {Agent: "assistant", Action: ActionSend, End: end}, {Agent: "reader", Action: ActionRead}} {
			r := Reason(code, in)
			if r == "" || strings.HasSuffix(r, ".") || r != strings.TrimSpace(r) {
				t.Errorf("%s: malformed reason %q", code, r)
			}
			low := strings.ToLower(r)
			for _, bad := range []string{"warded", "`", " run ", "command", "policy", "grant ", "--"} {
				if strings.Contains(low, bad) {
					t.Errorf("%s: reason %q names a command (%q)", code, r, bad)
				}
			}
		}
	}
	for code, want := range map[string]string{
		"E_SCOPE":             "the user has not allowed assistant to message this chat",
		"E_REVOKED":           "the user revoked assistant's permission",
		"E_AUTHORITY_EXPIRED": "assistant's permission ended at 10:00",
		"E_REVOCATION_STALE":  "the user's permission for assistant needs renewing by the user",
		"E_REQ_RECIPIENT":     "the recipient resolves to an identifier that the permission does not list",
	} {
		if got := Reason(code, ReasonInput{Agent: "assistant", Action: ActionSend, End: end}); got != want {
			t.Errorf("Reason(%s) = %q, want %q", code, got, want)
		}
	}
	got = NotSent("E_REVOKED", Reason("E_REVOKED", ReasonInput{Agent: "assistant", Action: ActionSend}))
	want = "NOT SENT (E_REVOKED): the user revoked assistant's permission. The user's approval could not be used. " +
		"Nothing was sent. Do not retry."
	if got != want {
		t.Fatalf("NotSent =\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(SameUserSentence, "not isolation from other software of the same user") {
		t.Error("same-user sentence")
	}
}
