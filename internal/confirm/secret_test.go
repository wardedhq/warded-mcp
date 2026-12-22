// SPDX-License-Identifier: GPL-3.0-or-later

package confirm

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The recovery code shown or typed in a secret dialog must never be on a
// helper's command line: it goes on stdin, and the typed answer comes back
// on stdout.
func TestExecSecretDialogsKeepSecretsOffArgv(t *testing.T) {
	const secret = "WR1-000G4-0R40M-30E20-9185G-R38E1-X7Q6"
	var args [][]string
	var stdins []string
	run := func(_ context.Context, a []string, stdin string) (string, int, error) {
		args, stdins = append(args, a), append(stdins, stdin)
		if a[0] == "--entry" {
			return secret + "\n", 0, nil
		}
		return "", 0, nil
	}
	ok, err := execShowSecret(context.Background(), run, "Recovery code", "Recovery code 1 of 3", secret)
	if err != nil || !ok {
		t.Fatalf("show: ok=%t err=%v", ok, err)
	}
	got, ok, err := execEnterSecret(context.Background(), run, "Recovery code", "Type recovery code 1 of 3")
	if err != nil || !ok || strings.TrimSpace(got) != secret {
		t.Fatalf("enter: %q ok=%t err=%v", got, ok, err)
	}
	for _, a := range args {
		if strings.Contains(strings.Join(a, "\x00"), "WR1-") {
			t.Errorf("argv contains the secret: %q", a)
		}
	}
	if !strings.Contains(stdins[0], secret) || !strings.Contains(strings.Join(args[0], " "), WrittenDownLabel) {
		t.Errorf("show: stdin %q, args %q", stdins[0], args[0])
	}
	if !strings.Contains(strings.Join(args[1], " "), "--hide-text") {
		t.Errorf("entry field not hidden: %q", args[1])
	}
	cancel := func(context.Context, []string, string) (string, int, error) { return "", 1, nil }
	if ok, err := execShowSecret(context.Background(), cancel, "t", "b", secret); ok || err != nil {
		t.Errorf("show cancel: ok=%t err=%v", ok, err)
	}
	if _, ok, err := execEnterSecret(context.Background(), cancel, "t", "b"); ok || err != nil {
		t.Errorf("enter cancel: ok=%t err=%v", ok, err)
	}
	broken := func(context.Context, []string, string) (string, int, error) { return "", -1, errBoom }
	if _, err := execShowSecret(context.Background(), broken, "t", "b", secret); !errors.Is(err, ErrDialogUnavailable) {
		t.Errorf("show broken: %v", err)
	}
	if _, _, err := execEnterSecret(context.Background(), broken, "t", "b"); !errors.Is(err, ErrDialogUnavailable) {
		t.Errorf("enter broken: %v", err)
	}
	failed := func(context.Context, []string, string) (string, int, error) { return "", 5, nil }
	if ok, err := execShowSecret(context.Background(), failed, "t", "b", secret); ok || err == nil {
		t.Errorf("show failed: ok=%t err=%v", ok, err)
	}
	if _, ok, err := execEnterSecret(context.Background(), failed, "t", "b"); ok || err == nil {
		t.Errorf("enter failed: ok=%t err=%v", ok, err)
	}
}

func TestSecretResult(t *testing.T) {
	ctx := context.Background()
	if err := secretResult(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := secretResult(ctx, false, nil); !errors.Is(err, ErrDeclined) {
		t.Fatalf("cancel = %v", err)
	}
	if err := secretResult(ctx, false, ErrDialogUnavailable); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("unavailable = %v", err)
	}
	if err := secretResult(ctx, false, errBoom); !errors.Is(err, ErrDeclined) {
		t.Fatalf("failure = %v", err)
	}
	expired, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	<-expired.Done()
	if err := secretResult(expired, false, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired = %v", err)
	}
}
