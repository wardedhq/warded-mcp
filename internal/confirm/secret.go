// SPDX-License-Identifier: GPL-3.0-or-later

package confirm

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Secret dialogs: the recovery codes of a did:warded owner are shown, and
// entered, only in native dialogs, never on the terminal, so that a
// process driving the terminal (an AI app with a shell tool) never learns
// one. The helper programs are those of the approval dialog, run the same
// way: by absolute path from trusted directories, with a scrubbed
// environment; the text and the secret go on the helper's stdin and the
// answer comes back on its stdout pipe, never in a process argument, the
// environment, a file, or warded's own stdout or stderr. This package
// handles them as opaque strings.

// WrittenDownLabel is the only button of the dialog that shows a secret.
const WrittenDownLabel = "I have written it down"

// ShowSecret shows body and secret in a native dialog whose only button is
// WrittenDownLabel. It returns nil once the human pressed it, ErrDeclined
// when the dialog was closed or cancelled, ErrExpired after TTL, or an
// error wrapping ErrNoChannel when no dialog can be shown.
func ShowSecret(ctx context.Context, title, body, secret string) error {
	if err := dialogAvailable(); err != nil {
		return fmt.Errorf("%w: %v", ErrNoChannel, err)
	}
	ctx, cancel := context.WithTimeout(ctx, TTL)
	defer cancel()
	ok, err := runAsk(ctx, func(ctx context.Context) (bool, error) { return showSecretDialog(ctx, title, body, secret) })
	return secretResult(ctx, ok, err)
}

// EnterSecret asks for a secret in a native dialog with a hidden entry
// field and returns what was typed. Errors are those of ShowSecret.
func EnterSecret(ctx context.Context, title, body string) (string, error) {
	if err := dialogAvailable(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoChannel, err)
	}
	ctx, cancel := context.WithTimeout(ctx, TTL)
	defer cancel()
	var answer string
	ok, err := runAsk(ctx, func(ctx context.Context) (bool, error) {
		a, ok, err := enterSecretDialog(ctx, title, body)
		answer = a
		return ok, err
	})
	if err := secretResult(ctx, ok, err); err != nil {
		return "", err
	}
	return strings.TrimRight(answer, "\r\n"), nil
}

// SecretDialogAvailable reports (nil) whether ShowSecret and EnterSecret
// can show a dialog, or why not (an error wrapping ErrNoChannel).
func SecretDialogAvailable() error {
	if err := dialogAvailable(); err != nil {
		return fmt.Errorf("%w: %v", ErrNoChannel, err)
	}
	return nil
}

func secretResult(ctx context.Context, ok bool, err error) error {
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

// execShowSecret shows body and the secret in a text-info window whose
// content is read from stdin.
func execShowSecret(ctx context.Context, run toolRunner, title, body, secret string) (bool, error) {
	_, rc, err := run(ctx, []string{
		"--text-info", "--title", title, "--width", "640", "--height", "420",
		"--ok-label", WrittenDownLabel, "--cancel-label", "Cancel",
	}, body+"\n\n    "+secret+"\n")
	switch {
	case err != nil:
		return false, fmt.Errorf("%w: %v", ErrDialogUnavailable, err)
	case rc == 1:
		return false, nil
	case rc != 0:
		return false, fmt.Errorf("confirm: dialog helper exited with status %d", rc)
	}
	return true, nil
}

// execEnterSecret asks for a secret in an entry window whose text is
// hidden as it is typed. The prompt is not secret.
func execEnterSecret(ctx context.Context, run toolRunner, title, body string) (string, bool, error) {
	out, rc, err := run(ctx, []string{
		"--entry", "--hide-text", "--title", title, "--text", body,
		"--ok-label", "Continue", "--cancel-label", "Cancel",
	}, "")
	switch {
	case err != nil:
		return "", false, fmt.Errorf("%w: %v", ErrDialogUnavailable, err)
	case rc == 1:
		return "", false, nil
	case rc != 0:
		return "", false, errors.New("confirm: dialog helper failed")
	}
	return out, true, nil
}
