//go:build windows

package confirm

import (
	"context"
	"errors"
	"fmt"

	"github.com/ncruces/zenity"
)

// helperToolAvailable: Windows dialogs use the Win32 API, no helper program.
func helperToolAvailable() bool { return true }

// nativeDialog uses zenity's Win32 implementation: no program is looked up
// through PATH and neither the text nor the code appears in a process
// argument list.
func nativeDialog(ctx context.Context, title, body, code string) (bool, error) {
	ok, cancel := dialogLabels(title)
	entry, err := zenity.Entry(body+"\n\nTo continue, type the code: "+code,
		zenity.Title(title),
		zenity.OKLabel(ok),
		zenity.CancelLabel(cancel),
		zenity.Context(ctx),
	)
	switch {
	case errors.Is(err, zenity.ErrCanceled):
		return false, nil
	case errors.Is(err, zenity.ErrUnsupported):
		return false, fmt.Errorf("%w: %v", ErrDialogUnavailable, err)
	case err != nil:
		return false, err
	}
	return codeMatches(entry, code), nil
}

// showSecretDialog shows body and the secret in a Win32 message box with
// one button.
func showSecretDialog(ctx context.Context, title, body, secret string) (bool, error) {
	err := zenity.Info(body+"\n\n"+secret, zenity.Title(title), zenity.OKLabel(WrittenDownLabel), zenity.NoIcon,
		zenity.Context(ctx))
	switch {
	case errors.Is(err, zenity.ErrCanceled):
		return false, nil
	case errors.Is(err, zenity.ErrUnsupported):
		return false, fmt.Errorf("%w: %v", ErrDialogUnavailable, err)
	case err != nil:
		return false, err
	}
	return true, nil
}

// enterSecretDialog asks for a secret in a Win32 entry dialog whose text
// is hidden as it is typed.
func enterSecretDialog(ctx context.Context, title, body string) (string, bool, error) {
	entry, err := zenity.Entry(body, zenity.Title(title), zenity.HideText(), zenity.OKLabel("Continue"),
		zenity.CancelLabel("Cancel"), zenity.Context(ctx))
	switch {
	case errors.Is(err, zenity.ErrCanceled):
		return "", false, nil
	case errors.Is(err, zenity.ErrUnsupported):
		return "", false, fmt.Errorf("%w: %v", ErrDialogUnavailable, err)
	case err != nil:
		return "", false, err
	}
	return entry, true, nil
}
