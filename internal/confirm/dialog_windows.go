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
