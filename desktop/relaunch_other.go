//go:build !windows

package main

import (
	"context"
	"errors"
)

func relaunchDesktop(_ context.Context, _ string) error {
	return errors.New("auto-relaunch is supported on Windows only")
}

func newRelaunchFn(_ *desktopHost) func() error {
	return nil
}