//go:build !windows

package main

import (
	"context"
	"errors"

	"github.com/hanzhad/delivery-gate/internal/server"
)

func pickDirectory(_ *desktopHost, _ context.Context) (string, error) {
	return "", errors.New("native folder picker requires the desktop app")
}

func runDesktop(_ *server.Server, _ *desktopHost) error {
	return errors.New("delivery-gate-desktop GUI is supported on Windows only")
}