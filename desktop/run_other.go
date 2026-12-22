//go:build !windows

package main

import (
	"errors"

	"github.com/hanzhad/delivery-gate/internal/server"
)

func runDesktop(_ *server.Server) error {
	return errors.New("delivery-gate-desktop GUI is supported on Windows only")
}
