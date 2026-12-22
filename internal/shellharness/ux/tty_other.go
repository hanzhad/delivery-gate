//go:build !unix && !linux && !darwin && !windows

package ux

import "os"

func isTerminalFile(_ *os.File) bool {
	return false
}