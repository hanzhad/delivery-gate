//go:build unix || linux || darwin

package ux

import (
	"os"
	"syscall"
	"unsafe"
)

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		ioctlGetTermios,
		uintptr(unsafe.Pointer(&termios)),
	)
	// A PTY slave whose master closed returns EIO on TCGETS/TIOCGETA on Linux;
	// treat it as a terminal so interactive mode handles immediate EOF cleanly.
	return errno == 0 || errno == syscall.EIO
}