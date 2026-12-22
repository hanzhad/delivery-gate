//go:build windows

package ux

import (
	"os"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	winFileTypePipe     = 3
	winFileNameInfo     = 2
	winFileNameBufBytes = 1024
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode             = kernel32.NewProc("GetConsoleMode")
	procGetFileType                = kernel32.NewProc("GetFileType")
	procGetFileInformationByHandle = kernel32.NewProc("GetFileInformationByHandleEx")
)

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	handle := f.Fd()
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(handle, uintptr(unsafe.Pointer(&mode))); r != 0 {
		return true
	}
	return isMinttyPipe(handle)
}

func isMinttyPipe(handle uintptr) bool {
	ft, _, _ := procGetFileType.Call(handle)
	if ft != winFileTypePipe {
		return false
	}
	var buf [winFileNameBufBytes]byte
	r, _, _ := procGetFileInformationByHandle.Call(
		handle,
		winFileNameInfo,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r == 0 {
		return false
	}
	nameLen := *(*uint32)(unsafe.Pointer(&buf[0]))
	maxBytes := uint32(len(buf) - 4)
	if nameLen == 0 || nameLen > maxBytes || nameLen%2 != 0 {
		return false
	}
	u16Len := nameLen / 2
	u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[4])), u16Len)
	name := strings.ToLower(string(utf16.Decode(u16)))
	name = strings.TrimPrefix(name, `\`)
	return isMinttyPipeName(name)
}

func isMinttyPipeName(name string) bool {
	isMSYS := strings.HasPrefix(name, "msys-") || strings.HasPrefix(name, "cygwin-")
	if !isMSYS {
		return false
	}
	return strings.Contains(name, "-pty") && strings.Contains(name, "-master")
}