//go:build windows

package install

import (
	"syscall"
	"unsafe"
)

const (
	tokenQuery          = 0x0008
	tokenElevationClass = 20
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	pGetCurrentProcess     = kernel32.NewProc("GetCurrentProcess")
	pOpenProcessToken      = adv32.NewProc("OpenProcessToken")
	pGetTokenInformation   = adv32.NewProc("GetTokenInformation")
)

type tokenElevation struct {
	TokenIsElevated uint32
}

func defaultIsElevated() bool {
	proc, _, _ := pGetCurrentProcess.Call()
	var token syscall.Handle
	r, _, _ := pOpenProcessToken.Call(proc, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return false
	}
	defer syscall.CloseHandle(token)
	var elev tokenElevation
	var retLen uint32
	r, _, _ = pGetTokenInformation.Call(
		uintptr(token),
		tokenElevationClass,
		uintptr(unsafe.Pointer(&elev)),
		uintptr(unsafe.Sizeof(elev)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	return r != 0 && elev.TokenIsElevated != 0
}
