//go:build windows

package runtime

import (
	"os"
	"syscall"
	"testing"
)

func TestIsProcessAliveOSWindows(t *testing.T) {
	if !isProcessAliveOS(os.Getpid()) {
		t.Fatalf("current PID should be reported alive")
	}
	if isOpenProcessAliveErr(errInvalidParameter) {
		t.Fatalf("ERROR_INVALID_PARAMETER (87) should be treated as dead")
	}
	if !isOpenProcessAliveErr(syscall.ERROR_ACCESS_DENIED) {
		t.Fatalf("ERROR_ACCESS_DENIED (5) should be treated as alive")
	}
	if !isOpenProcessAliveErr(syscall.Errno(1)) {
		t.Fatalf("unexpected OpenProcess error should conservatively be treated as alive")
	}
}
