//go:build !windows

package runtime

import (
	"errors"
	"os"
	"os/exec"
)

// configureSubprocess is a no-op on non-Windows platforms.
func configureSubprocess(cmd *exec.Cmd) {}

// isFileLockError reports whether err indicates a permission error on non-Windows platforms.
func isFileLockError(err error) bool {
	return errors.Is(err, os.ErrPermission)
}
