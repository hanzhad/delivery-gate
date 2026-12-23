//go:build !windows

package install

import "os"

func defaultIsElevated() bool {
	return os.Geteuid() == 0
}
