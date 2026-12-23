//go:build !windows

package shellharness

import "github.com/hanzhad/delivery-gate/internal/shellharness/install"

func defaultPathStore() (install.PathStore, error) { return nil, nil }
func defaultSystemPathEntries() []string           { return nil }