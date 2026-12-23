//go:build windows

package shellharness

import (
	"strings"

	"github.com/hanzhad/delivery-gate/internal/shellharness/install"
)

func defaultPathStore() (install.PathStore, error) { return install.NewWindowsRegistryPathStore("") }
func defaultSystemPathEntries() []string {
	ps, err := install.NewWindowsRegistryPathStore("")
	if err != nil {
		return nil
	}
	raw, _, err := ps.Read("hklm")
	if err != nil || raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ";") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}