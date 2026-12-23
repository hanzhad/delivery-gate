package main

import (
	"os"
	"path/filepath"
	"strings"
)

func resolveRelaunchBinaryPath(exePath string) string {
	lower := strings.ToLower(exePath)
	if strings.HasSuffix(lower, ".old") {
		cand := exePath[:len(exePath)-len(".old")]
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	if idx := strings.LastIndex(lower, ".old."); idx > 0 {
		cand := exePath[:idx]
		if filepath.Dir(cand) == filepath.Dir(exePath) {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	return exePath
}