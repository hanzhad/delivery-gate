package dispatch_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/shellharness/dispatch"
)

func FuzzResolveNativeBinary(f *testing.F) {
	tmp := f.TempDir()
	shimDir := filepath.Join(tmp, "shims")
	realDir := filepath.Join(tmp, "real")
	_ = os.MkdirAll(shimDir, 0o755)
	_ = os.MkdirAll(realDir, 0o755)
	selfFile := filepath.Join(tmp, "delivery-gate")
	_ = os.WriteFile(selfFile, []byte("#!/bin/sh\n"), 0o755)

	f.Add("git", shimDir+string(os.PathListSeparator)+shimDir)
	f.Add("npm", "")
	f.Add("", realDir)
	f.Add("../git", realDir)
	f.Add("git\x00bad", realDir)
	f.Add("gh", strings.Repeat(shimDir+string(os.PathListSeparator), 10)+realDir)

	f.Fuzz(func(t *testing.T, tool, pathEnv string) {
		got, err := dispatch.ResolveNativeBinary(tool, dispatch.ResolveOptions{
			ShimDir:  shimDir,
			SelfPath: selfFile,
			PathEnv:  pathEnv,
		})
		if err != nil || got == "" {
			return
		}
		if filepath.Clean(filepath.Dir(got)) == filepath.Clean(shimDir) {
			t.Fatalf("ResolveNativeBinary returned shimDir entry %q for tool %q", got, tool)
		}
		if fiGot, err1 := os.Stat(got); err1 == nil {
			if fiSelf, err2 := os.Stat(selfFile); err2 == nil && os.SameFile(fiGot, fiSelf) {
				t.Fatalf("ResolveNativeBinary returned self %q for tool %q", got, tool)
			}
		}
	})
}
