package runtime

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUpgradeHookCalledAfterSuccessNotOnCheck(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, testCLIBinName()), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	_, _, urls := makeTestUpgradeFixture(t, "v2.5.0", "new-binary")
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.com/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	var calls []string
	var out, errBuf bytes.Buffer
	checkCode := RunUpgradeCLI(
		[]string{"--check", "--release-url", "https://rel.example.test/latest", "--json"},
		&out, &errBuf,
		SysCLIOptions{
			Env:            map[string]string{"DELIVERY_GATE_HOME": home},
			CurrentVersion: "2.0.0",
			Net:            netCfg,
			OnBinaryUpgraded: func(h string) error {
				calls = append(calls, h)
				return nil
			},
		},
	)
	if checkCode != 0 {
		t.Fatalf("RunUpgradeCLI --check code=%d out=%q err=%q", checkCode, out.String(), errBuf.String())
	}
	if len(calls) != 0 {
		t.Fatalf("OnBinaryUpgraded must not run on --check, got %v", calls)
	}

	out.Reset()
	errBuf.Reset()
	upCode := RunUpgradeCLI(
		[]string{"--binary-only", "--release-url", "https://rel.example.test/latest", "--json"},
		&out, &errBuf,
		SysCLIOptions{
			Env:            map[string]string{"DELIVERY_GATE_HOME": home},
			CurrentVersion: "2.0.0",
			Net:            netCfg,
			OnBinaryUpgraded: func(h string) error {
				calls = append(calls, h)
				return nil
			},
		},
	)
	if upCode != 0 {
		t.Fatalf("RunUpgradeCLI code=%d out=%q err=%q", upCode, out.String(), errBuf.String())
	}
	if !slices.Equal(calls, []string{home}) {
		t.Fatalf("OnBinaryUpgraded calls = %v, want [%s]", calls, home)
	}
}

func TestUpgradeHookErrorRecordedAsNonFatalWarning(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, testCLIBinName()), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	_, _, urls := makeTestUpgradeFixture(t, "v2.5.0", "new-binary")
	res, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		BinaryOnly:     true,
		Net: MarketplaceNet{
			OfficialIndexURL: "https://cdn.example.com/index.json",
			HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
				if b, ok := urls[rawURL]; ok {
					return b, nil
				}
				return nil, errors.New("404: " + rawURL)
			},
		},
		OnBinaryUpgraded: func(string) error {
			return errors.New("SHIM_IN_USE: git.exe busy")
		},
	})
	if err != nil {
		t.Fatalf("Upgrade must succeed when OnBinaryUpgraded fails, got error: %v", err)
	}
	if !res.OK {
		t.Fatalf("expected res.OK=true, got %#v", res)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "SHIM_IN_USE") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected SHIM_IN_USE warning in res.Warnings, got %#v", res.Warnings)
	}
}