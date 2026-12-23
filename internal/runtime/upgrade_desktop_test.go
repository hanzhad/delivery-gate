package runtime

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func emptyOfficialNet() MarketplaceNet {
	return MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if rawURL == "https://cdn.example.test/index.json" {
				return []byte(`{"schema":1,"apps":{},"presets":{}}`), nil
			}
			resp, err := http.Get(rawURL)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode >= 400 {
				return nil, os.ErrNotExist
			}
			return io.ReadAll(resp.Body)
		},
	}
}

func buildTestZipArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		if _, err := w.Write(files[name]); err != nil {
			t.Fatalf("zip write %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func testCLIBinName() string {
	if goruntime.GOOS == "windows" {
		return "delivery-gate.exe"
	}
	return "delivery-gate"
}

type mockReleaseServer struct {
	server *httptest.Server
	mu     sync.Mutex
	counts map[string]int
}

func (m *mockReleaseServer) Count(path string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[path]
}

func newMockReleaseServer(t *testing.T, tag string, assetData map[string][]byte, checksumOverride string) *mockReleaseServer {
	t.Helper()
	m := &mockReleaseServer{counts: map[string]int{}}

	var sumBuf strings.Builder
	if checksumOverride != "" {
		sumBuf.WriteString(checksumOverride)
	} else {
		for _, name := range slices.Sorted(maps.Keys(assetData)) {
			sumBuf.WriteString(shaHex(assetData[name]) + "  " + name + "\n")
		}
	}
	checksumBytes := []byte(sumBuf.String())

	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.counts[r.URL.Path]++
		m.mu.Unlock()

		if r.URL.Path == "/latest" {
			assets := make([]map[string]any, 0, len(assetData)+1)
			for _, name := range slices.Sorted(maps.Keys(assetData)) {
				assets = append(assets, map[string]any{
					"name":                 name,
					"browser_download_url": m.server.URL + "/assets/" + name,
				})
			}
			assets = append(assets, map[string]any{
				"name":                 "SHA256SUMS.txt",
				"browser_download_url": m.server.URL + "/assets/SHA256SUMS.txt",
			})
			relBytes, err := json.Marshal(map[string]any{
				"tag_name": tag,
				"assets":   assets,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(relBytes)
			return
		}

		if r.URL.Path == "/assets/SHA256SUMS.txt" {
			_, _ = w.Write(checksumBytes)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/assets/") {
			name := strings.TrimPrefix(r.URL.Path, "/assets/")
			if b, ok := assetData[name]; ok {
				_, _ = w.Write(b)
				return
			}
		}

		http.NotFound(w, r)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func TestSelectCLIReleaseAssetPrefersExactCLIArchive(t *testing.T) {
	assets := map[string]map[string]any{
		"delivery-gate-desktop-windows-amd64.zip": {"name": "delivery-gate-desktop-windows-amd64.zip"},
		"delivery-gate-windows-amd64.zip":         {"name": "delivery-gate-windows-amd64.zip"},
		"delivery-gate-desktop-linux-amd64.zip":   {"name": "delivery-gate-desktop-linux-amd64.zip"},
		"delivery-gate-linux-amd64.tar.gz":        {"name": "delivery-gate-linux-amd64.tar.gz"},
		"delivery-gate-darwin-arm64.tar.gz":       {"name": "delivery-gate-darwin-arm64.tar.gz"},
		"SHA256SUMS.txt":                          {"name": "SHA256SUMS.txt"},
	}

	if got := selectCLIReleaseAsset(assets, "windows-amd64"); got != "delivery-gate-windows-amd64.zip" {
		t.Fatalf("selectCLIReleaseAsset(windows-amd64) = %q, want %q", got, "delivery-gate-windows-amd64.zip")
	}
	if got := selectCLIReleaseAsset(assets, "linux-amd64"); got != "delivery-gate-linux-amd64.tar.gz" {
		t.Fatalf("selectCLIReleaseAsset(linux-amd64) = %q, want %q", got, "delivery-gate-linux-amd64.tar.gz")
	}
	if got := selectCLIReleaseAsset(assets, "darwin-arm64"); got != "delivery-gate-darwin-arm64.tar.gz" {
		t.Fatalf("selectCLIReleaseAsset(darwin-arm64) = %q, want %q", got, "delivery-gate-darwin-arm64.tar.gz")
	}

	desktopOnly := map[string]map[string]any{
		"delivery-gate-desktop-windows-amd64.zip": {"name": "delivery-gate-desktop-windows-amd64.zip"},
		"SHA256SUMS.txt": {"name": "SHA256SUMS.txt"},
	}
	if got := selectCLIReleaseAsset(desktopOnly, "windows-amd64"); got != "" {
		t.Fatalf("selectCLIReleaseAsset(desktop-only) = %q, want empty string", got)
	}

	// Verify Upgrade selects the CLI archive rather than a desktop archive sharing the platform substring.
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	plat := CurrentPlatform("", "")
	cliArchive := "delivery-gate-" + plat + ".zip"
	desktopPlatArchive := "delivery-gate-desktop-" + plat + ".zip"
	cliBinName := testCLIBinName()

	srv := newMockReleaseServer(t, "v3.1.0", map[string][]byte{
		cliArchive:         buildTestZipArchive(t, map[string][]byte{cliBinName: []byte("new-cli-binary")}),
		desktopPlatArchive: buildTestZipArchive(t, map[string][]byte{"delivery-gate-desktop.exe": []byte("desktop-binary")}),
	}, "")

	res, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "3.0.0",
		CoreReleaseURL: srv.server.URL + "/latest",
		DesktopBinPath: filepath.Join(tmp, "missing", "delivery-gate-desktop.exe"),
		Net:            emptyOfficialNet(),
	})
	if err != nil || !res.OK {
		t.Fatalf("Upgrade = (%#v, %v), want OK", res, err)
	}
	gotCLI, err := os.ReadFile(filepath.Join(home, "bin", cliBinName))
	if err != nil || string(gotCLI) != "new-cli-binary" {
		t.Fatalf("installed CLI binary = (%q, %v), want new-cli-binary", string(gotCLI), err)
	}
	if got := srv.Count("/assets/" + cliArchive); got != 1 {
		t.Errorf("CLI archive fetch count = %d, want 1", got)
	}
	if got := srv.Count("/assets/" + desktopPlatArchive); got != 0 {
		t.Errorf("desktop archive fetch count = %d, want 0", got)
	}
}

func TestUpgradeReplacesInstalledDesktopBinaryAndRejectsTamperedSHA(t *testing.T) {
	plat := CurrentPlatform("", "")
	cliArchive := "delivery-gate-" + plat + ".zip"
	desktopArchive := "delivery-gate-desktop-windows-amd64.zip"
	cliBinName := testCLIBinName()

	cliZip := buildTestZipArchive(t, map[string][]byte{cliBinName: []byte("new-cli-binary")})
	desktopZip := buildTestZipArchive(t, map[string][]byte{"delivery-gate-desktop.exe": []byte("new-desktop-binary")})

	t.Run("valid_sha_replaces_via_rename_aside", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "dg-home")
		desktopDir := filepath.Join(tmp, "desktop")
		t.Cleanup(func() {
			_ = ClearReadonlyTree(home)
			_ = ClearReadonlyTree(desktopDir)
		})

		if err := os.MkdirAll(desktopDir, 0o700); err != nil {
			t.Fatalf("mkdir desktopDir: %v", err)
		}
		desktopBin := filepath.Join(desktopDir, "delivery-gate-desktop.exe")
		if err := os.WriteFile(desktopBin, []byte("old-desktop-binary"), 0o700); err != nil {
			t.Fatalf("write old desktop binary: %v", err)
		}

		srv := newMockReleaseServer(t, "v3.1.0", map[string][]byte{
			cliArchive:     cliZip,
			desktopArchive: desktopZip,
		}, "")

		firstDesktopReplace := true
		res, err := Upgrade(home, UpgradeOptions{
			CurrentVersion: "3.0.0",
			CoreReleaseURL: srv.server.URL + "/latest",
			DesktopBinPath: desktopBin,
			Net:            emptyOfficialNet(),
			ReplaceFn: func(oldPath, newPath string) error {
				if firstDesktopReplace && filepath.Base(newPath) == "delivery-gate-desktop.exe" {
					firstDesktopReplace = false
					return os.ErrPermission
				}
				return os.Rename(oldPath, newPath)
			},
		})
		if err != nil || !res.OK {
			t.Fatalf("Upgrade with installed desktop = (%#v, %v), want OK", res, err)
		}

		gotDesktop, err := os.ReadFile(desktopBin)
		if err != nil || string(gotDesktop) != "new-desktop-binary" {
			t.Fatalf("upgraded desktop binary = (%q, %v), want new-desktop-binary", string(gotDesktop), err)
		}
		gotOld, err := os.ReadFile(desktopBin + ".old")
		if err != nil || string(gotOld) != "old-desktop-binary" {
			t.Fatalf("rotated desktop .old binary = (%q, %v), want old-desktop-binary", string(gotOld), err)
		}
		if got := srv.Count("/assets/" + desktopArchive); got != 1 {
			t.Errorf("desktop archive fetch count = %d, want 1", got)
		}
	})

	t.Run("tampered_sha_rejected_without_modifying_desktop_binary", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "dg-home")
		desktopDir := filepath.Join(tmp, "desktop")
		t.Cleanup(func() {
			_ = ClearReadonlyTree(home)
			_ = ClearReadonlyTree(desktopDir)
		})

		if err := os.MkdirAll(desktopDir, 0o700); err != nil {
			t.Fatalf("mkdir desktopDir: %v", err)
		}
		desktopBin := filepath.Join(desktopDir, "delivery-gate-desktop.exe")
		if err := os.WriteFile(desktopBin, []byte("existing-desktop-binary"), 0o700); err != nil {
			t.Fatalf("write existing desktop binary: %v", err)
		}

		tamperedSums := shaHex(cliZip) + "  " + cliArchive + "\n" +
			strings.Repeat("0", 64) + "  " + desktopArchive + "\n"
		srv := newMockReleaseServer(t, "v3.1.0", map[string][]byte{
			cliArchive:     cliZip,
			desktopArchive: desktopZip,
		}, tamperedSums)

		_, err := Upgrade(home, UpgradeOptions{
			CurrentVersion: "3.0.0",
			CoreReleaseURL: srv.server.URL + "/latest",
			DesktopBinPath: desktopBin,
		})
		assertMktErr(t, err, "TAMPER_DETECTED")

		gotDesktop, readErr := os.ReadFile(desktopBin)
		if readErr != nil || string(gotDesktop) != "existing-desktop-binary" {
			t.Fatalf("desktop binary after tampered SHA = (%q, %v), want existing-desktop-binary unchanged", string(gotDesktop), readErr)
		}
	})
}

func TestUpgradeSkipsDesktopDownloadWhenNotInstalled(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	plat := CurrentPlatform("", "")
	cliArchive := "delivery-gate-" + plat + ".zip"
	desktopArchive := "delivery-gate-desktop-windows-amd64.zip"
	cliBinName := testCLIBinName()

	srv := newMockReleaseServer(t, "v3.1.0", map[string][]byte{
		cliArchive:     buildTestZipArchive(t, map[string][]byte{cliBinName: []byte("new-cli-binary")}),
		desktopArchive: buildTestZipArchive(t, map[string][]byte{"delivery-gate-desktop.exe": []byte("new-desktop-binary")}),
	}, "")

	missingDesktop := filepath.Join(tmp, "desktop", "delivery-gate-desktop.exe")
	res, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "3.0.0",
		CoreReleaseURL: srv.server.URL + "/latest",
		DesktopBinPath: missingDesktop,
		Net:            emptyOfficialNet(),
	})
	if err != nil || !res.OK {
		t.Fatalf("Upgrade without installed desktop = (%#v, %v), want OK", res, err)
	}
	if got := srv.Count("/assets/" + desktopArchive); got != 0 {
		t.Fatalf("desktop archive fetch count = %d, want 0 when desktop binary is absent", got)
	}
	if _, err := os.Stat(missingDesktop); !os.IsNotExist(err) {
		t.Fatalf("expected missing desktop path to remain absent, stat err = %v", err)
	}
}
