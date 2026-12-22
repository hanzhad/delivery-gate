package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func assertCliEnvTrustCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected TrustError %q, got nil", wantCode)
	}
	var te *TrustError
	if !errors.As(err, &te) {
		t.Fatalf("expected *TrustError, got %T (%v)", err, err)
	}
	if te.Code != wantCode {
		t.Fatalf("TrustError.Code = %q, want %q (msg=%q)", te.Code, wantCode, te.Message)
	}
}

func TestResolveRuntimeEnvAndCleanCheck(t *testing.T) {
	t.Run("default paths from user home", func(t *testing.T) {
		env := ResolveRuntimeEnv(map[string]string{})
		wantHome := DefaultHomeDir()
		if env.HomeDir != wantHome {
			t.Errorf("HomeDir = %q, want %q", env.HomeDir, wantHome)
		}
		if env.StateDir != filepath.Join(wantHome, "state") {
			t.Errorf("StateDir = %q, want %q", env.StateDir, filepath.Join(wantHome, "state"))
		}
		if env.AppsDir != filepath.Join(wantHome, "apps") {
			t.Errorf("AppsDir = %q, want %q", env.AppsDir, filepath.Join(wantHome, "apps"))
		}
		if env.PresetsDir != filepath.Join(wantHome, "presets") {
			t.Errorf("PresetsDir = %q, want %q", env.PresetsDir, filepath.Join(wantHome, "presets"))
		}
	})

	t.Run("explicit overrides and tilde expansion", func(t *testing.T) {
		homeOverride := filepath.Join(t.TempDir(), "dg-home")
		stateOverride := filepath.Join(t.TempDir(), "dg-state")
		env := ResolveRuntimeEnv(map[string]string{
			"DELIVERY_GATE_HOME": "  " + homeOverride + "  ",
			"PR_GATE_STATE_DIR":  "  " + stateOverride + "  ",
		})
		if env.HomeDir != homeOverride {
			t.Errorf("HomeDir = %q, want %q", env.HomeDir, homeOverride)
		}
		if env.StateDir != stateOverride {
			t.Errorf("StateDir = %q, want %q", env.StateDir, stateOverride)
		}
		if env.AppsDir != filepath.Join(homeOverride, "apps") {
			t.Errorf("AppsDir = %q, want %q", env.AppsDir, filepath.Join(homeOverride, "apps"))
		}
		if env.PresetsDir != filepath.Join(homeOverride, "presets") {
			t.Errorf("PresetsDir = %q, want %q", env.PresetsDir, filepath.Join(homeOverride, "presets"))
		}

		userHome, err := os.UserHomeDir()
		if err != nil {
			t.Fatalf("UserHomeDir: %v", err)
		}
		tildeHome := ResolveHomeDir(map[string]string{"DELIVERY_GATE_HOME": "~/custom-dg"})
		wantTilde := filepath.Join(userHome, "custom-dg")
		if tildeHome != wantTilde {
			t.Errorf("tilde HomeDir = %q, want %q", tildeHome, wantTilde)
		}
	})

	t.Run("EnsureCleanRuntimeEnv rejects global home dotenv", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatalf("mkdir home: %v", err)
		}
		envMap := map[string]string{"DELIVERY_GATE_HOME": home}
		got, err := EnsureCleanRuntimeEnv(envMap)
		if err != nil {
			t.Fatalf("expected clean home to pass, got %v", err)
		}
		if got.HomeDir != home {
			t.Errorf("HomeDir = %q, want %q", got.HomeDir, home)
		}

		// Regular 0600 .env under home accepted.
		globalEnv := filepath.Join(home, ".env")
		if err := os.WriteFile(globalEnv, []byte("SECRET=1\n"), 0o600); err != nil {
			t.Fatalf("write global .env: %v", err)
		}
		if _, err = EnsureCleanRuntimeEnv(envMap); err != nil {
			t.Fatalf("0600 global .env should be accepted, got %v", err)
		}
		if err := os.Remove(globalEnv); err != nil {
			t.Fatalf("remove global .env: %v", err)
		}

		// Directory .env under home rejected.
		if err := os.MkdirAll(globalEnv, 0o700); err != nil {
			t.Fatalf("mkdir global .env: %v", err)
		}
		_, err = EnsureCleanRuntimeEnv(envMap)
		assertCliEnvTrustCode(t, err, "CONFIG_ERROR")
		if err := os.RemoveAll(globalEnv); err != nil {
			t.Fatalf("remove global .env dir: %v", err)
		}

		// Symlink .env under home rejected with TAMPER_DETECTED.
		target := filepath.Join(t.TempDir(), "outside.env")
		if err := os.WriteFile(target, []byte("SECRET=1\n"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if err := os.Symlink(target, globalEnv); err == nil {
			_, err = EnsureCleanRuntimeEnv(envMap)
			assertCliEnvTrustCode(t, err, "TAMPER_DETECTED")
		}
	})
}

func TestScrubAppEnvOSBaseAndManifestAllowlists(t *testing.T) {
	src := map[string]string{
		"PATH":                  "/usr/bin",
		"PATHEXT":               ".COM;.EXE",
		"WINDIR":                `C:\Windows`,
		"SYSTEMDRIVE":           "C:",
		"XDG_CONFIG_HOME":       "/xdg/config",
		"XDG_DATA_HOME":         "/xdg/data",
		"XDG_CACHE_HOME":        "/xdg/cache",
		"XDG_STATE_HOME":        "/xdg/state",
		"XDG_RUNTIME_DIR":       "/run/user/1000",
		"HTTP_PROXY":            "http://proxy:8080",
		"HTTPS_PROXY":           "http://proxy:8443",
		"NO_PROXY":              "localhost",
		"ALL_PROXY":             "socks5://proxy:1080",
		"SSL_CERT_FILE":         "/etc/ssl/cert.pem",
		"SSL_CERT_DIR":          "/etc/ssl/certs",
		"REQUESTS_CA_BUNDLE":    "/etc/ssl/ca.pem",
		"CURL_CA_BUNDLE":        "/etc/ssl/curl.pem",
		"NODE_EXTRA_CA_CERTS":   "/etc/ssl/node.pem",
		"SSH_AUTH_SOCK":         "/tmp/ssh.sock",
		"GIT_AUTHOR_NAME":       "Agent",
		"GITHUB_TOKEN":          "ghp_secret",
		"AWS_SECRET_ACCESS_KEY": "aws_secret",
		"CUSTOM_TOKEN":          "tok_123",
		"MYAPP_ENDPOINT":        "https://example.internal",
		"UNRELATED_SECRET":      "nope",
	}

	scrubbed, err := ScrubAppEnv(src, ScrubAppEnvOptions{})
	if err != nil {
		t.Fatalf("ScrubAppEnv default failed: %v", err)
	}
	for _, keep := range []string{
		"PATH", "PATHEXT", "WINDIR", "SYSTEMDRIVE",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
		"SSH_AUTH_SOCK", "GIT_AUTHOR_NAME",
	} {
		if scrubbed[keep] != src[keep] {
			t.Errorf("scrubbed[%q] = %q, want %q", keep, scrubbed[keep], src[keep])
		}
	}
	for _, drop := range []string{"XDG_RUNTIME_DIR", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "CUSTOM_TOKEN", "MYAPP_ENDPOINT", "UNRELATED_SECRET"} {
		if _, ok := scrubbed[drop]; ok {
			t.Errorf("expected %q to be scrubbed out", drop)
		}
	}
	if scrubbed["PYTHONUTF8"] != "1" || scrubbed["PYTHONIOENCODING"] != "utf-8" {
		t.Errorf("expected PYTHONUTF8 and PYTHONIOENCODING set, got %v", scrubbed)
	}
	if _, ok := scrubbed["PYTHONDONTWRITEBYTECODE"]; ok {
		t.Errorf("expected PYTHONDONTWRITEBYTECODE omitted when IsPython=false")
	}

	withManifest, err := ScrubAppEnv(src, ScrubAppEnvOptions{
		IsPython:     true,
		EnvAllowlist: []string{"custom_token"},
		EnvPrefixes:  []string{"myapp_"},
	})
	if err != nil {
		t.Fatalf("ScrubAppEnv with manifest failed: %v", err)
	}
	if withManifest["CUSTOM_TOKEN"] != "tok_123" {
		t.Errorf("CUSTOM_TOKEN = %q, want tok_123", withManifest["CUSTOM_TOKEN"])
	}
	if withManifest["MYAPP_ENDPOINT"] != "https://example.internal" {
		t.Errorf("MYAPP_ENDPOINT = %q, want https://example.internal", withManifest["MYAPP_ENDPOINT"])
	}
	if withManifest["PYTHONDONTWRITEBYTECODE"] != "1" {
		t.Errorf("expected PYTHONDONTWRITEBYTECODE=1 when IsPython=true")
	}

	_, err = ScrubAppEnv(src, ScrubAppEnvOptions{EnvAllowlist: []string{"  "}})
	assertCliEnvTrustCode(t, err, "TRUST_ERROR")

	_, err = ScrubAppEnv(src, ScrubAppEnvOptions{EnvPrefixes: []string{""}})
	assertCliEnvTrustCode(t, err, "TRUST_ERROR")
}

func TestLoadRepoEnvParsingFilteringAndSymlinkSafety(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	dgDir := filepath.Join(repo, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	dotenvContent := strings.Join([]string{
		"# comment line",
		"",
		"export APP_TOKEN=\"quoted=value\"",
		"APP_SINGLE='single value'",
		"PREFIX_HOST=api.local",
		"UNDECLARED_KEY=hidden",
		"BAD KEY=ignored",
		"NO_EQUALS_LINE",
		"=empty_key",
		"PATH=/evil/bin",
		"GIT_SSH_COMMAND=evil",
		"PYTHONUTF8=0",
		"PYTHONIOENCODING=ascii",
		"PYTHONDONTWRITEBYTECODE=0",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dgDir, ".env"), []byte(dotenvContent), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	// Empty allowlist and prefixes -> nothing loaded.
	empty, err := LoadRepoEnv(repo, nil, nil)
	if err != nil {
		t.Fatalf("LoadRepoEnv empty allowlist failed: %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("expected empty map when no allowlist/prefixes, got %v", empty)
	}

	// Filtered load blocks OS base / GIT_ / PYTHON* overrides even when allowlisted.
	loaded, err := LoadRepoEnv(
		repo,
		[]string{"APP_TOKEN", "APP_SINGLE", "PATH", "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE"},
		[]string{"PREFIX_", "GIT_"},
	)
	if err != nil {
		t.Fatalf("LoadRepoEnv failed: %v", err)
	}
	if loaded["APP_TOKEN"] != "quoted=value" {
		t.Errorf("APP_TOKEN = %q, want %q", loaded["APP_TOKEN"], "quoted=value")
	}
	if loaded["APP_SINGLE"] != "single value" {
		t.Errorf("APP_SINGLE = %q, want %q", loaded["APP_SINGLE"], "single value")
	}
	if loaded["PREFIX_HOST"] != "api.local" {
		t.Errorf("PREFIX_HOST = %q, want %q", loaded["PREFIX_HOST"], "api.local")
	}
	for _, blocked := range []string{"UNDECLARED_KEY", "BAD KEY", "PATH", "GIT_SSH_COMMAND", "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE"} {
		if _, ok := loaded[blocked]; ok {
			t.Errorf("expected %q to be excluded from repo .env", blocked)
		}
	}

	// Symlinked project root (with and without trailing separator) returns empty map.
	symRepo := filepath.Join(t.TempDir(), "sym-repo")
	if err := os.Symlink(repo, symRepo); err == nil {
		res1, err := LoadRepoEnv(symRepo, []string{"APP_TOKEN"}, nil)
		if err != nil || len(res1) != 0 {
			t.Errorf("symlink repo returned (%v, %v), want empty map", res1, err)
		}
		res2, err := LoadRepoEnv(symRepo+string(filepath.Separator), []string{"APP_TOKEN"}, nil)
		if err != nil || len(res2) != 0 {
			t.Errorf("symlink repo with trailing separator returned (%v, %v), want empty map", res2, err)
		}
	}

	// Symlinked .env returns empty map.
	repoSymEnv := filepath.Join(t.TempDir(), "repo-sym-env")
	dgSymEnv := filepath.Join(repoSymEnv, ".delivery-gate")
	if err := os.MkdirAll(dgSymEnv, 0o755); err != nil {
		t.Fatalf("mkdir dgSymEnv: %v", err)
	}
	if err := os.Symlink(filepath.Join(dgDir, ".env"), filepath.Join(dgSymEnv, ".env")); err == nil {
		res, err := LoadRepoEnv(repoSymEnv, []string{"APP_TOKEN"}, nil)
		if err != nil || len(res) != 0 {
			t.Errorf("symlink .env returned (%v, %v), want empty map", res, err)
		}
	}
}

func TestBuildAppEnvAndEnvMapToSlice(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".delivery-gate"), 0o755); err != nil {
		t.Fatalf("mkdir repo .delivery-gate: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".delivery-gate", ".env"), []byte("SVC_TOKEN=from-repo\nPATH=/bad\n"), 0o600); err != nil {
		t.Fatalf("write repo .env: %v", err)
	}

	osEnv := map[string]string{
		"PATH":      "/usr/bin",
		"SVC_TOKEN": "from-os",
		"OTHER_SEC": "drop-me",
	}
	built, err := BuildAppEnv(home, repo, osEnv, ScrubAppEnvOptions{EnvAllowlist: []string{"SVC_TOKEN"}})
	if err != nil {
		t.Fatalf("BuildAppEnv clean home failed: %v", err)
	}
	if built["SVC_TOKEN"] != "from-repo" {
		t.Errorf("SVC_TOKEN = %q, want from-repo", built["SVC_TOKEN"])
	}
	if built["PATH"] != "/usr/bin" {
		t.Errorf("PATH = %q, want /usr/bin", built["PATH"])
	}
	if _, ok := built["OTHER_SEC"]; ok {
		t.Errorf("expected OTHER_SEC scrubbed")
	}

	slice := EnvMapToSlice(map[string]string{"B": "2", "A": "1"})
	if !slices.Equal(slice, []string{"A=1", "B=2"}) {
		t.Errorf("EnvMapToSlice = %v, want [A=1 B=2]", slice)
	}

	// Valid 0600 global .env is ignored unless AllowGlobalEnv is true, where global wins over repo.
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("SVC_TOKEN=global\n"), 0o600); err != nil {
		t.Fatalf("write global .env: %v", err)
	}
	projOnly, err := BuildAppEnv(home, repo, osEnv, ScrubAppEnvOptions{EnvAllowlist: []string{"SVC_TOKEN"}})
	if err != nil {
		t.Fatalf("BuildAppEnv with AllowGlobalEnv=false failed: %v", err)
	}
	if projOnly["SVC_TOKEN"] != "from-repo" {
		t.Errorf("SVC_TOKEN = %q, want from-repo (must not read global .env)", projOnly["SVC_TOKEN"])
	}
	withGlobal, err := BuildAppEnv(home, repo, osEnv, ScrubAppEnvOptions{AllowGlobalEnv: true, EnvAllowlist: []string{"SVC_TOKEN"}})
	if err != nil {
		t.Fatalf("BuildAppEnv with AllowGlobalEnv=true failed: %v", err)
	}
	if withGlobal["SVC_TOKEN"] != "global" {
		t.Errorf("SVC_TOKEN = %q, want global", withGlobal["SVC_TOKEN"])
	}
}

func TestScanRawLayerDiscovery(t *testing.T) {
	raw := map[string]any{
		"kind": "workspace",
		"presets": []any{
			map[string]any{"name": "base"},
			map[string]any{"app": "official", "name": "strict"},
		},
		"apps": map[string]any{
			"forge-main": map[string]any{
				"app": "my-forge",
				"hooks": []any{
					map[string]any{"app": "hook-a"},
				},
			},
			"implicit-enabled":  map[string]any{"enabled": true},
			"implicit-disabled": map[string]any{"enabled": false},
		},
		"path_rules": []any{
			map[string]any{
				"apps": map[string]any{
					"rule-app": map[string]any{
						"app":   "rule-rev",
						"hooks": []any{map[string]any{"app": "hook-b"}},
					},
				},
			},
		},
		"overrides": []any{
			map[string]any{
				"apps": map[string]any{
					"ovr-app": map[string]any{"app": "override-rev"},
				},
			},
		},
		"repos": map[string]any{
			"sub-repo": map[string]any{
				"presets": []any{map[string]any{"app": "team", "name": "sub"}},
				"apps": map[string]any{
					"sub-app": map[string]any{"app": "sub-tracker"},
				},
			},
		},
	}

	apps, presets := ScanRawLayer(raw, nil)
	wantPresets := []core.PresetRef{
		{App: "local", Name: "base"},
		{App: "official", Name: "strict"},
		{App: "team", Name: "sub"},
	}
	if !slices.Equal(presets, wantPresets) {
		t.Errorf("presets = %+v, want %+v", presets, wantPresets)
	}
	for _, wantApp := range []string{"my-forge", "hook-a", "implicit-enabled", "rule-rev", "hook-b", "override-rev", "sub-tracker"} {
		if !slices.Contains(apps, wantApp) {
			t.Errorf("expected app %q in %v", wantApp, apps)
		}
	}
	if slices.Contains(apps, "implicit-disabled") {
		t.Errorf("did not expect disabled implicit app in %v", apps)
	}
}
