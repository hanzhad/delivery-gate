package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertTrustErr(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected TrustError(%s), got nil", wantCode)
	}
	var te *TrustError
	if !errors.As(err, &te) {
		t.Fatalf("expected *TrustError, got %T: %v", err, err)
	}
	if wantCode != "" && te.Code != wantCode {
		t.Errorf("TrustError.Code = %q, want %q (msg=%q)", te.Code, wantCode, te.Message)
	}
}

func TestResolveOfficialIndexURLAndRecoveryHints(t *testing.T) {
	u, err := ResolveOfficialIndexURL("", map[string]string{})
	if err != nil || u != OfficialIndexURL {
		t.Fatalf("default index URL = (%q, %v), want %q", u, err, OfficialIndexURL)
	}
	u, err = ResolveOfficialIndexURL("", map[string]string{"DELIVERY_GATE_INDEX_URL": "https://example.test/index.json"})
	if err != nil || u != "https://example.test/index.json" {
		t.Fatalf("env index URL = (%q, %v)", u, err)
	}
	u, err = ResolveOfficialIndexURL("http://127.0.0.1:8080/index.json", nil)
	if err != nil || u != "http://127.0.0.1:8080/index.json" {
		t.Fatalf("explicit index URL = (%q, %v)", u, err)
	}
	if _, err := ResolveOfficialIndexURL("ftp://bad.example/index.json", nil); err == nil {
		t.Errorf("expected ftp URL to fail")
	}

	if h := RecoveryHintForApp("demo", "local"); !strings.Contains(h, "app register") {
		t.Errorf("local app hint = %q, want app register", h)
	}
	if h := RecoveryHintForApp("demo", "official"); !strings.Contains(h, "app update demo") {
		t.Errorf("official app hint = %q, want app update demo", h)
	}
	if h := RecoveryHintForPreset("local", "mine"); !strings.Contains(h, "preset import") {
		t.Errorf("local preset hint = %q, want preset import", h)
	}
	if h := RecoveryHintForPreset("official", "base"); !strings.Contains(h, "preset update official/base") {
		t.Errorf("official preset hint = %q, want preset update", h)
	}
}

func TestNormalizeSourceURLAllFormsAndRejections(t *testing.T) {
	spec, err := NormalizeSourceURL("https://github.com/Acme/Team-Apps.git", NormalizeSourceOptions{AddedAt: "2026-01-01T00:00:00Z"})
	if err != nil {
		t.Fatalf("normalize https: %v", err)
	}
	if spec.Name != "Team-Apps" || spec.URL != "https://github.com/Acme/Team-Apps" || spec.Repo == nil || *spec.Repo != "Acme/Team-Apps" {
		t.Errorf("unexpected https spec: %#v", spec)
	}

	idxSpec, err := NormalizeSourceURL("https://pkg.example.com/team/index.json", NormalizeSourceOptions{AddedAt: "2026-01-01T00:00:00Z"})
	if err != nil || idxSpec.Name != "team" || idxSpec.Repo != nil {
		t.Fatalf("index.json spec = (%#v, %v)", idxSpec, err)
	}

	sshSpec, err := NormalizeSourceURL("git@github.com:acme/private-apps.git", NormalizeSourceOptions{AddedAt: "2026-01-01T00:00:00Z"})
	if err != nil || sshSpec.Name != "private-apps" || sshSpec.Repo == nil || *sshSpec.Repo != "acme/private-apps" {
		t.Fatalf("ssh spec = (%#v, %v)", sshSpec, err)
	}

	sshURLSpec, err := NormalizeSourceURL("ssh://git@github.com/acme/private-apps.git", NormalizeSourceOptions{Name: "custom", AddedAt: "2026-01-01T00:00:00Z"})
	if err != nil || sshURLSpec.Name != "custom" || sshURLSpec.Repo == nil || *sshURLSpec.Repo != "acme/private-apps" {
		t.Fatalf("ssh:// spec = (%#v, %v)", sshURLSpec, err)
	}

	orSpec, err := NormalizeSourceURL("acme/presets", NormalizeSourceOptions{DefaultHost: "github.com", AddedAt: "2026-01-01T00:00:00Z"})
	if err != nil || orSpec.URL != "https://github.com/acme/presets" {
		t.Fatalf("owner/repo spec = (%#v, %v)", orSpec, err)
	}

	for _, bad := range []string{
		"",
		"https://user:pass" + "@" + "github.com/acme/apps",
		"https://github.com/acme/apps?token=1",
		"https://github.com/acme/apps#frag",
		"https://github.com/acme/" + "ghp_" + strings.Repeat("1", 36),
		"https://github.com/" + "Users/" + "alice/apps",
		"http://github.com/acme/apps",
		"https://github.com/acme/../apps",
		"-git" + "@" + "github.com:acme/apps.git",
	} {
		if _, err := NormalizeSourceURL(bad, NormalizeSourceOptions{}); err == nil {
			t.Errorf("expected bad URL %q to fail", bad)
		}
	}
	if _, err := NormalizeSourceURL("https://github.com/acme/apps", NormalizeSourceOptions{Ref: "../bad"}); err == nil {
		t.Errorf("expected bad ref to fail")
	}
	if _, err := NormalizeSourceURL("https://github.com/acme/apps", NormalizeSourceOptions{Auth: "token"}); err == nil {
		t.Errorf("expected non-auto auth to fail")
	}
}

func TestVerifyHomeEnvSourcesRoundTripAndAssertTrustedPath(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := VerifyHomeEnv(home); err != nil {
		t.Fatalf("clean home failed: %v", err)
	}

	envFile := filepath.Join(home, ".env")
	if err := os.WriteFile(envFile, []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := VerifyHomeEnv(home); err != nil {
		t.Fatalf("0600 global .env failed: %v", err)
	}
	_ = os.Remove(envFile)

	if err := os.Mkdir(envFile, 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	assertTrustErr(t, VerifyHomeEnv(home), "CONFIG_ERROR")
	_ = os.Remove(envFile)

	if err := os.Symlink(filepath.Join(home, "missing"), envFile); err == nil {
		assertTrustErr(t, VerifyHomeEnv(home), "TAMPER_DETECTED")
		_ = os.Remove(envFile)
	}

	empty, err := LoadSources(home)
	if err != nil || len(empty) != 0 {
		t.Fatalf("LoadSources missing = (%#v, %v), want empty", empty, err)
	}

	saved, err := SaveSources(home, []map[string]any{{
		"name": "team", "url": "https://github.com/acme/team-apps", "repo": "acme/team-apps",
		"ref": "main", "auth": "auto", "added_at": "2026-01-01T00:00:00Z",
	}})
	if err != nil || saved != SourcesPath(home) {
		t.Fatalf("SaveSources = (%q, %v)", saved, err)
	}
	loaded, err := LoadSources(home)
	if err != nil || len(loaded) != 1 || loaded[0]["name"] != "team" {
		t.Fatalf("LoadSources = (%#v, %v)", loaded, err)
	}

	// Duplicate source names rejected.
	_, dupErr := SaveSources(home, []map[string]any{
		{"name": "dup", "url": "https://github.com/acme/a", "repo": "acme/a", "ref": "main", "auth": "auto"},
		{"name": "dup", "url": "https://github.com/acme/b", "repo": "acme/b", "ref": "main", "auth": "auto"},
	})
	assertTrustErr(t, dupErr, "TRUST_ERROR")

	// SHA256File + readonly helpers.
	f := filepath.Join(home, "data.txt")
	if err := os.WriteFile(f, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write data: %v", err)
	}
	sum := sha256.Sum256([]byte("hello"))
	wantSHA := hex.EncodeToString(sum[:])
	gotSHA, err := SHA256File(f)
	if err != nil || gotSHA != wantSHA {
		t.Fatalf("SHA256File = (%q, %v), want %q", gotSHA, err, wantSHA)
	}
	if err := SetReadonly(f, false); err != nil {
		t.Fatalf("SetReadonly: %v", err)
	}
	if err := ClearReadonlyTree(home); err != nil {
		t.Fatalf("ClearReadonlyTree: %v", err)
	}

	// AssertTrustedPath rejects .git checkout and project .delivery-gate/config.json.
	gitWrap := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(gitWrap, ".git"), 0o700); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	assertTrustErr(t, AssertTrustedPath(filepath.Join(gitWrap, "sub"), "", true, nil), "TAMPER_DETECTED")

	projWrap := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(filepath.Join(projWrap, ".delivery-gate"), 0o700); err != nil {
		t.Fatalf("mkdir proj .delivery-gate: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projWrap, ".delivery-gate", "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	assertTrustErr(t, AssertTrustedPath(filepath.Join(projWrap, "home"), "", true, nil), "TAMPER_DETECTED")

	// HomeDir itself named .delivery-gate under a clean parent is allowed.
	parent := t.TempDir()
	customHome := filepath.Join(parent, ".delivery-gate")
	if err := os.MkdirAll(customHome, 0o700); err != nil {
		t.Fatalf("mkdir customHome: %v", err)
	}
	if err := AssertTrustedPath(filepath.Join(customHome, "sources.json"), customHome, true, nil); err != nil {
		t.Fatalf("AssertTrustedPath for custom .delivery-gate home failed: %v", err)
	}
}
