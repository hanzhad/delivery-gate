package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateAppManifestHarnessBundleDir(t *testing.T) {
	validCases := []struct {
		name    string
		harness map[string]any
	}{
		{"bundle_dir_only", map[string]any{"bundle_dir": "bundle"}},
		{"bundle_dir_nested", map[string]any{"bundle_dir": "assets/bundle"}},
		{"bundle_dir_and_intercept", map[string]any{"bundle_dir": "bundle", "intercept": []any{"cargo"}}},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			mf := map[string]any{
				"name":     "sample-harness",
				"provides": []any{"harness"},
				"harness":  tc.harness,
			}
			if _, err := ValidateAppManifest(mf, "sample-harness"); err != nil {
				t.Fatalf("expected valid manifest %s, got error: %v", tc.name, err)
			}
		})
	}

	badCases := []struct {
		name string
		val  any
	}{
		{"non_string", 123},
		{"empty", ""},
		{"whitespace", "   "},
		{"parent_traversal", "../escape"},
		{"nested_traversal", "bundle/../escape"},
		{"absolute_posix", "/abs/bundle"},
		{"absolute_backslash", `\abs\bundle`},
		{"nul_byte", "bundle\x00x"},
		{"windows_drive", `C:\bundle`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			mf := map[string]any{
				"name":     "sample-harness",
				"provides": []any{"harness"},
				"harness":  map[string]any{"bundle_dir": tc.val},
			}
			_, err := ValidateAppManifest(mf, "sample-harness")
			if err == nil {
				t.Fatalf("expected TRUST_ERROR for bundle_dir=%#v, got nil", tc.val)
			}
			var te *TrustError
			if !errors.As(err, &te) || te.Code != "TRUST_ERROR" {
				t.Fatalf("expected TRUST_ERROR for bundle_dir=%#v, got %T %v", tc.val, err, err)
			}
		})
	}
}

func TestRunGuardCLIHarnessBundleDirLoadsPayloadMapping(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "home")
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, homeDir, "sample-harness", map[string]any{
		"name":        "sample-harness",
		"api_version": 1,
		"kind":        "harness",
		"provides":    []any{"harness"},
		"harness":     map[string]any{"bundle_dir": "bundle"},
		"guard": map[string]any{
			"ro_tools": []any{"read_file"},
			"payload_mapping": map[string]any{
				"tool_call": map[string]any{
					"keys":      []any{"toolCall"},
					"name_keys": []any{"name"},
					"args_keys": []any{"args"},
				},
			},
		},
	}, lockApps)
	writeTestLockfile(t, homeDir, lockApps)

	pay := `{"toolCall":{"name":"read_file","args":{"Path":"README.md"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repo, pay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check rc=%d out=%s", rc, out.String())
	}
	m := decodeCLIJSON(t, out)
	if m["action"] != "allow" {
		t.Fatalf("guard check with harness.bundle_dir = %v, want action=allow", m)
	}
}
