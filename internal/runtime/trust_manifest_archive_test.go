package runtime

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateMCPInputSchemaAndAppManifest(t *testing.T) {
	if _, err := ValidateMCPInputSchema(map[string]any{
		"type":                 "object",
		"properties":           map[string]any{"id": map[string]any{"type": "string"}},
		"required":             []any{"id"},
		"additionalProperties": false,
	}, "test"); err != nil {
		t.Fatalf("valid inputSchema failed: %v", err)
	}
	assertTrustErr(t, func() error { _, e := ValidateMCPInputSchema(map[string]any{"type": "array"}, "test"); return e }(), "TRUST_ERROR")
	assertTrustErr(t, func() error {
		_, e := ValidateMCPInputSchema(map[string]any{"type": "object", "additionalProperties": "yes"}, "test")
		return e
	}(), "TRUST_ERROR")

	for _, forbidden := range []string{"extends", "dependencies", "requires_apps"} {
		_, err := ValidateAppManifest(map[string]any{forbidden: []any{"other"}}, "bad-app")
		assertTrustErr(t, err, "CONFIG_ERROR")
	}

	valid := map[string]any{
		"priority":              10,
		"run_last":              false,
		"evaluates_on_findings": true,
		"counts_toward_breaker": true,
		"singleton":             false,
		"files":                 map[string]any{"run.sh": strings.Repeat("a", 64)},
		"env_allowlist":         []any{"API_TOKEN"},
		"env_prefixes":          []any{"DG_"},
		"capabilities":          []any{"review"},
		"default_hooks": []any{map[string]any{
			"id": "h1", "stage": "merge", "when": "after", "mode": "sync", "action": "notify",
			"timeout_sec": 30, "enabled": true, "options": map[string]any{"k": "v"},
		}},
		"option_weakening": map[string]any{
			"max_lines": "increase",
			"level":     map[string]any{"mode": "rank", "order": []any{"strict", "relaxed"}},
		},
		"guard": map[string]any{
			"protected_paths":  []any{"secrets/**"},
			"trigger_tools":    []any{"run_command"},
			"trigger_commands": []any{"git"},
			"needs_tickets":    true,
			"ask_rules":        []any{map[string]any{"action": "ask", "pattern": "^deploy\\s+"}},
			"payload_mapping":  map[string]any{"tool": "name"},
			"response_mapping": map[string]any{"allow": "ok"},
		},
		"mcp_tools": []any{map[string]any{
			"name": "custom_status", "mode": "ro", "description": "Inspect status", "action": "status",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}},
		}},
		"migration": map[string]any{
			"legacy_role":      "reviewers",
			"gate_keys":        []any{"require_review"},
			"gate_key_aliases": map[string]any{"old": "new"},
			"flag_disables":    map[string]any{"--no-review": []any{"review"}},
		},
	}
	if _, err := ValidateAppManifest(valid, "ok-app"); err != nil {
		t.Fatalf("valid manifest failed: %v", err)
	}

	badCases := []struct {
		name string
		m    map[string]any
		code string
	}{
		{"legacy hook stage", map[string]any{"default_hooks": []any{map[string]any{"stage": "pre_commit", "when": "before", "mode": "sync", "action": "lint"}}}, "TRUST_ERROR"},
		{"bad weakening mode", map[string]any{"option_weakening": map[string]any{"x": "always"}}, "TRUST_ERROR"},
		{"bad env allowlist", map[string]any{"env_allowlist": []any{"A=B"}}, "TRUST_ERROR"},
		{"bad guard regex", map[string]any{"guard": map[string]any{"ask_rules": []any{map[string]any{"pattern": "[unclosed"}}}}, "TRUST_ERROR"},
		{"reserved mcp tool", map[string]any{"mcp_tools": []any{map[string]any{
			"name": "gate_merge", "mode": "rw", "description": "bad", "action": "merge",
			"inputSchema": map[string]any{"type": "object"},
		}}}, "TRUST_ERROR"},
		{"bad file traversal", map[string]any{"files": map[string]any{"../x": strings.Repeat("a", 64)}}, "TAMPER_DETECTED"},
		{"bad file sha256", map[string]any{"files": map[string]any{"a.txt": "not-hex"}}, "TAMPER_DETECTED"},
	}
	for _, tc := range badCases {
		_, err := ValidateAppManifest(tc.m, "bad-app")
		assertTrustErr(t, err, tc.code)
	}
}

func TestValidateAppManifestOptionWeakeningRuleMapAndObject(t *testing.T) {
	depth4 := map[string]any{
		"mode": "object",
		"fields": map[string]any{
			"l2": map[string]any{
				"mode": "object",
				"fields": map[string]any{
					"l3": map[string]any{
						"mode": "object",
						"fields": map[string]any{
							"l4": map[string]any{
								"mode": "object",
								"fields": map[string]any{
									"leaf": "false",
								},
							},
						},
					},
				},
			},
		},
	}
	valid := map[string]any{
		"option_weakening": map[string]any{
			"protected_paths": "rule_map",
			"policy": map[string]any{
				"mode": "object",
				"fields": map[string]any{
					"action": map[string]any{"mode": "rank", "order": []any{"deny", "ask", "allow"}},
					"globs":  "superset_of_base",
				},
			},
			"deep_ok": depth4,
		},
	}
	if _, err := ValidateAppManifest(valid, "ok-weakening"); err != nil {
		t.Fatalf("ValidateAppManifest rejected valid rule_map/object weakening: %v", err)
	}

	depth5 := map[string]any{
		"mode": "object",
		"fields": map[string]any{
			"l1": depth4,
		},
	}
	badCases := []struct {
		name string
		rule any
	}{
		{"missing_fields", map[string]any{"mode": "object"}},
		{"empty_fields", map[string]any{"mode": "object", "fields": map[string]any{}}},
		{"non_map_fields", map[string]any{"mode": "object", "fields": "bad"}},
		{"invalid_nested_field_mode", map[string]any{"mode": "object", "fields": map[string]any{"x": "always"}}},
		{"extra_keys", map[string]any{"mode": "object", "fields": map[string]any{"x": "false"}, "extra": true}},
		{"depth_exceeds_4", depth5},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			mf := map[string]any{
				"option_weakening": map[string]any{"k": tc.rule},
			}
			_, err := ValidateAppManifest(mf, "bad-weakening")
			assertTrustErr(t, err, "TRUST_ERROR")
		})
	}
}

func TestValidateAppManifestAskRuleTarget(t *testing.T) {
	for _, validTarget := range []string{"all_args", "paths_and_exec", "exec"} {
		mf := map[string]any{
			"guard": map[string]any{
				"ask_rules": []any{
					map[string]any{
						"action":  "deny",
						"pattern": `\.env`,
						"reason":  "secret file",
						"target":  validTarget,
					},
				},
			},
		}
		if _, err := ValidateAppManifest(mf, "ok-target"); err != nil {
			t.Fatalf("ValidateAppManifest rejected valid ask_rules target %q: %v", validTarget, err)
		}
	}

	for _, badTarget := range []any{"invalid_target", "", 123, true} {
		mf := map[string]any{
			"guard": map[string]any{
				"ask_rules": []any{
					map[string]any{
						"action":  "deny",
						"pattern": `\.env`,
						"target":  badTarget,
					},
				},
			},
		}
		_, err := ValidateAppManifest(mf, "bad-target")
		assertTrustErr(t, err, "TRUST_ERROR")
	}
}

func TestValidateAppManifestHarnessSchemaAndDefaultHooks(t *testing.T) {
	validCases := []struct {
		name string
		mf   map[string]any
	}{
		{
			name: "ro_tools_and_mcp_wrappers",
			mf: map[string]any{
				"provides": []any{"harness"},
				"guard": map[string]any{
					"ro_tools": []any{"Read", "Grep"},
					"mcp_wrappers": []any{
						map[string]any{
							"tool":      "call_mcp_tool",
							"name_keys": []any{"ToolName", "tool_name"},
							"args_keys": []any{"Arguments", "arguments"},
						},
					},
				},
			},
		},
		{
			name: "read_only_tools_alias_and_ro_tools",
			mf: map[string]any{
				"provides": []any{"harness"},
				"guard": map[string]any{
					"ro_tools":        []any{"Read"},
					"read_only_tools": []any{"read_file"},
				},
			},
		},
		{
			name: "hooks_app_allows_default_hooks",
			mf: map[string]any{
				"provides": []any{"hooks"},
				"default_hooks": []any{
					map[string]any{"stage": "merge", "when": "after", "mode": "sync", "action": "notify"},
				},
			},
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateAppManifest(tc.mf, tc.name); err != nil {
				t.Fatalf("ValidateAppManifest(%s) rejected valid manifest: %v", tc.name, err)
			}
		})
	}

	invalidCases := []struct {
		name string
		mf   map[string]any
	}{
		{"ro_tools_non_list", map[string]any{"guard": map[string]any{"ro_tools": "Read"}}},
		{"ro_tools_empty_elem", map[string]any{"guard": map[string]any{"ro_tools": []any{""}}}},
		{"ro_tools_non_string", map[string]any{"guard": map[string]any{"ro_tools": []any{123}}}},
		{"mcp_wrappers_non_list", map[string]any{"guard": map[string]any{"mcp_wrappers": "bad"}}},
		{"mcp_wrappers_non_map", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{"bad"}}}},
		{"mcp_wrappers_missing_tool", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"name_keys": []any{"n"}, "args_keys": []any{"a"}},
		}}}},
		{"mcp_wrappers_empty_tool", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"tool": "  ", "name_keys": []any{"n"}, "args_keys": []any{"a"}},
		}}}},
		{"mcp_wrappers_missing_name_keys", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"tool": "w", "args_keys": []any{"a"}},
		}}}},
		{"mcp_wrappers_empty_name_keys", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"tool": "w", "name_keys": []any{}, "args_keys": []any{"a"}},
		}}}},
		{"mcp_wrappers_missing_args_keys", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"tool": "w", "name_keys": []any{"n"}},
		}}}},
		{"mcp_wrappers_empty_args_keys", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"tool": "w", "name_keys": []any{"n"}, "args_keys": []any{}},
		}}}},
		{"mcp_wrappers_bad_key_elem", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"tool": "w", "name_keys": []any{""}, "args_keys": []any{"a"}},
		}}}},
		{"mcp_wrappers_unknown_field", map[string]any{"guard": map[string]any{"mcp_wrappers": []any{
			map[string]any{"tool": "w", "name_keys": []any{"n"}, "args_keys": []any{"a"}, "extra": true},
		}}}},
		{"harness_rejects_default_hooks", map[string]any{
			"provides": []any{"harness"},
			"default_hooks": []any{
				map[string]any{"stage": "merge", "when": "after", "mode": "sync", "action": "notify"},
			},
		}},
		{"harness_plus_guard_rejects_default_hooks", map[string]any{
			"provides": []any{"harness", "guard"},
			"default_hooks": []any{
				map[string]any{"stage": "release", "when": "before", "mode": "sync", "action": "check"},
			},
		}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateAppManifest(tc.mf, tc.name)
			assertTrustErr(t, err, "TRUST_ERROR")
		})
	}
}

func TestValidateAppManifestGuardBarriers(t *testing.T) {
	validCases := []struct {
		name     string
		barriers []any
	}{
		{"host_checkout_write", []any{"host_checkout_write"}},
		{"coordinator_mutating_tools", []any{"coordinator_mutating_tools"}},
		{"engine_perimeter", []any{"engine_perimeter"}},
		{"all_three", []any{"host_checkout_write", "coordinator_mutating_tools", "engine_perimeter"}},
	}
	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			mf := map[string]any{
				"provides": []any{"guard"},
				"guard":    map[string]any{"barriers": tc.barriers},
			}
			if _, err := ValidateAppManifest(mf, tc.name); err != nil {
				t.Fatalf("ValidateAppManifest rejected valid barriers %v: %v", tc.barriers, err)
			}
		})
	}

	invalidCases := []struct {
		name     string
		barriers any
	}{
		{"unknown_barrier", []any{"unknown_barrier"}},
		{"mixed_valid_and_unknown", []any{"host_checkout_write", "bogus_barrier"}},
		{"empty_string_element", []any{""}},
		{"non_string_element", []any{123}},
		{"string_instead_of_list", "host_checkout_write"},
		{"object_instead_of_list", map[string]any{"host_checkout_write": true}},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			mf := map[string]any{
				"provides": []any{"guard"},
				"guard":    map[string]any{"barriers": tc.barriers},
			}
			_, err := ValidateAppManifest(mf, tc.name)
			assertTrustErr(t, err, "TRUST_ERROR")
		})
	}
}

func TestValidateAppManifestDefaultAndRequiredFlags(t *testing.T) {
	validCases := []struct {
		name     string
		manifest map[string]any
	}{
		{"both_true", map[string]any{"default": true, "required": true}},
		{"both_false", map[string]any{"default": false, "required": false}},
		{"default_only_true", map[string]any{"default": true}},
		{"required_only_false", map[string]any{"required": false}},
		{"both_omitted", map[string]any{"provides": []any{"guard"}}},
	}
	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if _, err := ValidateAppManifest(tc.manifest, tc.name); err != nil {
				t.Fatalf("ValidateAppManifest rejected valid manifest %v: %v", tc.manifest, err)
			}
		})
	}

	invalidCases := []struct {
		name     string
		manifest map[string]any
	}{
		{"default_string", map[string]any{"default": "true"}},
		{"default_int", map[string]any{"default": 1}},
		{"default_nil", map[string]any{"default": nil}},
		{"default_list", map[string]any{"default": []any{true}}},
		{"required_string", map[string]any{"required": "false"}},
		{"required_int", map[string]any{"required": 0}},
		{"required_nil", map[string]any{"required": nil}},
		{"required_map", map[string]any{"required": map[string]any{"v": true}}},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			_, err := ValidateAppManifest(tc.manifest, tc.name)
			assertTrustErr(t, err, "TRUST_ERROR")
		})
	}
}

func TestSafeExtractZipTarGzAndArchiveRejections(t *testing.T) {
	tmp := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(tmp) })

	goodZip := filepath.Join(tmp, "good.zip")
	writeTestZip(t, goodZip, []zipEntry{{name: "bin/tool.sh", body: "echo hi\n", mode: 0o755}})
	files, err := SafeExtractArchive(goodZip, filepath.Join(tmp, "out-zip"))
	if err != nil || len(files) != 1 || files[0] != "bin/tool.sh" {
		t.Fatalf("SafeExtractArchive zip = (%#v, %v)", files, err)
	}

	for _, badName := range []string{"../escape.txt", "/abs/path.txt", `sub\win.txt`} {
		badZip := filepath.Join(tmp, "bad.zip")
		writeTestZip(t, badZip, []zipEntry{{name: badName, body: "nope", mode: 0o644}})
		_, zErr := SafeExtractArchive(badZip, filepath.Join(tmp, "out-bad-zip"))
		assertTrustErr(t, zErr, "TAMPER_DETECTED")
	}

	symZip := filepath.Join(tmp, "sym.zip")
	writeTestZip(t, symZip, []zipEntry{{name: "link", body: "target", mode: os.ModeSymlink | 0o777}})
	_, symZErr := SafeExtractArchive(symZip, filepath.Join(tmp, "out-sym-zip"))
	assertTrustErr(t, symZErr, "TAMPER_DETECTED")

	goodTar := filepath.Join(tmp, "good.tar.gz")
	writeTestTarGz(t, goodTar, []tarEntry{{name: "./app.json", body: "{}"}})
	tFiles, err := SafeExtractArchive(goodTar, filepath.Join(tmp, "out-tar"))
	if err != nil || len(tFiles) != 1 || tFiles[0] != "app.json" {
		t.Fatalf("SafeExtractArchive tar.gz = (%#v, %v)", tFiles, err)
	}

	symTar := filepath.Join(tmp, "sym.tar.gz")
	writeTestTarGz(t, symTar, []tarEntry{{name: "link", link: "/etc/passwd", flag: tar.TypeSymlink}})
	_, sErr := SafeExtractArchive(symTar, filepath.Join(tmp, "out-sym-tar"))
	assertTrustErr(t, sErr, "TAMPER_DETECTED")

	hardTar := filepath.Join(tmp, "hard.tgz")
	writeTestTarGz(t, hardTar, []tarEntry{{name: "hlink", link: "app.json", flag: tar.TypeLink}})
	_, hErr := SafeExtractArchive(hardTar, filepath.Join(tmp, "out-hard-tar"))
	assertTrustErr(t, hErr, "TAMPER_DETECTED")

	_, uErr := SafeExtractArchive(filepath.Join(tmp, "unknown.rar"), filepath.Join(tmp, "out-rar"))
	assertTrustErr(t, uErr, "TRUST_ERROR")
}

type zipEntry struct {
	name, body string
	mode       os.FileMode
}

type tarEntry struct {
	name, body, link string
	flag             byte
}

func writeTestZip(t *testing.T, p string, entries []zipEntry) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		hdr.SetMode(e.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip header %s: %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("write zip %s: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
}

func writeTestTarGz(t *testing.T, p string, entries []tarEntry) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create tar.gz: %v", err)
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		fl := e.flag
		if fl == 0 {
			fl = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: fl, Linkname: e.link}
		if fl != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %s: %v", e.name, err)
		}
		if fl == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("tar body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
}
