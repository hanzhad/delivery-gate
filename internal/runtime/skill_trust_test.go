package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func assertTrustErrCode(t *testing.T, err error, wantCode string) {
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

func TestValidateAppManifestScopesAndPureSkillBoundary(t *testing.T) {
	validSkill := func() map[string]any {
		return map[string]any{
			"schema":      1,
			"api_version": 1,
			"name":        "clean-skill",
			"kind":        "skill",
			"provides":    []any{"skill"},
			"scopes":      []any{"global", "project"},
		}
	}

	cases := []struct {
		id       string
		mutate   func(m map[string]any)
		wantOK   bool
		wantCode string
	}{
		{id: "valid pure skill", mutate: func(m map[string]any) {}, wantOK: true},
		{id: "valid project-only scope", mutate: func(m map[string]any) { m["scopes"] = []any{"project"} }, wantOK: true},
		{id: "valid global-only scope", mutate: func(m map[string]any) { m["scopes"] = []any{"global"} }, wantOK: true},
		{id: "valid omitted scopes", mutate: func(m map[string]any) { delete(m, "scopes") }, wantOK: true},
		{id: "valid empty artifacts on skill", mutate: func(m map[string]any) { m["artifacts"] = map[string]any{} }, wantOK: true},
		{id: "valid empty entrypoint on skill", mutate: func(m map[string]any) { m["entrypoint"] = "" }, wantOK: true},
		{id: "valid hybrid guard+skill with command", mutate: func(m map[string]any) {
			delete(m, "kind")
			m["provides"] = []any{"guard", "skill"}
			m["command"] = []any{"python3", "run.py"}
		}, wantOK: true},
		{id: "empty scopes rejected", mutate: func(m map[string]any) { m["scopes"] = []any{} }, wantCode: "TRUST_ERROR"},
		{id: "local scope rejected", mutate: func(m map[string]any) { m["scopes"] = []any{"local"} }, wantCode: "TRUST_ERROR"},
		{id: "duplicate scope rejected", mutate: func(m map[string]any) { m["scopes"] = []any{"global", "global"} }, wantCode: "TRUST_ERROR"},
		{id: "unknown scope rejected", mutate: func(m map[string]any) { m["scopes"] = []any{"repo"} }, wantCode: "TRUST_ERROR"},
		{id: "kind skill with guard role rejected", mutate: func(m map[string]any) { m["provides"] = []any{"skill", "guard"} }, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids command", mutate: func(m map[string]any) { m["command"] = []any{"sh", "-c", "echo hi"} }, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids entrypoint", mutate: func(m map[string]any) { m["entrypoint"] = "run.sh" }, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids non-empty artifacts", mutate: func(m map[string]any) {
			m["artifacts"] = map[string]any{"linux-amd64": map[string]any{"url": "https://example.test/a.tar.gz"}}
		}, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids default_hooks", mutate: func(m map[string]any) {
			m["default_hooks"] = []any{map[string]any{"stage": "merge", "when": "before", "mode": "sync", "action": "run"}}
		}, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids mcp_tools", mutate: func(m map[string]any) {
			m["mcp_tools"] = []any{map[string]any{
				"name": "x", "mode": "ro", "description": "d", "action": "a",
				"inputSchema": map[string]any{"type": "object"},
			}}
		}, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids guard", mutate: func(m map[string]any) {
			m["guard"] = map[string]any{"exec_tools": []any{"Bash"}}
		}, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids env_allowlist", mutate: func(m map[string]any) {
			m["env_allowlist"] = []any{"TOKEN"}
		}, wantCode: "TRUST_ERROR"},
		{id: "pure skill forbids env_prefixes", mutate: func(m map[string]any) {
			m["env_prefixes"] = []any{"MY_"}
		}, wantCode: "TRUST_ERROR"},
		{id: "provides skill without kind still enforces zero-code", mutate: func(m map[string]any) {
			delete(m, "kind")
			m["command"] = []any{"node", "index.js"}
		}, wantCode: "TRUST_ERROR"},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			mf := validSkill()
			tc.mutate(mf)
			_, err := ValidateAppManifest(mf, "clean-skill")
			if tc.wantOK {
				if err != nil {
					t.Fatalf("ValidateAppManifest unexpected err: %v", err)
				}
				return
			}
			assertTrustErrCode(t, err, tc.wantCode)
		})
	}
}

func TestValidateSkillTreeBoundariesAndHostileInputs(t *testing.T) {
	writeFile := func(t *testing.T, root, rel string, data []byte, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	seedBase := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		writeFile(t, dir, "app.json", []byte(`{"schema":1,"api_version":1,"name":"s","kind":"skill","provides":["skill"]}`), 0o644)
		writeFile(t, dir, "SKILL.md", []byte("# Skill\n"), 0o644)
		return dir
	}

	t.Run("valid full tree with static dirs", func(t *testing.T) {
		dir := seedBase(t)
		writeFile(t, dir, "README.md", []byte("# Readme\n"), 0o644)
		writeFile(t, dir, "AGENTS.md", []byte("# Agents\n"), 0o644)
		writeFile(t, dir, "references/guide.md", []byte("ref"), 0o644)
		writeFile(t, dir, "templates/checklist.md", []byte("tpl"), 0o644)
		writeFile(t, dir, "assets/icon.svg", []byte("<svg/>"), 0o644)
		if err := ValidateSkillTree(dir); err != nil {
			t.Fatalf("ValidateSkillTree unexpected err: %v", err)
		}
	})

	t.Run("missing both SKILL.md and AGENTS.md rejected", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "app.json", []byte(`{"schema":1,"api_version":1,"name":"s","kind":"skill","provides":["skill"]}`), 0o644)
		assertTrustErrCode(t, ValidateSkillTree(dir), "TRUST_ERROR")
	})

	// BVA for AGENTS.md 24 KiB cap (24576 bytes).
	for _, tc := range []struct {
		name   string
		size   int
		wantOK bool
	}{
		{"AGENTS.md L-1 (24575)", 24575, true},
		{"AGENTS.md L (24576)", 24576, true},
		{"AGENTS.md L+1 (24577)", 24577, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := seedBase(t)
			writeFile(t, dir, "AGENTS.md", bytes.Repeat([]byte("a"), tc.size), 0o644)
			err := ValidateSkillTree(dir)
			if tc.wantOK && err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if !tc.wantOK {
				assertTrustErrCode(t, err, "TRUST_ERROR")
			}
		})
	}

	// BVA for static file 512 KiB cap (524288 bytes).
	for _, tc := range []struct {
		name   string
		size   int
		wantOK bool
	}{
		{"static file L-1 (524287)", 524287, true},
		{"static file L (524288)", 524288, true},
		{"static file L+1 (524289)", 524289, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := seedBase(t)
			writeFile(t, dir, "references/big.md", bytes.Repeat([]byte("b"), tc.size), 0o644)
			err := ValidateSkillTree(dir)
			if tc.wantOK && err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if !tc.wantOK {
				assertTrustErrCode(t, err, "TRUST_ERROR")
			}
		})
	}

	// BVA for total static size 2 MiB cap (2097152 bytes).
	t.Run("total static size L (2097152) passes and L+1 (2097153) fails", func(t *testing.T) {
		dir := seedBase(t)
		chunk := bytes.Repeat([]byte("c"), 524288)
		writeFile(t, dir, "references/f1.md", chunk, 0o644)
		writeFile(t, dir, "references/f2.md", chunk, 0o644)
		writeFile(t, dir, "templates/f3.md", chunk, 0o644)
		writeFile(t, dir, "assets/f4.txt", chunk, 0o644)
		if err := ValidateSkillTree(dir); err != nil {
			t.Fatalf("exact 2 MiB limit failed: %v", err)
		}
		writeFile(t, dir, "assets/extra.txt", []byte("x"), 0o644)
		assertTrustErrCode(t, ValidateSkillTree(dir), "TRUST_ERROR")
	})

	// Hostile files matrix.
	hostileCases := []struct {
		id       string
		rel      string
		data     []byte
		mode     os.FileMode
		wantCode string
	}{
		{id: "sh extension", rel: "references/run.sh", data: []byte("echo hi\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "uppercase SH extension", rel: "references/RUN.SH", data: []byte("echo hi\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "py extension", rel: "references/tool.py", data: []byte("print(1)\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "js extension", rel: "templates/app.js", data: []byte("console.log(1)\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "exe extension", rel: "assets/bin.exe", data: []byte("plain"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "go extension", rel: "templates/main.go", data: []byte("package main\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "ps1 extension", rel: "references/s.ps1", data: []byte("Write-Host 1\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "shebang in extensionless file", rel: "references/runner", data: []byte("#!/bin/sh\necho hi\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "ELF magic bytes", rel: "assets/blob", data: []byte("\x7fELF\x02\x01"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "PE MZ magic bytes", rel: "assets/blob", data: []byte("MZ\x90\x00"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "Mach-O magic bytes", rel: "assets/blob", data: []byte("\xcf\xfa\xed\xfe"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "POSIX exec bit 0755", rel: "references/doc.md", data: []byte("hello\n"), mode: 0o755, wantCode: "TRUST_ERROR"},
		{id: "unknown top-level file", rel: "extra.txt", data: []byte("nope\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
		{id: "unknown top-level directory", rel: "scripts/notes.md", data: []byte("nope\n"), mode: 0o644, wantCode: "TRUST_ERROR"},
	}
	for _, tc := range hostileCases {
		t.Run(tc.id, func(t *testing.T) {
			dir := seedBase(t)
			writeFile(t, dir, tc.rel, tc.data, tc.mode)
			assertTrustErrCode(t, ValidateSkillTree(dir), tc.wantCode)
		})
	}

	t.Run("symlink inside templates rejected", func(t *testing.T) {
		dir := seedBase(t)
		target := filepath.Join(dir, "SKILL.md")
		if err := os.MkdirAll(filepath.Join(dir, "templates"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "templates", "link.md")); err != nil {
			t.Fatal(err)
		}
		assertTrustErrCode(t, ValidateSkillTree(dir), "TAMPER_DETECTED")
	})
}

func TestValidateLockAndVerifyInstalledSkillApp(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	appDir := filepath.Join(home, "apps", "doc-skill")
	if err := os.MkdirAll(filepath.Join(appDir, "references"), 0o700); err != nil {
		t.Fatal(err)
	}
	mfBytes, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "doc-skill",
		"kind":        "skill",
		"provides":    []any{"skill"},
		"scopes":      []any{"global", "project"},
	})
	skillBytes := []byte("# Doc Skill\n")
	refBytes := []byte("reference content\n")
	_ = os.WriteFile(filepath.Join(appDir, "app.json"), mfBytes, 0o600)
	_ = os.WriteFile(filepath.Join(appDir, "SKILL.md"), skillBytes, 0o600)
	_ = os.WriteFile(filepath.Join(appDir, "references", "guide.md"), refBytes, 0o600)

	lockData := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"doc-skill": map[string]any{
				"version":     "1.0.0",
				"source":      "official",
				"api_version": 1,
				"kind":        "skill",
				"entrypoint":  "",
				"files": map[string]any{
					"app.json":            shaHex(mfBytes),
					"SKILL.md":            shaHex(skillBytes),
					"references/guide.md": shaHex(refBytes),
				},
			},
		},
		"presets": map[string]any{},
	}
	if _, err := WriteAppsLock(home, lockData); err != nil {
		t.Fatalf("WriteAppsLock skill failed: %v", err)
	}
	ent, err := VerifyInstalledApp(home, "doc-skill", nil)
	if err != nil {
		t.Fatalf("VerifyInstalledApp skill failed: %v", err)
	}
	if strVal(ent["kind"]) != "skill" || strVal(ent["entrypoint"]) != "" {
		t.Fatalf("entry = %#v, want kind=skill entrypoint=''", ent)
	}

	// Non-empty entrypoint on skill lock entry is rejected.
	badLock := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"doc-skill": map[string]any{
				"api_version": 1,
				"kind":        "skill",
				"entrypoint":  "SKILL.md",
				"files":       map[string]any{"SKILL.md": shaHex(skillBytes)},
			},
		},
		"presets": map[string]any{},
	}
	_, err = validateLock(badLock)
	assertTrustErrCode(t, err, "TAMPER_DETECTED")

	// Tampering 1 byte in references/guide.md triggers TAMPER_DETECTED.
	_ = os.WriteFile(filepath.Join(appDir, "references", "guide.md"), []byte("reference contenX\n"), 0o600)
	_, err = VerifyInstalledApp(home, "doc-skill", nil)
	assertTrustErrCode(t, err, "TAMPER_DETECTED")
}

func TestIsDeclarativeOnlyGuardBarriersAndAskRules(t *testing.T) {
	cases := []struct {
		name     string
		manifest map[string]any
		want     bool
	}{
		{
			name: "barriers-only guard without command or entrypoint",
			manifest: map[string]any{
				"provides": []any{"guard"},
				"guard":    map[string]any{"barriers": []any{"engine_perimeter"}},
			},
			want: true,
		},
		{
			name: "ask_rules-only guard without command or entrypoint",
			manifest: map[string]any{
				"provides": []any{"guard"},
				"guard": map[string]any{
					"ask_rules": []any{
						map[string]any{"regex": "danger", "action": "ask", "reason": "confirm"},
					},
				},
			},
			want: true,
		},
		{
			name: "empty guard without command or entrypoint",
			manifest: map[string]any{
				"provides": []any{"guard"},
				"guard":    map[string]any{},
			},
			want: false,
		},
		{
			name: "barriers guard with command is not declarative-only",
			manifest: map[string]any{
				"provides": []any{"guard"},
				"command":  []any{"bin/guard"},
				"guard":    map[string]any{"barriers": []any{"engine_perimeter"}},
			},
			want: false,
		},
		{
			name: "barriers guard with entrypoint is not declarative-only",
			manifest: map[string]any{
				"provides":   []any{"guard"},
				"entrypoint": "guard.sh",
				"guard":      map[string]any{"barriers": []any{"engine_perimeter"}},
			},
			want: false,
		},
		{
			name: "pure skill manifest is not declarative-only guard",
			manifest: map[string]any{
				"kind":     "skill",
				"provides": []any{"skill"},
				"guard":    map[string]any{"barriers": []any{"engine_perimeter"}},
			},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDeclarativeOnlyGuard(tc.manifest); got != tc.want {
				t.Fatalf("isDeclarativeOnlyGuard(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
