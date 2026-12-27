package sdk

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const sdkModulePath = "github.com/hanzhad/delivery-gate/sdk"

var sdkForbiddenSubstrings = []string{
	"dev-container",
	"dev_slots",
	"dev-slots",
	"github",
	"auto-review",
	"auto_review",
	"linear",
	"antigravity",
	"transcript.jsonl",
	"transcript_full.jsonl",
	"transcriptpath",
	"swarm",
	"run_workflow",
	"claude",
	"cursor",
	"codex",
	"gemini",
	".handbook",
	"handbook",
	"agent-mcp",
	"agent_mcp",
	"agent-devcontainers",
	"agent_devcontainers",
	"devcontainer",
	"local-worktree",
	"local_worktree",
	"self-review",
	"slot_",
	"[test-writer]",
	"test-writer",
	"test_writer",
	"executors",
	"check-run",
	"check_run",
	"human-approval",
	"human_approval",
	"pr-auto-assign",
	"diff-budget",
	"diff_budget",
	"pr-policy",
	"pr_policy",
	"github-issues",
	"github_issues",
	"claude-code",
	"claude_code",
	"docs_only",
	".github/workflows",
	"acceptance criteria",
	"acceptance_criteria",
	"gitlab",
	"sentry",
	"task-spec",
	"task_spec",
	"jira",
	"bitbucket",
	"windsurf",
	"vscode",
}

var (
	sdkGHWordRe       = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])gh(?:$|[^a-z0-9])`)
	sdkSSHWordRe      = regexp.MustCompile(`(?i)\bssh\b`)
	sdkURLSchemeSSHRe = regexp.MustCompile(`(?i)\bssh(?:://|(?:\|[A-Za-z0-9_?]+)*\)://)`)
)

func scanSDKTokenViolations(rel, text string) []string {
	var violations []string
	sanitizedSelf := strings.ReplaceAll(text, `"`+sdkModulePath+`"`, `""`)
	lowered := strings.ToLower(sanitizedSelf)
	for _, tok := range sdkForbiddenSubstrings {
		if strings.Contains(lowered, tok) {
			violations = append(violations, rel+": forbidden substring '"+tok+"'")
		}
	}
	if sdkGHWordRe.MatchString(text) {
		violations = append(violations, rel+": forbidden token 'gh'")
	}
	sanitizedSSH := sdkURLSchemeSSHRe.ReplaceAllString(text, "")
	if sdkSSHWordRe.MatchString(sanitizedSSH) {
		violations = append(violations, rel+": forbidden token 'ssh'")
	}
	return violations
}

func isBannedSDKImport(imp string) bool {
	if imp == "reflect" || imp == "unsafe" || imp == "plugin" || imp == "C" {
		return true
	}
	if strings.Contains(imp, "/internal/") || strings.HasSuffix(imp, "/internal") {
		return true
	}
	if imp == sdkModulePath || strings.HasPrefix(imp, sdkModulePath+"/") {
		return false
	}
	firstSeg := imp
	if idx := strings.IndexByte(imp, '/'); idx >= 0 {
		firstSeg = imp[:idx]
	}
	return strings.Contains(firstSeg, ".")
}

func scanSDKImportViolations(rel, src string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var violations []string
	for _, spec := range file.Imports {
		imp, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		if isBannedSDKImport(imp) {
			violations = append(violations, rel+": disallowed import '"+imp+"'")
		}
	}
	return violations, nil
}

func listSDKProdGoFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
			files = append(files, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk sdk: %v", err)
	}
	sort.Strings(files)
	return files
}

func TestSDKGoModZeroExternalDependencies(t *testing.T) {
	data, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read sdk/go.mod: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "module "+sdkModulePath) {
		t.Errorf("sdk/go.mod missing expected module %q", sdkModulePath)
	}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "require") || strings.HasPrefix(trimmed, "replace") {
			t.Errorf("sdk/go.mod must have zero require/replace directives, found: %q", trimmed)
		}
	}
}

func TestSDKPurityNoInternalImportsReflectOrBannedTokens(t *testing.T) {
	files := listSDKProdGoFiles(t)
	if len(files) == 0 {
		t.Fatalf("expected at least one production Go file in sdk/")
	}

	var tokenViolations []string
	var importViolations []string
	for _, rel := range files {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		src := string(data)
		tokenViolations = append(tokenViolations, scanSDKTokenViolations("sdk/"+rel, src)...)
		impV, err := scanSDKImportViolations("sdk/"+rel, src)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		importViolations = append(importViolations, impV...)
	}

	if len(tokenViolations) > 0 {
		t.Errorf("sdk token purity violations:\n%s", strings.Join(tokenViolations, "\n"))
	}
	if len(importViolations) > 0 {
		t.Errorf("sdk import purity violations:\n%s", strings.Join(importViolations, "\n"))
	}
}

func TestSDKPurityCanary(t *testing.T) {
	badImports := []string{
		"package sdk\nimport \"reflect\"\n",
		"package sdk\nimport \"github.com/hanzhad/delivery-gate/internal/core\"\n",
		"package sdk\nimport \"github.com/hanzhad/delivery-gate/internal/runtime\"\n",
		"package sdk\nimport \"example.com/thirdparty/pkg\"\n",
	}
	for _, src := range badImports {
		got, err := scanSDKImportViolations("sdk/fake.go", src)
		if err != nil {
			t.Fatalf("parse canary: %v", err)
		}
		if len(got) == 0 {
			t.Errorf("expected disallowed import violation for %q", src)
		}
	}

	good, err := scanSDKImportViolations("sdk/fake.go", "package sdk\nimport (\n\t\"context\"\n\t\"encoding/json\"\n\t\"github.com/hanzhad/delivery-gate/sdk\"\n)\n")
	if err != nil {
		t.Fatalf("parse valid imports: %v", err)
	}
	if len(good) != 0 {
		t.Errorf("valid imports unexpectedly flagged: %v", good)
	}

	for _, tok := range []string{
		`field = "TranscriptPath"`,
		`vendor = "antigravity"`,
		`forge = "github"`,
		`ide = "claude-code"`,
		`cli = "gh pr view"`,
	} {
		if v := scanSDKTokenViolations("sdk/fake.go", tok); len(v) == 0 {
			t.Errorf("expected banned token violation for %q", tok)
		}
	}
}

func TestSDKNoForgePolicyFields(t *testing.T) {
	files := listSDKProdGoFiles(t)
	if len(files) == 0 {
		t.Fatalf("expected at least one production Go file in sdk/")
	}
	forbidden := []string{
		"ProtectedPathGlobs",
		"protected_path_globs",
		"protected_branch_globs",
		"protect_workflows",
		"gh_guard",
	}
	var violations []string
	for _, rel := range files {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		src := string(data)
		for _, tok := range forbidden {
			if strings.Contains(src, tok) {
				violations = append(violations, "sdk/"+rel+": forbidden forge policy token "+tok)
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("sdk forge policy purity violations:\n%s", strings.Join(violations, "\n"))
	}
}
