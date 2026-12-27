package core

import (
	"go/ast"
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

const modulePath = "github.com/hanzhad/delivery-gate"

var bannedStdlibPrefixes = []string{
	"os/exec",
	"net",
	"syscall",
	"plugin",
	"unsafe",
	"C",
}

var forbiddenSubstrings = []string{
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
	"needs_meta",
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
	"executors:start",
	"executors:end",
	"executors",
	"check-run",
	"check_run",
	"human-approval",
	"human_approval",
	"pr-assignee",
	"pr-auto-assign",
	"diff-budget",
	"diff_budget",
	"pr-policy",
	"pr_policy",
	"github-issues",
	"github_issues",
	"claude-code",
	"claude_code",
	"starter",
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
	"shell-harness",
	"shell_harness",
}

var (
	ghWordRe       = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])gh(?:$|[^a-z0-9])`)
	sshWordRe      = regexp.MustCompile(`(?i)\bssh\b`)
	urlSchemeSshRe = regexp.MustCompile(`(?i)\bssh(?:://|(?:\|[A-Za-z0-9_?]+)*\)://)`)
)

func scanTokenViolations(rel, text string) []string {
	var violations []string
	lowered := strings.ToLower(text)
	for _, tok := range forbiddenSubstrings {
		if strings.Contains(lowered, tok) {
			violations = append(violations, rel+": forbidden substring '"+tok+"'")
		}
	}
	if ghWordRe.MatchString(text) {
		violations = append(violations, rel+": forbidden token 'gh'")
	}
	sanitizedSSH := urlSchemeSshRe.ReplaceAllString(text, "")
	if sshWordRe.MatchString(sanitizedSSH) {
		violations = append(violations, rel+": forbidden token 'ssh'")
	}
	return violations
}

func isBannedImport(imp string) bool {
	for _, banned := range bannedStdlibPrefixes {
		if imp == banned || strings.HasPrefix(imp, banned+"/") {
			return true
		}
	}
	if strings.HasPrefix(imp, modulePath+"/internal/runtime") {
		return true
	}
	if imp == modulePath+"/internal/core" || strings.HasPrefix(imp, modulePath+"/internal/core/") {
		return false
	}
	firstSeg := imp
	if idx := strings.IndexByte(imp, '/'); idx >= 0 {
		firstSeg = imp[:idx]
	}
	if strings.Contains(firstSeg, ".") {
		return true
	}
	return false
}

func scanImportViolations(rel, src string) ([]string, error) {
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
		if isBannedImport(imp) {
			violations = append(violations, rel+": disallowed import '"+imp+"'")
		}
	}
	return violations, nil
}

func listCoreProdGoFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "coretest" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
			files = append(files, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/core: %v", err)
	}
	sort.Strings(files)
	return files
}

func TestCorePurity(t *testing.T) {
	files := listCoreProdGoFiles(t)
	if len(files) == 0 {
		t.Fatalf("expected at least one production Go file in internal/core")
	}

	var tokenViolations []string
	var importViolations []string
	for _, rel := range files {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		src := string(data)
		tokenViolations = append(tokenViolations, scanTokenViolations("internal/core/"+rel, src)...)
		impV, err := scanImportViolations("internal/core/"+rel, src)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		importViolations = append(importViolations, impV...)
	}

	if len(tokenViolations) > 0 {
		t.Errorf("core token purity violations:\n%s", strings.Join(tokenViolations, "\n"))
	}
	if len(importViolations) > 0 {
		t.Errorf("core import purity violations:\n%s", strings.Join(importViolations, "\n"))
	}
}

func TestCoreNoHardcodedHarnessToolsOrMCPWrapper(t *testing.T) {
	files := listCoreProdGoFiles(t)
	forbidden := []string{
		`guardDefaultROTools`,
		`"list_dir"`,
		`"call_mcp_tool"`,
		`"ToolName"`,
		`"Arguments"`,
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
				violations = append(violations, "internal/core/"+rel+": forbidden hardcoded harness token "+tok)
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("core harness purity violations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestCoreNoV3GatePolicyOrFallback(t *testing.T) {
	files := listCoreProdGoFiles(t)
	forbiddenEverywhere := []string{
		"GatePolicy",
		"PRGateRequired",
		"configBlocksSession",
	}
	var violations []string
	for _, rel := range files {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		src := string(data)
		for _, tok := range forbiddenEverywhere {
			if strings.Contains(src, tok) {
				violations = append(violations, "internal/core/"+rel+": forbidden v3 symbol "+tok)
			}
		}
		if rel != "config_validate.go" && strings.Contains(src, "pr_gate_required") {
			violations = append(violations, "internal/core/"+rel+": forbidden v3 key pr_gate_required")
		}
	}
	if len(violations) > 0 {
		t.Errorf("core v4 purity violations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestCoreNoExtractedGateOrLifecycleSymbols(t *testing.T) {
	files := listCoreProdGoFiles(t)
	forbidden := []string{
		"circuitBreakerDetails",
		"no_review_label",
		"REVIEW_REQUIRED",
		"approve_on_merge",
		"PostMergeSync",
		"VerifyReceipt",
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
				violations = append(violations, "internal/core/"+rel+": forbidden extracted symbol "+tok)
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("core extracted gate/lifecycle violations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestCoreNoExtractedS10Symbols(t *testing.T) {
	files := listCoreProdGoFiles(t)
	forbidden := []string{
		"checkStagingPush",
		"EvaluateStop",
		"StagingRecord",
		"FormatRollupBypassMarker",
		`"pr-gate"`,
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
				violations = append(violations, "internal/core/"+rel+": forbidden extracted S10 symbol "+tok)
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("core extracted S10 violations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestGoModHasZeroExternalDependencies(t *testing.T) {
	goModPath := filepath.Join("..", "..", "go.mod")
	data, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "module "+modulePath) {
		t.Errorf("go.mod missing expected module %q", modulePath)
	}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "require") {
			t.Errorf("go.mod must have zero require directives, found: %q", trimmed)
		}
	}
}

func TestPurityCanaryRejectsBannedImportsAndTokens(t *testing.T) {
	badImports := []struct {
		src  string
		want string
	}{
		{"package core\nimport \"os/exec\"\n", "disallowed import 'os/exec'"},
		{"package core\nimport \"net\"\n", "disallowed import 'net'"},
		{"package core\nimport \"net/http\"\n", "disallowed import 'net/http'"},
		{"package core\nimport \"net/url\"\n", "disallowed import 'net/url'"},
		{"package core\nimport \"syscall\"\n", "disallowed import 'syscall'"},
		{"package core\nimport \"plugin\"\n", "disallowed import 'plugin'"},
		{"package core\nimport \"github.com/hanzhad/delivery-gate/internal/runtime\"\n", "disallowed import 'github.com/hanzhad/delivery-gate/internal/runtime'"},
		{"package core\nimport \"example.com/thirdparty/pkg\"\n", "disallowed import 'example.com/thirdparty/pkg'"},
	}
	for _, tc := range badImports {
		got, err := scanImportViolations("internal/core/fake.go", tc.src)
		if err != nil {
			t.Fatalf("parse canary %q: %v", tc.src, err)
		}
		matched := false
		for _, v := range got {
			if strings.Contains(v, tc.want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("scanImportViolations(%q) = %v, want substring %q", tc.src, got, tc.want)
		}
	}

	goodImports, err := scanImportViolations("internal/core/fake.go", "package core\nimport (\n\t\"context\"\n\t\"encoding/json\"\n\t\"strings\"\n)\n")
	if err != nil {
		t.Fatalf("parse valid imports: %v", err)
	}
	if len(goodImports) != 0 {
		t.Errorf("valid stdlib imports flagged: %v", goodImports)
	}

	badTokens := []string{
		`status = "NEEDS_META"`,
		`tool = "slot_exec"`,
		`path = "~/.ssh/id_rsa"`,
		`cmd = "ssh host"`,
		`flag = "docs_only"`,
		`glob = ".github/workflows/**"`,
		`prefix = "[test-writer]"`,
		`hdr = "Acceptance Criteria"`,
		`tag = "EXECUTORS"`,
		`forge = "gitlab"`,
		`err = "sentry"`,
		`spec = "task-spec"`,
		`cli = "gh pr view"`,
	}
	for _, tok := range badTokens {
		if v := scanTokenViolations("internal/core/fake.go", tok); len(v) == 0 {
			t.Errorf("expected forbidden token violation for %q", tok)
		}
	}

	if v := scanTokenViolations("internal/core/fake.go", `urlRe = "(?:https?|ssh|git|file)://"`); len(v) != 0 {
		t.Errorf("URL scheme regex unexpectedly flagged: %v", v)
	}
}

func TestCoreModelsAndPortsInventory(t *testing.T) {
	wantStructs := map[string]bool{
		"PresetRef":            true,
		"HookSpec":             true,
		"AppBinding":           true,
		"RoleOverride":         true,
		"PathRule":             true,
		"GateOverride":         true,
		"ProjectConfig":        true,
		"ChangedFile":          true,
		"CommitInfo":           true,
		"CheckResult":          true,
		"ReviewRecord":         true,
		"CommentRecord":        true,
		"PRSnapshot":           true,
		"TaskRef":              true,
		"TrackerValidation":    true,
		"ReviewEvalContext":    true,
		"ReviewerVerdict":      true,
		"MergeOutcome":         true,
		"GateVerdict":          true,
		"GateReceipt":          true,
		"GateEvalRecord":       true,
		"OwnerOverrideRecord":  true,
		"CircuitBreakerRecord": true,
		"WorkspaceLease":       true,
		"ExecResult":           true,
		"GuardDecision":        true,
		"CommandGuardRule":     true,
		"AdapterMCPTool":       true,
		"BranchRefResult":      true,
		"RefCompareResult":     true,
		"BranchMergeResult":    true,
		"PRCreateResult":       true,
		"BranchDeleteResult":   true,
	}

	fset := token.NewFileSet()
	modelsFile, err := parser.ParseFile(fset, "models.go", nil, 0)
	if err != nil {
		t.Fatalf("parse models.go: %v", err)
	}
	gotStructs := map[string]bool{}
	for _, decl := range modelsFile.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts := spec.(*ast.TypeSpec)
			if _, isStruct := ts.Type.(*ast.StructType); isStruct {
				gotStructs[ts.Name.Name] = true
			}
		}
	}
	for name := range wantStructs {
		if !gotStructs[name] {
			t.Errorf("models.go missing expected struct %q", name)
		}
	}
	for name := range gotStructs {
		if !wantStructs[name] {
			t.Errorf("models.go has unexpected extra struct %q", name)
		}
	}

	wantInterfaces := map[string]bool{
		"WorkspacePort":   true,
		"ForgePort":       true,
		"BranchForgePort": true,
		"TrackerPort":     true,
		"ReviewerPort":    true,
	}
	portsFile, err := parser.ParseFile(fset, "ports.go", nil, 0)
	if err != nil {
		t.Fatalf("parse ports.go: %v", err)
	}
	gotInterfaces := map[string]bool{}
	ifaceMethods := map[string][]string{}
	for _, decl := range portsFile.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts := spec.(*ast.TypeSpec)
			if iface, isIface := ts.Type.(*ast.InterfaceType); isIface {
				gotInterfaces[ts.Name.Name] = true
				var methods []string
				if iface.Methods != nil {
					for _, m := range iface.Methods.List {
						for _, n := range m.Names {
							methods = append(methods, n.Name)
						}
					}
				}
				sort.Strings(methods)
				ifaceMethods[ts.Name.Name] = methods
			}
		}
	}
	for name := range wantInterfaces {
		if !gotInterfaces[name] {
			t.Errorf("ports.go missing expected interface %q", name)
		}
	}
	for name := range gotInterfaces {
		if !wantInterfaces[name] {
			t.Errorf("ports.go has unexpected extra interface %q", name)
		}
	}

	wantForgeMethods := []string{
		"AssignPR",
		"CompareCommits",
		"CreatePR",
		"FetchPRSnapshot",
		"GetCommitTree",
		"GetMergeBase",
		"PostComment",
		"SquashMerge",
	}
	if strings.Join(ifaceMethods["ForgePort"], ",") != strings.Join(wantForgeMethods, ",") {
		t.Errorf("ForgePort methods = %v (len=%d), want locked 8 methods %v", ifaceMethods["ForgePort"], len(ifaceMethods["ForgePort"]), wantForgeMethods)
	}

	wantBranchForgeMethods := []string{
		"CompareRefs",
		"CreatePROptions",
		"DeleteBranch",
		"EnsureRemoteBranch",
		"MergeBranch",
	}
	if strings.Join(ifaceMethods["BranchForgePort"], ",") != strings.Join(wantBranchForgeMethods, ",") {
		t.Errorf("BranchForgePort methods = %v (len=%d), want locked 5 methods %v", ifaceMethods["BranchForgePort"], len(ifaceMethods["BranchForgePort"]), wantBranchForgeMethods)
	}
}

func TestCoreGate0PurityCleanup(t *testing.T) {
	files := listCoreProdGoFiles(t)
	forbidden := []string{
		"CurrentActor",
		"GuardRules(",
		"ExtractPRStrengthenDirectives",
		"prManualRe",
		"ParseUnifiedDiff",
		"GlobOptionKeys",
		"TargetFile",
		"AbsolutePath",
		"DirectoryPath",
		"SearchPath",
		"SearchDirectory",
		"file_path",
		"notebook_path",
		"CommandLine",
		"commandLine",
		`u["project"]`,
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
				violations = append(violations, "internal/core/"+rel+": forbidden Gate 0 symbol or IDE key "+tok)
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("core Gate 0 purity violations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestCoreNoForgePolicyLeaks(t *testing.T) {
	files := listCoreProdGoFiles(t)
	forbidden := []string{
		"ProtectedPathGlobs",
		"protected_path_globs",
		"protected_branch_globs",
		"protect_workflows",
		"gh_guard",
		"noReviewLabel",
		"forgedMarker",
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
				violations = append(violations, "internal/core/"+rel+": forbidden forge policy token "+tok)
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("core forge policy purity violations:\n%s", strings.Join(violations, "\n"))
	}

	fset := token.NewFileSet()
	portsFile, err := parser.ParseFile(fset, "ports.go", nil, 0)
	if err != nil {
		t.Fatalf("parse ports.go: %v", err)
	}
	var forgeIface *ast.InterfaceType
	for _, decl := range portsFile.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "ForgePort" {
				continue
			}
			if iface, ok := ts.Type.(*ast.InterfaceType); ok {
				forgeIface = iface
			}
		}
	}
	if forgeIface == nil {
		t.Fatalf("ports.go missing ForgePort interface")
	}

	wantMethods := map[string]bool{
		"FetchPRSnapshot": true,
		"CompareCommits":  true,
		"GetCommitTree":   true,
		"GetMergeBase":    true,
		"CreatePR":        true,
		"AssignPR":        true,
		"PostComment":     true,
		"SquashMerge":     true,
	}
	gotMethods := map[string]bool{}
	for _, field := range forgeIface.Methods.List {
		if len(field.Names) == 0 {
			t.Errorf("ForgePort must not embed interfaces")
			continue
		}
		for _, name := range field.Names {
			gotMethods[name.Name] = true
		}
	}
	for name := range wantMethods {
		if !gotMethods[name] {
			t.Errorf("ForgePort missing expected transport method %q", name)
		}
	}
	for name := range gotMethods {
		if !wantMethods[name] {
			t.Errorf("ForgePort has unexpected non-transport method %q", name)
		}
	}
}
