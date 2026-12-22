package argv_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
)

var expectedManagedTools = []string{
	"bun",
	"bunx",
	"gh",
	"git",
	"npm",
	"npx",
	"pip",
	"pip3",
	"pnpm",
	"poetry",
	"uv",
	"uvx",
	"yarn",
}

func TestManagedTools(t *testing.T) {
	got := argv.ManagedTools()
	if !reflect.DeepEqual(got, expectedManagedTools) {
		t.Fatalf("ManagedTools() = %v, want %v", got, expectedManagedTools)
	}
	if !slices.IsSorted(got) {
		t.Fatalf("ManagedTools() is not sorted: %v", got)
	}

	seen := make(map[string]struct{}, len(got))
	for _, tool := range got {
		if tool == "" {
			t.Fatal("ManagedTools() contains empty tool name")
		}
		if tool == "delivery-gate" {
			t.Fatal("ManagedTools() must not contain delivery-gate")
		}
		if strings.ContainsAny(tool, `/\.`) {
			t.Fatalf("ManagedTools() entry %q must not contain path separators or extensions", tool)
		}
		if _, dup := seen[tool]; dup {
			t.Fatalf("ManagedTools() contains duplicate tool %q", tool)
		}
		seen[tool] = struct{}{}
	}
}

func TestShimSpec(t *testing.T) {
	alwaysGuarded := map[string]bool{
		"bunx": true,
		"npx":  true,
		"uvx":  true,
	}
	supportsWinCmd := map[string]bool{
		"bunx": true,
		"npm":  true,
		"npx":  true,
		"pnpm": true,
		"yarn": true,
	}

	for _, tool := range expectedManagedTools {
		spec, ok := argv.ShimSpec(tool)
		if !ok {
			t.Fatalf("ShimSpec(%q) returned ok=false, want true", tool)
		}
		if spec.Name != tool {
			t.Errorf("ShimSpec(%q).Name = %q, want %q", tool, spec.Name, tool)
		}
		if spec.AlwaysGuarded != alwaysGuarded[tool] {
			t.Errorf("ShimSpec(%q).AlwaysGuarded = %v, want %v", tool, spec.AlwaysGuarded, alwaysGuarded[tool])
		}
		if spec.SupportsWinCmd != supportsWinCmd[tool] {
			t.Errorf("ShimSpec(%q).SupportsWinCmd = %v, want %v", tool, spec.SupportsWinCmd, supportsWinCmd[tool])
		}
	}

	for _, unknown := range []string{"", "curl", "wget", "delivery-gate", "python", "git.exe"} {
		if _, ok := argv.ShimSpec(unknown); ok {
			t.Errorf("ShimSpec(%q) returned ok=true, want false", unknown)
		}
	}
}

type classifyCase struct {
	name          string
	tool          string
	args          []string
	wantGuarded   bool
	wantSubcmd    string
	wantKindHint  string
	wantNormStart []string
}

func assertClassification(t *testing.T, tc classifyCase) argv.Classification {
	t.Helper()
	got := argv.Classify(tc.tool, tc.args)
	if got.Tool != tc.tool {
		t.Errorf("%s: Tool = %q, want %q", tc.name, got.Tool, tc.tool)
	}
	if got.Guarded != tc.wantGuarded {
		t.Errorf("%s: Guarded = %v, want %v (subcmd=%q kind=%q norm=%v)",
			tc.name, got.Guarded, tc.wantGuarded, got.Subcommand, got.ActionKind, got.NormalizedCmd)
	}
	if tc.wantSubcmd != "" && got.Subcommand != tc.wantSubcmd {
		t.Errorf("%s: Subcommand = %q, want %q", tc.name, got.Subcommand, tc.wantSubcmd)
	}
	if tc.wantGuarded {
		if got.ActionKind == "" {
			t.Errorf("%s: ActionKind must be non-empty for guarded command", tc.name)
		} else if tc.wantKindHint != "" && !strings.Contains(strings.ToLower(string(got.ActionKind)), tc.wantKindHint) {
			t.Errorf("%s: ActionKind = %q, expected substring %q", tc.name, got.ActionKind, tc.wantKindHint)
		}
	}
	wantRaw := append([]string{tc.tool}, tc.args...)
	if !reflect.DeepEqual(got.RawArgv, wantRaw) {
		t.Errorf("%s: RawArgv = %v, want %v", tc.name, got.RawArgv, wantRaw)
	}
	if len(tc.wantNormStart) > 0 {
		if len(got.NormalizedCmd) < len(tc.wantNormStart) || !reflect.DeepEqual(got.NormalizedCmd[:len(tc.wantNormStart)], tc.wantNormStart) {
			t.Errorf("%s: NormalizedCmd = %v, want prefix %v", tc.name, got.NormalizedCmd, tc.wantNormStart)
		}
	}
	return got
}

func TestClassifyAllManagedTools(t *testing.T) {
	cases := []classifyCase{
		// git
		{name: "git clone", tool: "git", args: []string{"clone", "https://github.com/org/repo.git"}, wantGuarded: true, wantSubcmd: "clone", wantKindHint: "clone", wantNormStart: []string{"git", "clone"}},
		{name: "git submodule add", tool: "git", args: []string{"submodule", "add", "https://github.com/org/sub.git"}, wantGuarded: true, wantSubcmd: "submodule", wantKindHint: "submodule", wantNormStart: []string{"git", "submodule"}},
		{name: "git submodule update", tool: "git", args: []string{"submodule", "update", "--init", "--recursive"}, wantGuarded: true, wantSubcmd: "submodule", wantKindHint: "submodule", wantNormStart: []string{"git", "submodule"}},
		// gh
		{name: "gh repo clone", tool: "gh", args: []string{"repo", "clone", "org/repo"}, wantGuarded: true, wantSubcmd: "repo clone", wantKindHint: "clone", wantNormStart: []string{"gh", "repo", "clone"}},
		{name: "gh pr view", tool: "gh", args: []string{"pr", "view", "123"}, wantGuarded: false},
		// npm
		{name: "npm install", tool: "npm", args: []string{"install", "lodash"}, wantGuarded: true, wantSubcmd: "install", wantKindHint: "install", wantNormStart: []string{"npm", "install"}},
		{name: "npm i alias", tool: "npm", args: []string{"i", "zod"}, wantGuarded: true, wantSubcmd: "i", wantKindHint: "install", wantNormStart: []string{"npm", "i"}},
		{name: "npm ci", tool: "npm", args: []string{"ci"}, wantGuarded: true, wantSubcmd: "ci", wantKindHint: "install"},
		{name: "npm exec", tool: "npm", args: []string{"exec", "eslint"}, wantGuarded: true, wantSubcmd: "exec", wantKindHint: "exec"},
		{name: "npm test fast-path", tool: "npm", args: []string{"test"}, wantGuarded: false},
		// pnpm
		{name: "pnpm add", tool: "pnpm", args: []string{"add", "typescript"}, wantGuarded: true, wantSubcmd: "add", wantKindHint: "install", wantNormStart: []string{"pnpm", "add"}},
		{name: "pnpm dlx", tool: "pnpm", args: []string{"dlx", "create-vite"}, wantGuarded: true, wantSubcmd: "dlx", wantKindHint: "exec"},
		{name: "pnpm run fast-path", tool: "pnpm", args: []string{"run", "build"}, wantGuarded: false},
		// yarn
		{name: "yarn bare install", tool: "yarn", args: nil, wantGuarded: true, wantKindHint: "install"},
		{name: "yarn add", tool: "yarn", args: []string{"add", "react"}, wantGuarded: true, wantSubcmd: "add", wantKindHint: "install"},
		{name: "yarn dlx", tool: "yarn", args: []string{"dlx", "prettier"}, wantGuarded: true, wantSubcmd: "dlx", wantKindHint: "exec"},
		{name: "yarn version fast-path", tool: "yarn", args: []string{"--version"}, wantGuarded: false},
		{name: "yarn info fast-path", tool: "yarn", args: []string{"info", "react"}, wantGuarded: false},
		// bun
		{name: "bun install", tool: "bun", args: []string{"install"}, wantGuarded: true, wantSubcmd: "install", wantKindHint: "install"},
		{name: "bun add alias", tool: "bun", args: []string{"a", "elysia"}, wantGuarded: true, wantSubcmd: "a", wantKindHint: "install"},
		{name: "bun x exec", tool: "bun", args: []string{"x", "vitest"}, wantGuarded: true, wantSubcmd: "x", wantKindHint: "exec"},
		{name: "bun test fast-path", tool: "bun", args: []string{"test"}, wantGuarded: false},
		// always-guarded exec wrappers
		{name: "npx always guarded", tool: "npx", args: []string{"-y", "cowsay", "hi"}, wantGuarded: true, wantKindHint: "exec"},
		{name: "bunx always guarded", tool: "bunx", args: []string{"prettier", "--check", "."}, wantGuarded: true, wantKindHint: "exec"},
		{name: "uvx always guarded", tool: "uvx", args: []string{"ruff", "check"}, wantGuarded: true, wantKindHint: "exec"},
		// pip / pip3
		{name: "pip install", tool: "pip", args: []string{"install", "requests"}, wantGuarded: true, wantSubcmd: "install", wantKindHint: "install", wantNormStart: []string{"pip", "install"}},
		{name: "pip download", tool: "pip", args: []string{"download", "flask"}, wantGuarded: true, wantSubcmd: "download", wantKindHint: "install"},
		{name: "pip3 install", tool: "pip3", args: []string{"install", "numpy"}, wantGuarded: true, wantSubcmd: "install", wantKindHint: "install", wantNormStart: []string{"pip3", "install"}},
		{name: "pip3 freeze fast-path", tool: "pip3", args: []string{"freeze"}, wantGuarded: false},
		// uv
		{name: "uv pip install", tool: "uv", args: []string{"pip", "install", "pytest"}, wantGuarded: true, wantSubcmd: "pip install", wantKindHint: "install", wantNormStart: []string{"uv", "pip", "install"}},
		{name: "uv pip sync", tool: "uv", args: []string{"pip", "sync", "requirements.txt"}, wantGuarded: true, wantSubcmd: "pip sync", wantKindHint: "install"},
		{name: "uv sync", tool: "uv", args: []string{"sync"}, wantGuarded: true, wantSubcmd: "sync", wantKindHint: "install", wantNormStart: []string{"uv", "sync"}},
		{name: "uv add", tool: "uv", args: []string{"add", "httpx"}, wantGuarded: true, wantSubcmd: "add", wantKindHint: "install"},
		{name: "uv tool install", tool: "uv", args: []string{"tool", "install", "ruff"}, wantGuarded: true, wantSubcmd: "tool install", wantKindHint: "install"},
		{name: "uv tool run", tool: "uv", args: []string{"tool", "run", "ruff"}, wantGuarded: true, wantSubcmd: "tool run", wantKindHint: "exec"},
		{name: "uv run --with", tool: "uv", args: []string{"run", "--with", "pytest", "pytest"}, wantGuarded: true, wantSubcmd: "run", wantKindHint: "exec"},
		{name: "uv run --with-requirements", tool: "uv", args: []string{"run", "--with-requirements", "reqs.txt", "python"}, wantGuarded: true, wantSubcmd: "run", wantKindHint: "exec"},
		{name: "uv run --with-editable", tool: "uv", args: []string{"run", "--with-editable", ".", "python"}, wantGuarded: true, wantSubcmd: "run", wantKindHint: "exec"},
		{name: "uv run --from", tool: "uv", args: []string{"run", "--from", "ruff", "ruff"}, wantGuarded: true, wantSubcmd: "run", wantKindHint: "exec"},
		// poetry
		{name: "poetry install", tool: "poetry", args: []string{"install"}, wantGuarded: true, wantSubcmd: "install", wantKindHint: "install"},
		{name: "poetry add", tool: "poetry", args: []string{"add", "pydantic"}, wantGuarded: true, wantSubcmd: "add", wantKindHint: "install"},
		{name: "poetry update", tool: "poetry", args: []string{"update"}, wantGuarded: true, wantSubcmd: "update", wantKindHint: "install"},
		{name: "poetry check fast-path", tool: "poetry", args: []string{"check"}, wantGuarded: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertClassification(t, tc)
		})
	}
}

func TestClassifyLeadingGlobalFlagsAndDoubleDash(t *testing.T) {
	cases := []classifyCase{
		{
			name:          "git -C and -c before clone",
			tool:          "git",
			args:          []string{"-C", "/tmp/work", "-c", "core.autocrlf=false", "clone", "https://github.com/org/repo.git"},
			wantGuarded:   true,
			wantSubcmd:    "clone",
			wantKindHint:  "clone",
			wantNormStart: []string{"git", "clone"},
		},
		{
			name:          "git -C attached before clone",
			tool:          "git",
			args:          []string{"-C/tmp/work", "clone", "https://github.com/org/repo.git"},
			wantGuarded:   true,
			wantSubcmd:    "clone",
			wantKindHint:  "clone",
			wantNormStart: []string{"git", "clone"},
		},
		{
			name:          "npm --prefix before install",
			tool:          "npm",
			args:          []string{"--prefix", "./web", "install", "react"},
			wantGuarded:   true,
			wantSubcmd:    "install",
			wantKindHint:  "install",
			wantNormStart: []string{"npm", "install"},
		},
		{
			name:          "npm --prefix=value before install",
			tool:          "npm",
			args:          []string{"--prefix=./web", "install", "react"},
			wantGuarded:   true,
			wantSubcmd:    "install",
			wantKindHint:  "install",
			wantNormStart: []string{"npm", "install"},
		},
		{
			name:          "yarn --cwd before bare install",
			tool:          "yarn",
			args:          []string{"--cwd", "packages/app"},
			wantGuarded:   true,
			wantKindHint:  "install",
			wantNormStart: []string{"yarn"},
		},
		{
			name:          "pip --python before install",
			tool:          "pip",
			args:          []string{"--python", "/usr/bin/python3", "install", "requests"},
			wantGuarded:   true,
			wantSubcmd:    "install",
			wantKindHint:  "install",
			wantNormStart: []string{"pip", "install"},
		},
		{
			name:          "uv --directory before sync",
			tool:          "uv",
			args:          []string{"--directory", "services/api", "sync"},
			wantGuarded:   true,
			wantSubcmd:    "sync",
			wantKindHint:  "install",
			wantNormStart: []string{"uv", "sync"},
		},
		{
			name:          "poetry --directory before add",
			tool:          "poetry",
			args:          []string{"--directory", "services/api", "add", "click"},
			wantGuarded:   true,
			wantSubcmd:    "add",
			wantKindHint:  "install",
			wantNormStart: []string{"poetry", "add"},
		},
		{
			name:          "gh -R before repo clone",
			tool:          "gh",
			args:          []string{"-R", "org/other", "repo", "clone", "octocat/hello-world"},
			wantGuarded:   true,
			wantSubcmd:    "repo clone",
			wantKindHint:  "clone",
			wantNormStart: []string{"gh", "repo", "clone"},
		},
		{
			name:        "double dash stops flag scanning for git clone",
			tool:        "git",
			args:        []string{"--", "clone", "https://github.com/org/repo.git"},
			wantGuarded: true,
			wantSubcmd:  "clone",
		},
		{
			name:        "double dash stops uv run --with detection",
			tool:        "uv",
			args:        []string{"run", "pytest", "--", "--with", "foo"},
			wantGuarded: false,
		},
		{
			name:        "yarn -v is not guarded",
			tool:        "yarn",
			args:        []string{"-v"},
			wantGuarded: false,
		},
		{
			name:        "yarn --help is not guarded",
			tool:        "yarn",
			args:        []string{"--help"},
			wantGuarded: false,
		},
		{
			name:        "yarn -h is not guarded",
			tool:        "yarn",
			args:        []string{"-h"},
			wantGuarded: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertClassification(t, tc)
		})
	}
}

func TestClassifyFastPath(t *testing.T) {
	cases := []classifyCase{
		{name: "git status", tool: "git", args: []string{"status"}, wantGuarded: false},
		{name: "git status with -C", tool: "git", args: []string{"-C", "/repo", "status", "-s"}, wantGuarded: false},
		{name: "git diff", tool: "git", args: []string{"diff", "HEAD~1"}, wantGuarded: false},
		{name: "git commit", tool: "git", args: []string{"commit", "-m", "feat: ok"}, wantGuarded: false},
		{name: "git push", tool: "git", args: []string{"push", "origin", "main"}, wantGuarded: false},
		{name: "uv run pytest", tool: "uv", args: []string{"run", "pytest", "-q"}, wantGuarded: false},
		{name: "pip list", tool: "pip", args: []string{"list"}, wantGuarded: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertClassification(t, tc)
		})
	}
}

func TestClassifyCloneExtractionAndOwner(t *testing.T) {
	cases := []struct {
		name      string
		tool      string
		args      []string
		wantURL   string
		wantDest  string
		wantOwner string
	}{
		{
			name:      "https URL",
			tool:      "git",
			args:      []string{"clone", "https://github.com/Owner/Repo.git"},
			wantURL:   "https://github.com/Owner/Repo.git",
			wantOwner: "github.com/owner",
		},
		{
			name:      "http URL with dest dir",
			tool:      "git",
			args:      []string{"clone", "--depth", "1", "http://gitlab.example.com/Group/Project", "out-dir"},
			wantURL:   "http://gitlab.example.com/Group/Project",
			wantDest:  "out-dir",
			wantOwner: "gitlab.example.com/group",
		},
		{
			name:      "ssh scheme URL",
			tool:      "git",
			args:      []string{"clone", "ssh://git@github.com/Org/Tool.git", "tool"},
			wantURL:   "ssh://git@github.com/Org/Tool.git",
			wantDest:  "tool",
			wantOwner: "github.com/org",
		},
		{
			name:      "SCP syntax with .git suffix",
			tool:      "git",
			args:      []string{"clone", "git@github.com:MyOrg/MyRepo.git"},
			wantURL:   "git@github.com:MyOrg/MyRepo.git",
			wantOwner: "github.com/myorg",
		},
		{
			name:      "SCP syntax without .git suffix",
			tool:      "git",
			args:      []string{"clone", "git@example.org:Team/App", "app"},
			wantURL:   "git@example.org:Team/App",
			wantDest:  "app",
			wantOwner: "example.org/team",
		},
		{
			name:      "gh repo clone short owner/repo",
			tool:      "gh",
			args:      []string{"repo", "clone", "OctoCat/Hello-World", "hello"},
			wantURL:   "OctoCat/Hello-World",
			wantDest:  "hello",
			wantOwner: "github.com/octocat",
		},
		{
			name:      "git submodule add extracts URL and owner",
			tool:      "git",
			args:      []string{"submodule", "add", "https://github.com/SubOrg/Lib.git", "vendor/lib"},
			wantURL:   "https://github.com/SubOrg/Lib.git",
			wantDest:  "vendor/lib",
			wantOwner: "github.com/suborg",
		},
		{
			name:      "local absolute path yields empty owner",
			tool:      "git",
			args:      []string{"clone", "/tmp/local-repo", "copy"},
			wantURL:   "/tmp/local-repo",
			wantDest:  "copy",
			wantOwner: "",
		},
		{
			name:      "local relative path yields empty owner",
			tool:      "git",
			args:      []string{"clone", "./local-repo"},
			wantURL:   "./local-repo",
			wantOwner: "",
		},
		{
			name:      "file URL yields empty owner",
			tool:      "git",
			args:      []string{"clone", "file:///tmp/local-repo"},
			wantURL:   "file:///tmp/local-repo",
			wantOwner: "",
		},
		{
			name:      "double dash clone URL and dest",
			tool:      "git",
			args:      []string{"clone", "-b", "main", "--", "https://github.com/DashOrg/Repo.git", "dest"},
			wantURL:   "https://github.com/DashOrg/Repo.git",
			wantDest:  "dest",
			wantOwner: "github.com/dashorg",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := argv.Classify(tc.tool, tc.args)
			if !got.Guarded {
				t.Fatalf("expected Guarded=true for %s %v", tc.tool, tc.args)
			}
			if got.CloneURL != tc.wantURL {
				t.Errorf("CloneURL = %q, want %q", got.CloneURL, tc.wantURL)
			}
			if got.CloneDestDir != tc.wantDest {
				t.Errorf("CloneDestDir = %q, want %q", got.CloneDestDir, tc.wantDest)
			}
			if got.Owner != tc.wantOwner {
				t.Errorf("Owner = %q, want %q", got.Owner, tc.wantOwner)
			}
		})
	}
}

func TestClassifyDoesNotMutateInput(t *testing.T) {
	args := []string{"-C", "/tmp/work", "clone", "https://github.com/org/repo.git", "dest"}
	snapshot := slices.Clone(args)

	_ = argv.Classify("git", args)

	if !reflect.DeepEqual(args, snapshot) {
		t.Fatalf("Classify mutated input slice: got %v, want %v", args, snapshot)
	}
}