package argv_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
)

func FuzzClassify(f *testing.F) {
	tools := argv.ManagedTools()
	seeds := []struct {
		tool string
		raw  string
	}{
		{"git", "-C\x00/repo\x00clone\x00https://github.com/org/repo.git"},
		{"git", "submodule\x00add\x00git@example.com:org/sub.git\x00lib"},
		{"git", "status"},
		{"gh", "repo\x00clone\x00octocat/hello-world"},
		{"npm", "--prefix\x00web\x00install\x00lodash"},
		{"pnpm", "-C\x00app\x00add\x00react"},
		{"yarn", ""},
		{"yarn", "--version"},
		{"bun", "add\x00zod"},
		{"npx", "eslint\x00."},
		{"bunx", "prettier"},
		{"uvx", "ruff"},
		{"pip", "--python\x00python3\x00install\x00requests"},
		{"pip3", "list"},
		{"uv", "pip\x00install\x00pytest"},
		{"uv", "run\x00--with\x00pytest\x00pytest"},
		{"uv", "run\x00pytest"},
		{"poetry", "--directory\x00api\x00install"},
		{"git", "--\x00-c\x00clone\x00/tmp/local"},
	}
	for _, s := range seeds {
		f.Add(s.tool, s.raw)
	}

	f.Fuzz(func(t *testing.T, tool, raw string) {
		var args []string
		if raw != "" {
			args = strings.Split(raw, "\x00")
		}

		// Must never panic and must be deterministic.
		first := argv.Classify(tool, args)
		second := argv.Classify(tool, args)
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("non-deterministic Classify(%q, %q): %+v != %+v", tool, args, first, second)
		}

		if len(first.RawArgv) > 0 && first.RawArgv[0] != tool {
			t.Fatalf("RawArgv[0] = %q, want %q", first.RawArgv[0], tool)
		}

		// Guarded tools must never produce a false fast-path on unambiguous
		// clone, submodule, or install invocations.
		if len(args) > 0 {
			switch tool {
			case "npx", "bunx", "uvx":
				if !first.Guarded {
					t.Fatalf("always-guarded tool %q returned Guarded=false for %q", tool, args)
				}
			case "git":
				if (args[0] == "clone" || args[0] == "submodule") && !first.Guarded {
					t.Fatalf("git %s returned Guarded=false for %q", args[0], args)
				}
			case "npm", "pnpm", "yarn", "bun", "pip", "pip3", "poetry":
				if args[0] == "install" && !first.Guarded {
					t.Fatalf("%s install returned Guarded=false for %q", tool, args)
				}
			case "gh":
				if len(args) >= 2 && args[0] == "repo" && args[1] == "clone" && !first.Guarded {
					t.Fatalf("gh repo clone returned Guarded=false for %q", args)
				}
			case "uv":
				if len(args) >= 2 && args[0] == "pip" && args[1] == "install" && !first.Guarded {
					t.Fatalf("uv pip install returned Guarded=false for %q", args)
				}
				if args[0] == "sync" && !first.Guarded {
					t.Fatalf("uv sync returned Guarded=false for %q", args)
				}
			}
		}

		_ = tools
	})
}

func BenchmarkClassify(b *testing.B) {
	benches := []struct {
		name string
		tool string
		args []string
	}{
		{name: "git-status-fast-path", tool: "git", args: []string{"-C", "/repo", "status"}},
		{name: "git-clone-guarded", tool: "git", args: []string{"-C", "/repo", "clone", "https://github.com/org/repo.git", "dest"}},
		{name: "npm-install-guarded", tool: "npm", args: []string{"--prefix", "app", "install", "lodash"}},
	}

	for _, bc := range benches {
		b.Run(bc.name, func(b *testing.B) {
			var sink argv.Classification
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sink = argv.Classify(bc.tool, bc.args)
			}
			_ = sink
			if b.N >= 1000 {
				nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
				if nsPerOp >= 10000 {
					b.Fatalf("%s took %.1f ns/op, want < 10000 ns/op (10 us/op)", bc.name, nsPerOp)
				}
			}
		})
	}
}