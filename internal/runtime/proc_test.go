package runtime

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestConfigureSubprocessHandlesNilAndNonNil(t *testing.T) {
	t.Parallel()

	var fn func(*exec.Cmd) = configureSubprocess

	// Must not panic on nil command.
	fn(nil)

	cmd := exec.Command("echo", "ok")
	fn(cmd)
	if len(cmd.Args) != 2 || cmd.Args[0] != "echo" || cmd.Args[1] != "ok" {
		t.Fatalf("configureSubprocess altered cmd.Args: got %v", cmd.Args)
	}
}

func TestAllRuntimeSubprocessSitesUseConfigureSubprocess(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/runtime dir: %v", err)
	}

	fset := token.NewFileSet()
	checkedSites := 0

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		execCalls := 0
		configureCalls := 0

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr:
				ident, ok := fun.X.(*ast.Ident)
				if ok && ident.Name == "exec" && (fun.Sel.Name == "Command" || fun.Sel.Name == "CommandContext") {
					execCalls++
				}
			case *ast.Ident:
				if fun.Name == "configureSubprocess" {
					configureCalls++
				}
			}
			return true
		})

		if execCalls > 0 {
			checkedSites += execCalls
			if configureCalls < execCalls {
				t.Errorf("%s calls exec.Command/exec.CommandContext %d time(s) but calls configureSubprocess %d time(s)", name, execCalls, configureCalls)
			}
		}
	}

	if checkedSites == 0 {
		t.Fatal("expected at least one exec.Command or exec.CommandContext call in internal/runtime")
	}
}

func TestProcWindowsSuppressesConsoleWindow(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("proc_windows.go")
	if err != nil {
		t.Fatalf("read internal/runtime/proc_windows.go: %v", err)
	}
	src := string(raw)

	if !strings.Contains(src, "//go:build windows") {
		t.Errorf("proc_windows.go must declare //go:build windows")
	}
	if !strings.Contains(src, "HideWindow: true") && !strings.Contains(src, "HideWindow = true") {
		t.Errorf("proc_windows.go must set HideWindow to true")
	}
	if !strings.Contains(strings.ToLower(src), "0x08000000") {
		t.Errorf("proc_windows.go must include CREATE_NO_WINDOW flag 0x08000000")
	}
}
