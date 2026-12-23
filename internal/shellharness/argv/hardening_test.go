package argv_test

import (
	"testing"

	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
)

func TestCreateAndInitClassification(t *testing.T) {
	cases := []struct {
		name       string
		tool       string
		args       []string
		wantGuard  bool
		wantAction argv.ActionKind
	}{
		{name: "npm create foo", tool: "npm", args: []string{"create", "foo"}, wantGuard: true, wantAction: argv.ActionExec},
		{name: "npm init foo", tool: "npm", args: []string{"init", "foo"}, wantGuard: true, wantAction: argv.ActionExec},
		{name: "pnpm create foo", tool: "pnpm", args: []string{"create", "foo"}, wantGuard: true, wantAction: argv.ActionExec},
		{name: "yarn create foo", tool: "yarn", args: []string{"create", "foo"}, wantGuard: true, wantAction: argv.ActionExec},
		{name: "bun create foo", tool: "bun", args: []string{"create", "foo"}, wantGuard: true, wantAction: argv.ActionExec},
		{name: "npm init bare", tool: "npm", args: []string{"init"}, wantGuard: false, wantAction: argv.ActionNone},
		{name: "npm init -y", tool: "npm", args: []string{"init", "-y"}, wantGuard: false, wantAction: argv.ActionNone},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := argv.Classify(tc.tool, tc.args)
			if got.Guarded != tc.wantGuard {
				t.Fatalf("Classify(%s %v).Guarded = %v, want %v (got=%+v)", tc.tool, tc.args, got.Guarded, tc.wantGuard, got)
			}
			if got.ActionKind != tc.wantAction {
				t.Fatalf("Classify(%s %v).ActionKind = %q, want %q (got=%+v)", tc.tool, tc.args, got.ActionKind, tc.wantAction, got)
			}
		})
	}
}