package core

import (
	"reflect"
	"testing"
)

func TestNormalizeMCPToolNameAndUnwrapMCPCall(t *testing.T) {
	if got := NormalizeMCPToolName("server:mcp_dg_pr_gate_status", nil); got != "pr_gate_status" {
		t.Errorf("NormalizeMCPToolName built-in = %q, want pr_gate_status", got)
	}
	if got := NormalizeMCPToolName("srv__mcp_custom_acquire_slot", []string{"acquire_slot"}); got != "acquire_slot" {
		t.Errorf("NormalizeMCPToolName suffix = %q, want acquire_slot", got)
	}
	if got := NormalizeMCPToolName("run_command", nil); got != "run_command" {
		t.Errorf("NormalizeMCPToolName plain = %q, want run_command", got)
	}

	defaultWrappers := []MCPWrapperSpec{{
		Tool:     "call_mcp_tool",
		NameKeys: []string{"ToolName", "tool_name", "name"},
		ArgsKeys: []string{"Arguments", "arguments"},
	}}

	plain := UnwrapMCPCall("mcp_dg_gate_merge", map[string]any{"pr": 5}, nil, defaultWrappers)
	if plain.Decision != nil || plain.ToolName != "gate_merge" || plain.Args["pr"] != 5 {
		t.Errorf("UnwrapMCPCall non-wrapper = %#v, want gate_merge with pr=5", plain)
	}

	okRes := UnwrapMCPCall("call_mcp_tool", map[string]any{
		"ToolName":  "mcp_dg_gate_config_get",
		"Arguments": `{"project_root":"/repo"}`,
	}, nil, defaultWrappers)
	if okRes.Decision != nil || okRes.ToolName != "gate_config_get" || okRes.ArgsKey != "Arguments" || okRes.Args["project_root"] != "/repo" {
		t.Errorf("UnwrapMCPCall JSON string args = %#v", okRes)
	}

	lowerRes := UnwrapMCPCall("call_mcp_tool", map[string]any{
		"tool_name": "mcp_custom_exec",
		"arguments": map[string]any{"cmd": "ls"},
	}, []string{"exec"}, defaultWrappers)
	if lowerRes.Decision != nil || lowerRes.ToolName != "exec" || lowerRes.ArgsKey != "arguments" || lowerRes.Args["cmd"] != "ls" {
		t.Errorf("UnwrapMCPCall lowercase args = %#v", lowerRes)
	}

	badCases := []struct {
		name string
		args any
	}{
		{"non_map", "bad"},
		{"missing_tool_name", map[string]any{"Arguments": map[string]any{}}},
		{"malformed_json", map[string]any{"ToolName": "x", "Arguments": "{broken"}},
		{"non_dict_json", map[string]any{"ToolName": "x", "Arguments": "[1,2]"}},
		{"non_dict_slice", map[string]any{"ToolName": "x", "Arguments": []string{"a"}}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			res := UnwrapMCPCall("call_mcp_tool", tc.args, nil, defaultWrappers)
			if res.Decision == nil || res.Decision.Action != GuardActionDeny {
				t.Errorf("UnwrapMCPCall(%s) = %#v, want deny decision", tc.name, res)
			}
		})
	}
}

func TestUnwrapMCPCallDeclarativeWrappers(t *testing.T) {
	// With no wrappers configured, call_mcp_tool must not be unwrapped.
	noWrapArgs := map[string]any{
		"ToolName":  "mcp_dg_gate_merge",
		"Arguments": map[string]any{"pr": 5},
	}
	noWrap := UnwrapMCPCall("call_mcp_tool", noWrapArgs, nil, nil)
	if noWrap.Decision != nil || noWrap.ToolName != "call_mcp_tool" || noWrap.ArgsKey != "" || noWrap.Args["ToolName"] != "mcp_dg_gate_merge" {
		t.Errorf("UnwrapMCPCall with nil wrappers = %#v, want unchanged call_mcp_tool", noWrap)
	}

	// Custom declarative wrapper unwraps using configured name_keys and args_keys.
	customWrappers := []MCPWrapperSpec{{
		Tool:     "invoke_mcp",
		NameKeys: []string{"mcp_tool", "name"},
		ArgsKeys: []string{"payload", "params"},
	}}
	jsonRes := UnwrapMCPCall("invoke_mcp", map[string]any{
		"mcp_tool": "srv__mcp_custom_acquire",
		"payload":  `{"project":"acme/demo"}`,
	}, []string{"acquire"}, customWrappers)
	if jsonRes.Decision != nil || jsonRes.ToolName != "acquire" || jsonRes.ArgsKey != "payload" || jsonRes.Args["project"] != "acme/demo" {
		t.Errorf("UnwrapMCPCall custom JSON payload = %#v", jsonRes)
	}

	mapRes := UnwrapMCPCall("invoke_mcp", map[string]any{
		"name":   "mcp_dg_pr_gate_status",
		"params": map[string]any{"pr": 12},
	}, nil, customWrappers)
	if mapRes.Decision != nil || mapRes.ToolName != "pr_gate_status" || mapRes.ArgsKey != "params" || mapRes.Args["pr"] != 12 {
		t.Errorf("UnwrapMCPCall custom map params = %#v", mapRes)
	}

	badCustom := []struct {
		name string
		args any
	}{
		{"non_map", 42},
		{"missing_name", map[string]any{"payload": map[string]any{}}},
		{"malformed_json", map[string]any{"mcp_tool": "x", "payload": "{bad"}},
		{"non_dict_args", map[string]any{"mcp_tool": "x", "params": []any{"a"}}},
	}
	for _, tc := range badCustom {
		t.Run(tc.name, func(t *testing.T) {
			res := UnwrapMCPCall("invoke_mcp", tc.args, nil, customWrappers)
			if res.Decision == nil || res.Decision.Action != GuardActionDeny {
				t.Errorf("UnwrapMCPCall custom(%s) = %#v, want deny", tc.name, res)
			}
		})
	}
}

func TestIsNullSinkAndRedirectionSecurityInvariants(t *testing.T) {
	if !IsNullSink("/dev/null", false, false) {
		t.Errorf("POSIX unquoted /dev/null must be null sink")
	}
	if !IsNullSink("/dev/null", false, true) {
		t.Errorf("Windows unquoted /dev/null must be null sink")
	}
	for _, winOnly := range []string{"nul", "NUL", "nul:", "$null", "$NULL"} {
		if IsNullSink(winOnly, false, false) {
			t.Errorf("POSIX must reject Windows null sink %q", winOnly)
		}
		if !IsNullSink(winOnly, false, true) {
			t.Errorf("Windows must accept unquoted null sink %q", winOnly)
		}
		if IsNullSink(winOnly, true, true) {
			t.Errorf("Windows must reject quoted null sink %q", winOnly)
		}
	}
	for _, quotedTok := range []string{"/dev/null", "'$null'", `"$null"`, `"/dev/null"`, "'nul'"} {
		if IsNullSink(quotedTok, true, true) || IsNullSink(quotedTok, true, false) {
			t.Errorf("quoted token %q must never be null sink", quotedTok)
		}
	}
	if IsNullSink("'$null'", false, true) || IsNullSink(`"/dev/null"`, false, false) {
		t.Errorf("embedded quote characters must never be null sink")
	}

	posixQuotedNull := TokenizeShell(`echo hi > '$null'`, true)
	if !HasRedirection(posixQuotedNull, false) {
		t.Errorf("POSIX redirection to '$null' must be flagged as redirection")
	}
	posixUnquotedDollarNull := TokenizeShell(`echo hi > $null`, true)
	if !HasRedirection(posixUnquotedDollarNull, false) {
		t.Errorf("POSIX redirection to $null must be flagged as redirection")
	}
	posixDevNull := TokenizeShell(`git status 2>/dev/null`, true)
	if HasRedirection(posixDevNull, false) {
		t.Errorf("POSIX 2>/dev/null should not be flagged as file write redirection")
	}
	fdDup := TokenizeShell(`go test ./... 2>&1`, true)
	if HasRedirection(fdDup, false) {
		t.Errorf("2>&1 fd duplication should not be flagged as file write redirection")
	}
	fileWrite := TokenizeShell(`echo x > out.txt`, true)
	cmdToks, redirs := SplitRedirections(fileWrite, false)
	if !reflect.DeepEqual(cmdToks, []string{"echo", "x"}) || !reflect.DeepEqual(redirs, []string{"out.txt"}) {
		t.Errorf("SplitRedirections = (%v, %v), want ([echo x], [out.txt])", cmdToks, redirs)
	}
}

func TestTokenizeShellAndSplitShellSegments(t *testing.T) {
	toks := TokenizeShell(`echo "a b" && git status | grep -i "main"; ls 2>&1`, true)
	segs := SplitShellSegments(toks)
	if len(segs) != 4 {
		t.Fatalf("len(SplitShellSegments) = %d, want 4", len(segs))
	}
	if segs[0].JoinerAfter != "&&" || segs[1].JoinerAfter != "|" || segs[2].JoinerAfter != ";" || segs[3].JoinerAfter != "" {
		t.Errorf("joiners = [%q %q %q %q], want [&& | ; \"\"]", segs[0].JoinerAfter, segs[1].JoinerAfter, segs[2].JoinerAfter, segs[3].JoinerAfter)
	}
	if len(segs[0].Tokens) != 2 || segs[0].Tokens[1].Value != "a b" || !segs[0].Tokens[1].Quoted {
		t.Errorf("seg[0] tokens = %#v, want [echo, quoted 'a b']", segs[0].Tokens)
	}

	quotedOp := TokenizeShell(`echo "a && b" | cat`, true)
	segsQ := SplitShellSegments(quotedOp)
	if len(segsQ) != 2 {
		t.Fatalf("quoted && should not split segment: got %d segments", len(segsQ))
	}
}

func TestUnwrapCommandAndMutatingClassification(t *testing.T) {
	uBash := UnwrapCommand(TokenizeShell(`env FOO=1 bash -lc "git status"`, true), nil, "")
	if got := tokenValues(uBash.Tokens); !reflect.DeepEqual(got, []string{"git", "status"}) {
		t.Errorf("unwrap env+bash -lc = %v, want [git status]", got)
	}

	uPwsh := UnwrapCommand(TokenizeShell(`pwsh -NoProfile -Command "git diff"`, true), nil, "")
	if got := tokenValues(uPwsh.Tokens); !reflect.DeepEqual(got, []string{"git", "diff"}) {
		t.Errorf("unwrap pwsh -Command = %v, want [git diff]", got)
	}

	uCmd := UnwrapCommand(TokenizeShell(`cmd /c "git status"`, false), nil, "")
	if got := tokenValues(uCmd.Tokens); !reflect.DeepEqual(got, []string{"git", "status"}) {
		t.Errorf("unwrap cmd /c = %v, want [git status]", got)
	}

	uPyAlias := UnwrapCommand(TokenizeShell(`python3 -m delivery_gate.cli status`, true), []string{"delivery_gate.cli"}, "")
	if got := tokenValues(uPyAlias.Tokens); !reflect.DeepEqual(got, []string{"pr-gate", "status"}) {
		t.Errorf("unwrap python -m alias = %v, want [pr-gate status]", got)
	}

	uPyInline := UnwrapCommand(TokenizeShell(`python3 -c "print(1)"`, true), nil, "")
	if got := tokenValues(uPyInline.Tokens); !reflect.DeepEqual(got, []string{"python3", "-c", "print(1)"}) {
		t.Errorf("python -c must not unwrap: got %v", got)
	}

	mutatingCmds := []string{
		`git commit -n -m "msg"`,
		`git commit -m "msg"`,
		`git push origin main`,
		`python3 -c "open('x','w').write('y')"`,
		`node -e "console.log(1)"`,
		`ruby -e "puts 1"`,
		`perl -e "print 1"`,
		`sed -i s/a/b/ f.txt`,
		`rm -f tmp.txt`,
		`echo x > out.txt`,
	}
	for _, cmd := range mutatingCmds {
		if !IsMutatingCommand(TokenizeShell(cmd, true), false) {
			t.Errorf("IsMutatingCommand(%q) = false, want true", cmd)
		}
	}

	readOnlyCmds := []string{
		`git status`,
		`git diff`,
		`git push -n origin feat`,
		`git add --dry-run .`,
		`git clean -n`,
		`git apply --check patch.diff`,
		`go test ./... 2>/dev/null`,
	}
	for _, cmd := range readOnlyCmds {
		if IsMutatingCommand(TokenizeShell(cmd, true), false) {
			t.Errorf("IsMutatingCommand(%q) = true, want false", cmd)
		}
	}
}

func TestIsMutatingCommandReadOnlyPythonInlineAndGitTag(t *testing.T) {
	readOnlyCmds := []string{
		`python3 -c "print(1)"`,
		`python -c "import json, sys; print(json.dumps({'ok': True}))"`,
		`python3 -c "import os; print(os.listdir('.'))"`,
		`git tag`,
		`git tag -l`,
		`git tag --list "v*"`,
		`git tag --sort=-v:refname`,
	}
	for _, cmd := range readOnlyCmds {
		if IsMutatingCommand(TokenizeShell(cmd, true), false) {
			t.Errorf("IsMutatingCommand(%q) = true, want false", cmd)
		}
	}

	mutatingCmds := []string{
		`python3 -c "open('out.txt', 'w').write('x')"`,
		`python3 -c "import os; os.remove('tmp.txt')"`,
		`python3 -c "import pathlib; pathlib.Path('a').write_text('b')"`,
		`python3 -c "import shutil; shutil.rmtree('build')"`,
	}
	for _, cmd := range mutatingCmds {
		if !IsMutatingCommand(TokenizeShell(cmd, true), false) {
			t.Errorf("IsMutatingCommand(%q) = false, want true", cmd)
		}
	}
}

func TestIsMutatingCommandPythonInlineEdgeCases(t *testing.T) {
	readOnlyCmds := []string{
		`python3 -uc "print(1)"`,
		`python3 -c "print(open('data.txt').read())"`,
		`python3 -c "print(open('data.txt', 'r').read())"`,
		`python3 -c "print(open('workflow.yml', 'r').read())"`,
	}
	for _, cmd := range readOnlyCmds {
		if IsMutatingCommand(TokenizeShell(cmd, true), false) {
			t.Errorf("IsMutatingCommand(%q) = true, want false", cmd)
		}
	}
	mutatingCmds := []string{
		`python3 -uc "import os; os.remove('tmp.txt')"`,
		`python3 -Bc "open('out.txt','w').write('x')"`,
		`python3 -c "open('data.txt', mode='a')"`,
		`python3 -c "open('data.txt', encoding='utf-8', mode='w+')"`,
	}
	for _, cmd := range mutatingCmds {
		if !IsMutatingCommand(TokenizeShell(cmd, true), false) {
			t.Errorf("IsMutatingCommand(%q) = false, want true", cmd)
		}
	}
}

func tokenValues(toks []ShellToken) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.Value
	}
	return out
}
