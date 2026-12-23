package core

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// ShellToken pairs a shell token value with whether it was quoted or escaped.
type ShellToken struct {
	Value       string
	Quoted      bool
	Kind        ShellTokenKind
	HasSubexpr  bool
	HasBacktick bool
}

// ShellSegment holds one command segment and the operator that followed it.
type ShellSegment struct {
	Tokens      []ShellToken
	JoinerAfter string
	HasSubexpr  bool
	HasBacktick bool
}

// MCPWrapperSpec declares an MCP wrapper tool and the argument keys carrying inner tool name and args.
type MCPWrapperSpec struct {
	Tool     string   `json:"tool"`
	NameKeys []string `json:"name_keys"`
	ArgsKeys []string `json:"args_keys"`
}

// UnwrapMCPResult reports the normalized MCP tool name, arguments, and optional denial.
type UnwrapMCPResult struct {
	ToolName string
	Args     map[string]any
	ArgsKey  string
	Decision *GuardDecision
}

// UnwrapCommandResult holds unwrapped shell tokens and any wrapper directory changes.
type UnwrapCommandResult struct {
	Tokens         []ShellToken
	Dir            string
	DirChanged     bool
	WrapperPrefix  []string
	EnvAssignments []string
	InnerDialect   ShellDialect
	Diagnostics    []ShellParseDiagnostic
}

func wordSet(words string) map[string]bool {
	fields := strings.Fields(words)
	m := make(map[string]bool, len(fields))
	for _, f := range fields {
		m[f] = true
	}
	return m
}

var (
	guardBuiltinMCPSuffixes = []string{"gate_override_set", "gate_config_set", "gate_config_get", "pr_gate_status", "gate_merge"}
	guardShellOps           = map[string]bool{"&&": true, "||": true, ";": true, "|": true, "&": true, "\n": true}
	guardRedirOps           = wordSet("> >> >| &> 1> 2> 1>> 2>>")
	guardWinNullSinks       = wordSet("nul nul: $null")
	guardPosixShells        = wordSet("bash sh dash zsh")
	guardPwshShells         = wordSet("pwsh powershell")
	guardPwshValFlags       = wordSet("-executionpolicy -ep -windowstyle -w -workingdirectory -wd -outputformat -of -inputformat -if -configurationname -settingsfile -custompipename")
	guardWSLValFlags        = wordSet("-d --distribution -u --user --cd --shell-type")
	guardPwshEncFlags       = wordSet("-encodedcommand -enc -ec -e")
	guardMutatingCmds       = wordSet("rm mv cp tee chmod chown ln touch mkdir rmdir truncate dd install patch mktemp set-content out-file add-content new-item remove-item move-item copy-item")
	guardMutatingGit        = wordSet("add commit apply checkout switch restore reset clean rebase merge cherry-pick revert rm mv push")
	guardGitValFlags        = wordSet("-c --git-dir --work-tree --namespace --super-prefix --exec-path")
	guardCmdExts            = []string{".exe", ".cmd", ".bat", ".ps1", ".sh", ".py"}
	guardPyCmdRe            = regexp.MustCompile(`^python(?:3(?:\.\d+)?)?$`)
	guardPyMutatingRe       = regexp.MustCompile(`(?:\bopen\s*\([^,)]*,\s*(?:mode\s*=\s*)?['"][^'"]*[wax+][^'"]*['"]|\bopen\s*\([^)]*\bmode\s*=\s*['"][^'"]*[wax+][^'"]*['"]|\.(?:write|writelines|write_text|write_bytes|unlink|rmdir|mkdir|rename|replace|touch|chmod|symlink_to|hardlink_to|truncate)\s*\(|\bos\.(?:remove|unlink|rmdir|removedirs|mkdir|makedirs|rename|renames|replace|chmod|chown|symlink|link|truncate|utime|system|popen|exec\w*|spawn\w*)\s*\(|\bshutil\.(?:rmtree|move|copy\w*|chown|make_archive|unpack_archive)\s*\(|\bsubprocess\.|\btempfile\.|\b(?:exec|eval|__import__)\s*\()`)
	guardFDDupRe            = regexp.MustCompile(`^[12]?&?>&\d+$|^[12]?>&\d+$`)
	guardAttachedRD         = regexp.MustCompile(`^(?:[12]?>>?|&>)\S`)
	guardRedirPfxRe         = regexp.MustCompile(`^(?:[12]?>>?|&>)`)
	guardWinPathQRe         = regexp.MustCompile(`^(?:[A-Za-z]:[\\/]|\.\.?[\\/])`)
	guardEnvChdirRe         = regexp.MustCompile(`^(?:-C|--chdir=)(.+)$`)
	guardPwshWDRe           = regexp.MustCompile(`(?i)^-(?:workingdirectory|wd)(?:[:=](.*)|$)`)
)

func guardCmdBase(tok string) string {
	s := strings.ReplaceAll(tok, `\`, "/")
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	lo := strings.ToLower(s)
	for _, ext := range guardCmdExts {
		if strings.HasSuffix(lo, ext) {
			return lo[:len(lo)-len(ext)]
		}
	}
	return lo
}

// NormalizeMCPToolName strips server prefixes and extracts the canonical MCP tool suffix.
func NormalizeMCPToolName(name string, mcpToolSuffixes []string) string {
	c := strings.TrimSpace(name)
	if idx := strings.LastIndexByte(c, ':'); idx >= 0 {
		c = c[idx+1:]
	}
	if idx := strings.LastIndex(c, "__"); idx >= 0 {
		c = c[idx+2:]
	}
	if !strings.HasPrefix(c, "mcp_") {
		return c
	}
	seen := make(map[string]bool, len(guardBuiltinMCPSuffixes)+len(mcpToolSuffixes))
	sfx := make([]string, 0, len(guardBuiltinMCPSuffixes)+len(mcpToolSuffixes))
	for _, s := range append(append([]string(nil), guardBuiltinMCPSuffixes...), mcpToolSuffixes...) {
		if trimmed := strings.TrimSpace(s); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			sfx = append(sfx, trimmed)
		}
	}
	sort.Slice(sfx, func(i, j int) bool {
		if len(sfx[i]) != len(sfx[j]) {
			return len(sfx[i]) > len(sfx[j])
		}
		return sfx[i] < sfx[j]
	})
	for _, s := range sfx {
		if strings.HasSuffix(c, "_"+s) {
			return s
		}
	}
	if parts := strings.SplitN(c, "_", 3); len(parts) == 3 && parts[2] != "" {
		return parts[2]
	}
	return c
}

func findMCPWrapper(toolName string, wrappers []MCPWrapperSpec) (MCPWrapperSpec, bool) {
	c := strings.TrimSpace(toolName)
	if c == "" {
		return MCPWrapperSpec{}, false
	}
	for _, w := range wrappers {
		if strings.TrimSpace(w.Tool) == c {
			return w, true
		}
	}
	return MCPWrapperSpec{}, false
}

// UnwrapMCPCall normalizes direct MCP calls and validates declared MCP wrapper payloads.
func UnwrapMCPCall(toolName string, args any, mcpToolSuffixes []string, wrappers []MCPWrapperSpec) UnwrapMCPResult {
	c := strings.TrimSpace(toolName)
	spec, ok := findMCPWrapper(c, wrappers)
	if !ok {
		m, _ := args.(map[string]any)
		return UnwrapMCPResult{ToolName: NormalizeMCPToolName(c, mcpToolSuffixes), Args: m}
	}
	deny := func(tn, ak, reason string) UnwrapMCPResult {
		return UnwrapMCPResult{ToolName: tn, Args: map[string]any{}, ArgsKey: ak, Decision: &GuardDecision{Action: GuardActionDeny, Reason: reason}}
	}
	argMap, ok := args.(map[string]any)
	if !ok || argMap == nil {
		return deny(c, "", "invalid mcp wrapper payload")
	}
	var rawName string
	for _, key := range spec.NameKeys {
		if v, ok := argMap[key].(string); ok && strings.TrimSpace(v) != "" {
			rawName = strings.TrimSpace(v)
			break
		}
	}
	if rawName == "" {
		return deny(c, "", "missing wrapped MCP tool name")
	}
	argsKey := ""
	var rawArgs any
	for _, key := range spec.ArgsKeys {
		if v, exists := argMap[key]; exists {
			argsKey = key
			rawArgs = v
			break
		}
	}
	if argsKey == "" && len(spec.ArgsKeys) > 0 {
		argsKey = spec.ArgsKeys[0]
	}
	if strArgs, isStr := rawArgs.(string); isStr {
		var parsed any
		if err := json.Unmarshal([]byte(strArgs), &parsed); err != nil {
			return deny(rawName, argsKey, "malformed wrapped MCP JSON")
		}
		rawArgs = parsed
	}
	outArgs := map[string]any{}
	if rawArgs != nil {
		m, isMap := rawArgs.(map[string]any)
		if !isMap {
			return deny(rawName, argsKey, "non-dict wrapped MCP args")
		}
		for k, v := range m {
			outArgs[k] = v
		}
	}
	return UnwrapMCPResult{ToolName: NormalizeMCPToolName(rawName, mcpToolSuffixes), Args: outArgs, ArgsKey: argsKey}
}

func isASCIIAlpha(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

// TokenizeShell splits a shell command line into tokens with quoting metadata.
func TokenizeShell(text string, posix bool) []ShellToken {
	if posix {
		return ParseShell(text, ShellDialectPOSIX).Tokens
	}
	return ParseShell(text, ShellDialectCmd).Tokens
}

// SplitShellSegments divides tokenized commands on unquoted control operators.
func SplitShellSegments(tokens []ShellToken) []ShellSegment {
	var segs []ShellSegment
	var cur []ShellToken
	for _, tok := range tokens {
		if !tok.Quoted && guardShellOps[tok.Value] {
			if len(cur) > 0 {
				segs = append(segs, ShellSegment{Tokens: cur, JoinerAfter: tok.Value})
				cur = nil
			}
			continue
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		segs = append(segs, ShellSegment{Tokens: cur})
	}
	return segs
}

// IsNullSink reports whether a redirection target is a platform null sink.
func IsNullSink(token string, quoted bool, isWindows bool) bool {
	if quoted || token == "" || strings.ContainsAny(token, "'\"") {
		return false
	}
	s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(token), `\`, "/"))
	return s == "/dev/null" || (isWindows && guardWinNullSinks[s])
}

// SplitRedirections separates command tokens from non-null-sink redirection targets.
func SplitRedirections(tokens []ShellToken, isWindows bool) ([]string, []string) {
	var cmdToks, redirs []string
	for i := 0; i < len(tokens); {
		tok := tokens[i]
		if !tok.Quoted && guardFDDupRe.MatchString(tok.Value) {
			i++
		} else if !tok.Quoted && guardRedirOps[tok.Value] {
			if i+1 < len(tokens) {
				if next := tokens[i+1]; !IsNullSink(next.Value, next.Quoted, isWindows) {
					redirs = append(redirs, next.Value)
				}
				i += 2
			} else {
				redirs = append(redirs, "")
				i++
			}
		} else if !tok.Quoted && guardAttachedRD.MatchString(tok.Value) {
			if tgt := guardRedirPfxRe.ReplaceAllString(tok.Value, ""); !IsNullSink(tgt, false, isWindows) {
				redirs = append(redirs, tgt)
			}
			i++
		} else {
			cmdToks = append(cmdToks, tok.Value)
			i++
		}
	}
	return cmdToks, redirs
}

// HasRedirection reports whether tokens contain any non-null-sink file redirection.
func HasRedirection(tokens []ShellToken, isWindows bool) bool {
	_, redirs := SplitRedirections(tokens, isWindows)
	return len(redirs) > 0
}

func resolveDir(base, raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return base
	}
	if filepath.IsAbs(s) || base == "" {
		return filepath.Clean(s)
	}
	return filepath.Clean(filepath.Join(base, s))
}

func quoteForJoinPS(parts []string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		if strings.ContainsAny(p, " \t\r\n'\"`;|&<>$") {
			out[i] = "'" + strings.ReplaceAll(p, "'", "''") + "'"
		} else {
			out[i] = p
		}
	}
	return strings.Join(out, " ")
}

// UnwrapCommand peels nested env, shell, pwsh, cmd, and python -m alias wrappers.
func UnwrapCommand(tokens []ShellToken, cliModuleAliases []string, baseDir string) UnwrapCommandResult {
	ps := append([]ShellToken(nil), tokens...)
	aliases := make(map[string]bool, len(cliModuleAliases))
	for _, a := range cliModuleAliases {
		if s := strings.TrimSpace(a); s != "" {
			aliases[s] = true
		}
	}
	cd, dirChanged := baseDir, false
	var wrapperPfx, envPfx, envAssigns []string
	var innerDialect ShellDialect
	var diags []ShellParseDiagnostic

	for step := 0; step < 16 && len(ps) > 0; step++ {
		tk := make([]string, len(ps))
		for k, p := range ps {
			tk[k] = p.Value
		}
		ex, i, n := guardCmdBase(tk[0]), 1, len(tk)
		var inline []ShellToken

		if ex == "env" {
			var rem []ShellToken
			for i < n && (strings.HasPrefix(tk[i], "-") || (strings.Contains(tk[i], "=") && !strings.HasPrefix(tk[i], "="))) {
				t := tk[i]
				if m := guardEnvChdirRe.FindStringSubmatch(t); m != nil {
					cd, dirChanged, i = resolveDir(cd, m[1]), true, i+1
				} else if (t == "-C" || t == "--chdir") && i+1 < n {
					cd, dirChanged, i = resolveDir(cd, tk[i+1]), true, i+2
				} else if t == "-u" || t == "--unset" {
					i += 2
				} else if (t == "-S" || t == "--split-string") && i+1 < n {
					rem = TokenizeShell(tk[i+1], true)
					rStart := 0
					for rStart < len(rem) && strings.Contains(rem[rStart].Value, "=") && !strings.HasPrefix(rem[rStart].Value, "=") && !strings.HasPrefix(rem[rStart].Value, "-") {
						envAssigns = append(envAssigns, rem[rStart].Value)
						envPfx = append(envPfx, rem[rStart].Value)
						rStart++
					}
					rem = rem[rStart:]
					if wrapperPfx == nil {
						wrapperPfx = []string{}
					}
					i += 2
					break
				} else {
					if !strings.HasPrefix(t, "-") && strings.Contains(t, "=") && !strings.HasPrefix(t, "=") {
						envAssigns = append(envAssigns, t)
					}
					i++
				}
			}
			end := min(i, n)
			envPfx = append(envPfx, tk[:end]...)
			ps = append(rem, ps[end:]...)
			continue
		}

		switch {
		case ex == "wsl":
			for i < n {
				lo := strings.ToLower(tk[i])
				if lo == "--" || lo == "-e" || lo == "--exec" {
					i++
					break
				}
				if guardWSLValFlags[lo] && !strings.ContainsAny(lo, ":=") && i+1 < n {
					i += 2
				} else if strings.HasPrefix(lo, "-") {
					i++
				} else {
					break
				}
			}
			if wrapperPfx == nil {
				wrapperPfx = append(append([]string(nil), envPfx...), tk[:min(i, n)]...)
			}
			innerDialect = ShellDialectPOSIX
			if i >= n {
				break
			}
			ps = ps[i:]
			continue
		case guardPosixShells[ex]:
			for i < n && tk[i] != "--" {
				t := tk[i]
				if t == "-o" || t == "+o" {
					i += 2
				} else if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t[1:], "c") && i+1 < n {
					innerDialect = ShellDialectPOSIX
					pr := ParseShell(tk[i+1], ShellDialectPOSIX)
					diags = append(diags, pr.Diagnostics...)
					inline = pr.Tokens
					break
				} else if len(t) > 1 && (t[0] == '-' || t[0] == '+') {
					i++
				} else {
					break
				}
			}
		case guardPwshShells[ex]:
			for i < n && strings.HasPrefix(tk[i], "-") {
				lo := strings.ToLower(tk[i])
				loFlag := lo
				if sep := strings.IndexAny(lo, ":="); sep >= 0 {
					loFlag = lo[:sep]
				}
				if guardPwshEncFlags[loFlag] {
					innerDialect = ShellDialectPowerShell
					diags = append(diags, ShellParseDiagnostic{Kind: AmbiguityDynamicScript, Severity: AmbiguitySeverityOpaque, Dialect: ShellDialectPowerShell})
					return UnwrapCommandResult{Tokens: ps, Dir: cd, DirChanged: dirChanged, WrapperPrefix: wrapperPfx, EnvAssignments: envAssigns, InnerDialect: innerDialect, Diagnostics: diags}
				}
				if (lo == "-command" || lo == "-c") && i+1 < n {
					innerDialect = ShellDialectPowerShell
					if tk[i+1] == "-" {
						diags = append(diags, ShellParseDiagnostic{Kind: AmbiguityDynamicScript, Severity: AmbiguitySeverityOpaque, Dialect: ShellDialectPowerShell})
						return UnwrapCommandResult{Tokens: ps, Dir: cd, DirChanged: dirChanged, WrapperPrefix: wrapperPfx, EnvAssignments: envAssigns, InnerDialect: innerDialect, Diagnostics: diags}
					}
					script := tk[i+1]
					if i+2 != n {
						script = quoteForJoinPS(tk[i+1:])
					}
					pr := ParseShell(script, ShellDialectPowerShell)
					diags = append(diags, pr.Diagnostics...)
					inline = pr.Tokens
					break
				}
				if lo == "-file" || lo == "-f" {
					i++
					break
				}
				if m := guardPwshWDRe.FindStringSubmatch(tk[i]); m != nil {
					if m[1] != "" {
						cd, dirChanged, i = resolveDir(cd, m[1]), true, i+1
					} else if i+1 < n {
						cd, dirChanged, i = resolveDir(cd, tk[i+1]), true, i+2
					} else {
						i++
					}
				} else if guardPwshValFlags[lo] && !strings.ContainsAny(lo, ":=") && i+1 < n {
					i += 2
				} else {
					i++
				}
			}
		case ex == "cmd":
			for i < n && strings.HasPrefix(tk[i], "/") {
				lo := strings.ToLower(tk[i])
				if (lo == "/c" || lo == "/k") && i+1 < n {
					innerDialect = ShellDialectCmd
					if i+2 == n {
						pr := ParseShell(tk[i+1], ShellDialectCmd)
						diags = append(diags, pr.Diagnostics...)
						inline = pr.Tokens
					} else {
						inline = append([]ShellToken(nil), ps[i+1:]...)
					}
					break
				}
				i++
			}
		case guardPyCmdRe.MatchString(ex):
			for i < n && tk[i] != "--" {
				t := tk[i]
				if t == "-W" || t == "-X" {
					i += 2
				} else if t == "-c" || t == "-m" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'c')) {
					return UnwrapCommandResult{Tokens: ps, Dir: cd, DirChanged: dirChanged, WrapperPrefix: wrapperPfx, EnvAssignments: envAssigns, InnerDialect: innerDialect, Diagnostics: diags}
				} else if strings.HasPrefix(t, "-") {
					i++
				} else {
					break
				}
			}
		default:
			return UnwrapCommandResult{Tokens: ps, Dir: cd, DirChanged: dirChanged, WrapperPrefix: wrapperPfx, EnvAssignments: envAssigns, InnerDialect: innerDialect, Diagnostics: diags}
		}

		if inline != nil && wrapperPfx == nil && !guardPyCmdRe.MatchString(ex) {
			wrapperPfx = append(append([]string(nil), envPfx...), tk[:min(i+1, n)]...)
		}
		if inline != nil {
			ps = inline
			continue
		}
		if i < n && tk[i] == "--" && !guardPwshShells[ex] && ex != "cmd" {
			i++
		}
		if i >= n {
			break
		}
		ps = ps[i:]
	}
	return UnwrapCommandResult{Tokens: ps, Dir: cd, DirChanged: dirChanged, WrapperPrefix: wrapperPfx, EnvAssignments: envAssigns, InnerDialect: innerDialect, Diagnostics: diags}
}

func parseGitSubcommand(cmdToks []string) (string, []string) {
	for i := 1; i < len(cmdToks); {
		t := cmdToks[i]
		if (t == "-C" || guardGitValFlags[t]) && i+1 < len(cmdToks) {
			i += 2
		} else if strings.HasPrefix(t, "-") {
			i++
		} else {
			return strings.ToLower(t), cmdToks[i+1:]
		}
	}
	return "", nil
}

// IsMutatingCommand reports whether a shell command segment can mutate files or git state.
func IsMutatingCommand(tokens []ShellToken, isWindows bool) bool {
	if len(tokens) == 0 {
		return false
	}
	cmdToks, redirs := SplitRedirections(tokens, isWindows)
	if len(redirs) > 0 || len(cmdToks) == 0 {
		return len(redirs) > 0
	}
	c, rest := guardCmdBase(cmdToks[0]), cmdToks[1:]
	if guardMutatingCmds[c] {
		return true
	}
	if c == "sed" || c == "perl" || c == "awk" {
		if slices.ContainsFunc(rest, func(a string) bool { return strings.HasPrefix(a, "-i") }) {
			return true
		}
	}
	if c == "git" {
		sub, sargs := parseGitSubcommand(cmdToks)
		if !guardMutatingGit[sub] {
			return false
		}
		var flags []string
		for _, a := range sargs {
			if a == "--" {
				break
			}
			if strings.HasPrefix(a, "-") {
				flags = append(flags, a)
			}
		}
		if slices.Contains(flags, "--dry-run") {
			return false
		}
		if (sub == "clean" || sub == "add" || sub == "push") && slices.ContainsFunc(flags, func(f string) bool {
			return strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && strings.Contains(f[1:], "n")
		}) {
			return false
		}
		if sub == "apply" && !slices.Contains(flags, "--apply") && (slices.Contains(flags, "--check") || slices.Contains(flags, "--stat") || slices.Contains(flags, "--summary")) {
			return false
		}
		return true
	}
	if guardPyCmdRe.MatchString(c) {
		return isPythonInlineMutating(rest)
	}
	if c == "node" || c == "ruby" || c == "perl" {
		return slices.Contains(rest, "-e") || slices.Contains(rest, "-p")
	}
	return false
}

func isPythonInlineMutating(rest []string) bool {
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			return false
		}
		if arg == "-m" {
			return false
		}
		if arg == "-W" || arg == "-X" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "--") {
			continue
		}
		if idx := strings.IndexByte(arg[1:], 'c'); idx >= 0 {
			code := arg[1+idx+1:]
			if code == "" {
				if i+1 >= len(rest) {
					return true
				}
				code = rest[i+1]
			}
			return guardPyMutatingRe.MatchString(code)
		}
	}
	return false
}

// IsShellParseAmbiguous reports whether a raw command string has lexical errors.
func IsShellParseAmbiguous(text string, posix bool) bool {
	if posix {
		return ParseShell(text, ShellDialectPOSIX).HasLexError()
	}
	return ParseShell(text, ShellDialectPowerShell).HasLexError()
}
