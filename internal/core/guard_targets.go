package core

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// ExtractedCommandSegment captures resolved directory and path targets for one shell segment.
type ExtractedCommandSegment struct {
	RawTokens, UnwrappedTokens []ShellToken
	HasRedirect, DirChanged    bool
	SegDir, JoinerAfter        string
	ExplicitPaths              []string
}

// PathRootEntry maps a normalized explicit path to its governing project root (or empty).
type PathRootEntry struct {
	Path, Root string
}

// GuardTargetPlan summarizes extracted target paths, roots, and shell segments for a tool call.
type GuardTargetPlan struct {
	CwdRoot                                          string
	HasExplicitPaths, HasUngatedPaths, EnforceLayerB bool
	TargetRoots, ResolvedPaths                       []string
	PathRoots                                        []PathRootEntry
	Segments                                         []ExtractedCommandSegment
}

// GuardTargetOptions configures ExtractGuardTargets resolution.
type GuardTargetOptions struct {
	Cwd, ProjectRoot, FallbackRoot, HomeDir          string
	MCPToolSuffixes, CLIModuleAliases, WritableRoots []string
	MCPWrappers                                      []MCPWrapperSpec
	IsWindows                                        bool
}

var (
	guardTargetPathKeys = []string{"path", "project_root", "source", "destination"}
	guardDirChangeCmds  = wordSet("cd pushd popd set-location sl push-location pop-location")
	guardCDFlags        = wordSet("-l -p -e -@ /d -path -literalpath -passthru")
	guardPatternCmds    = wordSet("grep rg egrep fgrep sed awk perl")
	guardRecursiveCmds  = wordSet("grep rg egrep fgrep rm cp chmod chown ls")
	guardFilePosCmds    = wordSet("cat head tail ls stat readlink realpath pytest bash sh dash zsh")
	guardNonPathFlags   = wordSet("-m --message -o --push-option --repo --head --base -e --expression --regexp -k --branch --tag --title --body --format --remote --ref --version --name --holder --session --workspace-id")
	guardGitSkipFlags   = wordSet("-c --git-dir --namespace --super-prefix --exec-path")
	guardGitPathCmds    = wordSet("apply add rm mv restore")
	guardGitCmdSkip     = wordSet("-c --git-dir --namespace --super-prefix --exec-path -m --message -o --push-option --repo --head --base --receive-pack --exec -b -B")

	guardURLSchemeRe  = regexp.MustCompile(`(?i)(?:https?|ssh|git|file)://`)
	guardWinAbsRe     = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	guardGitCDirRe    = regexp.MustCompile(`^(?:-C(.+)|--work-tree=(.*))$`)
	guardCDPathFlagRe = regexp.MustCompile(`^-(?:literal)?path:`)
	guardGitRefRe     = regexp.MustCompile(`^(?:(?:FETCH_|ORIG_|MERGE_)?HEAD$|\+?(?:refs/|HEAD:))`)
	guardEnvPathRe    = regexp.MustCompile(`(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)[/\\]`)
	guardEnvOnlyRe    = regexp.MustCompile(`^(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)$`)
	guardSedSubRe     = regexp.MustCompile(`^s[^A-Za-z0-9\s].*`)
	guardHex64Re      = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	guardRelStartRe   = regexp.MustCompile(`^[~.]|[/\\]`)
	guardWhitespaceRe = regexp.MustCompile(`[ \t\n\r]`)
)

func matchAttachedRedir(t string) (string, bool) {
	if strings.HasPrefix(t, "<") && len(t) > 1 && t[1] != '<' && t[1] != '&' {
		return t[1:], true
	}
	if guardAttachedRD.MatchString(t) {
		return guardRedirPfxRe.ReplaceAllString(t, ""), true
	}
	return "", false
}

func expandUserHome(s string) string {
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if s == "~" {
				return home
			}
			return filepath.Join(home, s[2:])
		}
	}
	return s
}

func isAbsLike(p string) bool {
	return guardWinAbsRe.MatchString(p) || strings.HasPrefix(p, "/") || filepath.IsAbs(p)
}
func isNotGitRef(t string) bool {
	return !guardURLSchemeRe.MatchString(t) && !guardGitRefRe.MatchString(t)
}

func normAbsPath(raw, base string) string {
	s := strings.TrimSpace(raw)
	if s == "" || guardURLSchemeRe.MatchString(s) {
		return ""
	}
	se := expandUserHome(s)
	if !isAbsLike(se) {
		be := expandUserHome(strings.TrimSpace(base))
		if be == "" || !isAbsLike(be) {
			return ""
		}
		se = filepath.Join(be, se)
	}
	return filepath.Clean(se)
}

func guardRootKey(p string) string {
	c := strings.ReplaceAll(filepath.Clean(expandUserHome(strings.TrimSpace(p))), `\`, "/")
	if runtime.GOOS == "windows" || guardWinAbsRe.MatchString(c) {
		return strings.ToLower(c)
	}
	return c
}

func isPathInside(child, parent string) bool {
	pn, rn := strings.ReplaceAll(child, `\`, "/"), strings.ReplaceAll(parent, `\`, "/")
	if pn == rn {
		return true
	}
	if !strings.HasSuffix(rn, "/") {
		rn += "/"
	}
	return strings.HasPrefix(pn, rn)
}

func hasParentTraversal(p string) bool {
	return slices.Contains(strings.Split(strings.ReplaceAll(p, `\`, "/"), "/"), "..")
}

func walkUpProjectRoot(cand, homeDir string) string {
	for c := cand; c != ""; {
		if _, err := os.Stat(c); err == nil {
			if root, ok := FindProjectRootExcluding(c, homeDir); ok {
				return root
			}
			return ""
		}
		parent := filepath.Dir(c)
		if parent == c {
			return ""
		}
		c = parent
	}
	return ""
}

// FindTargetRoot resolves the governing delivery-gate repository root for path.
func FindTargetRoot(path string, cwd string, writableRoots []string, fallbackRoot string) string {
	return FindTargetRootWithHome(path, cwd, writableRoots, fallbackRoot, "")
}

// FindTargetRootWithHome resolves the governing repository root for path while excluding homeDir.
func FindTargetRootWithHome(path string, cwd string, writableRoots []string, fallbackRoot, homeDir string) string {
	np := normAbsPath(path, cwd)
	if np == "" {
		return ""
	}
	if hit := walkUpProjectRoot(np, homeDir); hit != "" {
		return hit
	}
	if rp, err := filepath.EvalSymlinks(np); err == nil && rp != np {
		if hit := walkUpProjectRoot(rp, homeDir); hit != "" {
			return hit
		}
	}
	if len(writableRoots) > 0 && fallbackRoot != "" && !hasParentTraversal(np) {
		if vfb := FindTargetRootWithHome(fallbackRoot, "", nil, "", homeDir); vfb != "" {
			nk := guardRootKey(np)
			for _, wr := range writableRoots {
				if wn := normAbsPath(wr, cwd); wn != "" && isPathInside(nk, guardRootKey(wn)) {
					return vfb
				}
			}
		}
	}
	return ""
}

func extractMapPaths(u map[string]any) []string {
	if u == nil {
		return nil
	}
	var out []string
	for _, k := range guardTargetPathKeys {
		if v, ok := u[k].(string); ok && strings.TrimSpace(v) != "" {
			out = append(out, strings.TrimSpace(v))
			continue
		}
		for uk, uv := range u {
			if strings.EqualFold(uk, k) {
				if v, ok := uv.(string); ok && strings.TrimSpace(v) != "" {
					out = append(out, strings.TrimSpace(v))
					break
				}
			}
		}
	}
	switch pa := u["paths"].(type) {
	case []string:
		for _, p := range pa {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, raw := range pa {
			if p, ok := raw.(string); ok && strings.TrimSpace(p) != "" {
				out = append(out, strings.TrimSpace(p))
			}
		}
	}
	return out
}

func extractRawCommandTokens(u map[string]any) []ShellToken {
	return extractRawCommandTokensWithDialect(u, ShellDialectPOSIX)
}

func extractRawCommandTokensWithDialect(u map[string]any, dialect ShellDialect) []ShellToken {
	if u == nil {
		return nil
	}
	var out []ShellToken
	seen := map[string]bool{}
	appendToks := func(key string, toks []ShellToken) {
		if len(toks) == 0 || seen[key] {
			return
		}
		seen[key] = true
		if len(out) > 0 {
			out = append(out, ShellToken{Value: ";", Quoted: false})
		}
		out = append(out, toks...)
	}
	addVal := func(v any) {
		switch seq := v.(type) {
		case string:
			if s := strings.TrimSpace(seq); s != "" {
				appendToks("s:"+s, ParseShell(s, dialect).Tokens)
			}
		case []string:
			if len(seq) == 0 {
				return
			}
			toks := make([]ShellToken, len(seq))
			for i, s := range seq {
				_, ar := matchAttachedRedir(s)
				toks[i] = ShellToken{Value: s, Quoted: !ar}
			}
			appendToks("a:"+strings.Join(seq, "\x00"), toks)
		case []any:
			if len(seq) == 0 {
				return
			}
			parts := make([]string, len(seq))
			toks := make([]ShellToken, len(seq))
			for i, item := range seq {
				s := fmt.Sprint(item)
				parts[i] = s
				_, ar := matchAttachedRedir(s)
				toks[i] = ShellToken{Value: s, Quoted: !ar}
			}
			appendToks("a:"+strings.Join(parts, "\x00"), toks)
		}
	}
	for _, k := range []string{"argv", "command", "cmd", "script"} {
		addVal(u[k])
	}
	for uk, uv := range u {
		lo := strings.ToLower(uk)
		if lo == "command_line" || lo == "commandline" {
			addVal(uv)
		}
	}
	switch cmds := u["commands"].(type) {
	case []string:
		for _, c := range cmds {
			addVal(c)
		}
	case []any:
		for _, c := range cmds {
			addVal(c)
		}
	}
	return out
}

func extractSegmentTargets(rp, kp []ShellToken, cd string, stack *[]string, baseDir string, dirChanged bool, joiner string, isWindows bool) (ExtractedCommandSegment, string) {
	hr := HasRedirection(kp, isWindows)
	if len(kp) == 0 {
		return ExtractedCommandSegment{RawTokens: rp, HasRedirect: hr, SegDir: cd, DirChanged: dirChanged, JoinerAfter: joiner}, cd
	}
	c0, n := kp[0].Value, len(kp)
	c, sd, nd := guardCmdBase(c0), cd, cd
	var ep []string
	addPath := func(x string) {
		if p := normAbsPath(x, sd); p != "" {
			ep = append(ep, p)
		}
	}

	if guardDirChangeCmds[c] {
		if strings.HasPrefix(c, "pop") {
			if len(*stack) > 0 {
				top := (*stack)[len(*stack)-1]
				*stack = (*stack)[:len(*stack)-1]
				nd, sd, dirChanged = top, top, true
				ep = append(ep, sd)
			}
		} else {
			var dt string
			for i := 1; i < n; {
				t, q := kp[i].Value, kp[i].Quoted
				l := strings.ToLower(t)
				if !q {
					if t == "--" {
						if i+1 < n {
							dt = kp[i+1].Value
						}
						break
					}
					if l == "-stackname" {
						i += 2
						continue
					}
					if strings.HasPrefix(l, "-stackname:") || strings.HasPrefix(l, "-stackname=") || guardCDFlags[l] {
						i++
						continue
					}
					if guardCDPathFlagRe.MatchString(l) {
						_, dt, _ = strings.Cut(t, ":")
						break
					}
				}
				dt = t
				break
			}
			if dt != "" && dt != "-" {
				if nw := normAbsPath(dt, cd); nw != "" {
					if strings.HasPrefix(c, "push") && cd != "" {
						*stack = append(*stack, cd)
					}
					nd, sd, dirChanged = nw, nw, true
					ep = append(ep, nw)
				}
			}
		}
		return ExtractedCommandSegment{RawTokens: rp, UnwrappedTokens: kp, HasRedirect: hr, SegDir: sd, ExplicitPaths: ep, DirChanged: dirChanged, JoinerAfter: joiner}, nd
	}

	var nr []ShellToken
	var redirTargets []string
	for i := 0; i < n; {
		t, q := kp[i].Value, kp[i].Quoted
		if !q && !guardFDDupRe.MatchString(t) {
			if guardRedirOps[t] || t == "<" {
				if i+1 < n && (kp[i+1].Quoted || !guardShellOps[kp[i+1].Value]) {
					if !IsNullSink(kp[i+1].Value, kp[i+1].Quoted, isWindows) {
						redirTargets = append(redirTargets, kp[i+1].Value)
					}
					i++
				}
				i++
				continue
			}
			if tgt, ok := matchAttachedRedir(t); ok {
				if !IsNullSink(tgt, false, isWindows) {
					redirTargets = append(redirTargets, tgt)
				}
				i++
				continue
			}
		}
		if i > 0 {
			nr = append(nr, kp[i])
		}
		i++
	}

	if c == "git" {
		gd, wr, hasGitDir, sub, subIdx := cd, "", false, "", len(nr)
		for i := 0; i < len(nr); {
			t, q := nr[i].Value, nr[i].Quoted
			if !q {
				if m2 := guardGitCDirRe.FindStringSubmatch(t); m2 != nil {
					v := firstNonEmpty(m2[1], m2[2])
					if strings.HasPrefix(t, "-C") {
						if r := normAbsPath(v, gd); r != "" {
							gd = r
						}
					} else {
						wr = v
					}
					hasGitDir, i = true, i+1
					continue
				}
				if (t == "-C" || t == "--work-tree") && i+1 < len(nr) {
					if t == "-C" {
						if r := normAbsPath(nr[i+1].Value, gd); r != "" {
							gd = r
						}
					} else {
						wr = nr[i+1].Value
					}
					hasGitDir, i = true, i+2
					continue
				}
				if strings.HasPrefix(t, "-") {
					if guardGitSkipFlags[t] && i+1 < len(nr) {
						i += 2
					} else {
						i++
					}
					continue
				}
			}
			sub, subIdx = strings.ToLower(t), i
			break
		}
		sd = gd
		if wr != "" {
			if r := normAbsPath(wr, gd); r != "" {
				sd = r
			}
		}
		if hasGitDir && sd != "" {
			ep = append(ep, sd)
			dirChanged = true
		}
		afterDash, skipNext := false, false
		for _, tok := range nr[min(subIdx+1, len(nr)):] {
			if skipNext {
				skipNext = false
			} else if !tok.Quoted && tok.Value == "--" {
				afterDash = true
			} else if !afterDash && !tok.Quoted && strings.HasPrefix(tok.Value, "-") {
				skipNext = guardGitCmdSkip[tok.Value]
			} else if (guardGitPathCmds[sub] || afterDash) && isNotGitRef(tok.Value) {
				addPath(tok.Value)
			}
		}
	} else {
		if guardRelStartRe.MatchString(c0) {
			addPath(c0)
		}
		isPy, isPat, isRec, isSh := guardPyCmdRe.MatchString(c), guardPatternCmds[c], guardRecursiveCmds[c], guardPosixShells[c]
		isFilePos := guardMutatingCmds[c] || guardFilePosCmds[c] || isPy
		hasExpr := false
		for _, tok := range nr {
			if !tok.Quoted {
				k, _, _ := strings.Cut(tok.Value, "=")
				if tok.Value == "-e" || tok.Value == "-f" || k == "--expression" || k == "--file" || k == "--regexp" {
					hasExpr = true
					break
				}
			}
		}
		foundPat, afterDash := false, false
		for i := 0; i < len(nr); {
			t, q := nr[i].Value, nr[i].Quoted
			if !q {
				if t == "--" {
					afterDash, i = true, i+1
					continue
				}
				if !afterDash {
					if (t == "--project-root" || t == "--cwd") && i+1 < len(nr) {
						addPath(nr[i+1].Value)
						i += 2
						continue
					}
					if strings.HasPrefix(t, "--project-root=") || strings.HasPrefix(t, "--cwd=") {
						_, val, _ := strings.Cut(t, "=")
						addPath(val)
						i++
						continue
					}
					if strings.HasPrefix(t, "-") || (isSh && t == "+o") {
						skipVal := (t == "-R" && !isRec) || guardNonPathFlags[t] ||
							(isPy && (t == "-c" || t == "-m" || t == "-W" || t == "-X" || t == "-Q")) ||
							(isSh && (t == "-o" || t == "+o" || t == "-c"))
						if skipVal && i+1 < len(nr) {
							i += 2
						} else {
							i++
						}
						continue
					}
				}
			}
			if !guardURLSchemeRe.MatchString(t) {
				if isPat && (guardSedSubRe.MatchString(t) || guardWhitespaceRe.MatchString(t) || (!hasExpr && !foundPat)) {
					foundPat = true
				} else if isFilePos || strings.HasPrefix(t, "/") || strings.HasPrefix(t, "~") || strings.HasPrefix(t, ".") ||
					guardWinAbsRe.MatchString(t) || guardEnvPathRe.MatchString(t) || guardEnvOnlyRe.MatchString(t) ||
					((strings.Contains(t, "/") || strings.Contains(t, `\`)) && isNotGitRef(t)) {
					addPath(t)
				}
			}
			i++
		}
	}

	for _, x := range redirTargets {
		addPath(x)
	}
	if (dirChanged || (sd != "" && (baseDir == "" || guardRootKey(sd) != guardRootKey(baseDir)))) && len(ep) == 0 && sd != "" {
		ep = append(ep, sd)
		dirChanged = true
	}
	return ExtractedCommandSegment{RawTokens: rp, UnwrappedTokens: kp, HasRedirect: hr, SegDir: sd, ExplicitPaths: ep, DirChanged: dirChanged, JoinerAfter: joiner}, nd
}

func hasControlOp(toks []ShellToken) bool {
	return slices.ContainsFunc(toks, func(t ShellToken) bool { return !t.Quoted && guardShellOps[t.Value] })
}

// ExtractGuardTargets extracts target paths, governing roots, and command segments for a tool call.
func ExtractGuardTargets(toolName string, args any, opts GuardTargetOptions) GuardTargetPlan {
	unwrapped := UnwrapMCPCall(toolName, args, opts.MCPToolSuffixes, opts.MCPWrappers)
	baseDir := firstNonEmpty(opts.Cwd, opts.ProjectRoot)
	cwdRoot := ""
	if opts.Cwd != "" {
		cwdRoot = FindTargetRootWithHome(opts.Cwd, "", nil, "", opts.HomeDir)
	}
	fb := cwdRoot
	if opts.Cwd == "" && opts.FallbackRoot != "" {
		fb = FindTargetRootWithHome(opts.FallbackRoot, "", nil, "", opts.HomeDir)
	}
	var explicitPaths []string
	for _, raw := range extractMapPaths(unwrapped.Args) {
		if np := normAbsPath(raw, baseDir); np != "" {
			explicitPaths = append(explicitPaths, np)
		}
	}
	var segments []ExtractedCommandSegment
	if rawToks := extractRawCommandTokensWithDialect(unwrapped.Args, defaultShellDialect(opts.IsWindows)); len(rawToks) > 0 {
		var process func(sp []ShellToken, jn, cd string, sk *[]string, sub, pdc bool) string
		process = func(sp []ShellToken, jn, cd string, sk *[]string, sub, pdc bool) string {
			uw := UnwrapCommand(sp, opts.CLIModuleAliases, cd)
			if hasControlOp(uw.Tokens) {
				sd, ss := uw.Dir, append([]string(nil), *sk...)
				subSegs := SplitShellSegments(uw.Tokens)
				for idx, seg := range subSegs {
					effJn := seg.JoinerAfter
					if idx == len(subSegs)-1 {
						effJn = jn
					}
					sd = process(seg.Tokens, effJn, sd, &ss, seg.JoinerAfter == "|", uw.DirChanged || pdc)
				}
				return cd
			}
			activeStack := sk
			if sub {
				cp := append([]string(nil), *sk...)
				activeStack = &cp
			}
			seg, nd := extractSegmentTargets(sp, uw.Tokens, uw.Dir, activeStack, baseDir, uw.DirChanged || pdc, jn, opts.IsWindows)
			segments = append(segments, seg)
			explicitPaths = append(explicitPaths, seg.ExplicitPaths...)
			if !sub && jn != "|" && len(uw.Tokens) > 0 && guardDirChangeCmds[guardCmdBase(uw.Tokens[0].Value)] {
				return nd
			}
			return cd
		}
		cd := baseDir
		var stack []string
		for _, seg := range SplitShellSegments(rawToks) {
			cd = process(seg.Tokens, seg.JoinerAfter, cd, &stack, seg.JoinerAfter == "|", false)
		}
	}
	seenPaths, seenRoots := map[string]bool{}, map[string]bool{}
	var resolvedPaths, targetRoots []string
	var pathRoots []PathRootEntry
	hasUngated := false
	for _, p := range explicitPaths {
		pk := guardRootKey(p)
		if seenPaths[pk] {
			continue
		}
		seenPaths[pk] = true
		rt := FindTargetRootWithHome(p, baseDir, opts.WritableRoots, fb, opts.HomeDir)
		resolvedPaths = append(resolvedPaths, p)
		pathRoots = append(pathRoots, PathRootEntry{Path: p, Root: rt})
		if rt != "" {
			if rk := guardRootKey(rt); !seenRoots[rk] {
				seenRoots[rk] = true
				targetRoots = append(targetRoots, rt)
			}
		} else {
			hasUngated = true
		}
	}
	if len(targetRoots) == 0 && len(resolvedPaths) == 0 && fb != "" {
		targetRoots = []string{fb}
	}
	return GuardTargetPlan{
		CwdRoot: cwdRoot, HasExplicitPaths: len(resolvedPaths) > 0, TargetRoots: targetRoots,
		HasUngatedPaths: hasUngated, EnforceLayerB: len(targetRoots) > 0,
		ResolvedPaths: resolvedPaths, PathRoots: pathRoots, Segments: segments,
	}
}

// FormatExternalTargetReason appends external-repository guidance when action blocks another repo.
func FormatExternalTargetReason(reason string, action GuardAction, targetRoot, cwd, cwdRoot string) string {
	if (action != GuardActionDeny && action != GuardActionAsk) ||
		(cwdRoot != "" && guardRootKey(cwdRoot) == guardRootKey(targetRoot)) ||
		(cwd != "" && isPathInside(guardRootKey(cwd), guardRootKey(targetRoot))) {
		return reason
	}
	note := fmt.Sprintf("Target repository '%s' (%s) is governed by delivery-gate. Open a workspace slot in that repository, inspect policy with gate_config_get, or merge via gate_merge.", filepath.Base(targetRoot), targetRoot)
	msg := note
	if reason != "" {
		msg = reason + ". " + note
	}
	return guardHex64Re.ReplaceAllString(msg, "[redacted]")
}
