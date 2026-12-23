// Package argv provides deterministic, stdlib-only command classification for
// managed shell harness tool shims.
package argv

import (
	"slices"
	"strings"
)

// ActionKind identifies the guarded action category of a classified command.
type ActionKind string

const (
	ActionNone        ActionKind = ""
	ActionClone       ActionKind = "clone"
	ActionGHRepoClone ActionKind = "gh_repo_clone"
	ActionSubmodule   ActionKind = "submodule"
	ActionInstall     ActionKind = "install"
	ActionExec        ActionKind = "exec"
)

// ToolSpec describes a managed CLI tool shim.
type ToolSpec struct {
	Name           string
	AlwaysGuarded  bool
	SupportsWinCmd bool
}

// Classification holds the deterministic result of classifying a tool invocation.
type Classification struct {
	Tool          string
	Subcommand    string
	ActionKind    ActionKind
	Guarded       bool
	RawArgv       []string
	NormalizedCmd []string
	CloneURL      string
	CloneDestDir  string
	Owner         string
}

var managedTools = []string{
	"bun", "bunx", "gh", "git", "npm", "npx", "pip", "pip3",
	"pnpm", "poetry", "uv", "uvx", "yarn",
}

// ManagedTools returns a sorted copy of all managed tool names.
func ManagedTools() []string { return slices.Clone(managedTools) }

// ShimSpec returns the shim specification for tool if it is managed.
func ShimSpec(tool string) (ToolSpec, bool) {
	switch tool {
	case "bun", "gh", "git", "pip", "pip3", "poetry", "uv":
		return ToolSpec{Name: tool}, true
	case "npm", "pnpm", "yarn":
		return ToolSpec{Name: tool, SupportsWinCmd: true}, true
	case "bunx", "npx":
		return ToolSpec{Name: tool, AlwaysGuarded: true, SupportsWinCmd: true}, true
	case "uvx":
		return ToolSpec{Name: tool, AlwaysGuarded: true}, true
	default:
		return ToolSpec{}, false
	}
}

// Classify deterministically classifies a managed tool invocation without
// mutating args.
func Classify(tool string, args []string) Classification {
	raw := make([]string, 1+len(args))
	raw[0] = tool
	copy(raw[1:], args)
	res := Classification{Tool: tool, RawArgv: raw}

	switch tool {
	case "npx", "bunx", "uvx":
		res.Guarded, res.ActionKind, res.NormalizedCmd = true, ActionExec, raw
		return res
	case "git":
		return classifyGit(res, args)
	case "gh":
		return classifyGH(res, args)
	case "npm":
		return classifyNPM(res, args)
	case "pnpm":
		return classifyPNPM(res, args)
	case "yarn":
		return classifyYarn(res, args)
	case "bun":
		return classifyBun(res, args)
	case "pip", "pip3":
		return classifyPip(res, args)
	case "uv":
		return classifyUV(res, args)
	case "poetry":
		return classifyPoetry(res, args)
	default:
		res.NormalizedCmd = raw
		return res
	}
}

func makeNormalized(tool string, rest []string) []string {
	out := make([]string, 1+len(rest))
	out[0] = tool
	copy(out[1:], rest)
	return out
}

func skipLeadingFlags(args []string, valueFlag, attachedShort func(string) bool) (rest []string, sawInfo bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return args[i+1:], sawInfo
		}
		if a == "" || a[0] != '-' || a == "-" {
			return args[i:], sawInfo
		}
		if a == "--version" || a == "-v" || a == "-V" || a == "--help" || a == "-h" {
			sawInfo = true
			continue
		}
		if strings.IndexByte(a, '=') > 0 {
			continue
		}
		if valueFlag != nil && valueFlag(a) {
			i++
			continue
		}
		if attachedShort != nil && attachedShort(a) {
			continue
		}
	}
	return nil, sawInfo
}

func isGitGlobalValueFlag(flag string) bool {
	switch flag {
	case "-C", "-c", "--git-dir", "--work-tree", "--namespace",
		"--super-prefix", "--config-env", "--exec-path":
		return true
	}
	return false
}

func isGitAttachedShort(arg string) bool {
	return len(arg) > 2 && (arg[:2] == "-C" || arg[:2] == "-c")
}

func classifyGit(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args, isGitGlobalValueFlag, isGitAttachedShort)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) == 0 {
		return res
	}
	switch rest[0] {
	case "clone":
		res.Guarded, res.Subcommand, res.ActionKind = true, "clone", ActionClone
		res.CloneURL, res.CloneDestDir = extractPositionalPair(rest[1:], isGitCloneValueFlag, true)
		res.Owner = ExtractOwner(res.CloneURL, false)
	case "submodule":
		res.Guarded, res.Subcommand, res.ActionKind = true, "submodule", ActionSubmodule
		if len(rest) >= 2 && rest[1] == "add" {
			res.CloneURL, res.CloneDestDir = extractPositionalPair(rest[2:], isGitSubmoduleAddValueFlag, true)
			res.Owner = ExtractOwner(res.CloneURL, false)
		}
	}
	return res
}

func isGitCloneValueFlag(flag string) bool {
	switch flag {
	case "-o", "--origin", "-b", "--branch", "-u", "--upload-pack",
		"--template", "--reference", "--reference-if-able",
		"--separate-git-dir", "--depth", "--shallow-since",
		"--shallow-exclude", "-j", "--jobs", "--filter",
		"--bundle-uri", "-c", "--config", "--server-option",
		"--recurse-submodules", "--revision":
		return true
	}
	return false
}

func isGitSubmoduleAddValueFlag(flag string) bool {
	switch flag {
	case "-b", "--branch", "--name", "--reference", "--depth":
		return true
	}
	return false
}

func extractPositionalPair(args []string, valueFlag func(string) bool, dashMeansPositional bool) (first, second string) {
	scanningFlags, pos := true, 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if scanningFlags {
			if a == "--" {
				if !dashMeansPositional {
					return first, second
				}
				scanningFlags = false
				continue
			}
			if len(a) > 1 && a[0] == '-' {
				if strings.IndexByte(a, '=') > 0 {
					continue
				}
				if valueFlag != nil && valueFlag(a) {
					i++
				}
				continue
			}
		}
		if pos == 0 {
			first = a
			pos++
		} else {
			return first, a
		}
	}
	return first, second
}

func classifyGH(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args,
		func(f string) bool { return f == "-R" || f == "--repo" || f == "--hostname" },
		func(a string) bool { return len(a) > 2 && a[:2] == "-R" },
	)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) >= 2 && rest[0] == "repo" && rest[1] == "clone" {
		res.Guarded, res.Subcommand, res.ActionKind = true, "repo clone", ActionGHRepoClone
		res.CloneURL, res.CloneDestDir = extractPositionalPair(rest[2:],
			func(f string) bool { return f == "-u" || f == "--upstream-remote-name" }, false)
		res.Owner = ExtractOwner(res.CloneURL, true)
	}
	return res
}

func isNPMGlobalValueFlag(flag string) bool {
	switch flag {
	case "--prefix", "-C", "--workspace", "-w", "--cwd", "--registry",
		"--cache", "--userconfig", "--globalconfig", "--loglevel",
		"--tag", "--otp", "--location":
		return true
	}
	return false
}

func classifyNPM(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args, isNPMGlobalValueFlag, nil)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) == 0 {
		return res
	}
	switch rest[0] {
	case "install", "i", "in", "ins", "inst", "insta", "instal",
		"isnt", "isnta", "isntal", "isntall",
		"add", "ci", "clean-install", "install-ci-test", "cit",
		"install-test", "it", "update", "up", "upgrade":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionInstall
	case "exec", "x", "create":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionExec
	case "init":
		for _, a := range rest[1:] {
			if a != "--" && !strings.HasPrefix(a, "-") {
				res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionExec
				break
			}
		}
	}
	return res
}

func isPNPMGlobalValueFlag(flag string) bool {
	switch flag {
	case "-C", "--dir", "--filter", "-F", "--prefix",
		"--workspace-concurrency", "--config", "--reporter",
		"--store-dir", "--registry":
		return true
	}
	return false
}

func classifyPNPM(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args, isPNPMGlobalValueFlag, nil)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) == 0 {
		return res
	}
	switch rest[0] {
	case "install", "i", "add", "update", "up", "upgrade":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionInstall
	case "dlx", "exec", "create":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionExec
	}
	return res
}

func isYarnGlobalValueFlag(flag string) bool {
	switch flag {
	case "--cwd", "--cache-folder", "--modules-folder", "--registry",
		"--network-timeout", "--network-concurrency",
		"--global-folder", "--preferred-cache-folder":
		return true
	}
	return false
}

func classifyYarn(res Classification, args []string) Classification {
	rest, sawInfo := skipLeadingFlags(args, isYarnGlobalValueFlag, nil)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) == 0 {
		if !sawInfo {
			res.Guarded, res.Subcommand, res.ActionKind = true, "install", ActionInstall
		}
		return res
	}
	switch rest[0] {
	case "install", "add", "up", "upgrade":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionInstall
	case "dlx", "exec", "create":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionExec
	}
	return res
}

func isBunGlobalValueFlag(flag string) bool {
	switch flag {
	case "--cwd", "--config", "-c", "--env-file", "--backend",
		"--registry", "--cache-dir", "--filter", "-F":
		return true
	}
	return false
}

func classifyBun(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args, isBunGlobalValueFlag, nil)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) == 0 {
		return res
	}
	switch rest[0] {
	case "install", "i", "add", "a", "update", "up":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionInstall
	case "x", "exec", "create":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionExec
	}
	return res
}

func isPipGlobalValueFlag(flag string) bool {
	switch flag {
	case "--python", "--root-user-action", "--timeout", "--retries",
		"--proxy", "--cert", "--client-cert", "--cache-dir",
		"--exists-action", "--trusted-host", "--log",
		"--index-url", "-i", "--extra-index-url",
		"--find-links", "-f":
		return true
	}
	return false
}

func classifyPip(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args, isPipGlobalValueFlag, nil)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) > 0 {
		switch rest[0] {
		case "install", "download", "wheel":
			res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionInstall
		}
	}
	return res
}

func isUVGlobalValueFlag(flag string) bool {
	switch flag {
	case "--directory", "--project", "--config-file", "--cache-dir",
		"--color", "--python", "-p":
		return true
	}
	return false
}

func classifyUV(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args, isUVGlobalValueFlag, nil)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) == 0 {
		return res
	}
	switch rest[0] {
	case "sync", "add":
		res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionInstall
	case "pip":
		if len(rest) >= 2 && (rest[1] == "install" || rest[1] == "sync") {
			res.Guarded, res.Subcommand, res.ActionKind = true, "pip "+rest[1], ActionInstall
		}
	case "tool":
		if len(rest) >= 2 && rest[1] == "install" {
			res.Guarded, res.Subcommand, res.ActionKind = true, "tool install", ActionInstall
		} else if len(rest) >= 2 && rest[1] == "run" {
			res.Guarded, res.Subcommand, res.ActionKind = true, "tool run", ActionExec
		}
	case "run":
		if uvRunHasEphemeralDep(rest[1:]) {
			res.Guarded, res.Subcommand, res.ActionKind = true, "run", ActionExec
		}
	}
	return res
}

func uvRunHasEphemeralDep(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--with" || a == "--with-requirements" || a == "--with-editable" || a == "--from" ||
			strings.HasPrefix(a, "--with=") ||
			strings.HasPrefix(a, "--with-requirements=") ||
			strings.HasPrefix(a, "--with-editable=") ||
			strings.HasPrefix(a, "--from=") {
			return true
		}
	}
	return false
}

func classifyPoetry(res Classification, args []string) Classification {
	rest, _ := skipLeadingFlags(args,
		func(f string) bool { return f == "--directory" || f == "-C" || f == "--project" || f == "-P" },
		nil,
	)
	res.NormalizedCmd = makeNormalized(res.Tool, rest)
	if len(rest) > 0 {
		switch rest[0] {
		case "install", "add", "update":
			res.Guarded, res.Subcommand, res.ActionKind = true, rest[0], ActionInstall
		}
	}
	return res
}

// ExtractOwner extracts a lowercased "host/owner" identifier from a repository
// reference. When allowShorthand is true, bare "owner/repo" maps to
// "github.com/<owner>". Local paths and unsupported URLs return "".
func ExtractOwner(rawURL string, allowShorthand bool) string {
	s := strings.TrimSpace(rawURL)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	// Form 1: scheme://[user@]host[:port]/owner/repo[.git]
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme := strings.ToLower(s[:idx])
		if scheme != "https" && scheme != "http" && scheme != "ssh" && scheme != "git" {
			return ""
		}
		rest := s[idx+3:]
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 {
			return ""
		}
		hostPort, path := rest[:slash], rest[slash+1:]
		if at := strings.LastIndexByte(hostPort, '@'); at >= 0 {
			hostPort = hostPort[at+1:]
		}
		host, owner := stripPort(hostPort), firstPathSegment(path)
		if host == "" || owner == "" {
			return ""
		}
		return strings.ToLower(host + "/" + owner)
	}
	if s[0] == '/' || s[0] == '.' || s[0] == '~' {
		return ""
	}
	// Form 2: SCP-style user@host:owner/repo[.git]
	if at := strings.IndexByte(s, '@'); at > 0 {
		afterAt := s[at+1:]
		colon := strings.IndexByte(afterAt, ':')
		if colon <= 0 {
			return ""
		}
		host := afterAt[:colon]
		owner := firstPathSegment(strings.TrimLeft(afterAt[colon+1:], "/"))
		if host == "" || owner == "" || strings.ContainsAny(host, `/\`) {
			return ""
		}
		return strings.ToLower(host + "/" + owner)
	}
	// Form 3: bare owner/repo shorthand (e.g. gh repo clone owner/repo).
	if allowShorthand && !strings.ContainsRune(s, ':') && !strings.ContainsRune(s, '\\') {
		slash := strings.IndexByte(s, '/')
		if slash > 0 && slash < len(s)-1 {
			owner, repo := s[:slash], s[slash+1:]
			if strings.IndexByte(repo, '/') < 0 && strings.TrimSuffix(repo, ".git") != "" {
				return "github.com/" + strings.ToLower(owner)
			}
		}
	}
	// Form 4: unparseable / local path.
	return ""
}

func stripPort(hostPort string) string {
	if strings.HasPrefix(hostPort, "[") {
		if end := strings.IndexByte(hostPort, ']'); end > 0 {
			return hostPort[:end+1]
		}
		return ""
	}
	if colon := strings.LastIndexByte(hostPort, ':'); colon >= 0 {
		return hostPort[:colon]
	}
	return hostPort
}

func firstPathSegment(path string) string {
	p := strings.TrimLeft(path, "/")
	if slash := strings.IndexByte(p, '/'); slash >= 0 {
		return p[:slash]
	}
	return ""
}