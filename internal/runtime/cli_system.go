package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// SysCLIOptions configures environment, network, git, and adapter dependencies for system CLI handlers.
type SysCLIOptions struct {
	Env             map[string]string
	CurrentVersion  string
	Net             MarketplaceNet
	GitDiff         func(cwd, revRange string) (string, error)
	Forge           core.ForgePort
	BranchValidator core.BranchValidator
}

type sysStrList []string

func (s *sysStrList) String() string { return strings.Join(*s, ",") }
func (s *sysStrList) Set(v string) error {
	if t := strings.TrimSpace(v); t != "" {
		*s = append(*s, t)
	}
	return nil
}

func sysIsJSON(format string, jsonFlag bool) bool {
	return jsonFlag || strings.EqualFold(strings.TrimSpace(format), "json")
}

func sysWriteJSON(w io.Writer, payload any) {
	b, _ := json.MarshalIndent(payload, "", "  ")
	_, _ = fmt.Fprintln(w, string(b))
}

func sysEmitErr(stdout, stderr io.Writer, asJSON bool, err error) int {
	code, msg, exitCode := "ERROR", err.Error(), 1
	var me *MarketplaceError
	var te *TrustError
	var ce *core.ConfigError
	switch {
	case errors.As(err, &me):
		code, msg = me.Code, me.Message
	case errors.As(err, &te):
		code, msg = te.Code, te.Message
	case errors.As(err, &ce):
		code, msg = ce.Code, ce.Message
	}
	if code == "BLOCKED_INFRA" {
		exitCode = 7
	}
	if asJSON {
		sysWriteJSON(stdout, map[string]any{"ok": false, "code": code, "error": msg})
	} else {
		_, _ = fmt.Fprintf(stderr, "error [%s]: %s\n", code, msg)
	}
	return exitCode
}

func sysNewFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func sysParseFlags(fs *flag.FlagSet, args []string, stdout io.Writer) (bool, int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, 0
		}
		if slices.Contains(args, "--json") {
			sysWriteJSON(stdout, map[string]any{"ok": false, "code": "INVALID_ARGS", "error": err.Error()})
		}
		return false, 2
	}
	return true, 0
}

func sysLoadProjectConfig(projectRoot, repo string, rtEnv RuntimeEnv) (core.ProjectConfig, error) {
	root := strings.TrimSpace(projectRoot)
	if root == "" && repo == "" {
		if wd, err := os.Getwd(); err == nil {
			if found, ok := core.FindProjectRoot(wd); ok {
				root = found
			}
		}
	}
	if root != "" {
		lockData, _ := ReadAppsLock(rtEnv.HomeDir)
		cfg, err := core.LoadConfig(root, core.ParseOptions{
			AppManifestLoader: func(appName string) (map[string]any, error) {
				return LoadVerifiedAppManifest(rtEnv.HomeDir, appName, lockData)
			},
			PresetLoader: func(prov, name string) (map[string]any, error) {
				return LoadVerifiedPreset(rtEnv.HomeDir, prov, name, lockData, nil)
			},
		})
		if err != nil {
			return core.ProjectConfig{}, err
		}
		if repo != "" {
			cfg.Repo = repo
		}
		return cfg, nil
	}
	if repo == "" {
		return core.ProjectConfig{}, core.NewConfigError("CONFIG_ERROR", "project root or --repo is required")
	}
	return core.ProjectConfig{
		Version:       core.ConfigVersion,
		Repo:          repo,
		DefaultBranch: "main",
		Gates:         core.GatePolicy{PRGateRequired: true},
	}, nil
}

// RunSetupCLI handles the `delivery-gate setup` subcommand.
func RunSetupCLI(args []string, stdout, stderr io.Writer, opts SysCLIOptions) int {
	fs := sysNewFlagSet("setup", stderr)
	sourceURL := fs.String("source", "", "Optional private source URL")
	appsCSV := fs.String("apps", "", "Comma-separated apps to install")
	offline := fs.Bool("offline", false, "Run without network access")
	format := fs.String("format", "text", "Output format (text|json)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	if ok, code := sysParseFlags(fs, args, stdout); !ok {
		return code
	}
	asJSON := sysIsJSON(*format, *jsonFlag)
	rtEnv := ResolveRuntimeEnv(opts.Env)
	netCfg := opts.Net
	netCfg.Offline = netCfg.Offline || *offline
	var apps []string
	for _, a := range strings.Split(*appsCSV, ",") {
		if t := strings.TrimSpace(a); t != "" {
			apps = append(apps, t)
		}
	}
	res, err := Setup(rtEnv.HomeDir, SetupOptions{SourceURL: *sourceURL, Apps: apps, Net: netCfg})
	if err != nil {
		return sysEmitErr(stdout, stderr, asJSON, err)
	}
	if asJSON {
		sysWriteJSON(stdout, map[string]any{"ok": res.OK, "apps": res.Apps, "presets": res.Presets})
	} else {
		_, _ = fmt.Fprintf(stdout, "ok: %d apps, %d presets\n", len(res.Apps), len(res.Presets))
	}
	return 0
}

// RunDoctorCLI handles the `delivery-gate doctor` subcommand.
func RunDoctorCLI(args []string, stdout, stderr io.Writer, opts SysCLIOptions) int {
	fs := sysNewFlagSet("doctor", stderr)
	format := fs.String("format", "text", "Output format (text|json)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	if ok, code := sysParseFlags(fs, args, stdout); !ok {
		return code
	}
	asJSON := sysIsJSON(*format, *jsonFlag)
	rtEnv := ResolveRuntimeEnv(opts.Env)
	res := Doctor(rtEnv.HomeDir)
	if asJSON {
		sysWriteJSON(stdout, map[string]any{"ok": res.OK, "checks": res.Checks, "actions": res.Actions})
	} else {
		for _, c := range res.Checks {
			state := "OK"
			if !c.OK {
				state = "FAIL"
			}
			_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", state, c.ID, c.Message)
		}
	}
	if !res.OK {
		return 1
	}
	return 0
}

// RunUpgradeCLI handles the `delivery-gate upgrade` subcommand, including read-only --check mode.
func RunUpgradeCLI(args []string, stdout, stderr io.Writer, opts SysCLIOptions) int {
	fs := sysNewFlagSet("upgrade", stderr)
	checkOnly := fs.Bool("check", false, "Check for updates without modifying files")
	offline := fs.Bool("offline", false, "Run without network access")
	releaseURL := fs.String("release-url", "", "Override core release URL")
	format := fs.String("format", "text", "Output format (text|json)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	if ok, code := sysParseFlags(fs, args, stdout); !ok {
		return code
	}
	asJSON := sysIsJSON(*format, *jsonFlag)
	rtEnv := ResolveRuntimeEnv(opts.Env)
	netCfg := opts.Net
	netCfg.Offline = netCfg.Offline || *offline
	res, err := Upgrade(rtEnv.HomeDir, UpgradeOptions{
		CurrentVersion: opts.CurrentVersion,
		CoreReleaseURL: *releaseURL,
		CheckOnly:      *checkOnly,
		Net:            netCfg,
	})
	if err != nil {
		return sysEmitErr(stdout, stderr, asJSON, err)
	}
	if asJSON {
		sysWriteJSON(stdout, map[string]any{
			"ok": res.OK, "current_version": res.CurrentVersion, "latest_version": res.LatestVersion,
			"update_available": res.UpdateAvailable, "platform": res.Platform, "upgraded_apps": res.UpgradedApps,
		})
	} else if *checkOnly {
		_, _ = fmt.Fprintf(stdout, "current=%s latest=%s update_available=%t\n", res.CurrentVersion, res.LatestVersion, res.UpdateAvailable)
	} else {
		_, _ = fmt.Fprintf(stdout, "upgraded to %s (%d apps)\n", res.LatestVersion, len(res.UpgradedApps))
	}
	return 0
}

func sysRunGitDiff(cwd, revRange string) (string, error) {
	argv := []string{"diff", "--unified=0"}
	if strings.TrimSpace(revRange) != "" {
		argv = append(argv, strings.TrimSpace(revRange))
	} else {
		argv = append(argv, "HEAD")
	}
	cmd := exec.Command("git", argv...)
	cmd.Dir = cwd
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	if err := cmd.Run(); err != nil {
		return "", mktErr("BLOCKED_INFRA", fmt.Sprintf("git diff failed: %s", strings.TrimSpace(errBuf.String())), err)
	}
	return outBuf.String(), nil
}

func sysClassifyBucket(p string, testGlobs, genGlobs, fixGlobs []string) string {
	norm := strings.TrimPrefix(filepath.ToSlash(p), "./")
	for _, g := range append(append([]string(nil), genGlobs...), fixGlobs...) {
		if core.MatchGlob(norm, g) {
			return "zero"
		}
	}
	low := strings.ToLower(norm)
	if strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".lock") || strings.HasSuffix(low, "go.sum") {
		return "zero"
	}
	for _, g := range testGlobs {
		if core.MatchGlob(norm, g) {
			return "test"
		}
	}
	base := filepath.Base(low)
	if strings.HasSuffix(base, "_test.go") || strings.HasPrefix(base, "test_") || strings.Contains(low, "/tests/") || strings.HasPrefix(low, "tests/") {
		return "test"
	}
	return "prod"
}

// RunDiffCheckCLI handles the `delivery-gate diff-check` subcommand.
func RunDiffCheckCLI(args []string, stdout, stderr io.Writer, opts SysCLIOptions) int {
	fs := sysNewFlagSet("diff-check", stderr)
	revRange := fs.String("range", "", "Git revision range")
	cwd := fs.String("cwd", ".", "Working directory")
	maxProdLines := fs.Int("max-prod-lines", 600, "Max production lines")
	maxProdBytes := fs.Int("max-prod-bytes", 24576, "Max production bytes")
	maxTestLines := fs.Int("max-test-lines", 1500, "Max test lines")
	maxTestBytes := fs.Int("max-test-bytes", 61440, "Max test bytes")
	maxZeroBytes := fs.Int("max-zero-bucket-bytes", 2097152, "Max zero-bucket bytes")
	format := fs.String("format", "text", "Output format (text|json)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	var testGlobs, genGlobs, fixGlobs sysStrList
	fs.Var(&testGlobs, "test-glob", "Additional test path glob")
	fs.Var(&genGlobs, "generated-glob", "Additional generated path glob")
	fs.Var(&fixGlobs, "fixture-glob", "Additional fixture path glob")
	if ok, code := sysParseFlags(fs, args, stdout); !ok {
		return code
	}
	asJSON := sysIsJSON(*format, *jsonFlag)
	diffFn := opts.GitDiff
	if diffFn == nil {
		diffFn = sysRunGitDiff
	}
	rawDiff, err := diffFn(*cwd, *revRange)
	if err != nil {
		return sysEmitErr(stdout, stderr, asJSON, err)
	}
	files := core.ParseUnifiedDiff(rawDiff)
	var prodL, prodB, testL, testB, zeroB int
	for _, f := range files {
		switch sysClassifyBucket(f.Path, testGlobs, genGlobs, fixGlobs) {
		case "zero":
			zeroB += f.AddedBytes
		case "test":
			testL += f.Additions
			testB += f.AddedBytes
		default:
			prodL += f.Additions
			prodB += f.AddedBytes
		}
	}
	var breaches []string
	if prodL > *maxProdLines {
		breaches = append(breaches, fmt.Sprintf("prod_lines %d > %d", prodL, *maxProdLines))
	}
	if prodB > *maxProdBytes {
		breaches = append(breaches, fmt.Sprintf("prod_bytes %d > %d", prodB, *maxProdBytes))
	}
	if testL > *maxTestLines {
		breaches = append(breaches, fmt.Sprintf("test_lines %d > %d", testL, *maxTestLines))
	}
	if testB > *maxTestBytes {
		breaches = append(breaches, fmt.Sprintf("test_bytes %d > %d", testB, *maxTestBytes))
	}
	if zeroB > *maxZeroBytes {
		breaches = append(breaches, fmt.Sprintf("zero_bytes %d > %d", zeroB, *maxZeroBytes))
	}
	ok := len(breaches) == 0
	status := "OK"
	if !ok {
		status = "SLICE_TOO_LARGE"
	}
	if asJSON {
		sysWriteJSON(stdout, map[string]any{
			"ok": ok, "status": status, "prod_lines": prodL, "prod_bytes": prodB,
			"test_lines": testL, "test_bytes": testB, "zero_bytes": zeroB, "breaches": breaches,
		})
	} else if ok {
		_, _ = fmt.Fprintf(stdout, "OK: prod=%dL/%dB test=%dL/%dB zero=%dB\n", prodL, prodB, testL, testB, zeroB)
	} else {
		_, _ = fmt.Fprintf(stdout, "%s: %s\n", status, strings.Join(breaches, "; "))
	}
	if !ok {
		return 1
	}
	return 0
}

func sysReorderFlags(args []string, valFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

// RunStagingCLI handles `delivery-gate staging init|check <branch>`.
func RunStagingCLI(args []string, stdout, stderr io.Writer, opts SysCLIOptions) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(stderr, "usage: delivery-gate staging <init|check> <branch> [flags]")
		return 2
	}
	action := args[0]
	if action == "-h" || action == "--help" {
		_, _ = fmt.Fprintln(stderr, "usage: delivery-gate staging <init|check> <branch> [flags]")
		return 0
	}
	if action != "init" && action != "check" {
		_, _ = fmt.Fprintf(stderr, "unknown staging action %q\n", action)
		return 2
	}
	fs := sysNewFlagSet("staging "+action, stderr)
	repo := fs.String("repo", "", "Repository slug")
	projectRoot := fs.String("project-root", "", "Project root directory")
	format := fs.String("format", "text", "Output format (text|json)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	valFlags := map[string]bool{"--repo": true, "-repo": true, "--project-root": true, "-project-root": true, "--format": true, "-format": true}
	if ok, code := sysParseFlags(fs, sysReorderFlags(args[1:], valFlags), stdout); !ok {
		return code
	}
	if fs.NArg() < 1 {
		_, _ = fmt.Fprintln(stderr, "usage: delivery-gate staging <init|check> <branch> [flags]")
		return 2
	}
	branch := fs.Arg(0)
	asJSON := sysIsJSON(*format, *jsonFlag)
	rtEnv := ResolveRuntimeEnv(opts.Env)
	cfg, err := sysLoadProjectConfig(*projectRoot, *repo, rtEnv)
	if err != nil {
		return sysEmitErr(stdout, stderr, asJSON, err)
	}
	st := core.NewStateStore(rtEnv.StateDir)
	rp := firstNonEmptyRT(*repo, cfg.Repo)
	forge := opts.Forge
	if forge == nil && cfg.ProjectRoot != "" {
		reg := NewAppRegistry(AppRegistryOptions{
			HomeDir:       rtEnv.HomeDir,
			ProjectRoot:   cfg.ProjectRoot,
			Repo:          rp,
			DefaultBranch: cfg.DefaultBranch,
			StateDir:      rtEnv.StateDir,
			Apps:          cfg.Apps,
		})
		defer reg.Close()
		fg, ferr := reg.Forge()
		if ferr != nil {
			return sysEmitErr(stdout, stderr, asJSON, ferr)
		}
		forge = fg
	}
	if action == "init" {
		if forge == nil {
			return sysEmitErr(stdout, stderr, asJSON, mktErr("BLOCKED_INFRA", "no forge configured", nil))
		}
		rec, err := core.InitStaging(context.Background(), rp, branch, cfg, forge, st, nil, opts.BranchValidator)
		if err != nil {
			return sysEmitErr(stdout, stderr, asJSON, err)
		}
		if asJSON {
			sysWriteJSON(stdout, map[string]any{"ok": true, "staging": rec})
		} else {
			_, _ = fmt.Fprintf(stdout, "0|OK|0|%s\n", rec.StagingBranch)
		}
		return 0
	}
	v := core.CheckStaging(context.Background(), rp, branch, cfg, st, forge, opts.BranchValidator)
	if asJSON {
		sysWriteJSON(stdout, v)
	} else {
		_, _ = fmt.Fprintln(stdout, core.FormatVerdict(v))
	}
	return v.ExitCode
}

// RunReceiptCLI handles `delivery-gate receipt verify [flags]`.
func RunReceiptCLI(args []string, stdout, stderr io.Writer, opts SysCLIOptions) int {
	if len(args) < 1 || args[0] != "verify" {
		_, _ = fmt.Fprintln(stderr, "usage: delivery-gate receipt verify [flags]")
		return 2
	}
	fs := sysNewFlagSet("receipt verify", stderr)
	repo := fs.String("repo", "", "Repository slug")
	projectRoot := fs.String("project-root", "", "Project root directory")
	workspaceID := fs.String("workspace-id", "", "Workspace identifier")
	branch := fs.String("branch", "", "Branch name")
	headSHA := fs.String("head-sha", "", "Head commit SHA")
	holderSHA := fs.String("holder-session-sha256", "", "Holder session SHA-256")
	format := fs.String("format", "text", "Output format (text|json)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	if ok, code := sysParseFlags(fs, args[1:], stdout); !ok {
		return code
	}
	asJSON := sysIsJSON(*format, *jsonFlag)
	rtEnv := ResolveRuntimeEnv(opts.Env)
	cfg, err := sysLoadProjectConfig(*projectRoot, *repo, rtEnv)
	if err != nil {
		return sysEmitErr(stdout, stderr, asJSON, err)
	}
	st := core.NewStateStore(rtEnv.StateDir)
	vOpts := core.VerifyReceiptOptions{
		WorkspaceID: *workspaceID,
		Branch:      *branch,
		HeadSHA:     *headSHA,
	}
	if strings.TrimSpace(*holderSHA) != "" {
		h := strings.TrimSpace(*holderSHA)
		vOpts.HolderSessionSHA256 = &h
	}
	v := core.VerifyReceipt(cfg, st, vOpts)
	if asJSON {
		sysWriteJSON(stdout, v)
	} else {
		_, _ = fmt.Fprintln(stdout, core.FormatVerdict(v))
	}
	return v.ExitCode
}
