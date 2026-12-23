package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// SysCLIOptions configures environment, network, git, and adapter dependencies for system CLI handlers.
type SysCLIOptions struct {
	Env            map[string]string
	CurrentVersion string
	Net              MarketplaceNet
	OnBinaryUpgraded func(homeDir string) error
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
		activated := res.ActivatedGlobalPresets
		if activated == nil {
			activated = []string{}
		}
		sysWriteJSON(stdout, map[string]any{
			"ok":                       res.OK,
			"apps":                     res.Apps,
			"presets":                  res.Presets,
			"activated_global_presets": activated,
		})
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
		sevByID := make(map[string]string, len(res.Actions))
		for _, a := range res.Actions {
			if a.Severity != "" && sevByID[a.ID] != "error" {
				sevByID[a.ID] = a.Severity
			}
		}
		for _, c := range res.Checks {
			state := "OK"
			if !c.OK {
				if sevByID[c.ID] == "warn" {
					state = "WARN"
				} else {
					state = "FAIL"
				}
			}
			_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", state, c.ID, c.Message)
		}
	}
	if !res.OK {
		return 1
	}
	return 0
}

// RunUpdateCLI handles the `delivery-gate update` subcommand.
func RunUpdateCLI(ctx context.Context, c *CLIContext, args []string) int {
	cli := c.normalized()
	fs := sysNewFlagSet("update", cli.Stderr)
	offline := fs.Bool("offline", false, "Run without network access")
	format := fs.String("format", "text", "Output format (text|json)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	if ok, code := sysParseFlags(fs, args, cli.Stdout); !ok {
		return code
	}
	asJSON := sysIsJSON(*format, *jsonFlag)
	netCfg := cli.Net
	netCfg.Offline = netCfg.Offline || *offline
	res, err := Update(cli.Env.HomeDir, UpdateOptions{
		CurrentVersion: Version,
		StateDir:       cli.Env.StateDir,
		Net:            netCfg,
	})
	if err != nil {
		return sysEmitErr(cli.Stdout, cli.Stderr, asJSON, err)
	}
	if _, sErr := SyncGlobalRules(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()}); sErr != nil {
		res.Warnings = append(res.Warnings, "global rules sync: "+sErr.Error())
	} else {
		res.SyncedGlobal = true
	}
	if kRes, kErr := SyncKnownProjects(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()}); kErr != nil {
		res.Warnings = append(res.Warnings, "known projects sync: "+kErr.Error())
	} else {
		res.SyncedProjects = len(kRes.Synced)
		res.Warnings = append(res.Warnings, kRes.Warnings...)
	}
	if !netCfg.Offline {
		if ucRes, ucErr := CheckForUpdates(cli.Env.HomeDir, UpdateCheckOptions{
			CurrentVersion: Version,
			IndexURL:       netCfg.OfficialIndexURL,
			Offline:        netCfg.Offline,
		}); ucErr == nil && ucRes.Advisory != "" && res.Advice == "" {
			res.Advice = ucRes.Advisory
		}
	}
	if asJSON {
		sysWriteJSON(cli.Stdout, res)
		return 0
	}
	_, _ = fmt.Fprintf(cli.Stdout, "updated: %d presets, %d installed apps, %d updated apps, %d synced projects\n",
		len(res.UpdatedPresets), len(res.InstalledApps), len(res.UpdatedApps), res.SyncedProjects)
	if len(res.SkippedLocal) > 0 {
		_, _ = fmt.Fprintf(cli.Stdout, "skipped local: %s\n", strings.Join(res.SkippedLocal, ", "))
	}
	for _, inc := range res.SkippedIncompatible {
		_, _ = fmt.Fprintf(cli.Stdout, "skipped incompatible: %s (%s)\n", inc.Name, inc.Reason)
	}
	if res.Advice != "" {
		_, _ = fmt.Fprintln(cli.Stdout, res.Advice)
	}
	return 0
}

// RunUpgradeCLI handles the `delivery-gate upgrade` subcommand, including read-only --check mode.
func RunUpgradeCLI(args []string, stdout, stderr io.Writer, opts SysCLIOptions) int {
	fs := sysNewFlagSet("upgrade", stderr)
	checkOnly := fs.Bool("check", false, "Check for updates without modifying files")
	binaryOnly := fs.Bool("binary-only", false, "Replace only the core binary without running post-upgrade update")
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
		BinaryOnly:     *binaryOnly,
		StateDir:         rtEnv.StateDir,
		Net:              netCfg,
		OnBinaryUpgraded: opts.OnBinaryUpgraded,
	})
	if err != nil {
		return sysEmitErr(stdout, stderr, asJSON, err)
	}
	if asJSON {
		sysWriteJSON(stdout, map[string]any{
			"ok": res.OK, "current_version": res.CurrentVersion, "latest_version": res.LatestVersion,
			"update_available": res.UpdateAvailable, "platform": res.Platform,
			"upgraded_apps": res.UpgradedApps, "binary_only": res.BinaryOnly,
			"auto_upgrade_apps": res.AutoUpgradeApps, "blocking_apps": res.BlockingApps,
			"advice": res.Advice,
		})
	} else if *checkOnly {
		_, _ = fmt.Fprintf(stdout, "current=%s latest=%s update_available=%t\n", res.CurrentVersion, res.LatestVersion, res.UpdateAvailable)
		for _, nm := range res.AutoUpgradeApps {
			_, _ = fmt.Fprintf(stdout, "auto-upgrade: %s\n", nm)
		}
		for _, inc := range res.BlockingApps {
			_, _ = fmt.Fprintf(stdout, "blocking: %s (%s)\n", inc.Name, inc.Reason)
		}
		if res.Advice != "" {
			_, _ = fmt.Fprintln(stdout, res.Advice)
		}
	} else if *binaryOnly {
		_, _ = fmt.Fprintf(stdout, "upgraded binary to %s (binary-only)\n", res.LatestVersion)
	} else {
		_, _ = fmt.Fprintf(stdout, "upgraded to %s (%d apps)\n", res.LatestVersion, len(res.UpgradedApps))
	}
	if !res.OK {
		return 1
	}
	return 0
}
