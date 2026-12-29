package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// Version is the semantic version of delivery-gate matching core/__init__.py.
var Version = "3.2.0"

// CLIContext holds I/O streams, working directory, resolved runtime paths, and hooks for CLI handlers.
type CLIContext struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Cwd            string
	Env            RuntimeEnv
	Net            MarketplaceNet
	Now            *time.Time
	HarnessSync    HarnessSyncFunc
	UIServer         func(ctx context.Context, c *CLIContext, args []string) int
	OnBinaryUpgraded func(homeDir string) error
}

func (c CLIContext) harnessSync() HarnessSyncFunc {
	if c.HarnessSync != nil {
		return c.HarnessSync
	}
	return DefaultHarnessSync(c.Env)
}

func (c *CLIContext) normalized() CLIContext {
	out := CLIContext{}
	if c != nil {
		out = *c
	}
	if out.Stdin == nil {
		out.Stdin = os.Stdin
	}
	if out.Stdout == nil {
		out.Stdout = os.Stdout
	}
	if out.Stderr == nil {
		out.Stderr = os.Stderr
	}
	if out.Cwd == "" {
		out.Cwd, _ = os.Getwd()
	}
	if out.Env.HomeDir == "" {
		out.Env = ResolveRuntimeEnv(nil)
	}
	return out
}

func (c CLIContext) parseOpts() core.ParseOptions {
	lockData, _ := ReadAppsLock(c.Env.HomeDir)
	return core.ParseOptions{
		AppManifestLoader: func(appName string) (map[string]any, error) {
			return LoadVerifiedAppManifest(c.Env.HomeDir, appName, lockData)
		},
		PresetLoader: func(provider, name string) (map[string]any, error) {
			pPath, err := VerifyInstalledPreset(c.Env.HomeDir, provider, name, lockData, nil)
			if err != nil {
				return nil, err
			}
			return core.ReadConfigJSON(pPath, "CONFIG_ERROR")
		},
		Now: c.Now,
	}
}

func extractCLIFormat(args []string, inherited string) (string, []string, error) {
	before, after := args, []string(nil)
	if idx := slices.Index(args, "--"); idx >= 0 {
		before, after = args[:idx], args[idx:]
	}
	var out, fmts []string
	sawJSON := false
	for i := 0; i < len(before); i++ {
		t := before[i]
		switch {
		case t == "--json":
			sawJSON = true
		case t == "--format" && i+1 < len(before):
			fmts = append(fmts, before[i+1])
			i++
		case strings.HasPrefix(t, "--format="):
			fmts = append(fmts, strings.TrimPrefix(t, "--format="))
		default:
			out = append(out, t)
		}
	}
	for _, f := range fmts {
		if f != "text" && f != "json" && f != "ndjson" {
			return "text", nil, fmt.Errorf("invalid --format %q", f)
		}
		if sawJSON && f != "json" {
			return "json", nil, errors.New("--json conflicts with --format")
		}
	}
	resolved := inherited
	if len(fmts) > 0 {
		resolved = fmts[len(fmts)-1]
	} else if sawJSON {
		resolved = "json"
	}
	return firstNonEmptyRT(resolved, "text"), append(out, after...), nil
}

type parsedFlags struct {
	str  map[string]*string
	flag map[string]*bool
	pos  []string
}

func (p parsedFlags) s(k string) string {
	if ptr := p.str[k]; ptr != nil {
		return *ptr
	}
	return ""
}
func (p parsedFlags) b(k string) bool { return p.flag[k] != nil && *p.flag[k] }
func (p parsedFlags) arg(i int) string {
	if i < len(p.pos) {
		return p.pos[i]
	}
	return ""
}

func parseSubFlags(name string, rest []string, strNames, boolNames string) (parsedFlags, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	res := parsedFlags{str: map[string]*string{}, flag: map[string]*bool{}}
	vf := map[string]bool{}
	for _, spec := range strings.Fields(strNames) {
		k, def, _ := strings.Cut(spec, "=")
		res.str[k] = fs.String(k, def, "")
		vf["-"+k], vf["--"+k] = true, true
	}
	for _, spec := range strings.Fields(boolNames) {
		parts := strings.Split(spec, "|")
		v := new(bool)
		for _, alias := range parts {
			fs.BoolVar(v, alias, false, "")
		}
		res.flag[parts[0]] = v
	}
	var flags, pos []string
	for i := 0; i < len(rest); i++ {
		t := rest[i]
		if t == "--" {
			pos = append(pos, rest[i:]...)
			break
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			flags = append(flags, t)
			if !strings.Contains(t, "=") && vf[t] && i+1 < len(rest) {
				flags = append(flags, rest[i+1])
				i++
			}
			continue
		}
		pos = append(pos, t)
	}
	if err := fs.Parse(append(flags, pos...)); err != nil {
		return res, err
	}
	res.pos = fs.Args()
	return res, nil
}

func readStdinJSON(r io.Reader) (map[string]any, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	return raw, json.Unmarshal(b, &raw)
}

func emitCLI(cli CLIContext, format string, payload map[string]any, rc int, text string) int {
	if format == "json" || format == "ndjson" || (rc == 0 && text == "") {
		b, _ := json.Marshal(payload)
		_, _ = fmt.Fprintln(cli.Stdout, string(b))
		return rc
	}
	if rc == 0 {
		_, _ = fmt.Fprintln(cli.Stdout, text)
		return 0
	}
	_, _ = fmt.Fprintf(cli.Stderr, "1|ERROR|0|%s\n", firstNonEmptyRT(strVal(payload["error"]), "error"))
	return rc
}

func cliErrCodeAndMsg(err error) (string, string) {
	code := "ERROR"
	var ce *core.ConfigError
	var te *TrustError
	var me *MarketplaceError
	var ae *AppHostError
	var se *json.SyntaxError
	var ue *json.UnmarshalTypeError
	switch {
	case errors.As(err, &ce) && ce.Code != "":
		code = ce.Code
	case errors.As(err, &te) && te.Code != "":
		code = te.Code
	case errors.As(err, &me) && me.Code != "":
		code = me.Code
	case errors.As(err, &ae) && ae.Code != "":
		code = ae.Code
	case errors.As(err, &se) || errors.As(err, &ue):
		code = "INVALID_JSON"
	}
	msg := err.Error()
	if code == "BLOCKED_INFRA" && !strings.Contains(msg, "delivery-gate ") {
		msg += ". Run 'delivery-gate doctor --json' or 'delivery-gate setup'."
	} else if code == "TAMPER_DETECTED" && !strings.Contains(msg, "delivery-gate ") {
		msg += ". Run 'delivery-gate app update' or 'delivery-gate setup'."
	}
	return code, msg
}

func resolveRootArg(flagRoot, cwd string) string {
	if strings.TrimSpace(flagRoot) != "" {
		return expandHomePath(flagRoot)
	}
	if found, ok := core.FindProjectRoot(cwd); ok && found != "" {
		return found
	}
	return cwd
}

func adminSubcommandUsage(subcommand string) string {
	switch subcommand {
	case "config":
		return "usage: delivery-gate config <get|set|trust-append> [flags]"
	case "override":
		return "usage: delivery-gate override <add|clear|list> [flags]"
	case "app":
		return "usage: delivery-gate app <install|update|remove|register|list|run|source> [flags]"
	case "preset":
		return "usage: delivery-gate preset <import|update|list|export|remove> [flags]"
	case "rules":
		return "usage: delivery-gate rules sync [flags]"
	default:
		return ""
	}
}

// RunAdminSubcommand dispatches config, override, app, preset, and rules CLI subcommands.
func RunAdminSubcommand(ctx context.Context, c *CLIContext, subcommand string, args []string, inheritedFormat string) int {
	cli := c.normalized()
	format, rem, err := extractCLIFormat(args, inheritedFormat)
	if err != nil {
		return emitCLI(cli, format, map[string]any{"ok": false, "code": "ERROR", "error": err.Error()}, 1, "")
	}
	if len(rem) > 0 && (rem[0] == "--help" || rem[0] == "-h") {
		if usage := adminSubcommandUsage(subcommand); usage != "" {
			_, _ = fmt.Fprintln(cli.Stdout, usage)
			return 0
		}
	}
	var pay map[string]any
	var txt string
	switch subcommand {
	case "config":
		pay, txt, err = runConfigSub(ctx, cli, rem)
	case "override":
		pay, txt, err = runOverrideSub(cli, rem)
	case "app":
		pay, txt, err = runAppSub(ctx, cli, rem)
	case "preset":
		pay, txt, err = runPresetSub(ctx, cli, rem)
	case "rules":
		pay, txt, err = runRulesSub(ctx, cli, rem)
	default:
		return emitCLI(cli, format, map[string]any{"ok": false, "code": "NOT_IMPLEMENTED", "command": subcommand, "error": fmt.Sprintf("unknown subcommand %q", subcommand)}, 1, "")
	}
	if err != nil {
		code, msg := cliErrCodeAndMsg(err)
		if code == "BLOCKED_INFRA" {
			return emitCLI(cli, format, map[string]any{"ok": false, "code": code, "error": msg}, 7, "")
		}
		return emitCLI(cli, format, map[string]any{"ok": false, "code": code, "error": msg}, 1, "")
	}
	if okVal, exists := pay["ok"].(bool); exists && !okVal {
		return emitCLI(cli, format, pay, 1, txt)
	}
	return emitCLI(cli, format, pay, 0, txt)
}

func cfgAppsList(cfg core.ProjectConfig) []string {
	out := make([]string, 0, len(cfg.Apps))
	for _, b := range cfg.Apps {
		if b.Enabled && !slices.Contains(out, b.App) {
			out = append(out, b.App)
		}
	}
	return out
}

func emitLayer1CapWarnings(ctx context.Context, cli CLIContext, appNames []string) ([]map[string]any, []string) {
	lockData, err := ReadAppsLock(cli.Env.HomeDir)
	if err != nil {
		return []map[string]any{}, []string{}
	}
	hc, _ := LoadHomeConfig(cli.Env.HomeDir)
	harnesses, err := installedHarnesses(cli.Env.HomeDir, lockData, hc.Harnesses)
	if err != nil || len(harnesses) == 0 {
		return []map[string]any{}, []string{}
	}
	compat, warns, _, _, _ := checkSkillCapabilitiesForHarnesses(ctx, cli.Env.HomeDir, lockData, appNames, harnesses)
	for _, w := range warns {
		_, _ = fmt.Fprintf(cli.Stderr, "warning: %s\n", w)
	}
	return compat, warns
}

func rejectGlobalRootConflict(pf parsedFlags) error {
	if strings.TrimSpace(pf.s("project-root")) != "" {
		return core.NewConfigError("INVALID_ARGS", "--global conflicts with --project-root")
	}
	return nil
}

func runConfigSub(ctx context.Context, cli CLIContext, args []string) (map[string]any, string, error) {
	if len(args) == 0 {
		return nil, "", errors.New("config requires action: get|set")
	}
	if args[0] == "trust-append" {
		pf, err := parseSubFlags("config trust-append", args[1:], "project-root app key value", "global|g")
		if err != nil {
			return nil, "", err
		}
		if !pf.b("global") {
			return nil, "", core.NewConfigError("INVALID_ARGS", "config trust-append requires --global")
		}
		if err := rejectGlobalRootConflict(pf); err != nil {
			return nil, "", err
		}
		appName, key, val := strings.TrimSpace(pf.s("app")), strings.TrimSpace(pf.s("key")), strings.TrimSpace(pf.s("value"))
		if appName == "" || key == "" || val == "" {
			return nil, "", core.NewConfigError("INVALID_ARGS", "config trust-append requires --app, --key, and --value")
		}
		if err := UpdateGlobalAppOptionList(ctx, GlobalOptionListUpdate{
			HomeDir:   cli.Env.HomeDir,
			App:       appName,
			OptionKey: key,
			AddValues: []string{val},
		}); err != nil {
			return nil, "", err
		}
		return map[string]any{"ok": true, "scope": "global", "app": appName, "key": key, "value": val}, "ok", nil
	}
	if args[0] == "set" {
		pf, err := parseSubFlags("config set", args[1:], "project-root", "stdin-json global|g")
		if err != nil {
			return nil, "", err
		}
		if pf.b("global") {
			if err := rejectGlobalRootConflict(pf); err != nil {
				return nil, "", err
			}
			if !pf.b("stdin-json") {
				return nil, "", errors.New("config set --global requires --stdin-json")
			}
			raw, err := readStdinJSON(cli.Stdin)
			if err != nil {
				return nil, "", err
			}
			var hc HomeConfig
			var cfg core.ProjectConfig
			if err := withHomeConfigLock(ctx, cli.Env.HomeDir, func() error {
				var sErr error
				hc, cfg, sErr = SaveHomeConfig(cli.Env.HomeDir, raw)
				return sErr
			}); err != nil {
				return nil, "", err
			}
			if _, sErr := SyncGlobalRules(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()}); sErr != nil {
				var te *TrustError
				if errors.As(sErr, &te) && te.Code == "TAMPER_DETECTED" {
					return nil, "", sErr
				}
			}
			compat, capWarns := emitLayer1CapWarnings(ctx, cli, cfgAppsList(cfg))
			warnings := append([]string(nil), cfg.PresetWarnings...)
			warnings = append(warnings, capWarns...)
			pay := map[string]any{"ok": true, "scope": "global", "harnesses": hc.Harnesses, "rules_dir": hc.RulesDir, "config": core.ConfigToDict(cfg), "warnings": warnings, "capability_compatibility": compat}
			if len(cfg.PresetDependents) > 0 {
				pay["preset_dependents"] = cfg.PresetDependents
			}
			return pay, "wrote " + filepath.Join(cli.Env.HomeDir, "config.json"), nil
		}
		if strings.TrimSpace(pf.s("project-root")) == "" || !pf.b("stdin-json") {
			return nil, "", errors.New("config set requires --project-root and --stdin-json")
		}
		raw, err := readStdinJSON(cli.Stdin)
		if err != nil {
			return nil, "", err
		}
		cfg, err := core.WriteConfig(expandHomePath(pf.s("project-root")), raw, cli.parseOpts())
		if err != nil {
			return nil, "", err
		}
		if _, sErr := SyncProjectRules(ctx, cfg.ProjectRoot, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()}); sErr != nil {
			var te *TrustError
			if errors.As(sErr, &te) && te.Code == "TAMPER_DETECTED" {
				return nil, "", sErr
			}
		}
		compat, capWarns := emitLayer1CapWarnings(ctx, cli, cfgAppsList(cfg))
		warnings := append([]string(nil), cfg.PresetWarnings...)
		warnings = append(warnings, capWarns...)
		pay := map[string]any{"ok": true, "project_root": cfg.ProjectRoot, "config": core.ConfigToDict(cfg), "warnings": warnings, "capability_compatibility": compat}
		if len(cfg.PresetDependents) > 0 {
			pay["preset_dependents"] = cfg.PresetDependents
		}
		return pay, "wrote " + filepath.Join(cfg.ProjectRoot, ".delivery-gate", "config.json"), nil
	}
	if args[0] != "get" {
		return nil, "", fmt.Errorf("unknown config action %q", args[0])
	}
	pf, err := parseSubFlags("config get", args[1:], "project-root repo pr task session", "files-stdin resolved global|g")
	if err != nil {
		return nil, "", err
	}
	if pf.b("global") {
		if err := rejectGlobalRootConflict(pf); err != nil {
			return nil, "", err
		}
		hc, cfg, err := ResolveGlobalConfig(cli.Env.HomeDir, nil)
		if err != nil {
			return nil, "", err
		}
		effApps := make([]map[string]any, len(cfg.Apps))
		for i, b := range cfg.Apps {
			effApps[i] = core.AppBindingToDict(b)
		}
		cfgDict := core.ConfigToDict(cfg)
		pay := map[string]any{
			"ok": true, "scope": "global", "resolved": true, "harnesses": hc.Harnesses, "rules_dir": hc.RulesDir,
			"presets": cfgDict["presets"], "config": cfgDict, "effective_apps": effApps, "effective_roles": core.EffectiveRolesDict(cfg),
			"preset_dependents": cfg.PresetDependents, "warnings": cfg.PresetWarnings,
		}
		return pay, "scope=global", nil
	}
	cfg, err := core.LoadConfig(resolveRootArg(pf.s("project-root"), cli.Cwd), cli.parseOpts())
	if err != nil {
		return nil, "", err
	}
	if repo := strings.TrimSpace(pf.s("repo")); repo != "" && cfg.Repo != repo {
		return nil, "", core.NewConfigError("CONFIG_ERROR", fmt.Sprintf("repo mismatch: %s != %s", repo, cfg.Repo))
	}
	var files []string
	if pf.b("files-stdin") {
		b, err := io.ReadAll(cli.Stdin)
		if err != nil {
			return nil, "", err
		}
		for _, ln := range strings.Split(string(b), "\n") {
			if s := strings.TrimSpace(ln); s != "" {
				files = append(files, s)
			}
		}
	}
	rOpts := core.ResolveOptions{ChangedFiles: files, Now: cli.Now}
	if ps := strings.TrimSpace(pf.s("pr")); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil {
			return nil, "", fmt.Errorf("invalid --pr: %w", err)
		}
		rOpts.PRNumber = &n
	}
	if tk := pf.s("task"); tk != "" {
		rOpts.TaskID = &tk
	}
	if ss := pf.s("session"); ss != "" {
		rOpts.SessionID = &ss
	}
	eff, meta, err := core.ResolveEffectiveConfig(ctx, cfg, rOpts)
	if err != nil {
		return nil, "", err
	}
	effApps := make([]map[string]any, len(eff.Apps))
	for i, b := range eff.Apps {
		effApps[i] = core.AppBindingToDict(b)
	}
	pay := map[string]any{"ok": true, "resolved": true, "local_overlay_active": cfg.LocalOverlayActive, "project_root": cfg.ProjectRoot, "config": core.ConfigToDict(cfg), "effective_apps": effApps, "effective_roles": core.EffectiveRolesDict(eff), "reviewer_health": map[string]any{}}
	for k, v := range meta {
		pay[k] = v
	}
	return pay, fmt.Sprintf("repo=%s", cfg.Repo), nil
}

func runOverrideSub(cli CLIContext, args []string) (map[string]any, string, error) {
	if len(args) == 0 {
		return nil, "", errors.New("override requires action: add|clear|list")
	}
	switch args[0] {
	case "add":
		pf, err := parseSubFlags("override add", args[1:], "project-root session", "stdin-json")
		if err != nil || strings.TrimSpace(pf.s("project-root")) == "" || !pf.b("stdin-json") {
			return nil, "", firstErr(err, errors.New("override add requires --project-root and --stdin-json"))
		}
		raw, err := readStdinJSON(cli.Stdin)
		if err != nil {
			return nil, "", err
		}
		var sessPtr *string
		if s := strings.TrimSpace(pf.s("session")); s != "" {
			sessPtr = &s
		}
		ovr, err := core.AddOverride(expandHomePath(pf.s("project-root")), raw, sessPtr, cli.parseOpts())
		return map[string]any{"ok": true, "override": core.OverrideToDict(ovr)}, "added " + ovr.ID, err
	case "clear":
		pf, err := parseSubFlags("override clear", args[1:], "project-root id", "")
		if err != nil || strings.TrimSpace(pf.s("project-root")) == "" || strings.TrimSpace(pf.s("id")) == "" {
			return nil, "", firstErr(err, errors.New("override clear requires --project-root and --id"))
		}
		cleared, err := core.ClearOverride(expandHomePath(pf.s("project-root")), strings.TrimSpace(pf.s("id")))
		return map[string]any{"ok": true, "cleared_id": cleared}, "cleared " + cleared, err
	case "list":
		pf, err := parseSubFlags("override list", args[1:], "project-root", "")
		if err != nil {
			return nil, "", err
		}
		cfg, err := core.LoadConfig(resolveRootArg(pf.s("project-root"), cli.Cwd), cli.parseOpts())
		if err != nil {
			return nil, "", err
		}
		items, ids := make([]map[string]any, len(cfg.Overrides)), make([]string, len(cfg.Overrides))
		for i, o := range cfg.Overrides {
			items[i], ids[i] = core.OverrideToDict(o), o.ID
		}
		return map[string]any{"ok": true, "overrides": items}, firstNonEmptyRT(strings.Join(ids, "\n"), "no overrides"), nil
	}
	return nil, "", fmt.Errorf("unknown override action %q", args[0])
}

// AppActionRequest configures an in-process action.run call against an installed app.
type AppActionRequest struct {
	HomeDir, App, Action, Cwd string
	Args                      []string
	Params                    map[string]any
	Env                       RuntimeEnv
	Timeout                   time.Duration
	GlobalOnly                bool
}

// AppActionResult holds the canonical app name, action name, OK flag, and decoded RPC result.
type AppActionResult struct {
	OK          bool
	App, Action string
	Result      any
}

// RunInstalledAppAction executes action.run on an installed app, skipping project config when GlobalOnly is set.
func RunInstalledAppAction(ctx context.Context, req AppActionRequest) (AppActionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	env := req.Env
	if hd := strings.TrimSpace(req.HomeDir); hd != "" {
		env.HomeDir = hd
		if env.StateDir == "" {
			env.StateDir = filepath.Join(hd, "state")
		}
	}
	if env.HomeDir == "" || env.StateDir == "" {
		def := ResolveRuntimeEnv(nil)
		env.HomeDir, env.StateDir = firstNonEmptyRT(env.HomeDir, def.HomeDir), firstNonEmptyRT(env.StateDir, def.StateDir)
	}
	cli := (&CLIContext{Env: env, Cwd: req.Cwd}).normalized()
	pay, _, err := runAppSubWithOpts(ctx, cli, []string{"run", req.App, req.Action}, &req)
	if err != nil {
		return AppActionResult{}, err
	}
	okVal, _ := pay["ok"].(bool)
	return AppActionResult{OK: okVal, App: strVal(pay["app"]), Action: strVal(pay["action"]), Result: pay["result"]}, nil
}

func runAppSub(ctx context.Context, cli CLIContext, args []string) (map[string]any, string, error) {
	return runAppSubWithOpts(ctx, cli, args, nil)
}

func runAppSubWithOpts(ctx context.Context, cli CLIContext, args []string, actionReq *AppActionRequest) (map[string]any, string, error) {
	if len(args) == 0 {
		return nil, "", errors.New("app requires action: install|update|remove|register|list|run|source")
	}
	switch args[0] {
	case "source":
		return runAppSourceSub(cli, args[1:])
	case "install":
		pf, err := parseSubFlags("app install", args[1:], "source version", "offline global|g")
		if err != nil || len(pf.pos) != 1 {
			return nil, "", firstErr(err, errors.New("app install requires target"))
		}
		netCfg := cli.Net
		netCfg.Offline = netCfg.Offline || pf.b("offline")
		app, err := InstallApp(cli.Env.HomeDir, pf.arg(0), InstallAppOptions{SourceName: pf.s("source"), Version: pf.s("version"), Net: netCfg})
		if err != nil {
			return nil, "", err
		}
		appName := firstNonEmptyRT(strVal(app["name"]), pf.arg(0))
		compat, capWarns := emitLayer1CapWarnings(ctx, cli, []string{appName})
		if !pf.b("global") {
			return map[string]any{"ok": true, "app": app, "warnings": capWarns, "capability_compatibility": compat}, "ok", nil
		}
		mf, err := LoadVerifiedAppManifest(cli.Env.HomeDir, appName, nil)
		if err != nil {
			return nil, "", err
		}
		scopes := []string{"project"}
		if scRaw, has := mf["scopes"]; has && scRaw != nil {
			if scopes, err = core.ValidateScopes(scRaw, "CONFIG_ERROR"); err != nil {
				return nil, "", err
			}
		}
		if !slices.Contains(scopes, "global") {
			return nil, "", core.NewConfigError("CONFIG_ERROR", fmt.Sprintf("app '%s' does not allow global scope", appName))
		}
		if err := withHomeConfigLock(ctx, cli.Env.HomeDir, func() error {
			rawHC, err := loadHomeConfigRaw(cli.Env.HomeDir)
			if err != nil {
				return err
			}
			if _, hasVer := rawHC["version"]; !hasVer {
				rawHC["version"] = core.ConfigVersion
			}
			appsMap, _ := rawHC["apps"].(map[string]any)
			if appsMap == nil {
				appsMap = map[string]any{}
				rawHC["apps"] = appsMap
			}
			if _, exists := appsMap[appName]; !exists {
				appsMap[appName] = map[string]any{}
			}
			_, _, err = SaveHomeConfig(cli.Env.HomeDir, rawHC)
			return err
		}); err != nil {
			return nil, "", err
		}
		syncRes, err := SyncGlobalRules(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()})
		if err != nil {
			return nil, "", err
		}
		return map[string]any{"ok": true, "app": app, "global": true, "sync": syncRes, "warnings": capWarns, "capability_compatibility": compat}, "ok", nil
	case "register":
		pf, err := parseSubFlags("app register", args[1:], "name", "confirm-owner force")
		if err != nil || len(pf.pos) != 1 {
			return nil, "", firstErr(err, errors.New("app register requires path"))
		}
		ent, err := RegisterLocalApp(cli.Env.HomeDir, pf.arg(0), RegisterLocalAppOptions{Name: pf.s("name"), ConfirmOwner: pf.b("confirm-owner"), Force: pf.b("force")})
		return map[string]any{"ok": true, "app": ent}, fmt.Sprintf("registered %s [local]", strVal(ent["name"])), err
	case "remove":
		pf, err := parseSubFlags("app remove", args[1:], "", "confirm-owner")
		if err != nil || len(pf.pos) != 1 {
			return nil, "", firstErr(err, errors.New("app remove requires name"))
		}
		confirmOwner := pf.b("confirm-owner")
		an, err := PrecheckRemoveApp(cli.Env.HomeDir, pf.arg(0), confirmOwner)
		if err != nil {
			return nil, "", err
		}
		cleanup := CleanupRemovedAppFromConfigs(ctx, cli.Env, an, cli.harnessSync())
		removed, err := RemoveApp(cli.Env.HomeDir, an, confirmOwner)
		if err != nil {
			return nil, "", err
		}
		return map[string]any{
			"ok":               true,
			"removed":          removed,
			"cleaned_global":   cleanup.CleanedGlobal,
			"cleaned_projects": cleanup.CleanedProjects,
			"warnings":         cleanup.Warnings,
		}, "removed " + removed, nil
	case "update":
		pf, err := parseSubFlags("app update", args[1:], "", "offline")
		if err != nil {
			return nil, "", err
		}
		netCfg := cli.Net
		netCfg.Offline = netCfg.Offline || pf.b("offline")
		res, err := UpdateApps(cli.Env.HomeDir, UpdateAppsOptions{Name: pf.arg(0), Net: netCfg})
		if err != nil {
			return nil, "", err
		}
		if len(res.Updated) > 0 {
			_, _ = SyncGlobalRules(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()})
			_, _ = SyncKnownProjects(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()})
		}
		pay, lines := map[string]any{"ok": true, "updated": res.Updated}, []string(nil)
		for _, u := range res.Updated {
			lines = append(lines, "updated "+strVal(u["name"]))
		}
		if len(res.SkippedLocal) > 0 {
			pay["skipped_local"] = res.SkippedLocal
			lines = append(lines, "skipped local: "+strings.Join(res.SkippedLocal, ", "))
		}
		return pay, firstNonEmptyRT(strings.Join(lines, "\n"), "no apps updated"), nil
	case "run":
		var pf parsedFlags
		var err error
		var appName, actionName string
		var callArgs []string
		globalOnly := actionReq != nil && actionReq.GlobalOnly
		if actionReq != nil {
			appName, actionName, callArgs = strings.TrimSpace(actionReq.App), strings.TrimSpace(actionReq.Action), actionReq.Args
		} else {
			pf, err = parseSubFlags("app run", args[1:], "project-root timeout", "stdin-json global|g")
			if errors.Is(err, flag.ErrHelp) {
				const usage = `usage: delivery-gate app run [flags] <app> <action> [args...]

Flags:
  --project-root <path>   Repository root containing .delivery-gate/config.json
  --timeout <seconds>     Action timeout in seconds (1-600)
  --stdin-json            Read JSON action parameters from stdin
  --global, -g            Run using global config only`
				return map[string]any{"ok": true, "usage": usage}, usage, nil
			}
			if err != nil || len(pf.pos) < 2 {
				return nil, "", firstErr(err, errors.New("app run requires <app> and <action>"))
			}
			globalOnly = pf.b("global")
			if globalOnly {
				if err := rejectGlobalRootConflict(pf); err != nil {
					return nil, "", err
				}
			}
			appName, actionName = strings.TrimSpace(pf.arg(0)), strings.TrimSpace(pf.arg(1))
			if len(pf.pos) > 2 {
				callArgs = pf.pos[2:]
			}
		}
		if appName == "" || actionName == "" {
			return nil, "", errors.New("app run requires <app> and <action>")
		}
		metaReg := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, GuardOnly: true})
		canon := metaReg.resolveCanon(appName)
		metaReg.Close()

		var projectRoot, repo, defBranch string
		var cfgApps []core.AppBinding
		appOpts := map[string]any{}
		var projCfg core.ProjectConfig
		projCfgErr := errors.New("global only")
		if !globalOnly {
			projectRoot = resolveRootArg(pf.s("project-root"), cli.Cwd)
			projCfg, projCfgErr = core.LoadConfig(projectRoot, cli.parseOpts())
		}
		if cfg := projCfg; projCfgErr == nil {
			repo, defBranch, cfgApps = cfg.Repo, cfg.DefaultBranch, cfg.Apps
			for _, b := range cfg.Apps {
				if b.Enabled && (b.App == canon || b.ID == canon || b.App == appName || b.ID == appName) && len(b.Options) > 0 {
					for k, v := range b.Options {
						appOpts[k] = v
					}
					break
				}
			}
		} else if raw, rErr := func() (map[string]any, error) {
			if globalOnly {
				return nil, projCfgErr
			}
			return core.ReadConfigJSON(filepath.Join(projectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
		}(); rErr == nil {
			repo = strings.TrimSpace(strVal(raw["repo"]))
			defBranch = strings.TrimSpace(strVal(raw["default_branch"]))
			if appsMap, ok := raw["apps"].(map[string]any); ok {
				for id, rawEnt := range appsMap {
					ent, ok := rawEnt.(map[string]any)
					if !ok {
						continue
					}
					if en, hasEn := ent["enabled"].(bool); hasEn && !en {
						continue
					}
					ea := firstNonEmptyRT(strings.TrimSpace(strVal(ent["app"])), id)
					if ea == canon || id == canon || ea == appName || id == appName {
						if opts, ok := ent["options"].(map[string]any); ok {
							for k, v := range opts {
								appOpts[k] = v
							}
						}
						break
					}
				}
			}
		}
		globalEnvApps := map[string]bool{}
		if _, gCfg, gErr := ResolveGlobalConfig(cli.Env.HomeDir, nil); gErr == nil {
			gReg := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, GuardOnly: true})
			for _, b := range gCfg.Apps {
				if !b.Enabled {
					continue
				}
				bc := gReg.resolveCanon(b.App)
				if bc != "" {
					globalEnvApps[bc] = true
				}
				if (bc == canon || b.ID == canon || b.App == appName || b.ID == appName) && len(b.Options) > 0 {
					globalWins := globalOnly || slices.Contains(b.Provides, "guard") || len(appOpts) == 0
					for k, v := range b.Options {
						if globalWins {
							appOpts[k] = v
						} else if _, exists := appOpts[k]; !exists {
							appOpts[k] = v
						}
					}
				}
			}
			gReg.Close()
		}
		clampTimeout := func(sec int) time.Duration {
			if sec < 1 {
				sec = 1
			} else if sec > 600 {
				sec = 600
			}
			return time.Duration(sec) * time.Second
		}
		timeout := DefaultAppTimeout
		if mf, mErr := LoadVerifiedAppManifest(cli.Env.HomeDir, canon, nil); mErr == nil {
			if sec, ok := asIntStrict(mf["action_timeout_sec"]); ok && sec > 0 {
				timeout = clampTimeout(sec)
			}
		}
		if actionReq != nil && actionReq.Timeout > 0 {
			timeout = actionReq.Timeout
		} else if rawTO := strings.TrimSpace(pf.s("timeout")); rawTO != "" {
			sec, pErr := strconv.Atoi(rawTO)
			if pErr != nil || sec <= 0 {
				return nil, "", fmt.Errorf("invalid --timeout %q: must be positive integer seconds", rawTO)
			}
			timeout = clampTimeout(sec)
		}
		var stdinParams map[string]any
		if actionReq != nil {
			stdinParams = actionReq.Params
		} else if pf.b("stdin-json") {
			stdinParams, err = readStdinJSON(cli.Stdin)
			if err != nil {
				return nil, "", err
			}
		}
		reg := NewAppRegistry(AppRegistryOptions{
			HomeDir:       cli.Env.HomeDir,
			ProjectRoot:   projectRoot,
			Repo:          repo,
			DefaultBranch: defBranch,
			StateDir:      cli.Env.StateDir,
			Timeout:       timeout,
			GlobalEnvApps: globalEnvApps,
			Apps:          cfgApps,
		})
		defer reg.Close()
		proc, err := reg.Host().Process(canon, appOpts)
		if err != nil {
			return nil, "", err
		}
		ro := true
		if actions, aErr := resolveProcActions(proc, actionName); aErr == nil {
			if meta, ok := actions[actionName].(map[string]any); ok {
				if v, hasRO := meta["read_only"].(bool); hasRO {
					ro = v
				}
			}
		}
		fg, _ := reg.Forge()
		ev := core.StageHookEvent{
			ProjectRoot: projectRoot,
			Repo:        repo,
			BaseBranch:  defBranch,
			ReadOnly:    ro,
			Forge:       fg,
			Options:     appOpts,
		}
		reqParams := map[string]any{
			"action":  actionName,
			"options": appOpts,
			"event": map[string]any{
				"project_root":   projectRoot,
				"cwd":            cli.Cwd,
				"repo":           repo,
				"default_branch": defBranch,
				"state_dir":      cli.Env.StateDir,
				"read_only":      ro,
				"options":        appOpts,
			},
		}
		if len(stdinParams) > 0 {
			reqParams["params"] = stdinParams
		}
		if len(callArgs) > 0 {
			reqParams["args"] = callArgs
		}
		res, err := proc.Call(ctx, "action.run", reqParams, CallOptions{Timeout: timeout, CallbackHandler: buildHookCallback(ev, fg)})
		if err != nil {
			return nil, "", err
		}
		pay := map[string]any{"ok": true, "app": canon, "action": actionName, "result": res}
		if rm, ok := res.(map[string]any); ok {
			if okVal, hasOK := rm["ok"].(bool); hasOK && !okVal {
				pay["ok"] = false
			}
		}
		return pay, fmt.Sprintf("%s:%s ok", canon, actionName), nil
	case "list":
		if _, err := parseSubFlags("app list", args[1:], "project-root", ""); err != nil {
			return nil, "", err
		}
		return listAppsPayload(cli.Env.HomeDir)
	}
	return nil, "", fmt.Errorf("unknown app action %q", args[0])
}

func runAppSourceSub(cli CLIContext, args []string) (map[string]any, string, error) {
	if len(args) == 0 {
		return nil, "", errors.New("app source requires action: add|remove|list")
	}
	switch args[0] {
	case "add":
		pf, err := parseSubFlags("app source add", args[1:], "name ref=main", "")
		if err != nil || len(pf.pos) != 1 {
			return nil, "", firstErr(err, errors.New("app source add requires url"))
		}
		spec, err := AddSource(cli.Env.HomeDir, pf.arg(0), pf.s("name"), pf.s("ref"))
		return map[string]any{"ok": true, "source": spec}, "ok", err
	case "list":
		srcs, err := ListSources(cli.Env.HomeDir)
		return map[string]any{"ok": true, "sources": srcs}, "ok", err
	case "remove":
		pf, err := parseSubFlags("app source remove", args[1:], "", "")
		if err != nil || len(pf.pos) != 1 {
			return nil, "", firstErr(err, errors.New("app source remove requires name"))
		}
		removed, err := RemoveSource(cli.Env.HomeDir, pf.arg(0))
		return map[string]any{"ok": true, "removed": removed}, "ok", err
	}
	return nil, "", fmt.Errorf("unknown app source action %q", args[0])
}

func listAppsPayload(homeDir string) (map[string]any, string, error) {
	installed, err := ListApps(homeDir)
	if err != nil {
		return nil, "", err
	}
	snap, err := ReadAppsLockSnapshot(homeDir)
	if err != nil {
		return nil, "", err
	}
	lk := snap.RawClone()
	apps, harnesses, lines := make([]map[string]any, 0, len(installed)), []string{}, []string{}
	for _, info := range installed {
		mf := map[string]any{}
		if ad, aErr := snap.AppDir(info.Name); aErr == nil && ad != "" {
			if b, err := os.ReadFile(filepath.Join(ad, "app.json")); err == nil {
				_ = json.Unmarshal(b, &mf)
			}
		}
		src, srcType := firstNonEmptyRT(info.Source, "official"), "private"
		if src == "local" || src == "official" {
			srcType = src
		}
		roles := append([]string{}, asStrSliceRT(mf["provides"])...)
		if slices.Contains(roles, "harness") {
			harnesses = append(harnesses, info.Name)
		}
		actions := []string{}
		if am, ok := mf["actions"].(map[string]any); ok {
			for k := range am {
				actions = append(actions, k)
			}
			sort.Strings(actions)
		}
		apps = append(apps, map[string]any{"name": info.Name, "source": src, "source_type": srcType, "version": info.Version, "roles": roles, "actions": actions, "description": strVal(mf["summary"])})
		lines = append(lines, fmt.Sprintf("%s\t[%s]\t%s\t%s", info.Name, src, info.Version, firstNonEmptyRT(strings.Join(roles, ","), "-")))
	}
	providers := []string{}
	if presetsMap, ok := lk["presets"].(map[string]any); ok {
		for k := range presetsMap {
			if p, _, ok := strings.Cut(k, "/"); ok && !slices.Contains(providers, p) {
				providers = append(providers, p)
			}
		}
		sort.Strings(providers)
	}
	return map[string]any{"ok": true, "apps": apps, "preset_providers": providers, "harnesses": harnesses}, firstNonEmptyRT(strings.Join(lines, "\n"), "no apps installed"), nil
}

func runPresetSub(ctx context.Context, cli CLIContext, args []string) (map[string]any, string, error) {
	if len(args) == 0 {
		return nil, "", errors.New("preset requires action: import|update|list|export|remove")
	}
	switch args[0] {
	case "list":
		pf, err := parseSubFlags("preset list", args[1:], "", "all")
		if err != nil {
			return nil, "", err
		}
		ps, err := ListPresets(cli.Env.HomeDir)
		if err != nil {
			return nil, "", err
		}
		if !pf.b("all") {
			filtered := make([]InstalledPresetInfo, 0, len(ps))
			for _, p := range ps {
				if p.PresetType != "project" {
					filtered = append(filtered, p)
				}
			}
			ps = filtered
		}
		refs := make([]string, 0, len(ps))
		for _, p := range ps {
			if p.Ref != "" {
				refs = append(refs, p.Ref)
			}
		}
		return map[string]any{"ok": true, "presets": ps}, firstNonEmptyRT(strings.Join(refs, "\n"), "no presets installed"), nil
	case "import":
		pf, err := parseSubFlags("preset import", args[1:], "name", "")
		if err != nil || len(pf.pos) != 1 {
			return nil, "", firstErr(err, errors.New("preset import requires file"))
		}
		info, err := ImportLocalPreset(cli.Env.HomeDir, pf.arg(0), pf.s("name"))
		return map[string]any{"ok": true, "preset": info}, "ok", err
	case "update":
		pf, err := parseSubFlags("preset update", args[1:], "source", "offline")
		if err != nil {
			return nil, "", err
		}
		netCfg := cli.Net
		netCfg.Offline = netCfg.Offline || pf.b("offline")
		upRes, err := UpdatePresets(cli.Env.HomeDir, UpdatePresetsOptions{Ref: pf.arg(0), SourceName: pf.s("source"), Net: netCfg})
		if err != nil {
			return nil, "", err
		}
		updated := upRes.UpdatedPresets
		if len(updated) > 0 || len(upRes.RemovedPresets) > 0 {
			_, _ = SyncGlobalRules(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()})
			_, _ = SyncKnownProjects(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()})
		}
		lines := make([]string, len(updated))
		for i, u := range updated {
			lines[i] = fmt.Sprintf("%s\t%s", u.Ref, u.Version)
		}
		return map[string]any{"ok": true, "updated": updated, "removed": upRes.RemovedPresets, "skipped_incompatible": upRes.SkippedIncompatible}, firstNonEmptyRT(strings.Join(lines, "\n"), "no presets updated"), nil
	case "export":
		pf, err := parseSubFlags("preset export", args[1:], "output o", "dir")
		dst := firstNonEmptyRT(pf.s("output"), pf.s("o"))
		if err != nil || len(pf.pos) != 1 || dst == "" {
			return nil, "", firstErr(err, errors.New("preset export requires ref and -o/--output"))
		}
		if pf.b("dir") {
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return nil, "", err
			}
		}
		written, err := ExportPreset(cli.Env.HomeDir, pf.arg(0), dst)
		return map[string]any{"ok": true, "path": written}, "ok", err
	case "remove":
		pf, err := parseSubFlags("preset remove", args[1:], "", "")
		if err != nil || len(pf.pos) != 1 {
			return nil, "", firstErr(err, errors.New("preset remove requires ref"))
		}
		removed, err := RemovePreset(cli.Env.HomeDir, pf.arg(0))
		return map[string]any{"ok": true, "removed": removed}, "removed " + removed, err
	}
	return nil, "", fmt.Errorf("unknown preset action %q", args[0])
}

func runRulesSub(ctx context.Context, cli CLIContext, args []string) (map[string]any, string, error) {
	if len(args) == 0 || args[0] != "sync" {
		return nil, "", errors.New("rules requires action: sync")
	}
	pf, err := parseSubFlags("rules sync", args[1:], "project-root", "global|g")
	if err != nil {
		return nil, "", err
	}
	if pf.b("global") {
		if err := rejectGlobalRootConflict(pf); err != nil {
			return nil, "", err
		}
		res, err := SyncGlobalRules(ctx, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()})
		if err != nil {
			return nil, "", err
		}
		b, _ := json.Marshal(res)
		var pay map[string]any
		_ = json.Unmarshal(b, &pay)
		return pay, "synced global rules", nil
	}
	rt := resolveRootArg(pf.s("project-root"), cli.Cwd)
	res, err := SyncProjectRules(ctx, rt, SyncRulesOptions{Env: &cli.Env, HarnessSync: cli.harnessSync()})
	if err != nil {
		return nil, "", err
	}
	b, _ := json.Marshal(res)
	var pay map[string]any
	_ = json.Unmarshal(b, &pay)
	return pay, "synced rules for " + rt, nil
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}
