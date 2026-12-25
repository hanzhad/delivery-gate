package runtime

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

const (
	harnessRPCTimeout     = 30 * time.Second
	harnessChainedTimeout = 60 * time.Second
	harnessProbeTimeout   = 5 * time.Second
)

type strListFlag []string

func (f *strListFlag) String() string { return strings.Join(*f, ",") }
func (f *strListFlag) Set(v string) error {
	if s := strings.TrimSpace(v); s != "" {
		*f = append(*f, s)
	}
	return nil
}

func missingCapabilities(required, available []string) []string {
	var missing []string
	for _, c := range required {
		if !slices.Contains(available, c) {
			missing = append(missing, c)
		}
	}
	sort.Strings(missing)
	return missing
}

func resolveHarnessCapabilities(ctx context.Context, homeDir string, lockData map[string]any, hName string) ([]string, []string, error) {
	mf, err := LoadVerifiedAppManifest(homeDir, hName, lockData)
	if err != nil {
		return nil, nil, err
	}
	manifestCaps := toStringSlice(mf["capabilities"])
	appsMap, _ := lockData["apps"].(map[string]any)
	lockEnt, _ := appsMap[hName].(map[string]any)
	if strVal(lockEnt["kind"]) != "artifact" {
		return manifestCaps, nil, nil
	}
	pCtx, cancel := context.WithTimeout(ctx, harnessProbeTimeout)
	defer cancel()
	host := NewAppHost(AppHostConfig{HomeDir: homeDir, Timeout: harnessProbeTimeout, Resolver: resolveVerifiedApp})
	defer host.Close()
	return host.ProbeCapabilities(pCtx, hName, nil)
}

func checkSkillCapabilitiesForHarnesses(ctx context.Context, homeDir string, lockData map[string]any, skillApps, harnesses []string) ([]map[string]any, []string, map[string][]string, map[string][]string, map[string]error) {
	compat := []map[string]any{}
	warnings := []string{}
	hCaps := map[string][]string{}
	hDrift := map[string][]string{}
	hErrs := map[string]error{}
	for _, hName := range harnesses {
		eff, drift, err := resolveHarnessCapabilities(ctx, homeDir, lockData, hName)
		if err != nil {
			hErrs[hName] = err
			continue
		}
		hCaps[hName] = eff
		if len(drift) > 0 {
			hDrift[hName] = drift
		}
	}
	for _, appName := range skillApps {
		mf, err := LoadVerifiedAppManifest(homeDir, appName, lockData)
		if err != nil {
			continue
		}
		reqCaps := toStringSlice(mf["requires_capabilities"])
		if len(reqCaps) == 0 {
			continue
		}
		for _, hName := range harnesses {
			if _, failed := hErrs[hName]; failed {
				continue
			}
			miss := missingCapabilities(reqCaps, hCaps[hName])
			compat = append(compat, map[string]any{
				"skill": appName, "harness": hName, "compatible": len(miss) == 0, "missing_capabilities": miss,
			})
			if len(miss) > 0 {
				warnings = append(warnings, fmt.Sprintf("skipped %s for %s: missing capability %s", appName, hName, strings.Join(miss, ", ")))
			}
		}
	}
	return compat, warnings, hCaps, hDrift, hErrs
}

func filterRulesForHarness(homeDir string, lockData map[string]any, hName string, effCaps []string, rules []RuleDoc, activeApps []string) ([]RuleDoc, []string, []string) {
	var filtered []RuleDoc
	var warnings []string
	skippedApps := map[string]bool{}
	for _, r := range rules {
		if skippedApps[r.App] {
			continue
		}
		if mf, err := LoadVerifiedAppManifest(homeDir, r.App, lockData); err == nil {
			if reqCaps := toStringSlice(mf["requires_capabilities"]); len(reqCaps) > 0 {
				if miss := missingCapabilities(reqCaps, effCaps); len(miss) > 0 {
					skippedApps[r.App] = true
					warnings = append(warnings, fmt.Sprintf("skipped %s for %s: missing capability %s", r.App, hName, strings.Join(miss, ", ")))
					continue
				}
			}
		}
		filtered = append(filtered, r)
	}
	var filteredActive []string
	for _, a := range activeApps {
		if !skippedApps[a] {
			filteredActive = append(filteredActive, a)
		}
	}
	return filtered, filteredActive, warnings
}

func resolveHarnessOptions(cli CLIContext, hName string) map[string]any {
	opts := map[string]any{}
	if _, gCfg, err := ResolveGlobalConfig(cli.Env.HomeDir, nil); err == nil {
		for _, b := range gCfg.Apps {
			if b.Enabled && b.App == hName {
				maps.Copy(opts, b.Options)
			}
		}
	}
	if root, ok := core.FindProjectRoot(cli.Cwd); ok && root != "" {
		if pCfg, err := core.LoadConfig(root, cli.parseOpts()); err == nil {
			for _, b := range pCfg.Apps {
				if b.Enabled && b.App == hName {
					maps.Copy(opts, b.Options)
				}
			}
		}
	}
	return opts
}

func selectHarnessForCapabilities(ctx context.Context, homeDir, explicit string, requiredCaps []string) (string, error) {
	lockData, err := ReadAppsLock(homeDir)
	if err != nil {
		return "", err
	}
	hc, _ := LoadHomeConfig(homeDir)
	harnesses, err := installedHarnesses(homeDir, lockData, hc.Harnesses)
	if err != nil {
		return "", err
	}
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		if !slices.Contains(harnesses, explicit) {
			return "", newAppHostError("harness not installed: "+explicit, "NOT_FOUND", explicit, "", nil)
		}
		eff, _, err := resolveHarnessCapabilities(ctx, homeDir, lockData, explicit)
		if err != nil {
			return "", err
		}
		if miss := missingCapabilities(requiredCaps, eff); len(miss) > 0 {
			return "", newAppHostError(fmt.Sprintf("harness %q lacks required capability %s", explicit, strings.Join(miss, ", ")), "UNSUPPORTED_CAPABILITY", explicit, "", nil)
		}
		return explicit, nil
	}
	var matches []string
	var probeErr error
	for _, hName := range harnesses {
		eff, _, err := resolveHarnessCapabilities(ctx, homeDir, lockData, hName)
		if err != nil {
			if probeErr == nil {
				probeErr = err
			}
			continue
		}
		if len(missingCapabilities(requiredCaps, eff)) == 0 {
			matches = append(matches, hName)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) == 0 {
		if probeErr != nil {
			return "", probeErr
		}
		return "", newAppHostError(fmt.Sprintf("no installed harness supports required capabilities %v", requiredCaps), "UNSUPPORTED_CAPABILITY", "", "", nil)
	}
	return "", newAppHostError(fmt.Sprintf("multiple harnesses support required capabilities %v: %s (specify --harness)", requiredCaps, strings.Join(matches, ", ")), "INVALID", "", "", nil)
}

// RunHarnessCLI handles `delivery-gate harness {status,install,uninstall,transcript,spawn-session}`.
func RunHarnessCLI(ctx context.Context, c *CLIContext, args []string) int {
	cli := c.normalized()
	format, rem, err := extractCLIFormat(args, "text")
	if err != nil || len(rem) == 0 {
		return emitCLI(cli, format, map[string]any{"ok": false, "code": "ERROR", "error": firstErr(err, errors.New("harness requires action: status|install|uninstall|transcript|spawn-session")).Error()}, 1, "")
	}
	sub, rest := rem[0], rem[1:]
	pay, txt, err := runHarnessSub(ctx, cli, sub, rest)
	if err != nil {
		code, msg := cliErrCodeAndMsg(err)
		return emitCLI(cli, format, map[string]any{"ok": false, "code": code, "error": msg}, 1, "")
	}
	return emitCLI(cli, format, pay, 0, txt)
}

func runHarnessSub(ctx context.Context, cli CLIContext, sub string, args []string) (map[string]any, string, error) {
	fs := flag.NewFlagSet("harness "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	harnessFlag := fs.String("harness", "", "")
	stdinJSON := fs.Bool("stdin-json", false, "")

	switch sub {
	case "status":
		if err := fs.Parse(args); err != nil {
			return nil, "", err
		}
		hName, err := selectHarnessForCapabilities(ctx, cli.Env.HomeDir, *harnessFlag, nil)
		if err != nil {
			return nil, "", err
		}
		tCtx, cancel := context.WithTimeout(ctx, harnessRPCTimeout)
		defer cancel()
		host := NewAppHost(AppHostConfig{HomeDir: cli.Env.HomeDir, ProjectRoot: cli.Cwd, StateDir: cli.Env.StateDir, Timeout: harnessRPCTimeout, Resolver: resolveVerifiedApp})
		defer host.Close()
		res, err := host.Call(tCtx, hName, resolveHarnessOptions(cli, hName), "harness.status", map[string]any{}, CallOptions{Timeout: harnessRPCTimeout})
		if err != nil {
			return nil, "", err
		}
		return map[string]any{"ok": true, "harness": hName, "result": res}, "ok", nil

	case "install":
		if err := fs.Parse(args); err != nil {
			return nil, "", err
		}
		hName, err := selectHarnessForCapabilities(ctx, cli.Env.HomeDir, *harnessFlag, nil)
		if err != nil {
			return nil, "", err
		}
		interceptTools, err := DiscoverGlobalHarnessIntercepts(cli.Env.HomeDir)
		if err != nil {
			return nil, "", err
		}
		hOpts := resolveHarnessOptions(cli, hName)
		params := harnessInstallParams(cli.Env.HomeDir, hOpts, interceptTools)
		if *stdinJSON {
			extra, err := readStdinJSON(cli.Stdin)
			if err != nil {
				return nil, "", err
			}
			maps.Copy(params, extra)
		}
		tCtx, cancel := context.WithTimeout(ctx, harnessRPCTimeout)
		defer cancel()
		host := NewAppHost(AppHostConfig{HomeDir: cli.Env.HomeDir, ProjectRoot: cli.Cwd, StateDir: cli.Env.StateDir, Timeout: harnessRPCTimeout, Resolver: resolveVerifiedApp})
		defer host.Close()
		res, err := host.Call(tCtx, hName, hOpts, "harness.install", params, CallOptions{Timeout: harnessRPCTimeout})
		if err != nil {
			return nil, "", err
		}
		return map[string]any{"ok": true, "harness": hName, "result": res}, "ok", nil

	case "uninstall":
		if err := fs.Parse(args); err != nil {
			return nil, "", err
		}
		hName, err := selectHarnessForCapabilities(ctx, cli.Env.HomeDir, *harnessFlag, nil)
		if err != nil {
			return nil, "", err
		}
		hOpts := resolveHarnessOptions(cli, hName)
		params := harnessUninstallParams(hOpts)
		if *stdinJSON {
			extra, err := readStdinJSON(cli.Stdin)
			if err != nil {
				return nil, "", err
			}
			maps.Copy(params, extra)
		}
		tCtx, cancel := context.WithTimeout(ctx, harnessRPCTimeout)
		defer cancel()
		host := NewAppHost(AppHostConfig{HomeDir: cli.Env.HomeDir, ProjectRoot: cli.Cwd, StateDir: cli.Env.StateDir, Timeout: harnessRPCTimeout, Resolver: resolveVerifiedApp})
		defer host.Close()
		res, err := host.Call(tCtx, hName, hOpts, "harness.uninstall", params, CallOptions{Timeout: harnessRPCTimeout})
		if err != nil {
			return nil, "", err
		}
		return map[string]any{"ok": true, "harness": hName, "result": res}, "ok", nil

	case "transcript":
		sessionID := fs.String("session-id", "", "")
		inputPath := fs.String("input-path", "", "")
		outPath := fs.String("out", "", "")
		outName := fs.String("out-name", "", "")
		maxBytes := fs.Int("max-bytes", 0, "")
		maxAsst := fs.Int("max-assistant-chars", 0, "")
		noWrite := fs.Bool("no-write", false, "")
		exclAsst := fs.Bool("exclude-assistant", false, "")
		if err := fs.Parse(args); err != nil {
			return nil, "", err
		}
		params := map[string]any{}
		if *stdinJSON {
			var err error
			if params, err = readStdinJSON(cli.Stdin); err != nil {
				return nil, "", err
			}
		}
		if *sessionID != "" {
			params["session_id"] = *sessionID
		}
		if *inputPath != "" {
			params["input_path"] = *inputPath
		}
		if *outPath != "" {
			params["output_path"] = *outPath
		}
		if *outName != "" {
			params["output_filename"] = *outName
		}
		if *maxBytes > 0 {
			params["max_output_bytes"] = *maxBytes
		}
		if *maxAsst > 0 {
			params["max_assistant_turn_chars"] = *maxAsst
		}
		if *noWrite {
			params["no_write"] = true
		}
		if *exclAsst {
			params["exclude_assistant"] = true
		}
		hName, err := selectHarnessForCapabilities(ctx, cli.Env.HomeDir, *harnessFlag, []string{"session_transcript"})
		if err != nil {
			return nil, "", err
		}
		hOpts := resolveHarnessOptions(cli, hName)
		if _, has := params["options"]; !has && len(hOpts) > 0 {
			params["options"] = hOpts
		}
		tCtx, cancel := context.WithTimeout(ctx, harnessRPCTimeout)
		defer cancel()
		host := NewAppHost(AppHostConfig{HomeDir: cli.Env.HomeDir, ProjectRoot: cli.Cwd, StateDir: cli.Env.StateDir, Timeout: harnessRPCTimeout, Resolver: resolveVerifiedApp})
		defer host.Close()
		res, err := host.Call(tCtx, hName, hOpts, "harness.session_transcript", params, CallOptions{Timeout: harnessRPCTimeout})
		if err != nil {
			return nil, "", err
		}
		return map[string]any{"ok": true, "harness": hName, "result": res}, "ok", nil

	case "spawn-session":
		title := fs.String("title", "", "")
		modelTier := fs.String("model-tier", "", "")
		model := fs.String("model", "", "")
		prompt := fs.String("prompt", "", "")
		promptStdin := fs.Bool("prompt-stdin", false, "")
		projectID := fs.String("project-id", "", "")
		envID := fs.String("environment-id", "", "")
		wsHint := fs.String("workspace-hint", "", "")
		parentSID := fs.String("parent-session-id", "", "")
		fromTx := fs.Bool("from-transcript", false, "")
		sessionID := fs.String("session-id", "", "")
		outName := fs.String("out-name", "", "")
		outPath := fs.String("out", "", "")
		var tags, attachments strListFlag
		fs.Var(&tags, "tag", "")
		fs.Var(&attachments, "attach", "")
		if err := fs.Parse(args); err != nil {
			return nil, "", err
		}
		params := map[string]any{}
		if *stdinJSON {
			var err error
			if params, err = readStdinJSON(cli.Stdin); err != nil {
				return nil, "", err
			}
		} else if *promptStdin {
			b, err := io.ReadAll(cli.Stdin)
			if err != nil {
				return nil, "", err
			}
			params["prompt"] = string(b)
		}
		for k, v := range map[string]string{
			"title": *title, "model_tier": *modelTier, "model": *model, "prompt": *prompt,
			"project_id": *projectID, "environment_id": *envID, "workspace_hint": *wsHint, "parent_session_id": *parentSID,
		} {
			if v != "" {
				params[k] = v
			}
		}
		if len(tags) > 0 {
			params["tags"] = []string(tags)
		}
		attList := append(toStringSlice(params["attachments"]), []string(attachments)...)
		reqCaps := []string{"session_spawn"}
		totalTimeout := harnessRPCTimeout
		if *fromTx {
			reqCaps = []string{"session_transcript", "session_spawn"}
			totalTimeout = harnessChainedTimeout
		}
		hName, err := selectHarnessForCapabilities(ctx, cli.Env.HomeDir, *harnessFlag, reqCaps)
		if err != nil {
			return nil, "", err
		}
		hOpts := resolveHarnessOptions(cli, hName)
		tCtx, cancel := context.WithTimeout(ctx, totalTimeout)
		defer cancel()
		host := NewAppHost(AppHostConfig{HomeDir: cli.Env.HomeDir, ProjectRoot: cli.Cwd, StateDir: cli.Env.StateDir, Timeout: harnessRPCTimeout, Resolver: resolveVerifiedApp})
		defer host.Close()
		var txRes any
		if *fromTx {
			txParams := map[string]any{"options": hOpts}
			if *sessionID != "" {
				txParams["session_id"] = *sessionID
			}
			if *outPath != "" {
				txParams["output_path"] = *outPath
			}
			if *outName != "" {
				txParams["output_filename"] = *outName
			}
			txRes, err = host.Call(tCtx, hName, hOpts, "harness.session_transcript", txParams, CallOptions{Timeout: harnessRPCTimeout})
			if err != nil {
				return nil, "", err
			}
			if tm, ok := txRes.(map[string]any); ok {
				if op := strings.TrimSpace(strVal(tm["output_path"])); op != "" {
					attList = append(attList, op)
				}
			}
		}
		if len(attList) > 0 {
			params["attachments"] = attList
		}
		if _, has := params["options"]; !has && len(hOpts) > 0 {
			params["options"] = hOpts
		}
		res, err := host.Call(tCtx, hName, hOpts, "harness.session_spawn", params, CallOptions{Timeout: harnessRPCTimeout})
		if err != nil {
			return nil, "", err
		}
		out := map[string]any{"ok": true, "harness": hName, "result": res}
		if txRes != nil {
			out["transcript"] = txRes
		}
		return out, "ok", nil
	default:
		return nil, "", fmt.Errorf("unknown harness action %q", sub)
	}
}
