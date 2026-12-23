package runtime

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const cliUsageText = `usage: delivery-gate [--version] [--help] [--json] <command> [args]

Commands:
  <PR>          Evaluate, watch, or merge a pull request
  pr            Evaluate, watch, merge, or open a pull request
  open-pr       Create a pull request from the current branch
  workspace     Acquire, inspect, park, or release a workspace
  config        Inspect or update project gate configuration
  override      Manage scoped gate overrides
  app           Install, register, update, list, run, or remove apps
  preset        Import, export, update, list, or remove presets
  rules         Sync or verify agent rules files
  harness       Inspect harness status or invoke session capabilities
  shell-harness Manage or execute system shell/PATH shims
  init          Initialize a project directory and register it with delivery-gate
  setup         Initialize home directory, default apps, and presets
  doctor        Verify home trust, lockfile, apps, presets, and binary
  update        Update presets, install preset apps, update apps, and sync rules
  upgrade       Check for or install a verified core release
  guard         Evaluate pre-tool or stop-hook guard checks
  mcp           Run the delivery-gate MCP server over stdio
  ui            Run the local Control Plane web UI server
`

func isPositiveIntToken(s string) bool {
	if s == "" {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n > 0
}

func sysEnvMapFromRuntimeEnv(rt RuntimeEnv) map[string]string {
	m := map[string]string{}
	if rt.HomeDir != "" {
		m["DELIVERY_GATE_HOME"] = rt.HomeDir
	}
	if rt.StateDir != "" {
		m["PR_GATE_STATE_DIR"] = rt.StateDir
	}
	return m
}

func appendFormatBeforeDoubleDash(args []string, globalJSON bool, globalFormat string) []string {
	var extra []string
	if globalJSON {
		extra = []string{"--json"}
	} else if globalFormat != "" {
		extra = []string{"--format", globalFormat}
	}
	if len(extra) == 0 {
		return append([]string(nil), args...)
	}
	cut := len(args)
	for i, a := range args {
		if a == "--" {
			cut = i
			break
		}
	}
	out := make([]string, 0, len(args)+len(extra))
	out = append(out, args[:cut]...)
	out = append(out, extra...)
	out = append(out, args[cut:]...)
	return out
}

func emitTopHelp(w io.Writer) int {
	_, _ = io.WriteString(w, cliUsageText)
	return 0
}

// RunCLI dispatches top-level delivery-gate flags, positional PR numbers, and subcommands.
func RunCLI(c *CLIContext, args []string) int {
	nc := c.normalized()
	if len(args) == 0 {
		return emitTopHelp(nc.Stdout)
	}

	// Extract leading global flags (--version/-v, --help/-h, --json, --format) before subcommand.
	var globalFormat string
	var globalJSON bool
	idx := 0
	for idx < len(args) {
		a := args[idx]
		switch {
		case a == "--version" || a == "-v":
			asJSON := globalJSON || strings.EqualFold(globalFormat, "json")
			for _, rem := range args[idx+1:] {
				if rem == "--json" || rem == "--format=json" {
					asJSON = true
				}
			}
			if asJSON {
				sysWriteJSON(nc.Stdout, map[string]any{"ok": true, "version": Version})
			} else {
				_, _ = fmt.Fprintf(nc.Stdout, "delivery-gate %s\n", Version)
			}
			return 0
		case a == "--help" || a == "-h":
			return emitTopHelp(nc.Stdout)
		case a == "--json":
			globalJSON = true
			globalFormat = "json"
			idx++
		case a == "--format" && idx+1 < len(args):
			globalFormat = args[idx+1]
			idx += 2
		case strings.HasPrefix(a, "--format="):
			globalFormat = strings.TrimPrefix(a, "--format=")
			idx++
		default:
			goto dispatch
		}
	}

dispatch:
	if idx >= len(args) {
		return emitTopHelp(nc.Stdout)
	}
	sub := args[idx]
	rest := append([]string(nil), args[idx+1:]...)

	// Positional PR number or --pr flag dispatches to RunPRGateCLI.
	if isPositiveIntToken(sub) || sub == "--pr" || strings.HasPrefix(sub, "--pr=") {
		return RunPRGateCLI(&nc, appendFormatBeforeDoubleDash(args[idx:], globalJSON, globalFormat))
	}

	sysArgs := appendFormatBeforeDoubleDash(rest, globalJSON, globalFormat)
	sysOpts := SysCLIOptions{
		Env:            sysEnvMapFromRuntimeEnv(nc.Env),
		CurrentVersion: Version,
		Net:              nc.Net,
		OnBinaryUpgraded: nc.OnBinaryUpgraded,
	}

	switch sub {
	case "config", "override", "app", "preset", "rules":
		return RunAdminSubcommand(context.Background(), &nc, sub, rest, globalFormat)
	case "init":
		return RunInitCLI(context.Background(), &nc, sysArgs)
	case "setup":
		return RunSetupCLI(sysArgs, nc.Stdout, nc.Stderr, sysOpts)
	case "doctor":
		return RunDoctorCLI(sysArgs, nc.Stdout, nc.Stderr, sysOpts)
	case "update":
		return RunUpdateCLI(context.Background(), &nc, sysArgs)
	case "upgrade":
		return RunUpgradeCLI(sysArgs, nc.Stdout, nc.Stderr, sysOpts)
	case "guard":
		return RunGuardCLI(context.Background(), &nc, sysArgs)
	case "harness":
		return RunHarnessCLI(context.Background(), &nc, sysArgs)
	case "shell-harness":
		if nc.ShellHarness != nil {
			shArgs := sysArgs
			if len(rest) > 0 && rest[0] == "exec" {
				shArgs = rest
			}
			return nc.ShellHarness(context.Background(), &nc, shArgs)
		}
		return 2
	case "mcp":
		return RunMCPCLI(context.Background(), &nc, rest)
	case "ui", "serve":
		if nc.UIServer != nil {
			return nc.UIServer(context.Background(), &nc, rest)
		}
		return 2
	case "pr":
		if len(rest) > 0 && (rest[0] == "open" || rest[0] == "create") {
			return RunOpenPRCLI(&nc, sysArgs[1:])
		}
		return RunPRGateCLI(&nc, sysArgs)
	case "open-pr":
		return RunOpenPRCLI(&nc, sysArgs)
	case "workspace":
		return RunWorkspaceCLI(&nc, sysArgs)
	case "acquire", "release":
		return RunWorkspaceCLI(&nc, append([]string{sub}, sysArgs...))
	default:
		asJSON := globalJSON || strings.EqualFold(globalFormat, "json")
		for _, r := range rest {
			if r == "--json" || r == "--format=json" {
				asJSON = true
			}
		}
		msg := fmt.Sprintf("unknown command %q", sub)
		if asJSON {
			sysWriteJSON(nc.Stdout, map[string]any{"ok": false, "code": "INVALID_ARGS", "error": msg})
		} else {
			_, _ = fmt.Fprintf(nc.Stderr, "error: %s\n", msg)
		}
		return 2
	}
}
