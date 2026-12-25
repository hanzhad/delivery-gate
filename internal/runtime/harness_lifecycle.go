package runtime

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func resolveDeliveryGateBin(homeDir string) string {
	binName := "delivery-gate"
	if goruntime.GOOS == "windows" {
		binName = "delivery-gate.exe"
	}
	if strings.TrimSpace(homeDir) != "" {
		cand := filepath.Join(homeDir, "bin", binName)
		if st, err := os.Stat(cand); err == nil && st.Mode().IsRegular() {
			return cand
		}
	}
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		return exe
	}
	return binName
}

func harnessInstallParams(homeDir string, opts map[string]any, interceptTools []string) map[string]any {
	optCopy := map[string]any{}
	if len(opts) > 0 {
		maps.Copy(optCopy, opts)
	}
	tools := []string{}
	if len(interceptTools) > 0 {
		tools = append(tools, interceptTools...)
	}
	return map[string]any{
		"scope":             "global",
		"options":           optCopy,
		"delivery_gate_bin": resolveDeliveryGateBin(homeDir),
		"os_name":           goruntime.GOOS,
		"intercept_tools":   tools,
	}
}

func harnessUninstallParams(opts map[string]any) map[string]any {
	optCopy := map[string]any{}
	if len(opts) > 0 {
		maps.Copy(optCopy, opts)
	}
	return map[string]any{
		"scope":   "global",
		"options": optCopy,
	}
}

// ReconcileGlobalHarnesses reconciles enabled global harness apps between prevApps and nextApps.
// It calls harness.install for each enabled harness in nextApps and harness.uninstall for each
// previously enabled harness that is disabled or removed in nextApps.
func ReconcileGlobalHarnesses(ctx context.Context, homeDir string, prevApps, nextApps []core.AppBinding) error {
	enabledNext := map[string]core.AppBinding{}
	var nextOrder []string
	for _, b := range nextApps {
		if !b.Enabled || !slices.Contains(b.Provides, "harness") {
			continue
		}
		name := strings.TrimSpace(firstNonEmptyRT(b.App, b.ID))
		if name == "" {
			continue
		}
		if _, exists := enabledNext[name]; !exists {
			nextOrder = append(nextOrder, name)
		}
		enabledNext[name] = b
	}

	enabledPrev := map[string]core.AppBinding{}
	var prevOrder []string
	for _, b := range prevApps {
		if !b.Enabled || !slices.Contains(b.Provides, "harness") {
			continue
		}
		name := strings.TrimSpace(firstNonEmptyRT(b.App, b.ID))
		if name == "" {
			continue
		}
		if _, exists := enabledPrev[name]; !exists {
			prevOrder = append(prevOrder, name)
		}
		enabledPrev[name] = b
	}

	if len(nextOrder) == 0 && len(prevOrder) == 0 {
		return nil
	}

	interceptTools, err := DiscoverGlobalHarnessIntercepts(homeDir)
	if err != nil {
		return err
	}

	tCtx, cancel := context.WithTimeout(ctx, harnessRPCTimeout)
	defer cancel()
	host := NewAppHost(AppHostConfig{
		HomeDir:  homeDir,
		Timeout:  harnessRPCTimeout,
		Resolver: resolveVerifiedApp,
	})
	defer host.Close()

	var errs []error
	for _, name := range nextOrder {
		b := enabledNext[name]
		params := harnessInstallParams(homeDir, b.Options, interceptTools)
		if _, callErr := host.Call(tCtx, name, b.Options, "harness.install", params, CallOptions{Timeout: harnessRPCTimeout}); callErr != nil {
			errs = append(errs, callErr)
		}
	}
	for _, name := range prevOrder {
		if _, stillEnabled := enabledNext[name]; stillEnabled {
			continue
		}
		b := enabledPrev[name]
		params := harnessUninstallParams(b.Options)
		if _, callErr := host.Call(tCtx, name, b.Options, "harness.uninstall", params, CallOptions{Timeout: harnessRPCTimeout}); callErr != nil {
			errs = append(errs, callErr)
		}
	}
	return errors.Join(errs...)
}
