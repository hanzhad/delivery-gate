package runtime

import (
	"context"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// IsNewerVersion reports whether latest is a strictly newer semver tag than current.
func IsNewerVersion(latest, current string) bool {
	return isNewerVersion(latest, current)
}

// InstallGlobalHarness invokes harness.install on a verified global harness app.
func InstallGlobalHarness(ctx context.Context, homeDir, name string, opts map[string]any, elevateSystemPath bool) (any, error) {
	safeName, err := SafeIdentifier(strings.TrimSpace(name))
	if err != nil {
		return nil, mktFromTrust(err)
	}
	mf, err := LoadVerifiedAppManifest(homeDir, safeName, nil)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(asStrSliceRT(mf["provides"]), "harness") {
		return nil, core.NewConfigError("CONFIG_ERROR", "app does not provide harness: "+safeName)
	}
	interceptTools, err := DiscoverGlobalHarnessIntercepts(homeDir)
	if err != nil {
		return nil, err
	}
	params := harnessInstallParams(homeDir, opts, interceptTools)
	if elevateSystemPath {
		params["elevate_system_path"] = true
	}
	tCtx, cancel := context.WithTimeout(ctx, harnessRPCTimeout)
	defer cancel()
	host := NewAppHost(AppHostConfig{
		HomeDir:  homeDir,
		Timeout:  harnessRPCTimeout,
		Resolver: resolveVerifiedApp,
	})
	defer host.Close()
	return host.Call(tCtx, safeName, opts, "harness.install", params, CallOptions{Timeout: harnessRPCTimeout})
}