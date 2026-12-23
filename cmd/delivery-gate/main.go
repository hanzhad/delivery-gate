package main

import (
	"os"

	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/server"
	"github.com/hanzhad/delivery-gate/internal/shellharness"
)

func main() {
	if rc, ok := shellharness.TryMulticall(os.Args[0], os.Args[1:]); ok {
		os.Exit(rc)
	}
	os.Exit(runtime.RunCLI(&runtime.CLIContext{
		UIServer:         server.RunUI,
		ShellHarness:     shellharness.RunShellHarnessCLI,
		OnBinaryUpgraded: shellharness.RefreshShims,
	}, os.Args[1:]))
}