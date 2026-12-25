package main

import (
	"os"

	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/server"
)

func main() {
	os.Exit(runtime.RunCLI(&runtime.CLIContext{
		UIServer: server.RunUI,
	}, os.Args[1:]))
}
