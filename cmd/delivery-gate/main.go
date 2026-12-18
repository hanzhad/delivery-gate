package main

import (
	"os"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func main() {
	os.Exit(runtime.RunCLI(nil, os.Args[1:]))
}
