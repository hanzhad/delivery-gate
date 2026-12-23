package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/hanzhad/delivery-gate/internal/server"
)

type desktopHost struct {
	mu     sync.Mutex
	appCtx context.Context
}

func (h *desktopHost) setContext(ctx context.Context) {
	h.mu.Lock()
	h.appCtx = ctx
	h.mu.Unlock()
}

func (h *desktopHost) getContext() context.Context {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.appCtx
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("delivery-gate-desktop", flag.ContinueOnError)
	flags.SetOutput(stderr)
	installShortcut := flags.Bool("install-shortcut", false, "Create Windows Start Menu shortcut for Delivery Gate")
	removeShortcut := flags.Bool("remove-shortcut", false, "Remove Windows Start Menu shortcut for Delivery Gate")

	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if *installShortcut && *removeShortcut {
		_, _ = fmt.Fprintln(stderr, "error: --install-shortcut and --remove-shortcut cannot be used together")
		return 2
	}
	if *installShortcut {
		lnkPath, err := installStartMenuShortcut("")
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "installed Start Menu shortcut: %s\n", lnkPath)
		return 0
	}
	if *removeShortcut {
		lnkPath, err := removeStartMenuShortcut()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "removed Start Menu shortcut: %s\n", lnkPath)
		return 0
	}

	host := &desktopHost{}
	srv, err := server.New(server.Options{
		PickDirectory: func(ctx context.Context) (string, error) {
			return pickDirectory(host, ctx)
		},
		RelaunchFn: newRelaunchFn(host),
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: initialize server: %v\n", err)
		return 1
	}
	if err := runDesktop(srv, host); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}