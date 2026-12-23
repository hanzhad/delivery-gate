//go:build windows

package main

import (
	"context"
	"errors"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/hanzhad/delivery-gate/internal/server"
)

func pickDirectory(host *desktopHost, _ context.Context) (string, error) {
	appCtx := host.getContext()
	if appCtx == nil {
		return "", errors.New("desktop window context is not ready")
	}
	return wailsruntime.OpenDirectoryDialog(appCtx, wailsruntime.OpenDialogOptions{
		Title: "Select project folder",
	})
}

func runDesktop(srv *server.Server, host *desktopHost) error {
	return wails.Run(&options.App{
		Title:     "Delivery Gate",
		Width:     1280,
		Height:    820,
		MinWidth:  900,
		MinHeight: 620,
		OnStartup: host.setContext,
		AssetServer: &assetserver.Options{
			Handler: wrapWailsHandler(srv.Handler()),
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
		},
	})
}