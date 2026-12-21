//go:build windows

package main

import (
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/hanzhad/delivery-gate/internal/server"
)

func runDesktop(srv *server.Server) error {
	return wails.Run(&options.App{
		Title:     "Delivery Gate",
		Width:     1280,
		Height:    820,
		MinWidth:  900,
		MinHeight: 620,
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
