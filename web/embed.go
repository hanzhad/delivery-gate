package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

// DistFS returns the embedded static frontend filesystem rooted at dist/.
func DistFS() fs.FS { sub, _ := fs.Sub(distFS, "dist"); return sub }
