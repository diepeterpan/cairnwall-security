package web

import "embed"

// Dist holds the compiled React SPA assets.
//
//go:embed all:dist
var Dist embed.FS
