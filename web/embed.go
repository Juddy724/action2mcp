// Package web embeds the console assets at package-relative paths.
package web

import (
	"embed"
	"io/fs"
)

//go:embed app.js index.html style.css nav-icons.svg
var files embed.FS

// FS is the console file tree.
var FS fs.FS = files
