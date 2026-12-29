// Package web embeds the admin console so the router ships as one binary.
package web

import "embed"

//go:embed index.html logo.svg favicon.png
var assets embed.FS

// Asset returns an embedded file, or nil when it does not exist.
func Asset(name string) []byte {
	b, _ := assets.ReadFile(name)
	return b
}

// IndexHTML returns the console page, a template ({{define "index"}}) that the
// portal executes with the signed-in admin's details.
func IndexHTML() []byte { return Asset("index.html") }
