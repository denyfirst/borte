// Package web holds what Borte's pages are made of. Everything is embedded in
// the binary and served from it; nothing is loaded from anywhere else.
package web

import _ "embed"

// Icon is Borte's tab icon: the family's dark square, the name's first letter
// and the stop in Borte blue.
//
//go:embed borte-icon.svg
var Icon []byte
