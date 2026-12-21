// Package web holds what Borte's pages are made of. Everything is embedded in
// the binary and served from it; nothing is loaded from anywhere else.
package web

import "embed"

// Icon is Borte's tab icon: the family's dark square, the name's first letter
// and the stop in Borte blue.
//
//go:embed borte-icon.svg
var Icon []byte

// Style is the pages' one style sheet. Its colours are held by the palette
// tests.
//
//go:embed borte.css
var Style []byte

// Icons are the pages' icons, one SVG symbol each, drawn as shapes only.
//
//go:embed icons.svg
var Icons []byte

// Font is Schibsted Grotesk, the family's typeface, served by Borte itself.
//
//go:embed schibsted-grotesk.woff2
var Font []byte

// Script is the pages' one script: the code boxes, sign-in and sign-out,
// the theme and the menu. It writes text with textContent alone, so the
// Content Security Policy's Trusted Types need no policy.
//
//go:embed borte.js
var Script []byte

// Templates are the admin pages, drawn by html/template.
//
//go:embed templates/*.html
var Templates embed.FS

// Place is the page borte-proxy shows in a web place's stead, in its four
// states, drawn by html/template. It is one document that fetches nothing:
// its style sheet, its font and its icons are inside it.
//
//go:embed place.html
var Place string

// PlaceStyle is Place's style sheet: the rules of Style that Place uses, and
// no others. A test writes it and holds it to Style.
//
//go:embed place.css
var PlaceStyle string
