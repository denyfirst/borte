package pages

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/denyfirst/borte/web"
)

// asset is one static file of the pages, embedded in the binary.
type asset struct {
	body []byte
	kind string
	etag string
	// v names this body: the pages link the file as its path with
	// "?v=" and v, and a browser keeps what it fetched by that link
	// without asking again.
	v string
}

func newAsset(body []byte, kind string) asset {
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:16])
	return asset{body: body, kind: kind, etag: `"` + h + `"`, v: h[:16]}
}

// The static files' paths.
const (
	stylePath  = "/assets/borte.css"
	iconsPath  = "/assets/icons.svg"
	scriptPath = "/assets/borte.js"
	fontPath   = "/assets/schibsted-grotesk.woff2"
	iconPath   = "/favicon.svg"
)

// assets are the pages' static files by path. Nothing else is served from
// the binary, and nothing from the disk.
//
// The pages link each file by its versioned path, so a browser fetches it
// once per version of Borte: then the font is there when the page first
// draws its text, and a page does not wait for the server to say that a
// file it holds has not changed. The style sheet links the font and the
// script links the icons, so each is rewritten to link the other's
// versioned path before its own version is taken: a new font is a new
// style sheet too.
var assets = func() map[string]asset {
	font := newAsset(web.Font, "font/woff2")
	icons := newAsset(web.Icons, "image/svg+xml")
	return map[string]asset{
		stylePath: newAsset(linking(web.Style, `url("schibsted-grotesk.woff2")`, `url("schibsted-grotesk.woff2?v=`+font.v+`")`),
			"text/css; charset=utf-8"),
		iconsPath: icons,
		scriptPath: newAsset(linking(web.Script, iconsPath+"#", iconsPath+"?v="+icons.v+"#"),
			"text/javascript; charset=utf-8"),
		fontPath: font,
		iconPath: newAsset(web.Icon, "image/svg+xml"),
	}
}()

// linking puts a file's versioned link where the plain one stands. A file
// that no longer holds the plain link stops Borte as it starts, rather than
// leave a page fetching the other file every time.
func linking(body []byte, plain, versioned string) []byte {
	if !bytes.Contains(body, []byte(plain)) {
		panic("a static file no longer links " + plain)
	}
	return bytes.ReplaceAll(body, []byte(plain), []byte(versioned))
}

// versioned is a static file's link in the pages: its path with "?v=" and
// the version of its body. A path that is no static file stops Borte as the
// templates are parsed.
func versioned(path string) string {
	a, ok := assets[path]
	if !ok {
		panic("no static file at " + path)
	}
	return path + "?v=" + a.v
}

// deviceView is the card a device sees at the pages' name when it is no
// person's, or reaches nothing: it is inside the tunnel, at this address,
// and the admin pages open only on an admin's own device. It says only what
// the device itself sent: its tunnel address.
type deviceView struct {
	frame
	Device string
}

// ServeHTTP serves the file. Asked for by its versioned link, it may be
// kept for a year and is not asked for again: a new version of Borte that
// changes it links it anew. Asked for any other way, the browser keeps it
// but asks each time whether it changed.
func (a asset) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", a.kind)
	if r.URL.RawQuery == "v="+a.v {
		h.Set("Cache-Control", "max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	h.Set("ETag", a.etag)
	if r.Header.Get("If-None-Match") == a.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(a.body)
}
