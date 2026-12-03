package pages

import (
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
}

func newAsset(body []byte, kind string) asset {
	sum := sha256.Sum256(body)
	return asset{body: body, kind: kind, etag: `"` + hex.EncodeToString(sum[:16]) + `"`}
}

// assets are the pages' static files by path. Nothing else is served from
// the binary, and nothing from the disk.
var assets = map[string]asset{
	"/assets/borte.css":               newAsset(web.Style, "text/css; charset=utf-8"),
	"/assets/icons.svg":               newAsset(web.Icons, "image/svg+xml"),
	"/assets/borte.js":                newAsset(web.Script, "text/javascript; charset=utf-8"),
	"/assets/schibsted-grotesk.woff2": newAsset(web.Font, "font/woff2"),
	"/favicon.svg":                    newAsset(web.Icon, "image/svg+xml"),
}

// Routes returns the pages' routes. For now they are the static files;
// every other path is not found.
func Routes() *http.ServeMux {
	mux := http.NewServeMux()
	for path, a := range assets {
		mux.Handle("GET "+path, a)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		plain(w, http.StatusNotFound, "There is no page here.")
	})
	return mux
}

// ServeHTTP serves the file. The browser keeps it but asks each time
// whether it changed, so a new version of Borte is seen at once.
func (a asset) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", a.kind)
	h.Set("Cache-Control", "no-cache")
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
