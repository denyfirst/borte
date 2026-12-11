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

// Routes returns the pages' routes: the static files, and at the root the
// card a device sees when it opens the pages' name and is no admin's.
// Every other path is not found. Nothing here reads a session.
func Routes() *http.ServeMux {
	mux := http.NewServeMux()
	for path, a := range assets {
		mux.Handle("GET "+path, a)
	}
	mux.HandleFunc("GET /{$}", devicePage)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		plain(w, http.StatusNotFound, "There is no page here.")
	})
	return mux
}

type deviceView struct {
	frame
	Device string
}

// devicePage answers a device that opened the pages' name here, where the
// resolver sends every device that is no admin's: it is inside the tunnel,
// at this address, and the admin pages open only on an admin's own device.
// It says only what the device itself sent: its tunnel address.
func devicePage(w http.ResponseWriter, r *http.Request) {
	from, ok := peer(r)
	if !ok {
		plain(w, http.StatusBadRequest, "Borte could not tell where this came from.")
		return
	}
	var b bytes.Buffer
	if err := views.ExecuteTemplate(&b, "device", deviceView{frame: frame{Title: "This device", Theme: theme(r)}, Device: from.String()}); err != nil {
		plain(w, http.StatusInternalServerError, "Borte could not draw this page.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b.Bytes())
	}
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
