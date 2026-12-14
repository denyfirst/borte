package pages

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// sha16 is the first 16 hex digits of a body's SHA-256: its version.
func sha16(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

// staticLink is a link to a static file, with its version if it has one.
var staticLink = regexp.MustCompile(`(/assets/[a-z0-9.-]+|/favicon\.svg)(\?v=[0-9a-f]*)?`)

// TestThePagesLinkEachStaticFileByItsVersion: every page links the static
// files only by their versioned paths, so a browser fetches each once per
// version of Borte and draws the next page without asking again. The head
// preloads the font before the style sheet that uses it, so the text is
// drawn in it from the start; every icon links the sprite's versioned path.
// Each link answers with the file, to be kept.
func TestThePagesLinkEachStaticFileByItsVersion(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	head := []string{
		`<link rel="icon" href="` + versioned(iconPath) + `">`,
		`<link rel="preload" href="` + versioned(fontPath) + `" as="font" type="font/woff2" crossorigin>`,
		`<link rel="stylesheet" href="` + versioned(stylePath) + `">`,
		`<script src="` + versioned(scriptPath) + `" defer></script>`,
	}
	device := Guard(name, l.devicePages())
	pages := map[string]string{}
	for label, c := range map[string]call{
		"sign-in": {method: http.MethodGet, path: "/sign-in", from: leylaAt},
		"people":  {method: http.MethodGet, path: "/people", from: leylaAt, cookie: w.token},
		"devices": {method: http.MethodGet, path: "/devices", from: leylaAt, cookie: w.token},
		"audit":   {method: http.MethodGet, path: "/audit", from: leylaAt, cookie: w.token},
	} {
		c.raw = true
		res := l.do(c)
		if res.Code != http.StatusOK {
			t.Fatalf("%s: %d", label, res.Code)
		}
		pages[label] = res.Body.String()
	}
	r := httptest.NewRequest(http.MethodGet, "https://"+name+"/", nil)
	r.TLS, r.RemoteAddr = &tls.ConnectionState{ServerName: name}, "10.77.0.99:51234"
	res := httptest.NewRecorder()
	device.ServeHTTP(res, r)
	if res.Code != http.StatusOK {
		t.Fatalf("the device card: %d", res.Code)
	}
	pages["the device card"] = res.Body.String()

	for label, page := range pages {
		at := -1
		for _, want := range head {
			i := strings.Index(page, want)
			if i < 0 {
				t.Errorf("%s lacks %s", label, want)
			}
			if i < at {
				t.Errorf("%s: %s comes too early", label, want)
			}
			at = i
		}
		links := staticLink.FindAllStringSubmatch(page, -1)
		if len(links) < len(head) {
			t.Errorf("%s links %d static files", label, len(links))
		}
		icons := 0
		for _, m := range links {
			if m[0] != versioned(m[1]) {
				t.Errorf("%s links %s, not %s", label, m[0], versioned(m[1]))
			}
			if m[1] == iconsPath {
				icons++
			}
		}
		if label != "the device card" && icons == 0 {
			t.Errorf("%s links no icon", label)
		}
	}
	for _, path := range []string{stylePath, iconsPath, scriptPath, fontPath, iconPath} {
		res := l.do(call{method: http.MethodGet, path: versioned(path), from: leylaAt})
		if res.Code != http.StatusOK || res.Body.String() != string(assets[path].body) ||
			res.Header().Get("Cache-Control") != "max-age=31536000, immutable" {
			t.Errorf("%s: %d, %s", versioned(path), res.Code, res.Header().Get("Cache-Control"))
		}
	}
	// The style sheet loads the font, and the script the icons, by version.
	// The script also asks for the style sheet, by its plain path and with
	// nothing kept, to learn whether Borte still answers: that is no load.
	for _, m := range staticLink.FindAllStringSubmatch(string(assets[stylePath].body)+string(assets[scriptPath].body), -1) {
		if m[1] != stylePath && m[0] != versioned(m[1]) {
			t.Errorf("a static file links %s, not %s", m[0], versioned(m[1]))
		}
	}
}
