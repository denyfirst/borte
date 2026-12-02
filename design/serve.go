//go:build ignore

// Serve shows the mockups on this computer only, under the Content Security
// Policy the admin pages will have (ADR 0007), so a mockup that needs an
// inline style or script breaks here first. The differences are
// frame-ancestors 'self', and frame-src 'self' on frame.html and check.html
// alone, which open the mockups inside themselves.
//
// From the repository's root:
//
//	go run design/serve.go
//
// then open http://localhost:4190/design/reach.html. Add ?theme=dark or
// ?theme=light to choose a scheme, and ?still to stop the animations.
package main

import (
	"log"
	"net/http"
	"time"
)

const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'; " +
	"require-trusted-types-for 'script'; trusted-types borte"

func main() {
	mux := http.NewServeMux()
	mux.Handle("GET /web/", http.StripPrefix("/web/", http.FileServer(http.Dir("web"))))
	mux.Handle("GET /design/", http.StripPrefix("/design/", http.FileServer(http.Dir("design"))))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/design/reach.html", http.StatusFound)
	})
	headers := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			csp := policy
			if r.URL.Path == "/design/frame.html" || r.URL.Path == "/design/check.html" {
				csp += "; frame-src 'self'"
			}
			w.Header().Set("Content-Security-Policy", csp)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
			w.Header().Set("Cache-Control", "no-store")
			h.ServeHTTP(w, r)
		})
	}
	srv := &http.Server{Addr: "127.0.0.1:4190", Handler: headers(mux), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("the mockups are at http://localhost:4190/design/reach.html")
	log.Fatal(srv.ListenAndServe())
}
