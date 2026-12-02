// Package pages serves borted's pages over HTTPS inside the tunnel
// ([ADR 0007]).
//
// The pages are treated as if they were on the internet, because a hostile
// internal page can still drive an admin's browser:
//
//   - TLS 1.3 only, with the hybrid post-quantum X25519MLKEM768 key
//     exchange first and X25519 for browsers without it; a handshake for any
//     name but the pages' own, or for none (an address), is refused;
//   - a request whose Host is not exactly the pages' name gets 421;
//   - every answer carries the Content Security Policy, HSTS and the other
//     headers below, and is not stored unless it is one of the pages'
//     static files;
//   - headers, bodies and time are bounded.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package pages

import (
	"crypto/tls"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// ValidName reports whether name can be the pages' name: a DNS name of at
// least two labels, in small letters, digits and hyphens, with no trailing
// dot. Browsers send the name this way, so the pages compare it exactly.
func ValidName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.ContainsFunc(l, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') }) {
			return false
		}
	}
	// A name of digits and dots alone is an address in disguise.
	return strings.ContainsFunc(name, func(r rune) bool { return r >= 'a' && r <= 'z' })
}

// TLSConfig is the pages' TLS: 1.3 only, hybrid post-quantum first.
// crypto/tls picks the key exchange by its own preference among these,
// which puts X25519MLKEM768 first; TLS 1.3's ciphers are all AEADs.
func TLSConfig(certs *Certificates) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		GetCertificate:   certs.get,
		NextProtos:       []string{"h2", "http/1.1"},
	}
}

// Limits on a request.
const (
	MaxHeader = 16 << 10
	MaxBody   = 64 << 10
)

// NewServer returns the HTTPS server for one of borted's listeners. Its
// errors, such as a refused handshake, go to log.
func NewServer(h http.Handler, certs *Certificates, log *slog.Logger) *http.Server {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	return &http.Server{
		Handler:                      h,
		TLSConfig:                    TLSConfig(certs),
		Protocols:                    &protocols,
		HTTP2:                        &http.HTTP2Config{MaxConcurrentStreams: 64, MaxReadFrameSize: 1 << 14},
		ReadHeaderTimeout:            5 * time.Second,
		ReadTimeout:                  30 * time.Second,
		WriteTimeout:                 30 * time.Second,
		IdleTimeout:                  2 * time.Minute,
		MaxHeaderBytes:               MaxHeader,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

// CSP is the pages' Content Security Policy, exactly as ADR 0007 names it:
// nothing from elsewhere, no inline script or style, no framing, and
// Trusted Types for every script sink.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'; trusted-types borte"

// headers go on every answer, refusals included.
var headers = [][2]string{
	{"Content-Security-Policy", CSP},
	// Every name under the pages' name is a web place, served only over
	// HTTPS (ADR 0006), so the subdomains are held to it too. No preload:
	// the name is the organisation's, not Borte's.
	{"Strict-Transport-Security", "max-age=63072000; includeSubDomains"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
	{"Cross-Origin-Opener-Policy", "same-origin"},
	{"Cross-Origin-Resource-Policy", "same-origin"},
	{"Cross-Origin-Embedder-Policy", "require-corp"},
	{"Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), " +
		"bluetooth=(), display-capture=(), clipboard-read=(), browsing-topics=()"},
	{"X-Frame-Options", "DENY"},
	{"Cache-Control", "no-store"},
}

// methods are the only methods the pages take.
var methods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true}

// Guard wraps the pages' handler: it sets the headers on every answer,
// answers 421 to a request for any name but the pages', refuses methods the
// pages never take, and bounds the body.
func Guard(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for _, kv := range headers {
			h.Set(kv[0], kv[1])
		}
		// The connection's TLS name and the request's Host must both be the
		// pages' name: HTTP/2 may carry requests for several names over one
		// connection, and an address or another name in Host is refused.
		if r.TLS == nil || r.TLS.ServerName != name || r.Host != name {
			plain(w, http.StatusMisdirectedRequest, "This is not the address of these pages.")
			return
		}
		if !methods[r.Method] {
			plain(w, http.StatusMethodNotAllowed, "The pages do not take this method.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		next.ServeHTTP(w, r)
	})
}

// plain answers with one sentence of plain text.
func plain(w http.ResponseWriter, status int, sentence string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(sentence + "\n"))
}
