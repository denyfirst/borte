package pages

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/web"
)

// start serves the pages on a loopback port and returns its address. The
// test ends only once every connection has: one still closing reads the
// global randomness, which another test of this package replaces.
func start(t *testing.T, certs *keypair.Certificates) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Guard(name, newLab(t).devicePages()), certs, slog.New(slog.DiscardHandler))
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("a connection went on after its test: %v", err)
		}
	})
	return ln.Addr().String()
}

func clientTLS(edit func(*tls.Config)) *tls.Config {
	c := &tls.Config{RootCAs: pagestest.Roots(), ServerName: name, NextProtos: []string{"h2", "http/1.1"}}
	if edit != nil {
		edit(c)
	}
	return c
}

func handshake(addr string, c *tls.Config) (tls.ConnectionState, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, c)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

// The pages speak TLS 1.3 alone, prefer the hybrid post-quantum key
// exchange, and complete a handshake only for their own name.
func TestPagesSpeakOnlyTLS13AndPreferTheHybridExchange(t *testing.T) {
	addr := start(t, live(t))
	st, err := handshake(addr, clientTLS(nil))
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 || st.NegotiatedProtocol != "h2" {
		t.Fatalf("version %x, key exchange %v, protocol %q", st.Version, st.CurveID, st.NegotiatedProtocol)
	}
	// A browser without the hybrid gets X25519.
	st, err = handshake(addr, clientTLS(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }))
	if err != nil || st.CurveID != tls.X25519 {
		t.Fatalf("X25519 alone: %v, %v", st.CurveID, err)
	}
	// Even when the browser lists X25519 first, the hybrid is chosen.
	st, err = handshake(addr, clientTLS(func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.X25519MLKEM768}
	}))
	if err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("X25519 listed first: %v, %v", st.CurveID, err)
	}
	for label, edit := range map[string]func(*tls.Config){
		"TLS 1.2":     func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
		"P-256 alone": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
		"a hybrid the pages do not take": func(c *tls.Config) {
			c.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768}
		},
		"another name": func(c *tls.Config) { c.ServerName, c.InsecureSkipVerify = "other.example.org", true },
		"no name, as for an address": func(c *tls.Config) {
			c.ServerName, c.InsecureSkipVerify = "", true
		},
		"the name in capitals": func(c *tls.Config) { c.ServerName, c.InsecureSkipVerify = "GATE.example.org", true },
	} {
		if _, err := handshake(addr, clientTLS(edit)); err == nil {
			t.Errorf("%s: a handshake completed", label)
		}
	}
}

// Before borted has a certificate no handshake completes; once it has one,
// the next handshake gets it.
func TestPagesServeACertificateOnceTheyHaveOne(t *testing.T) {
	certs := keypair.NewCertificates(name)
	addr := start(t, certs)
	if _, err := handshake(addr, clientTLS(nil)); err == nil {
		t.Fatal("a handshake completed without a certificate")
	}
	certs.Set(live(t).Current())
	if _, err := handshake(addr, clientTLS(nil)); err != nil {
		t.Fatalf("after Set: %v", err)
	}
	// A replacement is served from the next handshake on.
	next := live(t).Current()
	certs.Set(next)
	st, err := handshake(addr, clientTLS(nil))
	if err != nil || !bytes.Equal(st.PeerCertificates[0].Raw, next.Leaf.Raw) {
		t.Fatalf("after a replacement: %v", err)
	}
}

// httpClient is a browser at addr, whose connections end with the test.
func httpClient(t *testing.T, addr string, protocols ...string) *http.Client {
	t.Helper()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig: clientTLS(func(c *tls.Config) { c.NextProtos = protocols }),
		Protocols:       only(protocols),
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Timeout: 5 * time.Second, Transport: tr}
}

func only(alpn []string) *http.Protocols {
	var p http.Protocols
	for _, a := range alpn {
		p.SetHTTP1(p.HTTP1() || a == "http/1.1")
		p.SetHTTP2(p.HTTP2() || a == "h2")
	}
	return &p
}

// get returns an answer and its whole body. Read to its end, the body
// leaves the connection idle, for the test to close.
func get(t *testing.T, c *http.Client, host, path string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://"+name+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

// wantHeaders are written out here, apart from the code's own list, so a
// header dropped from that list is a header missed here.
var wantHeaders = map[string]string{
	"Content-Security-Policy":      CSP,
	"Strict-Transport-Security":    "max-age=63072000; includeSubDomains",
	"X-Content-Type-Options":       "nosniff",
	"Referrer-Policy":              "no-referrer",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Cross-Origin-Embedder-Policy": "require-corp",
	"Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), " +
		"bluetooth=(), display-capture=(), clipboard-read=(), browsing-topics=(), " +
		"publickey-credentials-get=(self), publickey-credentials-create=(self)",
	"X-Frame-Options": "DENY",
}

func checkHeaders(t *testing.T, label string, h http.Header) {
	t.Helper()
	for k, v := range wantHeaders {
		if got := h.Get(k); got != v {
			t.Errorf("%s: %s = %q", label, k, got)
		}
	}
}

// A request for any name but the pages' gets 421 over HTTP/1.1 and HTTP/2,
// with every header the pages always send.
func TestPagesAnswerOnlyTheirOwnName(t *testing.T) {
	addr := start(t, live(t))
	for _, proto := range []string{"h2", "http/1.1"} {
		c := httpClient(t, addr, proto)
		for _, host := range []string{"10.77.0.3", "10.77.0.3:443", "[fd77::3]", name + ":443", "GATE.example.org",
			"other.example.org", "wiki." + name, name + "."} {
			resp, _ := get(t, c, host, "/assets/borte.css")
			if resp.StatusCode != http.StatusMisdirectedRequest {
				t.Errorf("%s, Host %s: %d", proto, host, resp.StatusCode)
			}
			checkHeaders(t, proto+" 421", resp.Header)
			if resp.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("%s: a refusal may be stored", proto)
			}
		}
		resp, body := get(t, c, name, "/assets/borte.css")
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, assets[stylePath].body) {
			t.Fatalf("%s, the pages' own name: %d", proto, resp.StatusCode)
		}
		if want := map[string]int{"h2": 2, "http/1.1": 1}[proto]; resp.ProtoMajor != want {
			t.Errorf("%s spoken as %s", proto, resp.Proto)
		}
		checkHeaders(t, proto+" 200", resp.Header)
	}
}

// Guard on its own: without TLS nothing is served, methods the pages never
// take are refused, and a body is bounded.
func TestGuardRefusesWhatThePagesNeverTake(t *testing.T) {
	var read []byte
	var readErr error
	g := Guard(name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		read, readErr = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func(method string, body io.Reader, tlsName string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+name+"/x", body)
		r.TLS = nil // httptest fills one in for an https address
		if tlsName != "" {
			r.TLS = &tls.ConnectionState{ServerName: tlsName}
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	if w := serve(http.MethodGet, nil, ""); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("without TLS: %d", w.Code)
	}
	if w := serve(http.MethodGet, nil, "other.example.org"); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("a connection for another name: %d", w.Code)
	}
	for _, m := range []string{http.MethodTrace, http.MethodOptions, "PROPFIND", "get"} {
		w := serve(m, nil, name)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", m, w.Code)
		}
		checkHeaders(t, m, w.Header())
	}
	// CONNECT names a host and port, never the pages' name alone, so it is
	// refused as misdirected before its method is looked at.
	if w := serve(http.MethodConnect, nil, name); w.Code != http.StatusMisdirectedRequest && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("CONNECT: %d", w.Code)
	}
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if w := serve(m, nil, name); w.Code != http.StatusNoContent {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
	serve(http.MethodPost, bytes.NewReader(make([]byte, MaxBody)), name)
	if readErr != nil || len(read) != MaxBody {
		t.Errorf("a body at the limit: %d bytes, %v", len(read), readErr)
	}
	serve(http.MethodPost, bytes.NewReader(make([]byte, MaxBody+1)), name)
	var tooLarge *http.MaxBytesError
	if !errors.As(readErr, &tooLarge) {
		t.Errorf("a body past the limit: %d bytes, %v", len(read), readErr)
	}
}

// The static files are the embedded ones with their own types, the style
// sheet and the script linking the font and the icons by their versioned
// paths. Asked for by its own versioned path, a file may be kept for a year
// without asking again; asked for by its plain path, or by a version that is
// not its own, the browser keeps it but asks each time whether it changed.
// Nothing else is served.
func TestPagesServeOnlyTheirStaticFiles(t *testing.T) {
	h := Guard(name, newLab(t).devicePages())
	do := func(method, path string, edit func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+name+path, nil)
		r.TLS = &tls.ConnectionState{ServerName: name}
		if edit != nil {
			edit(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	font, icons := sha16(web.Font), sha16(web.Icons)
	style := bytes.ReplaceAll(web.Style, []byte(`url("schibsted-grotesk.woff2")`), []byte(`url("schibsted-grotesk.woff2?v=`+font+`")`))
	script := bytes.ReplaceAll(web.Script, []byte("/assets/icons.svg#"), []byte("/assets/icons.svg?v="+icons+"#"))
	if bytes.Equal(style, web.Style) || bytes.Equal(script, web.Script) {
		t.Fatal("the style sheet or the script no longer links the font or the icons")
	}
	for path, want := range map[string]struct {
		body []byte
		kind string
	}{
		"/assets/borte.css":               {style, "text/css; charset=utf-8"},
		"/assets/borte.js":                {script, "text/javascript; charset=utf-8"},
		"/assets/icons.svg":               {web.Icons, "image/svg+xml"},
		"/assets/schibsted-grotesk.woff2": {web.Font, "font/woff2"},
		"/favicon.svg":                    {web.Icon, "image/svg+xml"},
	} {
		w := do(http.MethodGet, path, nil)
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want.body) || w.Header().Get("Content-Type") != want.kind ||
			w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d, %s, %s", path, w.Code, w.Header().Get("Content-Type"), w.Header().Get("Cache-Control"))
		}
		v := sha16(want.body)
		if got := versioned(path); got != path+"?v="+v {
			t.Errorf("%s is linked as %s", path, got)
		}
		w = do(http.MethodGet, path+"?v="+v, nil)
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want.body) || w.Header().Get("Cache-Control") != "max-age=31536000, immutable" {
			t.Errorf("%s by its version: %d, %s", path, w.Code, w.Header().Get("Cache-Control"))
		}
		checkHeaders(t, path+" by its version", w.Header())
		for _, other := range []string{"v=" + strings.Repeat("0", 16), "v=" + strings.ToUpper(v), "v=" + v + "&v=" + v, "x=" + v, "v=" + v[:15], "v=" + v + "0"} {
			if w := do(http.MethodGet, path+"?"+other, nil); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-cache" {
				t.Errorf("%s?%s: %d, %s", path, other, w.Code, w.Header().Get("Cache-Control"))
			}
		}
		checkHeaders(t, path, w.Header())
		etag := w.Header().Get("ETag")
		if w := do(http.MethodGet, path, func(r *http.Request) { r.Header.Set("If-None-Match", etag) }); w.Code != http.StatusNotModified || w.Body.Len() != 0 {
			t.Errorf("%s unchanged: %d", path, w.Code)
		}
		if w := do(http.MethodHead, path, nil); w.Code != http.StatusOK || w.Body.Len() != 0 {
			t.Errorf("HEAD %s: %d, %d bytes", path, w.Code, w.Body.Len())
		}
	}
	for _, path := range []string{"/assets/", "/assets/borte-icon.svg", "/assets/web.go", "/assets/../web/web.go",
		"/assets/borte.css/", "/ASSETS/borte.css", "/assets/borte.css%00", "/etc/passwd"} {
		w := do(http.MethodGet, path, nil)
		if w.Code == http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte("package")) {
			t.Errorf("%s: %d", path, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" && w.Code != http.StatusMovedPermanently {
			t.Errorf("%s may be stored", path)
		}
	}
	if w := do(http.MethodPost, "/assets/borte.css", nil); w.Code == http.StatusOK {
		t.Error("a static file took a POST")
	}
}

// A device that opens the pages' name and is no admin's is told, on one
// card, that it is inside the tunnel and at which address, in the scheme
// its theme cookie names. The card carries every header, is not stored,
// and takes GET and HEAD alone; a request whose address cannot be read is
// refused, and every other path is still not found.
func TestADeviceThatIsNoAdminsSeesItIsInsideTheTunnel(t *testing.T) {
	h := Guard(name, newLab(t).devicePages())
	do := func(method, path, from string, edit func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+name+path, nil)
		r.TLS, r.RemoteAddr = &tls.ConnectionState{ServerName: name}, from
		if edit != nil {
			edit(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do(http.MethodGet, "/", "10.77.0.6:40000", nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(body, "<h1>This device is inside the tunnel</h1>") || !strings.Contains(body, `<span class="tunnel-addr mono">10.77.0.6</span>`) ||
		!strings.Contains(body, "The admin pages open only on an admin's own device.") || strings.Contains(body, "data-theme") ||
		strings.Contains(body, "borte-csrf") || strings.Contains(body, "data-ends") {
		t.Fatalf("%d %q:\n%s", w.Code, w.Header().Get("Content-Type"), body)
	}
	checkHeaders(t, "/", w.Header())
	// An IPv4 address carried as IPv6 is shown as itself.
	if w := do(http.MethodGet, "/", "[::ffff:10.77.0.7]:40000", nil); !strings.Contains(w.Body.String(), `<span class="tunnel-addr mono">10.77.0.7</span>`) {
		t.Fatalf("mapped: %s", w.Body.String())
	}
	if w := do(http.MethodGet, "/", "10.77.0.6:40000", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: ThemeCookie, Value: "dark"}) }); !strings.Contains(w.Body.String(), `<html lang="en" data-theme="dark">`) {
		t.Fatalf("the theme was not kept: %s", w.Body.String())
	}
	if w := do(http.MethodGet, "/", "10.77.0.6:40000", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: ThemeCookie, Value: `"><b>`}) }); strings.Contains(w.Body.String(), "data-theme") {
		t.Fatalf("a theme Borte never sets was drawn: %s", w.Body.String())
	}
	if w := do(http.MethodHead, "/", "10.77.0.6:40000", nil); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %d bytes", w.Code, w.Body.Len())
	}
	if w := do(http.MethodGet, "/", "not an address", nil); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "<html") {
		t.Fatalf("an unreadable address: %d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct{ method, path string }{{http.MethodPost, "/"}, {http.MethodPut, "/"}, {http.MethodDelete, "/"},
		{http.MethodGet, "/index.html"}, {http.MethodGet, "/device"}, {http.MethodGet, "//"}, {http.MethodGet, "/?x=1#"}} {
		w := do(c.method, c.path, "10.77.0.6:40000", nil)
		if c.path == "/?x=1#" {
			if w.Code != http.StatusOK {
				t.Errorf("%s %s: %d", c.method, c.path, w.Code)
			}
			continue
		}
		if w.Code == http.StatusOK || strings.Contains(w.Body.String(), "inside the tunnel") {
			t.Errorf("%s %s: %d", c.method, c.path, w.Code)
		}
	}
}

// The policy the pages send is the one ADR 0007 decided, word for word.
func TestTheContentSecurityPolicyIsTheADRs(t *testing.T) {
	adr, err := os.ReadFile("../../docs/adr/0007-admin-pages-and-sign-in.md")
	if err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(string(adr)), " ")
	m := regexp.MustCompile("`(default-src [^`]+)`").FindStringSubmatch(flat)
	if m == nil || m[1] != CSP {
		t.Fatalf("the ADR's policy %q\nis not the pages' %q", m, CSP)
	}
}
