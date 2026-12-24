package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/proxywire"
)

const (
	wikiApp    = "10.20.5.10:443"  // where place puts every HTTPS app
	grafanaApp = "10.20.5.11:3000" // and every plain one
)

// behind makes h the app at a table's address, over HTTPS with cert unless
// that is nil. swap gives it another certificate.
func (r *running) behind(t *testing.T, address string, cert *tls.Certificate, h http.HandlerFunc) (app *httptest.Server, swap func(tls.Certificate)) {
	t.Helper()
	app = httptest.NewUnstartedServer(h)
	app.Config.ErrorLog = log.New(io.Discard, "", 0)
	var shown atomic.Pointer[tls.Certificate]
	shown.Store(cert)
	if cert == nil {
		app.Start()
	} else {
		app.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "wiki."+gate {
				t.Errorf("the app was asked for %q", hello.ServerName)
			}
			return shown.Load(), nil
		}}
		app.StartTLS()
	}
	t.Cleanup(func() { app.CloseClientConnections(); app.Close() })
	r.put(address, app.Listener.Addr().String())
	return app, func(c tls.Certificate) { shown.Store(&c) }
}

// open grants wiki, git and grafana to every device.
func (r *running) open() {
	r.netd.set(func(f *fakeNetd) {
		f.status = map[uint32]netwire.Status{5: netwire.OK, 7: netwire.OK, 9: netwire.OK}
	})
}

// hold serves wiki held to c.
func (r *running) hold(c appcert.Cert) {
	send(r.places, r.places.Served()+1, []proxywire.Place{place(5, "wiki", c), place(9, "grafana", appcert.Cert{})})
}

// ownCert is a certificate an app made itself, and what Borte holds it to.
func ownCert(t *testing.T) (tls.Certificate, appcert.Cert) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "appliance"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, appcert.Cert{SHA256: sha256.Sum256(der), For: "appliance", Until: c.NotAfter.Unix()}
}

// publicCert is one the tests' authority made for name.
func publicCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	chain, key, _ := pagestest.Issue(t, name)
	c, err := tls.X509KeyPair(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// wait waits at most five seconds for done.
func wait(t *testing.T, what string, done func() bool) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); !done(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%s: not after five seconds", what)
		}
	}
}

// The app gets what the device asked for as the device asked for it, at the
// name the browser asked for, with the device's address said by borte-proxy
// alone. The device gets what the app answered, and nothing of
// borte-proxy's own pages.
func TestAnAppAndADeviceGetEachOthersWords(t *testing.T) {
	r := serveWeb(t)
	r.open()
	type heard struct {
		method, uri, host, body string
		length                  int64
		header                  http.Header
	}
	seen := make(chan heard, 1)
	r.behind(t, grafanaApp, nil, func(w http.ResponseWriter, q *http.Request) {
		body, _ := io.ReadAll(q.Body)
		seen <- heard{q.Method, q.RequestURI, q.Host, string(body), q.ContentLength, q.Header}
		h := w.Header()
		h.Set("Content-Type", "text/x-app")
		h["Set-Cookie"] = []string{"a=1; Path=/", "b=2; Path=/x"}
		h.Set("Location", "/elsewhere?x=1")
		h.Set("Alt-Svc", `h3=":443"; ma=2592000`)
		h.Set("Connection", "X-Hop")
		h.Set("X-Hop", "1")
		h.Set("Trailer", "X-Sum")
		if q.Header.Get("X-Want") == "own" {
			h.Set("Strict-Transport-Security", "max-age=1")
		}
		w.WriteHeader(http.StatusSeeOther)
		_, _ = w.Write([]byte("the app's answer"))
		h.Set("X-Sum", "7")
	})
	host := "grafana." + gate
	kept := map[string]string{"Cookie": "s=1; t=2", "Authorization": "Bearer x", "User-Agent": "a browser", "Accept-Encoding": "br", "X-Own": "kept"}
	letter := func(c rune) rune {
		if c < 'a' || c > 'z' {
			return -1
		}
		return c
	}
	check := func(c *http.Client, method, uri, body string, h2, whole bool) {
		t.Helper()
		what := fmt.Sprintf("%s %s, HTTP/2 %v, whole %v", method, uri, h2, whole)
		var from io.Reader
		if body != "" {
			from = strings.NewReader(body)
			if !whole { // the device does not say how long it is
				from = io.MultiReader(from)
			}
		}
		q, err := http.NewRequest(method, "https://"+host+"/", from)
		if err != nil {
			t.Fatal(err)
		}
		if q.URL, err = url.Parse("https://" + host + uri); err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]string{
			"Forwarded": "for=10.0.0.1", "X-Forwarded-For": "10.0.0.1", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http",
			"X-Forwarded-User": "admin", "X-Forwarded": "10.0.0.1", "X-Real-Ip": "10.0.0.1", "X_Forwarded_For": "10.0.0.1",
			"X-Forwarded_for": "10.0.0.1", "X_real-Ip": "10.0.0.1",
		} {
			q.Header[name] = []string{v}
		}
		for name, v := range kept {
			q.Header[name] = []string{v}
		}
		hsts := "max-age=31536000"
		if h2 == whole {
			q.Header.Set("X-Want", "own")
			hsts = "max-age=1"
		}
		res, err := c.Do(q)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		answer, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		var got heard
		select {
		case got = <-seen:
		default:
			t.Fatalf("%s: the app heard nothing; %d %.80q", what, res.StatusCode, answer)
		}
		if got.method != method || got.uri != uri || got.host != host || got.body != body {
			t.Errorf("%s: the app heard %s %s at %s, %.40q", what, got.method, got.uri, got.host, got.body)
		}
		if whole && got.length != int64(len(body)) {
			t.Errorf("%s: the app heard of %d bytes, not %d", what, got.length, len(body))
		}
		said := http.Header{}
		for name, v := range got.header {
			if l := strings.Map(letter, strings.ToLower(name)); strings.Contains(l, "forwarded") || strings.Contains(l, "realip") {
				said[name] = v
			}
		}
		if want := (http.Header{"X-Forwarded-For": {"127.0.0.1"}, "X-Forwarded-Host": {host}, "X-Forwarded-Proto": {"https"}}); fmt.Sprint(said) != fmt.Sprint(want) {
			t.Errorf("%s: the app was told %v", what, said)
		}
		for name, v := range kept {
			if got.header.Get(name) != v {
				t.Errorf("%s: %s is %q", what, name, got.header[name])
			}
		}
		if res.StatusCode != http.StatusSeeOther || string(answer) != "the app's answer" || res.Trailer.Get("X-Sum") != "7" ||
			!slices.Equal(res.Header["Set-Cookie"], []string{"a=1; Path=/", "b=2; Path=/x"}) || res.Header.Get("Location") != "/elsewhere?x=1" ||
			res.Header.Get("Content-Type") != "text/x-app" || !slices.Equal(res.Header["Strict-Transport-Security"], []string{hsts}) {
			t.Errorf("%s: the device got %d %q %v %v", what, res.StatusCode, answer, res.Header, res.Trailer)
		}
		for _, name := range []string{"Alt-Svc", "X-Hop", "Content-Security-Policy", "Cache-Control", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"} {
			if v, ok := res.Header[name]; ok {
				t.Errorf("%s: the answer has %s: %q", what, name, v)
			}
		}
	}
	for _, h2 := range []bool{true, false} {
		c := r.client(t, h2)
		for _, x := range [][3]string{
			{"GET", "/", ""},
			{"GET", "/a%2Fb//c/./../d;v=1?q=1;2&r=%zz&s=%0d%0a", ""},
			{"POST", "/login?next=%2F", "user=nigar"},
			{"PUT", "//evil.example/x", strings.Repeat("0123456789", 20000)},
			{"PROPFIND", "/dav/", "<x/>"},
			{"DELETE", "/api/1", ""},
		} {
			check(c, x[0], x[1], x[2], h2, true)
			check(c, x[0], x[1], x[2], h2, false)
		}
	}
}

// A browser that keeps an app's page shows it again without asking anyone,
// so none may keep one, whatever the app says of it. What a page is made of
// stays kept as the app says.
func TestNoBrowserKeepsAnAppsPage(t *testing.T) {
	r := serveWeb(t)
	r.open()
	type answer struct {
		header http.Header
		status int
	}
	var says atomic.Pointer[answer]
	r.behind(t, grafanaApp, nil, func(w http.ResponseWriter, _ *http.Request) {
		a := says.Load()
		maps.Copy(w.Header(), a.header)
		w.WriteHeader(a.status)
	})
	const html = "text/html; charset=utf-8"
	c := map[bool]*http.Client{true: r.client(t, true), false: r.client(t, false)}
	for _, x := range []struct {
		dest, kind string
		status     int
		kept       bool
	}{
		{"document", html, 200, false},
		{"document", "application/pdf", 200, false},
		{"document", "", 200, false},
		{"document", "", 304, false},
		{"document", html, 404, false},
		// An old browser, or a program, does not say what it asks for.
		{"", html, 200, false},
		{"", "TEXT/HTML", 200, false},
		{"", "application/xhtml+xml", 200, false},
		{"", "text/html; charset", 200, false},
		{"", "application/json", 200, true},
		{"", "text/htmlx", 200, true},
		{"", "", 304, true},
		{"empty", html, 200, true},
		{"script", "text/javascript", 200, true},
		{"style", "text/css", 200, true},
		{"image", "image/png", 200, true},
		{"iframe", html, 200, true},
		{"documents", "image/png", 200, true},
	} {
		for _, app := range [][]string{nil, {"max-age=31536000, immutable"}, {"private", "max-age=60"}, {"no-store"}} {
			for _, method := range []string{"GET", "POST"} {
				for h2, client := range c {
					said := http.Header{"Etag": {`"1"`}, "Vary": {"Cookie"}, "Content-Type": {x.kind}}
					if app != nil {
						said["Cache-Control"] = app
					}
					if x.kind == "" {
						said["Content-Type"] = nil // and none is guessed
					}
					says.Store(&answer{said, x.status})
					res, _ := fetch(t, client, method, "https://grafana."+gate+"/x", func(q *http.Request) {
						if x.dest != "" {
							q.Header.Set("Sec-Fetch-Dest", x.dest)
						}
					})
					want := []string{"no-store"}
					if x.kept {
						want = app
					}
					if got := res.Header.Values("Cache-Control"); !slices.Equal(got, want) || res.StatusCode != x.status ||
						res.Header.Get("Etag") != `"1"` || res.Header.Get("Vary") != "Cookie" || res.Header.Get("Set-Cookie") != "" || res.Header.Get("Clear-Site-Data") != "" {
						t.Errorf("%s for %q, %q, %d, HTTP/2 %v, the app says %q: %d with %q, not %q; %v", method, x.dest, x.kind, x.status, h2, app, res.StatusCode, got, want, res.Header)
					}
				}
			}
		}
	}
}

type trip func(*http.Request) (*http.Response, error)

func (f trip) RoundTrip(q *http.Request) (*http.Response, error) { return f(q) }

// Whatever header a device sends, the app is told who asks, and how, by
// borte-proxy alone.
func FuzzOnlyBorteProxySaysWhoAsks(f *testing.F) {
	for _, name := range []string{"Forwarded", "forwarded", "x-forwarded-for", "X_FORWARDED_HOST", "X-Forwarded-Client-Cert", "X_Real-IP", "Connection", "Upgrade", "X-Own"} {
		f.Add(name, "10.0.0.1")
		f.Add(name, "X-Forwarded-For, X-Forwarded-Host")
	}
	f.Fuzz(func(t *testing.T, name, value string) {
		in := httptest.NewRequest("GET", "https://wiki."+gate+"/x", nil)
		in.Header[name] = []string{value}
		var out *http.Request
		(&httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				rewrite(pr, "wiki."+gate, "10.77.0.14", appOf(place(5, "wiki", own)))
			},
			Transport: trip(func(q *http.Request) (*http.Response, error) { out = q; return nil, errors.New("seen") }),
			ErrorLog:  log.New(io.Discard, "", 0),
		}).ServeHTTP(httptest.NewRecorder(), in)
		if out == nil {
			return // an upgrade to what is no name
		}
		for n, v := range out.Header {
			switch n := strings.ToLower(strings.ReplaceAll(n, "_", "-")); {
			case n == "x-forwarded-for" && fmt.Sprint(v) == "[10.77.0.14]", n == "x-forwarded-host" && fmt.Sprint(v) == "[wiki."+gate+"]", n == "x-forwarded-proto" && fmt.Sprint(v) == "[https]":
			case strings.HasPrefix(n, "x-forwarded"), n == "forwarded", n == "x-real-ip":
				t.Errorf("%q: %q reached the app as %q: %q", name, value, n, v)
			}
		}
		if out.Header.Get("X-Forwarded-For") == "" || out.Host != "wiki."+gate || out.URL.Host != wikiApp || out.URL.Scheme != "https" {
			t.Errorf("%q: %q: %s at %s, %v", name, value, out.URL, out.Host, out.Header)
		}
	})
}

// browser is a browser's connection to a web place over HTTP/1.1, for what
// no HTTP client sends.
func (r *running) browser(t testing.TB, label string) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	cfg := clientTLS(label + "." + gate)
	cfg.NextProtos = []string{"http/1.1"}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.https, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c, bufio.NewReader(c)
}

// socket asks for upgrade at label's /ws.
func (r *running) socket(t *testing.T, label, method, upgrade, rest string) (*tls.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c, br := r.browser(t, label)
	if _, err := fmt.Fprintf(c, "%s /ws HTTP/1.1\r\nHost: %s.%s\r\nConnection: keep-alive, Upgrade\r\nUpgrade: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n%s", method, label, gate, upgrade, rest); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, br, res
}

// echo is an app that takes any upgrade and gives back what it reads.
func echo(w http.ResponseWriter, q *http.Request) {
	up := q.Header.Get("Upgrade")
	if up == "" || q.Header.Get("Connection") != "Upgrade" {
		_, _ = fmt.Fprintf(w, "no upgrade: %q %q", up, q.Header.Get("Connection"))
		return
	}
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", up)
	_ = rw.Flush()
	_, _ = io.Copy(c, rw)
}

// WebSocket works, both ways and for longer than one message. No other
// upgrade reaches the app, and none it makes up reaches the device.
func TestWebSocketIsTheOnlyUpgrade(t *testing.T) {
	r := serveWeb(t)
	r.open()
	r.behind(t, grafanaApp, nil, echo)
	c, br, res := r.socket(t, "grafana", "GET", "WebSocket", "\r\n")
	if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Upgrade") != "WebSocket" || res.Header.Get("Sec-Websocket-Accept") == "" {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	for _, msg := range []string{"\x81\x05hello", strings.Repeat("\x00\xff", 40000)} {
		go func() { _, _ = io.WriteString(c, msg) }()
		back := make([]byte, len(msg))
		if _, err := io.ReadFull(br, back); err != nil || string(back) != msg {
			t.Fatalf("%d bytes came back as %.20q, %v", len(msg), back, err)
		}
	}
	for what, x := range map[string][3]string{
		"HTTP/2 without TLS": {"GET", "h2c", "HTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"},
		"TLS":                {"GET", "TLS/1.3", "\r\n"},
		"a list":             {"GET", "websocket, h2c", "\r\n"},
		"a POST":             {"POST", "websocket", "Content-Length: 0\r\n\r\n"},
		"a body":             {"GET", "websocket", "Content-Length: 2\r\n\r\nhi"},
	} {
		_, _, res := r.socket(t, "grafana", x[0], x[1], x[2])
		body, _ := io.ReadAll(io.LimitReader(res.Body, 100))
		if res.StatusCode != http.StatusOK || string(body) != `no upgrade: "" ""` {
			t.Errorf("%s: %d %q", what, res.StatusCode, body)
		}
	}
	r.behind(t, grafanaApp, nil, func(w http.ResponseWriter, _ *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nGET /")
		_ = rw.Flush()
	})
	if res, body := fetch(t, r.client(t, false), "GET", "https://grafana."+gate+"/", nil); res.StatusCode != http.StatusBadGateway || !strings.Contains(body, "is not answering") {
		t.Errorf("an upgrade no one asked for: %d %.80q", res.StatusCode, body)
	}
}

// A request's body is 1 GiB at most, whether the device says its length or
// not, and an app never takes the part it got for the whole.
func TestABodyIsBounded(t *testing.T) {
	const limit = 50000
	if n := newSite(Web{Name: gate}).maxBody; n != 1<<30 {
		t.Errorf("a body may have %d bytes", n)
	}
	r := serveWeb(t, func(c *Web) { c.body = limit })
	r.open()
	var whole, reached atomic.Int64
	r.behind(t, grafanaApp, nil, func(w http.ResponseWriter, q *http.Request) {
		reached.Add(1)
		n, err := io.Copy(io.Discard, q.Body)
		if err == nil {
			whole.Store(n)
		}
		_, _ = fmt.Fprint(w, n)
	})
	for _, h2 := range []bool{true, false} {
		c := r.client(t, h2)
		for _, x := range []struct {
			n    int
			said bool
			want int
		}{{limit, true, 200}, {limit, false, 200}, {limit + 1, true, 413}, {limit + 1, false, 413}, {20 * limit, false, 413}} {
			whole.Store(-1)
			reached.Store(0)
			body := io.Reader(bytes.NewReader(make([]byte, x.n)))
			if !x.said {
				body = io.MultiReader(body)
			}
			res, err := c.Post("https://grafana."+gate+"/", "text/plain", body)
			if err != nil {
				t.Fatalf("%+v, HTTP/2 %v: %v", x, h2, err)
			}
			said, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != x.want || x.want == 200 && whole.Load() != limit || x.want == 413 && whole.Load() != -1 {
				t.Errorf("%+v, HTTP/2 %v: %d %q; the app took %d for a whole body", x, h2, res.StatusCode, said, whole.Load())
			}
			if x.want == 413 && (!strings.Contains(string(said), "1 GiB") || res.Header.Get("Cache-Control") != "no-store" || x.said && reached.Load() != 0) {
				t.Errorf("%+v, HTTP/2 %v: %q %v, %d requests at the app", x, h2, said, res.Header, reached.Load())
			}
		}
	}
}

// timed notes the times a handler sets on its connection.
type timed struct {
	*httptest.ResponseRecorder
	mu          sync.Mutex
	read, write time.Time
	set         int
}

func (w *timed) SetReadDeadline(at time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.read = at
	w.set++
	return nil
}

func (w *timed) SetWriteDeadline(at time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.write = at
	w.set++
	return nil
}

func (w *timed) last() (read, write time.Time, set int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.read, w.write, w.set
}

// site is r's own, for what is decided before a request reaches the network.
func (r *running) site(t *testing.T) *site {
	return newSite(Web{Name: gate, Places: r.places, Certs: wildcard(t), May: r.netd.may, Dial: r.dial, Roots: pagestest.Roots()})
}

// asked is one request for label as ServeHTTP passes it on, on a connection
// of its own.
func (r *running) asked(t *testing.T, s *site, w http.ResponseWriter, label string) {
	t.Helper()
	pl, ok := r.places.Place(label)
	if !ok {
		t.Fatalf("no place at %s", label)
	}
	q := httptest.NewRequest("GET", "https://"+label+"."+gate+"/", nil)
	q.RemoteAddr = "127.0.0.1:50000"
	c := &deviceConn{Conn: &from{addr: q.RemoteAddr}, device: loop, open: newOpen(), log: s.log}
	defer func() { _ = c.Close() }()
	s.open(w, q, c, label+"."+gate, pl)
}

// An app's traffic may take as long as access lasts, and the time a page
// has comes back for what follows it. The way to the app has times of its
// own.
func TestOnlyAnAppsTrafficHasNoTimeLimit(t *testing.T) {
	r := serveWeb(t)
	r.open()
	s := r.site(t)
	w := &timed{ResponseRecorder: httptest.NewRecorder()}
	r.behind(t, grafanaApp, nil, func(http.ResponseWriter, *http.Request) {
		if read, write, set := w.last(); !read.IsZero() || !write.IsZero() || set != 2 {
			t.Errorf("while the app answers, reading ends %v and writing %v", read, write)
		}
	})
	r.asked(t, s, w, "grafana")
	read, write, _ := w.last()
	for _, at := range []time.Time{read, write} {
		if left := time.Until(at); left <= 0 || left > pageTimeout {
			t.Errorf("after it %v is left", left)
		}
	}
	if w.Code != 200 {
		t.Errorf("%d %.80q", w.Code, w.Body)
	}
	tr := s.transport("wiki."+gate, appOf(place(5, "wiki", own)))
	if tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 2*time.Minute || tr.IdleConnTimeout != time.Second || tr.Proxy != nil || !tr.DisableCompression || tr.Protocols.HTTP2() {
		t.Errorf("the way to an app: %+v", tr)
	}
}

// An app that does not answer, or not as an app does, is said to not be
// answering, in the page and in the journal, which holds nothing the device
// asked for or the app said. Nothing stops for it.
func TestAnAppThatDoesNotAnswerIsSaid(t *testing.T) {
	r := serveWeb(t)
	r.open()
	cert, held := ownCert(t)
	r.hold(held)
	says := func(answer string) string {
		ln := loopback(t)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_, _ = c.Read(make([]byte, 4096))
					_, _ = io.WriteString(c, answer)
				}()
			}
		}()
		t.Cleanup(func() { _ = ln.Close() })
		return ln.Addr().String()
	}
	const broke = "it broke off, or its answer was not HTTP"
	for _, x := range []struct{ what, label, at, app, why string }{
		{"no one there", "grafana", "", "", "connection refused"},
		{"one that hangs up", "grafana", grafanaApp, says(""), broke},
		{"one that speaks no HTTP", "grafana", grafanaApp, says("secret-ssh-banner\r\n\r\n"), broke},
		{"headers without end", "grafana", grafanaApp, says("HTTP/1.1 200 OK\r\nX: " + strings.Repeat("secret", maxAnswer/5) + "\r\n\r\n"), broke},
		{"HTTP where HTTPS was", "wiki", wikiApp, says("HTTP/1.1 400 Bad Request\r\n\r\nsecret"), "it does not speak HTTPS"},
	} {
		if x.at != "" {
			r.put(x.at, x.app)
		}
		before := len(r.journal.String())
		res, body := fetch(t, r.client(t, true), "GET", "https://"+x.label+"."+gate+"/secret-path?q=secret", nil)
		if res.StatusCode != http.StatusBadGateway || !strings.Contains(body, "<h1>Place "+x.label+" is not answering</h1>") || res.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: %d %.80q", x.what, res.StatusCode, body)
		}
		if said := r.journal.String()[before:]; !strings.Contains(said, "did not answer") || !strings.Contains(said, "place="+x.label) || !strings.Contains(said, x.why) || strings.Contains(said, "secret") {
			t.Errorf("%s: the journal says\n%s", x.what, said)
		}
	}
	// A device that leaves is no failure of the app's.
	left := make(chan struct{})
	r.behind(t, grafanaApp, nil, func(_ http.ResponseWriter, q *http.Request) { <-q.Context().Done(); close(left) })
	before := len(r.journal.String())
	c := r.client(t, false)
	c.Timeout = 100 * time.Millisecond
	if _, err := c.Get("https://grafana." + gate + "/"); err == nil {
		t.Error("an answer from no one")
	}
	<-left
	wait(t, "its connection's end", func() bool { return strings.Contains(r.journal.String()[before:], "a connection ended") })
	if strings.Contains(r.journal.String()[before:], "did not answer") {
		t.Errorf("a device that left: the journal says\n%s", r.journal.String()[before:])
	}
	// It answers again as soon as it does.
	r.behind(t, wikiApp, &cert, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "wiki itself") })
	if res, body := fetch(t, r.client(t, true), "GET", "https://wiki."+gate+"/", nil); res.StatusCode != 200 || body != "wiki itself" {
		t.Errorf("once it answers: %d %.80q", res.StatusCode, body)
	}
}

// Every connection to an app checks the certificate it is held to. Another
// one stops the place at once, for every device and until borted decides,
// and the app that showed it reads nothing of the request.
func TestAnotherCertificateStopsThePlace(t *testing.T) {
	mine, held := ownCert(t)
	thief, thiefs := ownCert(t)
	public := appcert.Cert{Name: "wiki.lab.example"}
	for _, x := range []struct {
		what        string
		held, shown appcert.Cert
		good, bad   tls.Certificate
	}{
		{"its own", held, thiefs, mine, thief},
		{"a public one", public, appcert.Cert{Name: "other.lab.example"}, publicCert(t, public.Name), publicCert(t, "other.lab.example")},
		{"a public one, now its own", public, thiefs, publicCert(t, public.Name), thief},
		{"its own, now a public one", held, public, mine, publicCert(t, public.Name)},
	} {
		r := serveWeb(t)
		r.open()
		r.hold(x.held)
		var reached atomic.Int64
		_, swap := r.behind(t, wikiApp, &x.good, func(w http.ResponseWriter, _ *http.Request) {
			reached.Add(1)
			_, _ = io.WriteString(w, "wiki itself")
		})
		get := func(c *http.Client) (int, string) {
			t.Helper()
			res, body := fetch(t, c, "POST", "https://wiki."+gate+"/", func(q *http.Request) { q.Header.Set("Cookie", "secret") })
			return res.StatusCode, body
		}
		first := r.client(t, true)
		if status, body := get(first); status != 200 || body != "wiki itself" {
			t.Fatalf("%s: %d %.80q", x.what, status, body)
		}
		if x.held.Public() { // one renewed is the same one
			swap(publicCert(t, public.Name))
			if status, _ := get(r.client(t, true)); status != 200 || reached.Load() != 2 {
				t.Errorf("%s, renewed: %d", x.what, status)
			}
		}
		reached.Store(0)
		swap(x.bad)
		if status, body := get(r.client(t, true)); status != 503 || !strings.Contains(body, "<h1>Place wiki is stopped</h1>") {
			t.Errorf("%s: another certificate: %d %.80q", x.what, status, body)
		}
		if _, stops, _ := r.places.news(r.places.Served()); !slices.Equal(stops, []proxywire.Stop{{Number: 5, Shown: x.shown}}) {
			t.Errorf("%s: borted would hear of %+v", x.what, stops)
		}
		if said := r.journal.String(); !strings.Contains(said, "showed another certificate") || !strings.Contains(said, x.held.ID()) || !strings.Contains(said, x.shown.ID()) || strings.Contains(said, "secret") {
			t.Errorf("%s: the journal says\n%s", x.what, said)
		}
		// The one trusted, back again, opens nothing, not even over a
		// connection that is still there.
		swap(x.good)
		r.dials()
		for _, c := range []*http.Client{first, r.client(t, true)} {
			if status, _ := get(c); status != 503 {
				t.Errorf("%s: %d after the place was stopped", x.what, status)
			}
		}
		if d := r.dials(); len(d) != 0 || reached.Load() != 0 {
			t.Errorf("%s: %d connections and %d requests reached the app", x.what, len(d), reached.Load())
		}
	}
}

// A public certificate this server cannot judge opens nothing and stops
// nothing: no other certificate was seen.
func TestACertificateThatCannotBeJudgedOpensNothing(t *testing.T) {
	good := publicCert(t, "wiki.lab.example")
	r := serveWeb(t, func(c *Web) { c.Roots = nil })
	r.open()
	r.hold(appcert.Cert{Name: "wiki.lab.example"})
	r.behind(t, wikiApp, &good, func(http.ResponseWriter, *http.Request) { t.Error("the app was reached") })
	if res, body := fetch(t, r.client(t, true), "GET", "https://wiki."+gate+"/", nil); res.StatusCode != 502 || !strings.Contains(body, "is not answering") {
		t.Errorf("%d %.80q", res.StatusCode, body)
	}
	if _, stops, _ := r.places.news(r.places.Served()); len(stops) != 0 || !strings.Contains(r.journal.String(), "public authorities could not be read") {
		t.Errorf("%v\n%s", stops, r.journal)
	}
}

// A device's connection keeps one to the app for its own next request.
// Another device's never goes over it, and it ends with the device's.
func TestNoTwoDevicesShareAConnectionToAnApp(t *testing.T) {
	r := serveWeb(t)
	r.open()
	var open atomic.Int64
	count := func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { _, _ = io.WriteString(w, q.RemoteAddr) }))
	app.Config.ConnState = count
	app.Start()
	t.Cleanup(app.Close)
	at := app.Listener.Addr().String()
	r.put(grafanaApp, at)
	for _, h2 := range []bool{true, false} {
		one, two := r.client(t, h2), r.client(t, h2)
		from := func(c *http.Client) string {
			_, body := fetch(t, c, "GET", "https://grafana."+gate+"/", nil)
			return body
		}
		a, b, a2, b2 := from(one), from(two), from(one), from(two)
		if a != a2 || b != b2 || a == b {
			t.Errorf("HTTP/2 %v: the app was asked from %s and %s, then %s and %s", h2, a, b, a2, b2)
		}
		// The place's app moved: what is still there of the old one is not
		// used.
		moved := place(9, "grafana", appcert.Cert{})
		moved.App = netip.MustParseAddrPort("10.20.5.12:3000")
		r.put(moved.App.String(), at)
		r.dials()
		send(r.places, r.places.Served()+1, []proxywire.Place{moved})
		if now, d := from(one), r.dials(); now == a || !slices.Equal(d, []string{moved.App.String()}) {
			t.Errorf("HTTP/2 %v: a moved app was asked from %s, before from %s, and at %v", h2, now, a, d)
		}
		send(r.places, r.places.Served()+1, []proxywire.Place{place(9, "grafana", appcert.Cert{})})
		from(two)
		one.CloseIdleConnections()
		two.CloseIdleConnections()
		start := time.Now()
		wait(t, "the app's connections end", func() bool { return open.Load() == 0 })
		if took := time.Since(start); took > keepApp*3/4 {
			t.Errorf("HTTP/2 %v: they ended only after %v", h2, took)
		}
	}
}
