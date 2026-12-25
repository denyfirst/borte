package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/proxywire"
)

// question is one question the fake borte-netd heard.
type question struct {
	device netip.Addr
	place  uint32
}

// fakeNetd answers May from a table: the status for each place, Refused
// for the rest; or lockedAll, or fail, for every one.
type fakeNetd struct {
	mu        sync.Mutex
	status    map[uint32]netwire.Status
	lockedAll bool
	fail      bool
	asked     []question
}

func (f *fakeNetd) may(ctx context.Context, device netip.Addr, place uint32) (netwire.Reply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, bounded := ctx.Deadline(); !bounded {
		return netwire.Reply{}, errors.New("a question with no end")
	}
	f.asked = append(f.asked, question{device, place})
	switch st, ok := f.status[place]; {
	case f.fail:
		return netwire.Reply{Status: netwire.OK}, errors.New("no answer")
	case f.lockedAll:
		return netwire.Reply{Status: netwire.Locked}, nil
	case ok:
		return netwire.Reply{Status: st}, nil
	}
	return netwire.Reply{Status: netwire.Refused}, nil
}

// set makes it answer anew: only what change says is not refused.
func (f *fakeNetd) set(change func(*fakeNetd)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.lockedAll, f.fail, f.asked = map[uint32]netwire.Status{}, false, false, nil
	change(f)
}

// questions returns what was asked since the last call.
func (f *fakeNetd) questions() []question {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := f.asked
	f.asked = nil
	return q
}

// logged is a journal the tests read.
type logged struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logged) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// wildcard is the web places' certificate, from the tests' CA.
func wildcard(t testing.TB) *keypair.Certificates {
	t.Helper()
	chain, key, _ := pagestest.Issue(t, "*."+gate)
	cert, err := keypair.ParseCertificate(chain, key, "*."+gate, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certs := keypair.NewCertificates("*." + gate)
	certs.Set(cert)
	return certs
}

// running is ServeWeb on two loopback ports.
type running struct {
	https, plain string
	netd         *fakeNetd
	places       *Places
	journal      *logged
	stop         func() error // ends it and returns what ServeWeb did

	mu     sync.Mutex
	apps   map[string]string // where an app of the table truly listens
	dialed []string

	devices []*deaf // every connection client made
}

// dial connects to the apps the test put behind the table's addresses.
// Nothing listens at the others.
func (r *running) dial(ctx context.Context, network, address string) (net.Conn, error) {
	r.mu.Lock()
	r.dialed = append(r.dialed, address)
	at, ok := r.apps[address]
	r.mu.Unlock()
	if until, bounded := ctx.Deadline(); !bounded || time.Until(until) > 5*time.Second {
		return nil, errors.New("connecting may take longer than five seconds")
	}
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
	}
	return (&net.Dialer{}).DialContext(ctx, network, at)
}

// put makes the app at a table's address one that listens at real.
func (r *running) put(address, real string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.apps[address] = real
}

// dials returns where connections to apps were tried since the last call.
func (r *running) dials() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.dialed
	r.dialed = nil
	return d
}

func loopback(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// serveWeb serves wiki and git, held to one certificate each, and a plain
// grafana. No app answers until the test puts one there.
func serveWeb(t testing.TB, edits ...func(*Web)) *running {
	t.Helper()
	r := &running{netd: &fakeNetd{status: map[uint32]netwire.Status{}}, places: NewPlaces(), journal: &logged{}, apps: map[string]string{}}
	send(r.places, 1, []proxywire.Place{place(5, "wiki", own), place(7, "git", public), place(9, "grafana", appcert.Cert{})})
	https, plain := loopback(t), loopback(t)
	r.https, r.plain = https.Addr().String(), plain.Addr().String()
	cfg := Web{Name: gate, Places: r.places, Certs: wildcard(t), May: r.netd.may, Dial: r.dial, Roots: pagestest.Roots(), Log: slog.New(slog.NewTextHandler(r.journal, nil))}
	for _, edit := range edits {
		edit(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeWeb(ctx, cfg, https, plain) }()
	r.stop = sync.OnceValue(func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("ServeWeb went on")
		}
	})
	t.Cleanup(func() {
		if err := r.stop(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func clientTLS(name string) *tls.Config {
	return &tls.Config{RootCAs: pagestest.Roots(), ServerName: name, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12}
}

// deaf is a device's connection that reads nothing more once it stopped.
type deaf struct {
	net.Conn
	stopped atomic.Bool
	closed  chan struct{}
	once    sync.Once
}

func (d *deaf) Read(b []byte) (int, error) {
	if d.stopped.Load() {
		<-d.closed
		return 0, net.ErrClosed
	}
	return d.Conn.Read(b)
}

func (d *deaf) Close() error {
	d.once.Do(func() { close(d.closed) })
	return d.Conn.Close()
}

// client is a browser that reaches every name at addr, over HTTP/2 or 1.1.
// Its connections are deaf ones, which hear until they are stopped.
func (r *running) client(t *testing.T, h2 bool) *http.Client {
	t.Helper()
	var p http.Protocols
	p.SetHTTP2(h2)
	p.SetHTTP1(!h2)
	tr := &http.Transport{Protocols: &p, TLSClientConfig: &tls.Config{RootCAs: pagestest.Roots()},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			to := r.https
			if strings.HasSuffix(addr, ":80") {
				to = r.plain
			}
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", to)
			if err != nil {
				return nil, err
			}
			d := &deaf{Conn: c, closed: make(chan struct{})}
			r.mu.Lock()
			defer r.mu.Unlock()
			r.devices = append(r.devices, d)
			return d, nil
		}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// fetch sends one request and returns its answer, with its body.
func fetch(t *testing.T, c *http.Client, method, url string, edit func(*http.Request)) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(req)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(body)
}

var loop = netip.MustParseAddr("127.0.0.1")

// Only borte-netd's yes, for a place there is, gets past "Locked" and "No
// place here". It is asked at every request, for the device the connection
// is from and the number of the place at the name.
func TestNothingOpensWithoutBorteNetdsYes(t *testing.T) {
	r := serveWeb(t)
	for _, h2 := range []bool{true, false} {
		c := r.client(t, h2)
		get := func(label string) (int, string) {
			t.Helper()
			res, body := fetch(t, c, "GET", "https://"+label+"."+gate+"/some/page?q=1", nil)
			return res.StatusCode, body
		}
		for _, x := range []struct {
			what   string
			netd   func(*fakeNetd)
			label  string
			number uint32
			status int
			says   string
		}{
			{"a place not granted", func(*fakeNetd) {}, "wiki", 5, 404, "No place here"},
			{"a place granted", func(f *fakeNetd) { f.status[5] = netwire.OK }, "wiki", 5, 502, "Place wiki is not answering"},
			{"another place", func(f *fakeNetd) { f.status[5] = netwire.OK }, "git", 7, 404, "No place here"},
			{"no place, though its number were granted", func(f *fakeNetd) { f.status[1] = netwire.OK }, "wikki", 1, 404, "No place here"},
			{"a locked device at a place", func(f *fakeNetd) { f.lockedAll = true }, "wiki", 5, 403, "Locked"},
			{"a locked device at no place", func(f *fakeNetd) { f.lockedAll = true }, "wikki", 1, 403, "Locked"},
			{"no answer from borte-netd", func(f *fakeNetd) { f.status[5], f.fail = netwire.OK, true }, "wiki", 5, 404, "No place here"},
			{"an answer May never gives", func(f *fakeNetd) { f.status[5] = netwire.Failed }, "wiki", 5, 404, "No place here"},
		} {
			r.netd.set(x.netd)
			for range 2 { // the second over the same connection
				status, body := get(x.label)
				if status != x.status || !strings.Contains(body, "<h1>"+x.says+"</h1>") {
					t.Errorf("%s: %d, %.80q", x.what, status, body)
				}
				if q := r.netd.questions(); !slices.Equal(q, []question{{loop, x.number}}) {
					t.Errorf("%s: asked %v", x.what, q)
				}
			}
		}

		// A place that stopped opens for no one, and says so only to a
		// device that may open it.
		r.netd.set(func(f *fakeNetd) { f.status[5] = netwire.OK })
		stop := place(5, "wiki", own)
		stop.Stopped = true
		send(r.places, r.places.Served()+1, []proxywire.Place{stop, place(7, "git", public)})
		if status, body := get("wiki"); status != 503 || !strings.Contains(body, "<h1>Place wiki is stopped</h1>") {
			t.Errorf("a stopped place: %d, %.80q", status, body)
		}
		r.netd.set(func(*fakeNetd) {})
		if status, body := get("wiki"); status != 404 || !strings.Contains(body, "<h1>No place here</h1>") || strings.Contains(body, "Place wiki") {
			t.Errorf("a stopped place, not granted: %d, %.80q", status, body)
		}
		send(r.places, r.places.Served()+1, []proxywire.Place{place(5, "wiki", own), place(7, "git", public)})
	}
}

// A device cannot tell a place it may not open from none at all: the
// question asked and every byte of the answer are the same but for the name
// it typed, over both protocols, at every path and for every kind of
// request. A locked device cannot either, and a place that is stopped tells
// neither of them.
func TestAnUnknownPlaceAndOneNotGrantedAreAnsweredAlike(t *testing.T) {
	r := serveWeb(t)
	stop := place(7, "docs", public)
	stop.Stopped = true
	send(r.places, 2, []proxywire.Place{place(5, "wiki", own), stop, place(9, "grafana", appcert.Cert{})})
	date := regexp.MustCompile(`(?m)^[Dd]ate: .*\n`)
	// answer sends the request byte by byte and returns the answer's, over
	// HTTP/2 the headers in their order and the body.
	answer := func(label, method, path, dest string, h2 bool) string {
		t.Helper()
		var got string
		if h2 {
			f := r.framed(t, label)
			defer f.c.Close()
			a := f.ask([][2]string{{":method", method}, {":scheme", "https"}, {":authority", label + "." + gate}, {":path", path}, {"sec-fetch-dest", dest}}, "")
			got = strings.Join(a.fields, "\n") + "\n\n" + string(a.body)
		} else {
			c, br := r.browser(t, label)
			defer c.Close()
			_, _ = fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s.%s\r\nSec-Fetch-Dest: %s\r\nConnection: close\r\n\r\n", method, path, label, gate, dest)
			b, err := io.ReadAll(br)
			if err != nil {
				t.Fatal(err)
			}
			got = string(b)
		}
		if !strings.Contains(got, "404") && !strings.Contains(got, "403") || !date.MatchString(got) {
			t.Errorf("%s %s at %s, HTTP/2 %v: %.200q", method, path, label, h2, got)
		}
		return strings.ReplaceAll(date.ReplaceAllString(got, ""), label+".", "it.")
	}
	for _, locked := range []bool{false, true} {
		r.netd.set(func(f *fakeNetd) { f.lockedAll = locked })
		for _, x := range []struct{ method, path, dest string }{
			{"GET", "/", "document"}, {"GET", "/", ""}, {"HEAD", "/", ""}, {"POST", "/login", "document"}, {"GET", "/a/b?c=d", "image"},
			{"DELETE", "/api/1", "empty"}, {"OPTIONS", "/api", "empty"}, {"GET", "/.well-known/x", ""}, {"PROPFIND", "/dav", ""},
		} {
			for _, h2 := range []bool{true, false} {
				none := answer("none", x.method, x.path, x.dest, h2)
				r.netd.questions()
				for _, label := range []string{"wiki", "docs"} { // names of one length, so the lengths are the same too
					if got := answer(label, x.method, x.path, x.dest, h2); got != none {
						t.Errorf("%s %s for %q, HTTP/2 %v, locked %v: %s, not granted, gets\n%.400q\nno place gets\n%.400q", x.method, x.path, x.dest, h2, locked, label, got, none)
					}
					if q := r.netd.questions(); len(q) != 1 || q[0].device != loop || q[0].place == 0 {
						t.Errorf("%s %s at %s: asked %v", x.method, x.path, label, q)
					}
				}
			}
		}
	}
	// Before borted sent a table, every name is one no place has.
	r.places = NewPlaces()
	if pl, ok := r.places.Place("wiki"); ok || pl.Number == 0 {
		t.Errorf("an empty table: %+v, %v", pl, ok)
	}
}

// A request for what is not one label under the pages' name is answered 421
// and asks nothing. So is one for another such name than its connection's
// over HTTP/1.1, where no browser shares a connection.
func TestARequestIsOnlyForANameItsConnectionMayCarry(t *testing.T) {
	r := serveWeb(t)
	r.netd.set(func(f *fakeNetd) { f.status = map[uint32]netwire.Status{5: netwire.OK, 7: netwire.OK} })
	for _, h2 := range []bool{true, false} {
		c := r.client(t, h2)
		other := 421
		if h2 {
			other = 502
		}
		for host, want := range map[string]int{
			"wiki." + gate: 502, "wiki." + gate + ":443": 502, "git." + gate: other, "git." + gate + ":443": other,
			"git." + gate + ":80": 421, "git." + gate + ":443:443": 421, "GIT." + gate: 421, "git." + gate + ".": 421, "a.git." + gate: 421,
			"." + gate: 421, "*." + gate: 421, "-git." + gate: 421, "git" + gate: 421, "git.": 421, gate: 421, gate + ":443": 421, "wiki." + gate + ":80": 421, "wiki." + gate + ":8443": 421, "wiki." + gate + ".": 421,
			"WIKI." + gate: 421, "10.77.0.3": 421, "[fd77::3]": 421, "wiki": 421, "wiki." + gate + ".evil.example": 421, "evil.example": 421,
		} {
			res, body := fetch(t, c, "GET", "https://wiki."+gate+"/", func(q *http.Request) { q.Host = host })
			q := r.netd.questions()
			if res.StatusCode != want || (len(q) != 0) != (want == 502) {
				t.Errorf("Host %q, HTTP/2 %v: %d, asked %v", host, h2, res.StatusCode, q)
			}
			if want == 421 && (body != "This is not the address of this connection.\n" || res.Header.Get("Cache-Control") != "no-store") {
				t.Errorf("Host %q: %q %v", host, body, res.Header)
			}
		}
	}
}

// A connection whose own name is none of the web places' carries no request
// for one either. The handshake refuses such a connection already.
func TestOnlyAConnectionForAWebPlaceCarriesRequests(t *testing.T) {
	r := serveWeb(t)
	s := r.site(t)
	for _, conn := range []*tls.ConnectionState{nil, {}, {ServerName: gate}, {ServerName: "wiki.example.com"}, {ServerName: "evil" + gate}} {
		for _, major := range []int{1, 2} {
			q := httptest.NewRequest("GET", "https://wiki."+gate+"/", nil)
			q.TLS, q.ProtoMajor = conn, major
			w := httptest.NewRecorder()
			s.ServeHTTP(w, q)
			if asked := r.netd.questions(); w.Code != http.StatusMisdirectedRequest || len(asked) != 0 {
				t.Errorf("%+v, HTTP/%d: %d, asked %v", conn, major, w.Code, asked)
			}
		}
	}
}

// The handshake completes only for a name one label under the pages' name,
// over TLS 1.3, with the pages' key exchanges.
func TestTheWildcardAnswersOnlyNamesUnderThePagesName(t *testing.T) {
	r := serveWeb(t)
	shake := func(edit func(*tls.Config)) (tls.ConnectionState, error) {
		c := clientTLS("wiki." + gate)
		c.InsecureSkipVerify = true // the server must refuse, not this client
		edit(c)
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.https, c)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}
	for _, name := range []string{"wiki." + gate, "nothing-here." + gate} {
		st, err := shake(func(c *tls.Config) { c.ServerName, c.InsecureSkipVerify = name, false })
		if err != nil || st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 || st.NegotiatedProtocol != "h2" {
			t.Errorf("%s: %+v, %v", name, st, err)
		}
	}
	for what, edit := range map[string]func(*tls.Config){
		"the pages' own name":  func(c *tls.Config) { c.ServerName = gate },
		"two labels under it":  func(c *tls.Config) { c.ServerName = "a.wiki." + gate },
		"another name":         func(c *tls.Config) { c.ServerName = "wiki.example.com" },
		"the name with a tail": func(c *tls.Config) { c.ServerName = "wiki." + gate + ".evil.example" },
		"no name":              func(c *tls.Config) { c.ServerName = "" },
		"an address":           func(c *tls.Config) { c.ServerName = "127.0.0.1" },
		"capitals":             func(c *tls.Config) { c.ServerName = "Wiki." + gate },
		"TLS 1.2":              func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
		"P-256 alone":          func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
	} {
		if _, err := shake(edit); err == nil {
			t.Errorf("%s: a handshake completed", what)
		}
	}
	if q := r.netd.questions(); len(q) != 0 {
		t.Errorf("a handshake asked %v", q)
	}
}

// raw sends lines as they are to port 80 and returns the answer.
func raw(t *testing.T, addr, request string) *http.Response {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%q: %v", request, err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	res.Body = io.NopCloser(bytes.NewReader(body))
	return res
}

// Port 80 leads a browser to the same address over HTTPS and nowhere else,
// at every name one label under the pages' name alike, and asks nothing.
func TestPort80OnlyLeadsToHTTPS(t *testing.T) {
	r := serveWeb(t)
	w := "wiki." + gate
	for request, to := range map[string]string{
		"GET / HTTP/1.1\r\nHost: " + w:                                        "https://" + w + "/",
		"GET /a%20b/?q=1&r=%0d%0aSet-Cookie:x HTTP/1.1\r\nHost: " + w + ":80": "https://" + w + "/a%20b/?q=1&r=%0d%0aSet-Cookie:x",
		"GET //evil.example/x HTTP/1.1\r\nHost: " + w:                         "https://" + w + "//evil.example/x",
		"POST /login HTTP/1.1\r\nContent-Length: 0\r\nHost: " + w:             "https://" + w + "/login",
		"GET / HTTP/1.1\r\nHost: nothing-here." + gate:                        "https://nothing-here." + gate + "/",
		"GET http://" + w + "/x HTTP/1.1\r\nHost: evil.example":               "https://" + w + "/x",
		"GET / HTTP/1.1\r\nHost: " + gate:                                     "",
		"GET / HTTP/1.1\r\nHost: a." + w:                                      "",
		"GET / HTTP/1.1\r\nHost: evil.example":                                "",
		"GET / HTTP/1.1\r\nHost: " + w + ".evil.example":                      "",
		"GET / HTTP/1.1\r\nHost: evil.example/." + gate:                       "",
		"GET / HTTP/1.1\r\nHost: evil.example?." + gate:                       "",
		"GET / HTTP/1.1\r\nHost: a@" + w:                                      "",
		"GET / HTTP/1.1\r\nHost: " + w + ":8080":                              "",
		"GET / HTTP/1.1\r\nHost: Wiki." + gate:                                "",
		"GET / HTTP/1.1\r\nHost: 127.0.0.1":                                   "",
		"GET / HTTP/1.1\r\nHost: ":                                            "",
		"GET http://evil.example/ HTTP/1.1\r\nHost: " + w:                     "",
		"GET http:.evil.example/ HTTP/1.1\r\nHost: " + w:                      "",
		"OPTIONS * HTTP/1.1\r\nHost: " + w:                                    "",
		"CONNECT " + w + " HTTP/1.1\r\nHost: " + w:                            "",
		"CONNECT /x HTTP/1.1\r\nHost: " + w:                                   "",
	} {
		res := raw(t, r.plain, request+"\r\n\r\n")
		body, _ := io.ReadAll(res.Body)
		status := http.StatusPermanentRedirect
		if to == "" {
			status = http.StatusBadRequest
		}
		if res.StatusCode != status || res.Header.Get("Location") != to || strings.Contains(string(body), "<") || res.Header.Get("Set-Cookie") != "" || !res.Close {
			t.Errorf("%q: %d to %q, %q, closed %v", request, res.StatusCode, res.Header.Get("Location"), body, res.Close)
		}
	}
	if q := r.netd.questions(); len(q) != 0 {
		t.Errorf("port 80 asked %v", q)
	}
}

// A request's headers are bounded, over both protocols.
func TestBorteProxyBoundsARequestsHeaders(t *testing.T) {
	r := serveWeb(t)
	r.netd.set(func(f *fakeNetd) { f.status[5] = netwire.OK })
	c := r.client(t, false)
	big := func(n int) func(*http.Request) {
		return func(q *http.Request) { q.Header.Set("Cookie", strings.Repeat("a", n)) }
	}
	if res, _ := fetch(t, c, "GET", "https://wiki."+gate+"/", big(maxHeader-1024)); res.StatusCode != 502 {
		t.Errorf("headers within the limit: %d", res.StatusCode)
	}
	if res, _ := fetch(t, c, "GET", "https://wiki."+gate+"/", big(maxHeader+8192)); res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("headers over the limit: %d", res.StatusCode)
	}
	r.netd.questions()
	req, _ := http.NewRequest("GET", "https://wiki."+gate+"/", nil)
	big(maxHeader + 8192)(req)
	if res, err := r.client(t, true).Do(req); err == nil {
		_ = res.Body.Close()
		if res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("over HTTP/2: %d", res.StatusCode)
		}
	}
	if q := r.netd.questions(); len(q) != 0 {
		t.Errorf("a request over the limit asked %v", q)
	}
	s := newSite(Web{Name: gate, Certs: wildcard(t)})
	for _, srv := range []*http.Server{s.server(s, true), s.server(s, false)} {
		if srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 2*time.Minute || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 {
			t.Errorf("a server without its times: %+v", srv)
		}
	}
	if h2 := s.server(s, true).HTTP2; h2.MaxConcurrentStreams != 100 || h2.WriteByteTimeout != 30*time.Second {
		t.Errorf("HTTP/2 without its limits: %+v", h2)
	}
}

// The journal holds the device, the web place, the times and the bytes of
// each connection, and nothing a person asked for: no path, no query, and
// no name that is no web place's.
func TestTheJournalHoldsNothingAPersonAskedFor(t *testing.T) {
	r := serveWeb(t)
	for _, h2 := range []bool{true, false} {
		c := r.client(t, h2)
		fetch(t, c, "POST", "https://wiki."+gate+"/secret-path?token=secret-query", func(q *http.Request) { q.Header.Set("Cookie", "secret-cookie") })
		fetch(t, c, "GET", "https://secret-name."+gate+"/", nil)
		fetch(t, c, "GET", "http://wiki."+gate+"/secret-path", nil)
		fetch(t, c, "GET", "https://wiki."+gate+"/", func(q *http.Request) { q.Host = "secret-host.example" })
		c.CloseIdleConnections()
	}
	bad := clientTLS("secret-name.example")
	bad.InsecureSkipVerify = true
	if conn, err := tls.Dial("tcp", r.https, bad); err == nil {
		_ = conn.Close()
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	journal := r.journal.String()
	var wiki, other, plain int
	for line := range strings.Lines(journal) {
		if strings.Contains(line, "secret") {
			t.Errorf("the journal holds %s", line)
		}
		if !strings.Contains(line, `msg="proxy: a connection ended"`) {
			continue
		}
		if !strings.Contains(line, "device=127.0.0.1 began=20") || strings.Contains(line, "received=0 ") || strings.Contains(line, "sent=0") {
			t.Errorf("a connection's line: %s", line)
		}
		switch {
		case strings.Contains(line, "port=443") && strings.Contains(line, "place=wiki"):
			wiki++
		case strings.Contains(line, "port=443") && !strings.Contains(line, "place="):
			other++
		case strings.Contains(line, "port=80") && !strings.Contains(line, "place="):
			plain++
		default:
			t.Errorf("a line of another kind: %s", line)
		}
	}
	// Over each protocol one connection to wiki, one to a name no place
	// has, and one to port 80; and the handshake refused.
	if wiki != 2 || other != 3 || plain != 2 {
		t.Errorf("%d lines for wiki, %d for no place, %d for port 80:\n%s", wiki, other, plain, journal)
	}
}

// failing is a listener that takes nothing.
type failing struct{ net.Listener }

func (failing) Accept() (net.Conn, error) { return nil, errors.New("no more") }

func TestServeWebNeedsAllItServesFrom(t *testing.T) {
	good := Web{Name: gate, Places: NewPlaces(), Certs: wildcard(t), May: (&fakeNetd{}).may, Dial: (&net.Dialer{}).DialContext}
	for what, edit := range map[string]func(*Web){
		"no name":             func(c *Web) { c.Name = "" },
		"a name of one label": func(c *Web) { c.Name = "gate" },
		"no table":            func(c *Web) { c.Places = nil },
		"no certificates":     func(c *Web) { c.Certs = nil },
		"the pages' own":      func(c *Web) { c.Certs = keypair.NewCertificates(gate) },
		"another wildcard":    func(c *Web) { c.Certs = keypair.NewCertificates("*.example.org") },
		"no question":         func(c *Web) { c.May = nil },
		"no way to the apps":  func(c *Web) { c.Dial = nil },
	} {
		cfg := good
		edit(&cfg)
		if err := ServeWeb(context.Background(), cfg, loopback(t), loopback(t)); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := ServeWeb(context.Background(), good, nil, loopback(t)); !errors.Is(err, ErrConfig) {
		t.Errorf("no listener: %v", err)
	}
	// One listener that fails ends both, and is said.
	for i := range 2 {
		lns := []net.Listener{loopback(t), loopback(t)}
		up := lns[1-i].Addr().String()
		lns[i] = failing{lns[i]}
		if err := ServeWeb(context.Background(), good, lns[0], lns[1]); err == nil || !strings.Contains(err.Error(), "no more") {
			t.Errorf("listener %d failed: %v", i, err)
		}
		if c, err := net.DialTimeout("tcp", up, time.Second); err == nil {
			_ = c.Close()
			t.Errorf("listener %d stayed open after the other failed", 1-i)
		}
	}
}

// A browser that leaves does not cut borte-netd's connection short: the
// next device's question goes over it too. A question still ends, two
// seconds on at most.
func TestABrowserThatLeavesDoesNotEndTheQuestion(t *testing.T) {
	asked, left, saw := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	s := newSite(Web{Name: gate, Places: NewPlaces(), Certs: wildcard(t), May: func(ctx context.Context, _ netip.Addr, _ uint32) (netwire.Reply, error) {
		until, ok := ctx.Deadline()
		close(asked)
		<-left
		if d := time.Until(until); !ok || d > 2*time.Second {
			saw <- fmt.Errorf("the question ends in %v, %v", d, ok)
		} else {
			saw <- ctx.Err()
		}
		return netwire.Reply{Status: netwire.Refused}, nil
	}})
	ctx, leave := context.WithCancel(context.Background())
	go s.decide(ctx, phone, proxywire.Place{Number: 1}, false)
	<-asked
	leave()
	close(left)
	if err := <-saw; err != nil {
		t.Error(err)
	}
}

// sharing is a request for label's place on a connection made for another's, as
// an iPhone's browsers send it.
func sharing(label string) func(*http.Request) {
	return func(q *http.Request) { q.Host = label + "." + gate }
}

// A browser may send the requests of several web places over the one HTTP/2
// connection it made for the first, since one certificate covers them all.
// Each is asked about and answered as on a connection of its own, and the
// journal names every place the connection was for.
func TestOneConnectionCarriesSeveralPlaces(t *testing.T) {
	r := serveWeb(t)
	r.open()
	mine, held := ownCert(t)
	send(r.places, 2, []proxywire.Place{place(5, "wiki", held), place(7, "git", public), place(9, "grafana", appcert.Cert{})})
	says := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, q *http.Request) {
			_, _ = io.WriteString(w, strings.Join([]string{name, q.Host, q.Header.Get("X-Forwarded-Host"), q.Header.Get("X-Forwarded-For"), q.RemoteAddr}, " "))
		}
	}
	r.behind(t, wikiApp, &mine, says("wiki"))
	r.behind(t, grafanaApp, nil, says("grafana"))
	c := r.client(t, true)
	from := map[string]string{} // each app's own connection
	for i, label := range []string{"wiki", "grafana", "wiki", "grafana", "grafana", "wiki"} {
		res, body := fetch(t, c, "GET", "https://wiki."+gate+"/", sharing(label))
		name := label + "." + gate
		app, ok := strings.CutPrefix(body, strings.Join([]string{label, name, name, "127.0.0.1 "}, " "))
		if res.StatusCode != http.StatusOK || !ok {
			t.Fatalf("request %d, for %s: %d %q", i, label, res.StatusCode, body)
		}
		if was, again := from[label]; again && was != app {
			t.Errorf("request %d went to %s's app over a new connection", i, label)
		}
		from[label] = app
		if q, want := r.netd.questions(), (question{loop, map[string]uint32{"wiki": 5, "grafana": 9}[label]}); !slices.Equal(q, []question{want}) {
			t.Errorf("request %d, for %s, asked %v", i, label, q)
		}
	}
	if from["wiki"] == from["grafana"] {
		t.Error("two places' apps were asked over one connection")
	}

	// What a device may not open, it gets there as on a connection of its
	// own, and no app hears of it.
	r.dials()
	for state, set := range map[string]func(*fakeNetd){
		"wiki alone is open": func(f *fakeNetd) { f.status[5] = netwire.OK },
		"locked":             func(f *fakeNetd) { f.lockedAll = true },
		"unheard":            func(f *fakeNetd) { f.status[5], f.status[9], f.fail = netwire.OK, netwire.OK, true },
	} {
		r.netd.set(set)
		for _, label := range []string{"git", "grafana", "nothing-here"} {
			shared, page := fetch(t, c, "GET", "https://wiki."+gate+"/", sharing(label))
			asked := r.netd.questions()
			own, same := fetch(t, r.client(t, true), "GET", "https://"+label+"."+gate+"/", nil)
			if shared.StatusCode != own.StatusCode || shared.StatusCode < 400 || page != same || !slices.Equal(asked, r.netd.questions()) || len(asked) != 1 {
				t.Errorf("%s, %s: %d on a shared connection, %d on its own; asked %v", state, label, shared.StatusCode, own.StatusCode, asked)
			}
		}
	}
	if d := r.dials(); len(d) != 0 {
		t.Errorf("apps were asked at %v", d)
	}
	c.CloseIdleConnections()
	wait(t, "the shared connection's line", func() bool { return strings.Contains(r.journal.String(), " place=wiki,grafana,git\n") })
	if strings.Contains(r.journal.String(), "nothing-here") {
		t.Errorf("the journal holds a name no place has:\n%s", r.journal)
	}
}

// Access that ends at a place ends what runs there within a second, on a
// connection made for another place too.
func TestAccessThatEndsIsFeltOnASharedConnection(t *testing.T) {
	r := serveWeb(t)
	r.open()
	var gone atomic.Int64
	r.behind(t, grafanaApp, nil, flowing(&gone))
	c := r.client(t, true)
	c.Timeout = 0
	q, err := http.NewRequest("GET", "https://wiki."+gate+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	sharing("grafana")(q)
	res, err := c.Do(q)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", res, err)
	}
	defer res.Body.Close()
	r.netd.set(func(f *fakeNetd) { f.status[5] = netwire.OK }) // wiki stays open
	start := time.Now()
	_, err = io.Copy(io.Discard, res.Body)
	wait(t, "the app's side ends", func() bool { return gone.Load() == 1 })
	if took := time.Since(start); err == nil || took > 2*time.Second {
		t.Errorf("it ended after %v with %v", took, err)
	}
}
