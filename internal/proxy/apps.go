package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	stdlog "log"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync/atomic"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/proxywire"
)

// Limits on the way to an app.
const (
	maxBody     = 1 << 30          // a request's body
	dialTimeout = 5 * time.Second  // to connect
	tlsTimeout  = 10 * time.Second // for the app's TLS handshake
	appTimeout  = 2 * time.Minute  // for its first answer to a whole request
	maxAnswer   = 256 << 10        // the headers of its answer
	// keepApp is how long a connection to an app waits for the same
	// device's next request: a page's files come together. Apps that hang
	// up on an idle connection wait longer than this, so none does just as
	// a request goes out on it.
	keepApp = time.Second
	// maxKept is the most connections to an app that wait so.
	maxKept = 32
)

// open carries one request to pl's app and its answer back, for as long as
// the device may open the place.
//
// Go's reverse proxy writes the request anew, so the app reads what
// borte-proxy read, however the device framed it. The app's connections are
// the device connection's own (deviceConn.way), so no answer meant for one
// device can reach another.
func (s *site) open(w http.ResponseWriter, r *http.Request, c *deviceConn, asked string, pl proxywire.Place) {
	if r.ContentLength > s.maxBody {
		tooLarge(w)
		return
	}
	p := pass{device: c.device, app: appOf(pl)}
	g := s.running.join(p)
	if g == nil {
		sentence(w, http.StatusTooManyRequests, "This device has too many requests open.")
		return
	}
	defer s.running.leave(p, g)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// A page's time limits would cut a long download, an upload or a
	// WebSocket. An app's traffic may take as long as access lasts.
	limits := http.NewResponseController(w)
	_ = errors.Join(limits.SetReadDeadline(time.Time{}), limits.SetWriteDeadline(time.Time{}))
	var answered atomic.Bool // whether the app's answer began
	ended := make(chan struct{})
	stopEnding := context.AfterFunc(g.ctx, func() {
		defer close(ended)
		if answered.Load() {
			// The connection is this device's alone. It goes before the
			// app's does, or a WebSocket would close it in the ordinary way
			// first. It takes other places' requests on it along: that the
			// device gets nothing more of this one counts for more.
			c.cut()
			cancel()
			return
		}
		cancel()
		// A page says why. A time that has passed ends what still waits
		// for the rest of the request.
		_ = limits.SetReadDeadline(time.Unix(1, 0))
	})
	defer func() {
		if !stopEnding() {
			<-ended // limits must not be used once ServeHTTP returned
			return
		}
		until := time.Now().Add(pageTimeout)
		_ = errors.Join(limits.SetReadDeadline(until), limits.SetWriteDeadline(until))
	}()

	r.Body = http.MaxBytesReader(w, r.Body, s.maxBody)
	(&httputil.ReverseProxy{
		Transport: c.way(p.app, func() *http.Transport { return s.transport(asked, p.app) }),
		Rewrite: func(pr *httputil.ProxyRequest) {
			rewrite(pr, asked, c.device.String(), p.app)
		},
		ModifyResponse: func(res *http.Response) error {
			answered.Store(true)
			if g.ctx.Err() != nil { // access ended just before
				return context.Cause(g.ctx)
			}
			if _, ok := res.Header[hsts[0]]; !ok {
				res.Header.Set(hsts[0], hsts[1])
			}
			// Another way to the app is one no device can take.
			res.Header.Del("Alt-Svc")
			if isPage(r, res.Header) {
				// Whatever the app says: a page the browser kept, it shows
				// again without asking anyone, after a lock too.
				res.Header.Set("Cache-Control", "no-store")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			_ = limits.SetWriteDeadline(time.Now().Add(pageTimeout))
			s.failed(w, r, g, asked, pl, err)
		},
		// What it would log may hold what an app sent.
		ErrorLog: stdlog.New(io.Discard, "", 0),
	}).ServeHTTP(w, r.WithContext(ctx))
}

// isPage says whether a browser opens the app's answer to r as a page: it
// asked for one, or it does not say what it asked for, as an old one does
// not, and got HTML. What a page is made of is not: its scripts, styles and
// pictures stay kept as the app says, or every page would load them anew.
func isPage(r *http.Request, answer http.Header) bool {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "document":
		return true
	case "":
		kind, _, _ := mime.ParseMediaType(answer.Get("Content-Type"))
		return kind == "text/html" || kind == "application/xhtml+xml"
	}
	return false
}

// failed answers a request whose app gave no answer to pass on.
func (s *site) failed(w http.ResponseWriter, r *http.Request, g *group, asked string, pl proxywire.Place, err error) {
	device := deviceOf(r.RemoteAddr)
	st := stalled
	var why over
	var other *appcert.OtherError
	var large *http.MaxBytesError
	switch {
	case errors.As(context.Cause(g.ctx), &why):
		st = why.state
		w.Header().Set("Connection", "close")
	case r.Context().Err() != nil:
		panic(http.ErrAbortHandler) // the device left, so no one reads an answer
	case errors.As(err, &large):
		tooLarge(w)
		return
	case errors.As(err, &other):
		if s.cfg.Places.Stop(pl.Number, pl.Cert, other.Shown) {
			s.log.Warn("proxy: a web place's app showed another certificate, so it opens for no one until an admin decides",
				"place", pl.Label, "held", pl.Cert.ID(), "shown", other.Shown.ID())
		}
		// The table may have changed meanwhile: what it says now is shown.
		if now, ok := s.cfg.Places.Place(pl.Label); ok && now.Stopped {
			st = stopped
		}
	default:
		s.log.Warn("proxy: a web place's app did not answer", "place", pl.Label, "why", reason(err))
	}
	s.show(w, r, newView(st, s.cfg.Name, asked, device, pl))
}

// reason says why an app did not answer, in words that hold nothing the app
// or the device sent.
func reason(err error) string {
	var dial *net.OpError
	var record tls.RecordHeaderError
	var timed net.Error
	switch {
	case errors.Is(err, appcert.ErrEnded), errors.Is(err, appcert.ErrNoRoots):
		return err.Error()
	case errors.As(err, &dial) && dial.Op == "dial":
		return err.Error()
	case errors.As(err, &record):
		return "it does not speak HTTPS"
	case errors.As(err, &timed) && timed.Timeout():
		return "it took too long"
	}
	return "it broke off, or its answer was not HTTP"
}

// rewrite makes the request the app gets out of the device's: for the name
// the browser asked for, so one server can hold several places, and saying
// itself which device it is from.
func rewrite(pr *httputil.ProxyRequest, asked, device string, a app) {
	out := pr.Out
	out.URL.Scheme, out.URL.Host = "http", a.at.String()
	if a.tls {
		out.URL.Scheme = "https"
	}
	out.Host = asked
	// ReverseProxy drops what net/url cannot read of a query. The app gets
	// it as it came: borte-proxy decides nothing by it.
	out.URL.RawQuery = pr.In.URL.RawQuery
	out.Trailer = nil
	maps.DeleteFunc(out.Header, func(name string, _ []string) bool { return saysWhoAsks(name) })
	out.Header.Set("X-Forwarded-For", device)
	out.Header.Set("X-Forwarded-Host", asked)
	out.Header.Set("X-Forwarded-Proto", "https")
	// WebSocket is the one protocol a connection may change to. Any other
	// would carry requests borte-proxy never reads.
	if !strings.EqualFold(out.Header.Get("Upgrade"), "websocket") || out.Method != http.MethodGet || out.ContentLength != 0 {
		out.Header.Del("Connection")
		out.Header.Del("Upgrade")
	}
}

// saysWhoAsks reports whether a header tells an app who a request is from,
// or how it came: only borte-proxy says that. Many servers hand an app an
// underscore in a header's name as they do a hyphen, and some, as lighttpd,
// every mark there is.
func saysWhoAsks(name string) bool {
	name = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '-'
	}, strings.ToLower(name))
	return name == "forwarded" || name == "x-real-ip" || strings.HasPrefix(name, "x-forwarded")
}

// transport is a device connection's way to a's app: HTTP/1.1 alone, to that
// one address whatever a request says, and for an HTTPS app only over
// handshakes in which it shows the certificate it is held to.
func (s *site) transport(asked string, a app) *http.Transport {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	t := &http.Transport{
		Protocols: &protocols,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()
			return s.cfg.Dial(ctx, "tcp", a.at.String())
		},
		TLSHandshakeTimeout:    tlsTimeout,
		ResponseHeaderTimeout:  appTimeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maxAnswer,
		IdleConnTimeout:        keepApp,
		MaxIdleConnsPerHost:    maxKept,
		DisableCompression:     true, // the browser and the app settle it
	}
	if a.tls {
		t.TLSClientConfig = a.cert.VerifyingConfig(asked, s.cfg.Roots)
	}
	return t
}

func tooLarge(w http.ResponseWriter) {
	sentence(w, http.StatusRequestEntityTooLarge, "This is more than Borte passes on at once: 1 GiB.")
}
