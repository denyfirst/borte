package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/proxywire"
)

// Web says what borte-proxy serves devices from.
type Web struct {
	Name   string                // the pages' name; every web place is one label under it
	Places *Places               // the table borted sends
	Certs  *keypair.Certificates // the wildcard under Name
	// May asks borte-netd whether the device at a tunnel address may open
	// the place of a number now: netclient.Questions.May.
	May func(ctx context.Context, device netip.Addr, place uint32) (netwire.Reply, error)
	// Dial connects to the apps, and Roots judges the certificates public
	// authorities made for them. Without Roots none of those apps opens.
	Dial  appcert.Dial
	Roots *x509.CertPool
	Log   *slog.Logger // nil discards
	// body is the longest body a request may have, maxBody for 0. Only this
	// package's tests set it.
	body int64
}

// Limits on a request and its connection.
const (
	maxHeader     = 64 << 10
	maxStreams    = 100
	headerTimeout = 10 * time.Second // also the TLS handshake's
	idleTimeout   = 2 * time.Minute
	// pageTimeout bounds reading a request borte-proxy answers itself, and
	// writing its answer. An app's take as long as access lasts.
	pageTimeout = 30 * time.Second
	// mayTimeout bounds borte-netd's answer. Without one, nothing opens.
	mayTimeout = 2 * time.Second
	// endTimeout is how long the answers in hand get when borte-proxy stops.
	endTimeout = 5 * time.Second
)

func (c Web) check() error {
	if !hostname.Valid(c.Name) || c.Places == nil || c.Certs == nil || c.Certs.Name() != "*."+c.Name || c.May == nil || c.Dial == nil {
		return ErrConfig
	}
	return nil
}

// ServeWeb answers devices until ctx ends or a listener fails: on https the
// web places, and on plain, port 80, only the way to https.
//
// A connection on https completes its handshake only for a name one label
// under the pages' name. Each request on it must be for such a name too, as
// site.asked says, and is answered only after borte-netd was asked about the
// device and the place at that name, under a number no place has when there
// is none. So a device learns nothing of a place it may not open, not even
// from the time taken.
// A yes opens the place's app, and is asked for again while the request
// runs.
func ServeWeb(ctx context.Context, cfg Web, https, plain net.Listener) error {
	if err := cfg.check(); err != nil {
		return err
	}
	if https == nil || plain == nil {
		return ErrConfig
	}
	s := newSite(cfg)
	count := newOpen()
	servers := []*http.Server{s.server(s, true), s.server(http.HandlerFunc(s.redirect), false)}
	ended := make(chan error, len(servers))
	go func() { ended <- servers[0].ServeTLS(&listener{https, count, s.log.With("port", 443)}, "", "") }()
	go func() { ended <- servers[1].Serve(&listener{plain, count, s.log.With("port", 80)}) }()
	var err error
	left := len(servers)
	select {
	case err = <-ended:
		left--
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), endTimeout)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(end)
	}
	// What still runs ends now. A WebSocket's connection is no server's any
	// more, so Shutdown and Close pass it by.
	last, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	s.running.stop(last)
	for _, srv := range servers {
		_ = srv.Close()
	}
	for range left {
		<-ended
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// site answers devices' requests.
type site struct {
	cfg     Web
	log     *slog.Logger
	running *requests
	maxBody int64
}

func newSite(cfg Web) *site {
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &site{cfg: cfg, log: log, maxBody: maxBody}
	if cfg.body != 0 {
		s.maxBody = cfg.body
	}
	s.running = newRequests(s.still)
	return s
}

// server returns one listener's server: HTTP/1.1 and HTTP/2 over TLS, or
// HTTP/1.1 alone.
func (s *site) server(h http.Handler, secure bool) *http.Server {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	srv := &http.Server{
		Handler:                      h,
		Protocols:                    &protocols,
		ReadHeaderTimeout:            headerTimeout,
		ReadTimeout:                  pageTimeout,
		WriteTimeout:                 pageTimeout,
		IdleTimeout:                  idleTimeout,
		MaxHeaderBytes:               maxHeader,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	if secure {
		protocols.SetHTTP2(true)
		// A browser always reads its HTTP/2 connection, whatever it does
		// with one answer: one that takes no byte for so long is gone.
		srv.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: maxStreams, MaxReadFrameSize: 1 << 14, WriteByteTimeout: pageTimeout}
		srv.TLSConfig = s.cfg.Certs.TLSConfig()
		srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
			if t, ok := c.(*tls.Conn); ok {
				return context.WithValue(ctx, connKey{}, t.NetConn())
			}
			return ctx
		}
	} else {
		srv.SetKeepAlivesEnabled(false)
	}
	return srv
}

// connKey is where a request's context holds its *deviceConn.
type connKey struct{}

// asked is the name r is for, and whether its connection may carry it: one
// for the name its TLS handshake was for or, over HTTP/2, for any other one
// label under the pages' name.
//
// A browser sends requests for several names over one HTTP/2 connection when
// one certificate covers them all and they lead to one address, as the web
// places' do. Most ask again on a connection of its own when they get 421
// for it, but an iPhone's show that to the person. So the request's own name
// is the one that counts, for the question to borte-netd and for everything
// after it. No browser shares a connection over HTTP/1.1.
func (s *site) asked(r *http.Request) (string, bool) {
	if r.TLS == nil || !strings.HasSuffix(r.TLS.ServerName, "."+s.cfg.Name) {
		return "", false
	}
	name := strings.TrimSuffix(r.Host, ":443")
	return name, name == r.TLS.ServerName || r.ProtoMajor == 2 && keypair.Covers("*."+s.cfg.Name, name)
}

// ServeHTTP answers one request for a web place.
func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	asked, ok := s.asked(r)
	if !ok {
		sentence(w, http.StatusMisdirectedRequest, "This is not the address of this connection.")
		return
	}
	// "OPTIONS *" and CONNECT ask for no address at a place, and CONNECT
	// would make a tunnel of the connection. HTTP/2 lets a space into a
	// query, but on the app's request line it would end the address there.
	if r.Method == http.MethodConnect || !strings.HasPrefix(r.URL.RequestURI(), "/") || strings.Contains(r.URL.RawQuery, " ") {
		sentence(w, http.StatusBadRequest, "This request is for no address.")
		return
	}
	// Over HTTP/2, Go reads a length that is no number as none, and the app
	// would get the request without its body. Over HTTP/1.1 it refuses it.
	if length := r.Header["Content-Length"]; len(length) != 0 {
		if _, err := strconv.ParseUint(length[0], 10, 63); err != nil {
			sentence(w, http.StatusBadRequest, "This request's length is no number.")
			return
		}
	}
	c, ok := r.Context().Value(connKey{}).(*deviceConn)
	if !ok {
		sentence(w, http.StatusInternalServerError, "Borte lost this connection.")
		return
	}
	label := strings.TrimSuffix(asked, "."+s.cfg.Name)
	pl, known := s.cfg.Places.Place(label)
	if known {
		c.at(label)
	}
	st := s.decide(r.Context(), c.device, pl, known)
	if st == opens {
		s.open(w, r, c, asked, pl)
		return
	}
	s.show(w, r, newView(st, s.cfg.Name, asked, c.device, pl))
}

// show answers with one of borte-proxy's own pages.
func (s *site) show(w http.ResponseWriter, r *http.Request, v view) {
	if err := answer(w, r, v); err != nil {
		s.log.Error("proxy: a page could not be drawn", "error", err.Error())
	}
}

// still says whether a device's requests at an app may go on: they may only
// while the table holds the place just as it was and borte-netd says yes.
func (s *site) still(p pass) state {
	pl, known := s.cfg.Places.Place(p.app.label)
	st := s.decide(context.Background(), p.device, pl, known)
	if st == opens && appOf(pl) != p.app {
		return stalled // the place changed: a browser that asks again gets it
	}
	return st
}

// decide says what device gets at pl, which is only a number when no place
// is known at the name. borte-netd is asked every time, and only its yes
// opens a place.
func (s *site) decide(ctx context.Context, device netip.Addr, pl proxywire.Place, known bool) state {
	// A browser that leaves does not end the question: the connection to
	// borte-netd it goes over is the next device's too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mayTimeout)
	defer cancel()
	may, err := s.cfg.May(ctx, device, pl.Number)
	switch {
	case err != nil:
		s.log.Warn("proxy: borte-netd did not answer, so nothing was opened", "error", err.Error())
		return none
	case may.Status == netwire.Locked:
		return locked
	case may.Status != netwire.OK || !known:
		return none
	case pl.Stopped:
		return stopped
	}
	return opens
}

// redirect sends a browser on port 80 to the same address over HTTPS, and
// only at a name one label under the pages' name, so nowhere else. It asks
// borte-netd nothing and says nothing of which places exist.
func (s *site) redirect(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSuffix(r.Host, ":80")
	to := r.URL.RequestURI()
	if !keypair.Covers("*."+s.cfg.Name, host) || !strings.HasPrefix(to, "/") || r.Method == http.MethodConnect {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("This is not a web place's address.\n"))
		return
	}
	// With a type set, http.Redirect writes no body.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Redirect(w, r, "https://"+host+to, http.StatusPermanentRedirect) // #nosec G710 -- host is one label under the pages' name, and to begins with a slash.
}
