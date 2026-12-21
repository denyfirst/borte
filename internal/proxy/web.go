package proxy

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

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
	Log *slog.Logger // nil discards
}

// Limits on a request and its connection.
const (
	maxHeader     = 64 << 10
	maxStreams    = 100
	headerTimeout = 10 * time.Second // also the TLS handshake's
	idleTimeout   = 2 * time.Minute
	// pageTimeout bounds reading a request and writing its answer.
	pageTimeout = 30 * time.Second
	// mayTimeout bounds borte-netd's answer. Without one, nothing opens.
	mayTimeout = 2 * time.Second
	// endTimeout is how long the answers in hand get when borte-proxy stops.
	endTimeout = 5 * time.Second
)

func (c Web) check() error {
	if !hostname.Valid(c.Name) || c.Places == nil || c.Certs == nil || c.Certs.Name() != "*."+c.Name || c.May == nil {
		return ErrConfig
	}
	return nil
}

// ServeWeb answers devices until ctx ends or a listener fails: on https the
// web places, and on plain, port 80, only the way to https.
//
// A connection on https completes its handshake only for a name one label
// under the pages' name. Each request on it must be for that name, and is
// answered only after borte-netd was asked about the device and the place,
// under a number no place has when there is none at that name. So a device
// learns nothing of a place it may not open, not even from the time taken.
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
	cfg Web
	log *slog.Logger
}

func newSite(cfg Web) *site {
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &site{cfg: cfg, log: log}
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
		srv.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: maxStreams, MaxReadFrameSize: 1 << 14}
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

// ServeHTTP answers one request for a web place.
func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// HTTP/2 may carry requests for several names over one connection, and
	// a browser that does asks again on a connection of its own.
	if r.TLS == nil || !strings.HasSuffix(r.TLS.ServerName, "."+s.cfg.Name) ||
		r.Host != r.TLS.ServerName && r.Host != r.TLS.ServerName+":443" {
		sentence(w, http.StatusMisdirectedRequest, "This is not the address of this connection.")
		return
	}
	asked := r.TLS.ServerName
	label := strings.TrimSuffix(asked, "."+s.cfg.Name)
	device := deviceOf(r.RemoteAddr)
	pl, known := s.cfg.Places.Place(label)
	if c, ok := r.Context().Value(connKey{}).(*deviceConn); ok && known {
		c.at(label)
	}
	st := s.decide(r.Context(), device, pl, known)
	if err := answer(w, r, newView(st, s.cfg.Name, asked, device, pl)); err != nil {
		s.log.Error("proxy: a page could not be drawn", "error", err.Error())
	}
}

// decide says what device gets at pl, which is only a number when no place
// is known at the name. borte-netd is asked every time, and only its yes
// opens a place. The way to the app is ADR 0012's next part; until it is
// built, no app answers.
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
	return stalled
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
