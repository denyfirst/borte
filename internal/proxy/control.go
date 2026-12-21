// Package proxy is borte-proxy ([ADR 0012]), which serves web places:
// ServeWeb answers devices, and Serve answers borted. The way to the apps
// is not built yet, so a place that opens says its app is not answering.
//
// borted asks on a socket of its own, and sends the table of web places
// there. systemd makes the socket as root, of group borted; each connection
// is checked with SO_PEERCRED and admitted only from borted's UID. A
// connection carries one request, decoded by proxywire, and its answer:
//
//   - Table takes one part of the web places' table, and answers the table
//     served. Places says how a table is taken.
//   - Wait answers at once when borted has not heard of the table served
//     or of a stop, and otherwise when either comes, or after WaitFor.
//   - Look reads the certificate an app shows, under a place's name in
//     the browser below the pages' name.
//   - Holds answers the wildcard served, without its key.
//   - Order has the wildcard ordered under borted's yes, one order at a
//     time, and passes each stage on as it begins. It answers the new
//     certificate without its key, or the failure's class. Why a
//     certificate was refused stays in this process's journal.
//
// Anything malformed ends the connection unanswered. Wait and Order end
// when borted leaves or says anything more.
//
// [ADR 0012]: https://github.com/denyfirst/borte/blob/main/docs/adr/0012-borte-proxy.md
package proxy

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/netip"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/proxywire"
)

// Config says who may ask, and what borte-proxy answers with.
type Config struct {
	BortedUID uint32 // the only peer admitted
	// Name is the pages' name. A look asks for a name one label under it.
	Name   string
	Places *Places
	// Held returns the wildcard's leaf served now, or nil when there is
	// none.
	Held func() *x509.Certificate
	// Get makes a new key, orders the wildcard for it under yes and puts it
	// in use, telling stage each stage as it begins: keypair.Getter.Get.
	Get func(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error)
	// Look reads the certificate the app at at shows when asked for name:
	// appcert.Look, with borte-proxy's way out and the system's roots.
	Look func(ctx context.Context, at netip.AddrPort, name string) (appcert.Cert, error)
	Log  *slog.Logger // nil discards
}

// Limits on connections and time.
const (
	// maxConns bounds borted's connections in hand at once: a wait, an
	// order, a look, a table and a question, and some to spare.
	maxConns     = 8
	readTimeout  = 5 * time.Second
	writeTimeout = 5 * time.Second
	// lookTimeout bounds a look, which appcert.Look bounds itself.
	lookTimeout = 2 * appcert.Wait
	// maxOrder bounds an order: borte-proxy's client of borte-certd stops
	// one at 31 minutes.
	maxOrder = 32 * time.Minute
)

// ErrConfig is a configuration Serve refuses.
var ErrConfig = errors.New("proxy: invalid configuration")

// check refuses root as the peer, a name that is not one for the pages, and
// anything missing.
func (c Config) check() error {
	if c.BortedUID == 0 || !hostname.Valid(c.Name) || c.Places == nil || c.Held == nil || c.Get == nil || c.Look == nil {
		return ErrConfig
	}
	return nil
}

// packetConn is one admitted connection that moves whole messages. The
// Linux one refuses truncated messages and passed descriptors; tests use a
// fake.
type packetConn interface {
	readPacket(limit int, deadline time.Time) ([]byte, error)
	writePacket(b []byte, deadline time.Time) error
	Close() error
}

// errRefusedPacket marks a message the connection ends on.
var errRefusedPacket = errors.New("proxy: refused packet")

// server answers admitted connections.
type server struct {
	cfg      Config
	log      *slog.Logger
	ordering chan struct{} // held while an order runs
	waitFor  time.Duration // how long a wait with no news is held: WaitFor
}

func newServer(cfg Config) *server {
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &server{cfg: cfg, log: log, ordering: make(chan struct{}, 1), waitFor: proxywire.WaitFor}
}

// serveConn answers the one request on conn.
func (s *server) serveConn(ctx context.Context, conn packetConn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	data, err := conn.readPacket(proxywire.MaxMessage, time.Now().Add(readTimeout))
	switch {
	case errors.Is(err, errRefusedPacket):
		s.log.Warn("proxy: refused a packet")
		return
	case err != nil: // borted left, or the time ran out
		return
	}
	req, err := proxywire.Decode(data)
	if err != nil {
		s.log.Warn("proxy: refused a malformed request")
		return
	}
	switch req.Verb {
	case proxywire.Table:
		_ = s.send(conn, req.Verb, proxywire.Reply{Kind: proxywire.KindServed, Table: s.cfg.Places.take(req)})
	case proxywire.Wait:
		s.wait(ctx, conn, req.Table)
	case proxywire.Look:
		s.look(ctx, conn, req)
	case proxywire.Holds:
		r := proxywire.Reply{Kind: proxywire.KindHeld}
		if leaf := s.cfg.Held(); leaf != nil {
			r.Leaf = leaf.Raw
		}
		_ = s.send(conn, req.Verb, r)
	case proxywire.Order:
		s.order(ctx, conn, req.Yes)
	}
}

// send writes one answer, or nothing when the protocol refuses it.
func (s *server) send(conn packetConn, verb proxywire.Verb, r proxywire.Reply) error {
	b, err := proxywire.EncodeReply(verb, r)
	if err != nil {
		s.log.Error("proxy: an answer was refused by the protocol", "verb", int(verb), "kind", int(r.Kind))
		return err
	}
	return conn.writePacket(b, time.Now().Add(writeTimeout))
}

// watch cancels when borted says anything more on conn, or leaves. The
// function it returns closes conn and waits for the watch to end.
func watch(conn packetConn, cancel context.CancelFunc, until time.Time) func() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = conn.readPacket(1, until)
		cancel()
	}()
	return func() { _ = conn.Close(); <-done }
}

// wait answers borted, which last heard of table have, once there is news
// for it, or after WaitFor with none. Stops are heard once they are sent.
func (s *server) wait(ctx context.Context, conn packetConn, have uint64) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer watch(conn, cancel, time.Now().Add(s.waitFor+time.Minute))()
	timer := time.NewTimer(s.waitFor)
	defer timer.Stop()
	for expired := false; ; {
		served, stops, woken := s.cfg.Places.news(have)
		if woken != nil && !expired {
			select {
			case <-woken:
			case <-timer.C:
				expired = true
			case <-ctx.Done():
				return
			}
			continue
		}
		if s.send(conn, proxywire.Wait, proxywire.Reply{Kind: proxywire.KindNews, Table: served, Stops: stops}) == nil {
			s.cfg.Places.heard(stops)
		}
		return
	}
}

// look reads the certificate of the app req names, under its label below
// the pages' name.
func (s *server) look(ctx context.Context, conn packetConn, req proxywire.Request) {
	ctx, cancel := context.WithTimeout(ctx, lookTimeout)
	defer cancel()
	name := req.Label + "." + s.cfg.Name
	failed := func(why proxywire.LookWhy) proxywire.Reply {
		return proxywire.Reply{Kind: proxywire.KindLookFailed, Why: why}
	}
	r := failed(proxywire.LookFailed)
	if hostname.Valid(name) {
		c, err := s.cfg.Look(ctx, req.App, name)
		switch {
		case errors.Is(err, appcert.ErrNoAnswer):
			r = failed(proxywire.NoAnswer)
		case errors.Is(err, appcert.ErrNotHTTPS):
			r = failed(proxywire.NotHTTPS)
		case err != nil:
			s.log.Warn("proxy: a look failed", "error", err.Error())
		default:
			r = proxywire.Reply{Kind: proxywire.KindShown, Cert: c}
			if _, err := proxywire.EncodeReply(proxywire.Look, r); err != nil {
				s.log.Warn("proxy: a look read a certificate the protocol does not carry")
				r = failed(proxywire.LookFailed)
			}
		}
	}
	_ = s.send(conn, proxywire.Look, r)
}

// order has the wildcard ordered under yes, once no other order runs, and
// answers each stage, then the certificate or the failure's class.
func (s *server) order(ctx context.Context, conn packetConn, yes issuer.Yes) {
	ctx, cancel := context.WithTimeout(ctx, maxOrder)
	defer cancel()
	// borted says nothing more while the order runs: whatever it does next,
	// leaving included, stops it.
	defer watch(conn, cancel, time.Now().Add(maxOrder+time.Minute))()
	select {
	case s.ordering <- struct{}{}:
		defer func() { <-s.ordering }()
	case <-ctx.Done():
		return
	}
	var last issuer.Stage
	leaf, err := s.cfg.Get(ctx, yes, func(st issuer.Stage) {
		if !st.Valid() || st <= last {
			return
		}
		last = st
		if s.send(conn, proxywire.Order, proxywire.Reply{Kind: proxywire.KindStage, Stage: st}) != nil {
			cancel()
		}
	})
	if err == nil && leaf == nil {
		err = errors.New("proxy: the order gave no certificate")
	}
	r := proxywire.Reply{Kind: proxywire.KindHeld}
	if err != nil {
		r = failure(err)
		s.log.Warn("proxy: an order for the web places' certificate failed", "class", int(r.Fail), "error", err.Error())
	} else {
		r.Leaf = leaf.Raw
		s.log.Info("proxy: an order gave the web places a new certificate", "until", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	_ = s.send(conn, proxywire.Order, r)
}

// failure is the answer for an order's err: its class, and for the CA's
// failure its stage, its reason and its wait in whole seconds up to
// MaxWait.
func failure(err error) proxywire.Reply {
	r := proxywire.Reply{Kind: proxywire.KindFailed, Fail: proxywire.FailNoAnswer}
	var f *issuer.Failure
	switch {
	case errors.As(err, &f) && f.Stage.Valid() && f.Reason.Valid():
		r.Fail, r.Stage, r.Reason = proxywire.FailCA, f.Stage, f.Reason
		r.Wait = min(max(f.Wait, 0), certwire.MaxWait)
		if r.Wait%time.Second != 0 {
			r.Wait = r.Wait.Truncate(time.Second) + time.Second
		}
	case errors.Is(err, certwire.ErrMalformed):
		r.Fail = proxywire.FailCertd
	case errors.Is(err, keypair.ErrKey):
		r.Fail = proxywire.FailKey
	case errors.Is(err, keypair.ErrKeep):
		r.Fail = proxywire.FailKeep
	case errors.Is(err, keypair.ErrCertificate):
		r.Fail = proxywire.FailCertificate
	}
	return r
}
