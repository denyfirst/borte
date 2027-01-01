// Package certd serves `borte-certd`'s two sockets ([ADR 0009]).
//
// systemd makes both as root: one of group borted, one of group
// borte-proxy. Each connection is checked with SO_PEERCRED and admitted
// only from that one user's UID. The socket says which certificate an order
// on it is for: the pages' on borted's, the web places' on borte-proxy's.
// So neither can order the other's, whatever it sends. A connection carries
// one request, decoded by certwire, and its answer:
//
//   - When asks the issuer when to renew a certificate in use.
//   - Issue runs one order for the gate's name, which comes from root's
//     unit and never from the asker, and sends each stage as it begins,
//     then the chain or a failure. The order stops when the asker leaves,
//     says anything more, or cannot be told a stage.
//   - State says the CA, the account, and for one certificate the order
//     running and how the last one ended, from the book.
//   - Terms asks the CA for the subscriber agreement it names now.
//   - Hand says what record a person has to write for one certificate, and
//     how far it has come ([ADR 0022]).
//
// borted may ask all five, since it decides when to renew both. borte-proxy
// may only order: the pages' order stops its one, and it begins one at most
// every PlacesSpacing.
//
// Anything malformed, or not the socket's, ends the connection unanswered.
// Nothing the CA or deSEC said reaches a log or an answer but what certwire
// carries.
//
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
// [ADR 0022]: https://github.com/denyfirst/borte/blob/main/docs/adr/0022-the-dns-you-have.md
package certd

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
)

// Orders is the issuer, as the socket uses it. *issuer.Issuer is one.
type Orders interface {
	Issue(ctx context.Context, o issuer.Order, stage func(issuer.Stage)) ([][]byte, error)
	Renewal(ctx context.Context, h issuer.Held) issuer.Renewal
	Terms(ctx context.Context) (string, error)
	Hand(ctx context.Context, o issuer.Order, fresh bool) (issuer.Hand, error)
	Account() string
}

// Config says who may ask, for which name, and who answers.
type Config struct {
	BortedUID uint32 // the only peer admitted on borted's socket
	ProxyUID  uint32 // the only peer admitted on borte-proxy's
	Name      string // the pages' name; orders are for it, or the wildcard under it
	Directory string // the CA's directory the issuer orders from
	Orders    Orders
	Book      *Book
	Log       *slog.Logger // nil discards
}

// Limits on connections and time.
const (
	// maxConns bounds borted's connections in hand at once: one order, and
	// borted's questions while it runs. maxProxyConns bounds borte-proxy's,
	// which take none of borted's: one order, and one that is refused
	// while the order before it ends.
	maxConns      = 4
	maxProxyConns = 2
	readTimeout   = 5 * time.Second
	writeTimeout  = 5 * time.Second
	// askTimeout bounds asking the CA and DNS, for When, Terms and Hand.
	askTimeout = 2 * time.Minute
	// maxOrder bounds one order: the wait for the name servers is ten
	// minutes, and the CA's checks take seconds.
	maxOrder = 30 * time.Minute
)

// ErrConfig is a configuration Serve refuses.
var ErrConfig = errors.New("certd: invalid configuration")

// check refuses root as a peer, one user as both, a name that is not one
// for the pages, and a directory that is not an HTTPS address.
func (c Config) check() error {
	if c.BortedUID == 0 || c.ProxyUID == 0 || c.BortedUID == c.ProxyUID ||
		!hostname.Valid(c.Name) || !issuer.ValidAddress(c.Directory) || c.Orders == nil || c.Book == nil {
		return ErrConfig
	}
	return nil
}

// logger is where what is refused and how orders end is said.
func (c Config) logger() *slog.Logger {
	if c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return c.Log
}

// packetConn is one admitted connection that moves whole messages. The
// Linux implementation refuses truncated messages and passed descriptors;
// tests use a fake.
type packetConn interface {
	readPacket(limit int, deadline time.Time) ([]byte, error)
	writePacket(b []byte, deadline time.Time) error
	Close() error
}

// errRefusedPacket marks a message the connection ends on.
var errRefusedPacket = errors.New("certd: refused packet")

// server answers admitted connections.
type server struct {
	cfg   Config
	log   *slog.Logger
	now   func() time.Time
	turns turns
}

// serveConn answers the one request on conn, which came on the socket for
// the orders of which.
func (s *server) serveConn(ctx context.Context, which issuer.Which, conn packetConn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	data, err := conn.readPacket(certwire.MaxMessage, time.Now().Add(readTimeout))
	switch {
	case errors.Is(err, errRefusedPacket):
		s.log.Warn("certd: refused a packet")
		return
	case err != nil: // the peer left, or the time ran out
		return
	}
	req, err := certwire.Decode(data)
	if err != nil {
		s.log.Warn("certd: refused a malformed request")
		return
	}
	// The web places' socket takes orders alone.
	if which != issuer.Pages && req.Verb != certwire.Issue {
		s.log.Warn("certd: refused a request that is not for this socket", "verb", int(req.Verb))
		return
	}
	switch req.Verb {
	case certwire.When:
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		// The wire takes whole seconds alone; whatever the issuer says is
		// rounded the safe way, or borted would hear nothing and never renew.
		s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindRenew, Renewal: s.cfg.Orders.Renewal(ctx, req.Held).Whole()})
	case certwire.State:
		s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindStatus, Status: s.cfg.Book.status(s.cfg.Directory, req.Which)})
	case certwire.Terms:
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		terms, err := s.cfg.Orders.Terms(ctx)
		if err != nil {
			s.send(conn, req.Verb, failed(err, issuer.StageAccount))
			return
		}
		s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindTerms, Terms: terms})
	case certwire.Hand:
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		hand, err := s.cfg.Orders.Hand(ctx, issuer.Order{Which: req.Which, Name: s.cfg.Name, Yes: req.Yes}, req.Fresh)
		if err != nil {
			s.send(conn, req.Verb, failed(err, issuer.StageRequest))
			return
		}
		s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindHand, Hand: hand})
	case certwire.Issue:
		s.issue(ctx, which, conn, req)
	}
}

// send writes one answer, or nothing when the protocol refuses it.
func (s *server) send(conn packetConn, verb certwire.Verb, r certwire.Reply) error {
	b, err := certwire.EncodeReply(verb, r)
	if err != nil {
		s.log.Error("certd: an answer was refused by the protocol", "verb", int(verb), "kind", int(r.Kind))
		return err
	}
	return conn.writePacket(b, time.Now().Add(writeTimeout))
}

// issue runs one order for which with the asker's request, once it is its
// turn.
func (s *server) issue(ctx context.Context, which issuer.Which, conn packetConn, req certwire.Request) {
	ctx, cancel := context.WithTimeout(ctx, maxOrder)
	defer cancel()
	// The asker says nothing more while the order runs: whatever it does
	// next, leaving included, stops it.
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_, _ = conn.readPacket(1, time.Now().Add(maxOrder+time.Minute))
		cancel()
	}()
	defer func() { _ = conn.Close(); <-watched }()

	var end func()
	if which == issuer.Places {
		var refused *issuer.Failure
		if end, refused = s.turns.forPlaces(cancel, s.now()); refused != nil {
			_ = s.send(conn, req.Verb, failed(refused, refused.Stage))
			return
		}
	} else {
		end = s.turns.forPages(ctx)
	}
	end = sync.OnceFunc(end)
	defer end()

	began, last := false, issuer.Stage(0)
	chain, err := s.cfg.Orders.Issue(ctx, issuer.Order{Which: which, Name: s.cfg.Name, Request: req.CSR, Yes: req.Yes}, func(st issuer.Stage) {
		began, last = true, st
		s.cfg.Book.running(which, st)
		if s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindStage, Stage: st}) != nil {
			cancel()
		}
	})
	reply := certwire.Reply{Kind: certwire.KindChain, Chain: chain}
	if err != nil {
		reply = failed(err, max(last, issuer.StageRequest))
	} else if _, encErr := certwire.EncodeReply(req.Verb, reply); encErr != nil {
		reply = certwire.Reply{Kind: certwire.KindFailed, Stage: issuer.StageFinish, Reason: issuer.ReasonCertificate}
	}
	if began {
		out := certwire.Outcome{At: s.now().UTC().Truncate(time.Second)}
		if reply.Kind == certwire.KindFailed {
			out.Stage, out.Reason = reply.Stage, reply.Reason
			s.log.Warn("certd: an order failed", "for", which.String(), "stage", int(out.Stage), "reason", int(out.Reason), "why", out.Reason.String())
		} else {
			s.log.Info("certd: an order gave a certificate", "for", which.String())
		}
		if err := s.cfg.Book.ended(which, out, s.cfg.Orders.Account()); err != nil {
			s.log.Warn("certd: how the order ended could not be kept", "error", err.Error())
		}
	}
	// Its turn is over before the asker knows: the web places' order, which
	// waits for the pages' certificate, is asked for at once, and would be
	// refused for this one.
	end()
	_ = s.send(conn, req.Verb, reply)
}

// newServer returns a server of cfg whose clock is now. The web places'
// orders are spaced from their last one in the book, so a borte-certd that
// is started again holds borte-proxy to the same wait; a time ahead of the
// clock, which no order of its own could have ended at, counts for nothing.
func newServer(cfg Config, now func() time.Time) *server {
	s := &server{cfg: cfg, log: cfg.logger(), now: now}
	if last := cfg.Book.status(cfg.Directory, issuer.Places).Last.At; !last.After(now()) {
		s.turns.last = last
	}
	return s
}

// failed is the answer for err: its stage and reason, and its wait in whole
// seconds up to MaxWait. An error that is not the issuer's is a stopped
// order at stage.
func failed(err error, stage issuer.Stage) certwire.Reply {
	r := certwire.Reply{Kind: certwire.KindFailed, Stage: stage, Reason: issuer.ReasonStopped}
	var f *issuer.Failure
	if errors.As(err, &f) && f.Stage.Valid() && f.Reason.Valid() {
		r.Stage, r.Reason = f.Stage, f.Reason
		r.Wait = min(max(f.Wait, 0), certwire.MaxWait)
		if r.Wait%time.Second != 0 {
			r.Wait = r.Wait.Truncate(time.Second) + time.Second
		}
	}
	return r
}
