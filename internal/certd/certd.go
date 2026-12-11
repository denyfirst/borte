// Package certd serves `borte-certd`'s socket ([ADR 0009]).
//
// systemd makes the socket as root, of group borted, and hands it over.
// Each connection is checked with SO_PEERCRED and admitted only from
// borted's UID. A connection carries one request, decoded by certwire, and
// its answer:
//
//   - When asks the issuer when to renew the certificate in use.
//   - Issue runs one order for the pages' name, which comes from root's
//     unit and never from borted, and sends each stage as it begins, then
//     the chain or a failure. The order stops when borted leaves, says
//     anything more, or cannot be told a stage.
//   - State says the CA, the account, the order running and how the last
//     one ended, from the book.
//   - Terms asks the CA for the subscriber agreement it names now.
//
// Anything malformed ends the connection unanswered. Nothing the CA or
// deSEC said reaches a log or an answer but what certwire carries.
//
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
package certd

import (
	"context"
	"errors"
	"log/slog"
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
	Account() string
}

// Config says who may ask, for which name, and who answers.
type Config struct {
	BortedUID uint32 // the only peer admitted
	Name      string // the pages' name, the only one ordered for
	Directory string // the CA's directory the issuer orders from
	Orders    Orders
	Book      *Book
	Log       *slog.Logger // nil discards
}

// Limits on connections and time.
const (
	// maxConns bounds the connections in hand at once: one order, and
	// borted's questions while it runs.
	maxConns     = 4
	readTimeout  = 5 * time.Second
	writeTimeout = 5 * time.Second
	// askTimeout bounds asking the CA, for When and Terms.
	askTimeout = 2 * time.Minute
	// maxOrder bounds one order: the wait for the name servers is ten
	// minutes, and the CA's checks take seconds.
	maxOrder = 30 * time.Minute
)

// ErrConfig is a configuration Serve refuses.
var ErrConfig = errors.New("certd: invalid configuration")

// check refuses root as the peer, a name that is not one for the pages, and
// a directory that is not an HTTPS address.
func (c Config) check() error {
	if c.BortedUID == 0 || !hostname.Valid(c.Name) || !issuer.ValidAddress(c.Directory) || c.Orders == nil || c.Book == nil {
		return ErrConfig
	}
	return nil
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
	cfg Config
	log *slog.Logger
	now func() time.Time
}

// serveConn answers the one request on conn.
func (s *server) serveConn(ctx context.Context, conn packetConn) {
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
	switch req.Verb {
	case certwire.When:
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		// The wire takes whole seconds alone; whatever the issuer says is
		// rounded the safe way, or borted would hear nothing and never renew.
		s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindRenew, Renewal: s.cfg.Orders.Renewal(ctx, req.Held).Whole()})
	case certwire.State:
		s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindStatus, Status: s.cfg.Book.status(s.cfg.Directory)})
	case certwire.Terms:
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		terms, err := s.cfg.Orders.Terms(ctx)
		if err != nil {
			s.send(conn, req.Verb, failed(err, issuer.StageAccount))
			return
		}
		s.send(conn, req.Verb, certwire.Reply{Kind: certwire.KindTerms, Terms: terms})
	case certwire.Issue:
		s.issue(ctx, conn, req)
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

// issue runs one order for the pages' name with borted's request.
func (s *server) issue(ctx context.Context, conn packetConn, req certwire.Request) {
	ctx, cancel := context.WithTimeout(ctx, maxOrder)
	defer cancel()
	// borted says nothing more while the order runs: whatever it does
	// next, leaving included, stops it.
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_, _ = conn.readPacket(1, time.Now().Add(maxOrder+time.Minute))
		cancel()
	}()
	defer func() { _ = conn.Close(); <-watched }()

	began, last := false, issuer.Stage(0)
	chain, err := s.cfg.Orders.Issue(ctx, issuer.Order{Name: s.cfg.Name, Request: req.CSR, Yes: req.Yes}, func(st issuer.Stage) {
		began, last = true, st
		s.cfg.Book.running(st)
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
		out := certwire.Outcome{At: s.clock().UTC().Truncate(time.Second)}
		if reply.Kind == certwire.KindFailed {
			out.Stage, out.Reason = reply.Stage, reply.Reason
			s.log.Warn("certd: an order failed", "stage", int(out.Stage), "reason", int(out.Reason), "why", out.Reason.String())
		} else {
			s.log.Info("certd: an order gave a certificate")
		}
		if err := s.cfg.Book.ended(out, s.cfg.Orders.Account()); err != nil {
			s.log.Warn("certd: how the order ended could not be kept", "error", err.Error())
		}
	}
	_ = s.send(conn, req.Verb, reply)
}

func (s *server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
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
