// Package certclient asks borte-certd: for borted on borted's socket, and
// for borte-proxy on its own, which takes orders alone. Each request goes
// over a connection of its own, and each answer is read in its one form,
// held to its request's verb.
package certclient

import (
	"context"
	"errors"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
)

// Timeouts.
const (
	// askTimeout bounds When, State, Terms and Hand. borte-certd may ask the
	// CA or DNS for all but State, and bounds that at two minutes itself.
	askTimeout = 2*time.Minute + 30*time.Second
	// orderTimeout bounds an order. borte-certd stops one at 30 minutes.
	orderTimeout = 31 * time.Minute
	// writeTimeout bounds sending the request.
	writeTimeout = 5 * time.Second
)

// ErrServer is a socket that systemd did not make: not borte-certd's.
var ErrServer = errors.New("certclient: the socket is not borte-certd's")

// conn is one connection that moves whole messages. The Linux one refuses
// truncated messages and passed descriptors; tests use a fake.
type conn interface {
	read(limit int, deadline time.Time) ([]byte, error)
	write(b []byte, deadline time.Time) error
	Close() error
}

// Client asks borte-certd.
type Client struct {
	dial func(ctx context.Context, deadline time.Time) (conn, error)
}

// When asks when to renew h, the certificate in use.
func (c *Client) When(ctx context.Context, h issuer.Held) (issuer.Renewal, error) {
	var out issuer.Renewal
	err := c.ask(ctx, certwire.Request{Verb: certwire.When, Held: h}, askTimeout, func(r certwire.Reply) (bool, error) {
		out = r.Renewal
		return true, nil
	})
	return out, err
}

// State asks for borte-certd's state about which: the CA, the account, the
// certificate's order running and how its last one ended.
func (c *Client) State(ctx context.Context, which issuer.Which) (certwire.Status, error) {
	var out certwire.Status
	err := c.ask(ctx, certwire.Request{Verb: certwire.State, Which: which}, askTimeout, func(r certwire.Reply) (bool, error) {
		out = r.Status
		return true, nil
	})
	return out, err
}

// Terms asks for the subscriber agreement the CA names now. A failure is
// an *issuer.Failure.
func (c *Client) Terms(ctx context.Context) (string, error) {
	var out string
	err := c.ask(ctx, certwire.Request{Verb: certwire.Terms}, askTimeout, func(r certwire.Reply) (bool, error) {
		if r.Kind == certwire.KindFailed {
			return true, failure(r)
		}
		out = r.Terms
		return true, nil
	})
	return out, err
}

// Hand asks for the record a person has to write for which, under yes, and how
// far it has come. fresh places an order when none waits. A failure is an
// *issuer.Failure.
func (c *Client) Hand(ctx context.Context, which issuer.Which, yes issuer.Yes, fresh bool) (issuer.Hand, error) {
	var out issuer.Hand
	err := c.ask(ctx, certwire.Request{Verb: certwire.Hand, Which: which, Yes: yes, Fresh: fresh}, askTimeout, func(r certwire.Reply) (bool, error) {
		if r.Kind == certwire.KindFailed {
			return true, failure(r)
		}
		out = r.Hand
		return true, nil
	})
	return out, err
}

// Issue runs an order for csr, a certificate request in DER, under yes,
// what root said yes to: the CA and its agreement. The order is for the
// certificate the client's socket is for. stage, when not nil, hears each
// stage as it begins, in order. It returns the certificates, leaf first, or
// the order's failure as an *issuer.Failure. Leaving ctx stops the order:
// borte-certd stops one when its asker leaves.
func (c *Client) Issue(ctx context.Context, csr []byte, yes issuer.Yes, stage func(issuer.Stage)) ([][]byte, error) {
	var chain [][]byte
	var last issuer.Stage
	err := c.ask(ctx, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes}, orderTimeout, func(r certwire.Reply) (bool, error) {
		switch r.Kind {
		case certwire.KindStage:
			// Each stage begins once, in order, so at most ten come.
			if r.Stage <= last {
				return true, certwire.ErrMalformed
			}
			last = r.Stage
			if stage != nil {
				stage(r.Stage)
			}
			return false, nil
		case certwire.KindChain:
			chain = r.Chain
			return true, nil
		}
		return true, failure(r)
	})
	if err != nil {
		return nil, err
	}
	return chain, nil
}

// failure is a KindFailed answer as the issuer's own failure.
func failure(r certwire.Reply) error {
	return &issuer.Failure{Stage: r.Stage, Reason: r.Reason, Wait: r.Wait}
}

// ask sends req on a connection of its own and gives each answer to each
// until it says the answer is whole, or fails. DecodeReply takes only an
// answer req's verb takes.
func (c *Client) ask(ctx context.Context, req certwire.Request, timeout time.Duration, each func(certwire.Reply) (bool, error)) error {
	msg, err := certwire.Encode(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	cn, err := c.dial(ctx, deadline)
	if err != nil {
		return stopped(ctx, err)
	}
	defer cn.Close()
	// Leaving ctx closes the connection, which ends a read under way.
	stop := context.AfterFunc(ctx, func() { _ = cn.Close() })
	defer stop()
	if err := cn.write(msg, earlier(deadline, time.Now().Add(writeTimeout))); err != nil {
		return stopped(ctx, err)
	}
	for {
		data, err := cn.read(certwire.MaxMessage, deadline)
		if err != nil {
			return stopped(ctx, err)
		}
		r, err := certwire.DecodeReply(req.Verb, data)
		if err != nil {
			return err
		}
		if whole, err := each(r); whole || err != nil {
			return err
		}
	}
}

// stopped returns ctx's error when ctx ended, since that is why err came.
func stopped(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
