// Package proxyclient is how borted asks borte-proxy ([ADR 0012]). Each
// request goes over a connection of its own, and each answer is read in its
// one form, held to its request's verb. borte-proxy's answers are checked
// like any other input: a certificate it names must be the web places'
// wildcard and nothing else.
//
// Holds and Order are what borted's renewer asks of the wildcard's holder:
// Renewer.Current and Renewer.Get. Their failures come back as the errors
// the renewer already tells apart.
//
// [ADR 0012]: https://github.com/denyfirst/borte/blob/main/docs/adr/0012-borte-proxy.md
package proxyclient

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/proxywire"
)

// Timeouts.
const (
	// askTimeout bounds a part of a table and Holds.
	askTimeout = 10 * time.Second
	// waitTimeout bounds Wait, which borte-proxy answers after WaitFor.
	waitTimeout = proxywire.WaitFor + 10*time.Second
	// lookTimeout bounds Look: borte-proxy's look takes five seconds at
	// most.
	lookTimeout = appcert.Wait + 10*time.Second
	// orderTimeout bounds an order. borte-proxy stops one at 32 minutes.
	orderTimeout = 33 * time.Minute
	// writeTimeout bounds sending the request.
	writeTimeout = 5 * time.Second
)

var (
	// ErrServer is a socket that systemd did not make: not borte-proxy's.
	ErrServer = errors.New("proxyclient: the socket is not borte-proxy's")
	// ErrLeaf is a certificate borte-proxy named that is not the web
	// places' wildcard alone.
	ErrLeaf = errors.New("proxyclient: borte-proxy named a certificate that is not the web places' wildcard")
	// ErrLook is a look that failed otherwise than appcert.ErrNoAnswer or
	// appcert.ErrNotHTTPS say.
	ErrLook = errors.New("proxyclient: borte-proxy could not look at the app")
	// errNoAnswer is borte-certd not answering borte-proxy.
	errNoAnswer = errors.New("proxyclient: borte-certd did not answer borte-proxy")
	// errRefused is a certificate borte-proxy refused: why is in its
	// journal alone.
	errRefused = fmt.Errorf("%w: borte-proxy's checks refused it; see: journalctl -u borte-proxy", keypair.ErrCertificate)
)

// conn is one connection that moves whole messages. The Linux one refuses
// truncated messages and passed descriptors; tests use a fake.
type conn interface {
	read(limit int, deadline time.Time) ([]byte, error)
	write(b []byte, deadline time.Time) error
	Close() error
}

// Client asks borte-proxy.
type Client struct {
	// wildcard is the one name the web places' certificate holds.
	wildcard string
	dial     func(ctx context.Context, deadline time.Time) (conn, error)
}

// Table sends the web places' table, version table, in its parts. It
// returns the version borte-proxy serves after it: table when it took this
// one, another when it holds a newer one or a part did not come in turn.
// A table that is not valid whole is not sent.
func (c *Client) Table(ctx context.Context, table uint64, places []proxywire.Place) (uint64, error) {
	if table == 0 || !proxywire.ValidTable(places) {
		return 0, proxywire.ErrMalformed
	}
	parts := proxywire.Split(places)
	var served uint64
	for i, part := range parts {
		req := proxywire.Request{Verb: proxywire.Table, Table: table, Part: i, Parts: len(parts), Places: part}
		if err := c.ask(ctx, req, askTimeout, func(r proxywire.Reply) (bool, error) {
			served = r.Table
			return true, nil
		}); err != nil {
			return 0, err
		}
		if served >= table {
			break
		}
	}
	return served, nil
}

// Wait waits for news, borted having last heard of table have: it returns
// the table borte-proxy serves and the places it stopped, each with what its
// app showed, by number. With no news, it returns after proxywire.WaitFor.
func (c *Client) Wait(ctx context.Context, have uint64) (uint64, []proxywire.Stop, error) {
	var served uint64
	var stops []proxywire.Stop
	err := c.ask(ctx, proxywire.Request{Verb: proxywire.Wait, Table: have}, waitTimeout, func(r proxywire.Reply) (bool, error) {
		served, stops = r.Table, r.Stops
		return true, nil
	})
	return served, stops, err
}

// Look has borte-proxy read the certificate the app at shows when asked for
// label one label under the pages' name. It returns appcert.ErrNoAnswer or
// appcert.ErrNotHTTPS as appcert.Look does, or ErrLook.
func (c *Client) Look(ctx context.Context, at netip.AddrPort, label string) (appcert.Cert, error) {
	var out appcert.Cert
	err := c.ask(ctx, proxywire.Request{Verb: proxywire.Look, App: at, Label: label}, lookTimeout, func(r proxywire.Reply) (bool, error) {
		switch {
		case r.Kind == proxywire.KindShown:
			out = r.Cert
			return true, nil
		case r.Why == proxywire.NoAnswer:
			return true, appcert.ErrNoAnswer
		case r.Why == proxywire.NotHTTPS:
			return true, appcert.ErrNotHTTPS
		}
		return true, ErrLook
	})
	return out, err
}

// Holds returns the web places' wildcard borte-proxy serves, or nil when it
// serves none. A certificate that is not for the wildcard alone is ErrLeaf.
func (c *Client) Holds(ctx context.Context) (*x509.Certificate, error) {
	var out *x509.Certificate
	err := c.ask(ctx, proxywire.Request{Verb: proxywire.Holds}, askTimeout, func(r proxywire.Reply) (bool, error) {
		if r.Leaf == nil {
			return true, nil
		}
		var err error
		out, err = c.leaf(r.Leaf)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Order has borte-proxy make a new key, order the wildcard for it under yes
// and put it in use. stage, when not nil, hears each stage as it begins, in
// order. It returns the new certificate, or why there is none as the
// renewer tells failures apart: an *issuer.Failure, certwire.ErrMalformed,
// keypair.ErrKey, keypair.ErrKeep or keypair.ErrCertificate; anything else
// is borte-proxy or borte-certd not answering. Leaving ctx stops the order.
func (c *Client) Order(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
	var out *x509.Certificate
	var last issuer.Stage
	err := c.ask(ctx, proxywire.Request{Verb: proxywire.Order, Yes: yes}, orderTimeout, func(r proxywire.Reply) (bool, error) {
		switch r.Kind {
		case proxywire.KindStage:
			// Each stage begins once, in order, so at most ten come.
			if r.Stage <= last {
				return true, proxywire.ErrMalformed
			}
			last = r.Stage
			if stage != nil {
				stage(r.Stage)
			}
			return false, nil
		case proxywire.KindHeld:
			var err error
			if out, err = c.leaf(r.Leaf); err != nil {
				return true, fmt.Errorf("%w: %w", keypair.ErrCertificate, err)
			}
			return true, nil
		}
		return true, failure(r)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// leaf reads a certificate borte-proxy named, which must name the wildcard
// and nothing else, as keypair holds every certificate for it to.
func (c *Client) leaf(der []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil || len(cert.DNSNames) != 1 || cert.DNSNames[0] != c.wildcard ||
		len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 || len(cert.URIs) != 0 {
		return nil, ErrLeaf
	}
	return cert, nil
}

// failure is a failed order's class as the error the renewer knows it by.
func failure(r proxywire.Reply) error {
	switch r.Fail {
	case proxywire.FailCA:
		return &issuer.Failure{Stage: r.Stage, Reason: r.Reason, Wait: r.Wait}
	case proxywire.FailCertd:
		return certwire.ErrMalformed
	case proxywire.FailKey:
		return keypair.ErrKey
	case proxywire.FailKeep:
		return keypair.ErrKeep
	case proxywire.FailCertificate:
		return errRefused
	}
	return errNoAnswer
}

// ask sends req on a connection of its own and gives each answer to each
// until it says the answer is whole, or fails. DecodeReply takes only an
// answer req's verb takes.
func (c *Client) ask(ctx context.Context, req proxywire.Request, timeout time.Duration, each func(proxywire.Reply) (bool, error)) error {
	msg, err := proxywire.Encode(req)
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
		data, err := cn.read(proxywire.MaxMessage, deadline)
		if err != nil {
			return stopped(ctx, err)
		}
		r, err := proxywire.DecodeReply(req.Verb, data)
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
