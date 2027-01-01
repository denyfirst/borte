package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/rootwire"
)

// How long borted gives root's certificate requests. borte-certd bounds
// reading the CA's agreement at two minutes, and an order at thirty.
const (
	termsWait = 2*time.Minute + 40*time.Second
	orderWait = 32 * time.Minute
)

// noCertd is the refusal when borted was started without borte-certd.
const noCertd = "borted runs without borte-certd: install Borte again with borte install"

// untoldBy is what the gate's page says while by does not say: borte-certd
// when the certificate in use is due, or the holder of its key which one
// it holds.
func untoldBy(by string) string {
	if by == "" || by == "borte-certd" {
		return untold
	}
	return by + " does not say which certificate it holds; see: journalctl -u " + by
}

// untold is what the gate's page says while borte-certd does not say when
// to renew the certificate in use, so Borte orders nothing.
const untold = "borte-certd does not say when it is due; see: journalctl -u borte-certd"

// certAsker is what root's side asks borte-certd. *certclient.Client is it.
type certAsker interface {
	Terms(ctx context.Context) (string, error)
	State(ctx context.Context, which issuer.Which) (certwire.Status, error)
}

// certdSilent says borte-certd did not answer, or failed, in plain words.
func certdSilent(err error) string {
	var f *issuer.Failure
	if errors.As(err, &f) {
		return f.Reason.String()
	}
	return "borte-certd did not answer; see: journalctl -u borte-certd"
}

// terms reads the subscriber agreement the CA names now, for root to read
// before saying yes, and the CA's directory, for root to see which CA.
func (r *root) terms(ctx context.Context) rootwire.Reply {
	if r.certd == nil {
		return refuse(noCertd)
	}
	ctx, cancel := context.WithTimeout(ctx, termsWait)
	defer cancel()
	terms, err := r.certd.Terms(ctx)
	if err != nil {
		return refuse(certdSilent(err))
	}
	st, err := r.certd.State(ctx, issuer.Pages)
	if err != nil {
		return refuse(certdSilent(err))
	}
	return rootwire.Reply{OK: true, Terms: terms, Directory: st.Directory, Account: st.Account}
}

// order keeps the agreement root said yes to, with its record in the audit
// log, then orders the pages' certificate at once. tell hears each stage
// as it begins; it returns false when root can no longer hear, which stops
// the order. The certificate in use stays unless the new one passes every
// check.
func (r *root) order(ctx context.Context, req rootwire.Request, tell func(issuer.Stage) bool) rootwire.Reply {
	if r.certd == nil || r.renewer == nil {
		return refuse(noCertd)
	}
	ctx, cancel := context.WithTimeout(ctx, orderWait)
	defer cancel()
	st, err := r.certd.State(ctx, issuer.Pages)
	if err != nil {
		return refuse(certdSilent(err))
	}
	// Root said yes to the CA whose agreement root read: if borte-certd
	// has moved to another since, that yes is not one for it.
	if st.Directory != req.Directory {
		return refuse(fmt.Sprintf("borte-certd now orders from %s, not from %s, whose agreement you read. Nothing was kept or ordered; run it again to read its agreement",
			renew.CAName(st.Directory), renew.CAName(req.Directory)))
	}
	yes := issuer.Yes{Directory: req.Directory, Terms: req.Terms}
	now := r.now()
	if err := r.db.Update(func(tx *bolt.Tx) error { return renew.SayYes(tx, yes, now) }); err != nil {
		r.log.Error("root's yes to the subscriber agreement was not kept", "why", err.Error())
		return refuse("borted could not keep your yes; nothing was ordered. See: journalctl -u borted")
	}
	cert, err := r.renewer.Order(ctx, yes, func(s issuer.Stage) {
		if !tell(s) {
			cancel()
		}
	})
	switch {
	case err == nil:
		sum := sha256.Sum256(cert.Raw)
		return rootwire.Reply{OK: true, Until: cert.NotAfter.Unix(), SHA256: sum[:]}
	case errors.Is(err, renew.ErrBusy):
		return refuse("Borte is ordering the certificate already. Your yes is kept; look again in a few minutes: borte certificate --lets-encrypt")
	case ctx.Err() != nil:
		return refuse("the order was stopped; borte-certd removes the challenge record it wrote. Your yes is kept, so Borte tries again on its own")
	}
	return refuse(r.renewer.Why(err))
}

// forget forgets the agreement root said yes to, with its record in the
// audit log, once no order runs: root is giving the pages a certificate of
// its own, which no order may then replace.
func (r *root) forget(ctx context.Context) rootwire.Reply {
	now := r.now()
	withdraw := func() error {
		return r.db.Update(func(tx *bolt.Tx) error {
			_, err := renew.Withdraw(tx, now)
			return err
		})
	}
	var err error
	if r.renewer == nil {
		err = withdraw()
	} else {
		err = r.renewer.Idle(ctx, withdraw)
	}
	switch {
	case errors.Is(err, renew.ErrBusy):
		return refuse("an order is still running and did not end; stop borte-certd and try again: systemctl stop borte-certd")
	case err != nil:
		r.log.Error("the subscriber agreement was not forgotten", "why", err.Error())
		return refuse("borted could not forget the agreement; nothing else changed. See: journalctl -u borted")
	}
	return rootwire.Reply{OK: true}
}

// placesOwnWait is how long root's own wildcard waits for an order for the
// web places to end: less than root's terminal waits for borted's answer.
var placesOwnWait = 20 * time.Second

// placesOwn notes, with its record in the audit log, that root is giving
// the web places a wildcard of its own, once no order for theirs runs and
// while none can start: no order may then replace it. The pages'
// certificate is renewed as before.
func (r *root) placesOwn(ctx context.Context) rootwire.Reply {
	// Within root's wait for an answer, so root hears why rather than
	// nothing.
	ctx, cancel := context.WithTimeout(ctx, placesOwnWait)
	defer cancel()
	now := r.now()
	keep := func() error {
		return r.db.Update(func(tx *bolt.Tx) error { return renew.KeepPlacesOwn(tx, now) })
	}
	var err error
	if r.placesRenewer == nil {
		err = keep()
	} else {
		err = r.placesRenewer.Idle(ctx, keep)
	}
	switch {
	case errors.Is(err, renew.ErrBusy):
		return refuse("Borte is getting the web places' certificate now; try again once that ends, which the gate's page shows")
	case err != nil:
		r.log.Error("root's own wildcard was not noted", "why", err.Error())
		return refuse("borted could not keep the note. See: journalctl -u borted")
	}
	return rootwire.Reply{OK: true}
}
