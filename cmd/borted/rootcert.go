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
// A record is asked for twice at most, each within borte-certd's two minutes.
const (
	termsWait  = 2*time.Minute + 40*time.Second
	orderWait  = 32 * time.Minute
	recordWait = 5*time.Minute + 20*time.Second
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
	var kept issuer.Yes
	// One that cannot be read is no reason not to give another.
	_ = r.db.View(func(tx *bolt.Tx) (err error) { kept, err = renew.Agreed(tx); return err })
	return rootwire.Reply{OK: true, Terms: terms, Directory: st.Directory, Account: st.Account, ByHand: kept.Hand}
}

// sameCA is why an order or a record under root's yes to directory is refused,
// or "". Root said yes to the CA whose agreement root read: if borte-certd has
// moved to another since, that yes is not one for it.
func (r *root) sameCA(ctx context.Context, directory string) string {
	st, err := r.certd.State(ctx, issuer.Pages)
	switch {
	case err != nil:
		return certdSilent(err)
	case st.Directory != directory:
		return fmt.Sprintf("borte-certd now orders from %s, not from %s, whose agreement you read. Nothing was kept or ordered; run it again to read its agreement",
			renew.CAName(st.Directory), renew.CAName(directory))
	}
	return ""
}

// keepYes keeps what root said yes to, with its record in the audit log, and
// returns why it did not, or "". The same yes to records written by hand is
// said once: root comes back with it at each look for the record.
func (r *root) keepYes(yes issuer.Yes) string {
	now := r.now()
	err := r.db.Update(func(tx *bolt.Tx) error {
		if kept, err := renew.Agreed(tx); err == nil && yes.Hand && kept == yes && !renew.PlacesOwn(tx) {
			return nil
		}
		return renew.SayYes(tx, yes, now)
	})
	if err != nil {
		r.log.Error("root's yes to the subscriber agreement was not kept", "why", err.Error())
		return "borted could not keep your yes; nothing was ordered. See: journalctl -u borted"
	}
	return ""
}

// hand keeps root's yes to records written by hand, and returns the ones to
// write: the pages', and the web places' while there is one. Both are written
// in one go, whichever is due.
func (r *root) hand(ctx context.Context, req rootwire.Request) rootwire.Reply {
	if r.certd == nil || r.renewer == nil {
		return refuse(noCertd)
	}
	ctx, cancel := context.WithTimeout(ctx, recordWait)
	defer cancel()
	if why := r.sameCA(ctx, req.Directory); why != "" {
		return refuse(why)
	}
	yes := issuer.Yes{Directory: req.Directory, Terms: req.Terms, Hand: true}
	if why := r.keepYes(yes); why != "" {
		return refuse(why)
	}
	// The pages' first: the account comes with it.
	from := []recorder{r.renewer}
	if r.placesRenewer != nil {
		if err := r.db.View(func(tx *bolt.Tx) error {
			places, err := yesFor(tx, issuer.Places)
			if places.Hand {
				from = append(from, r.placesRenewer)
			}
			return err
		}); err != nil {
			r.log.Error("the web places were not read", "why", err.Error())
			return refuse("borted could not read the web places. See: journalctl -u borted")
		}
	}
	var out []issuer.Hand
	for _, f := range from {
		h, err := f.Hand(ctx, yes)
		if err != nil {
			return refuse(certdSilent(err))
		}
		out = append(out, h)
	}
	if out[0].At != out[len(out)-1].At {
		return refuse("the DNS of the domain changed while it was read; look again")
	}
	return rootwire.Reply{OK: true, Records: out}
}

// recorder asks for the record of one certificate. *renew.Renewer is it.
type recorder interface {
	Hand(ctx context.Context, yes issuer.Yes) (issuer.Hand, error)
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
	if why := r.sameCA(ctx, req.Directory); why != "" {
		return refuse(why)
	}
	yes := issuer.Yes{Directory: req.Directory, Terms: req.Terms, Hand: req.Hand}
	if why := r.keepYes(yes); why != "" {
		return refuse(why)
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
	case ctx.Err() != nil && yes.Hand:
		return refuse("the order was stopped. Your yes is kept and the record is good still, so Borte goes on with it on its own")
	case ctx.Err() != nil:
		return refuse("the order was stopped; borte-certd removes the challenge record it wrote. Your yes is kept, so Borte tries again on its own")
	}
	return refuse(r.renewer.Why(yes, err))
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
