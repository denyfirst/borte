package renew

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
)

// This file is how a certificate whose DNS record a person writes by hand is
// renewed ([ADR 0022]): Borte says when the next record is due, and orders
// nothing before somebody asks for it. Once it is written, the order goes on by
// itself.
//
// [ADR 0022]: https://github.com/denyfirst/borte/blob/main/docs/adr/0022-the-dns-you-have.md

const (
	// HandBefore is how long before its certificate ends a record is due, or a
	// third of the certificate's life when that is shorter.
	HandBefore = 14 * 24 * time.Hour
	// HandQuiet is how long the loop leaves a record alone after somebody asked
	// for it: they look for it themselves, and start the order. Root's terminal
	// waits 45 minutes for an answer at most, so the loop never takes an order
	// away from it.
	HandQuiet = 50 * time.Minute
	// HandEvery is how often the loop looks for the record after that.
	HandEvery = 10 * time.Minute
)

// HandDue is when the record for the certificate after leaf is due.
func HandDue(leaf *x509.Certificate) time.Time {
	return leaf.NotAfter.Add(-min(HandBefore, leaf.NotAfter.Sub(leaf.NotBefore)/3))
}

// handDue is HandDue for the certificate in use, or earlier when the CA asks
// for that before half of its life is over, as it does before it revokes one.
// It is now when there is none, or one from another CA.
func (r *Renewer) handDue(ctx context.Context, yes issuer.Yes, cur *x509.Certificate, now time.Time) time.Time {
	if cur == nil || r.fromAnother(cur, yes) {
		return now
	}
	due := HandDue(cur)
	// Without borte-certd's word the certificate's own dates say it.
	ren, err := r.Certd.When(ctx, issuer.HeldOf(cur))
	if err == nil && ren.FromCA && ren.At.Before(cur.NotBefore.Add(cur.NotAfter.Sub(cur.NotBefore)/2)) {
		due = ren.At
	}
	return due
}

// byHand is Step while a person writes the records: it looks for one that was
// asked for, and orders once it is there.
func (r *Renewer) byHand(ctx context.Context, yes issuer.Yes, now time.Time) time.Duration {
	_, holder := r.words()
	cur, err := r.Current(ctx)
	if err != nil {
		r.log().Warn(holder+" did not say which certificate it holds", "error", err.Error())
		r.untold(now, holder)
		return Every
	}
	r.untold(time.Time{}, "")
	r.next(r.handDue(ctx, yes, cur, now))
	r.mu.Lock()
	quiet := r.quiet.Sub(now)
	r.mu.Unlock()
	if quiet > 0 {
		return quiet
	}
	h, err := r.Certd.Hand(ctx, r.Which, yes, false)
	var f *issuer.Failure
	switch {
	case errors.As(err, &f) && f.Reason == issuer.ReasonNoRecord:
		r.wrote(issuer.Hand{})
		return Every
	case err != nil:
		r.log().Info("the DNS record written by hand could not be looked for", "error", err.Error())
		return HandEvery
	}
	r.wrote(h)
	if !h.Seen.Ready() {
		return HandEvery
	}
	if _, err := r.Order(ctx, yes, nil); errors.Is(err, ErrBusy) {
		return time.Minute
	}
	return max(r.wait(r.now()), 0)
}

// wrote keeps what is known of the record to write, for the gate's page.
func (r *Renewer) wrote(h issuer.Hand) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pic.Hand = h
}

// Hand returns the record to write for the certificate, and how far it has
// come, for somebody who asked: an order is placed when none waits. The loop
// then leaves it to them for HandQuiet.
func (r *Renewer) Hand(ctx context.Context, yes issuer.Yes) (issuer.Hand, error) {
	h, err := r.Certd.Hand(ctx, r.Which, yes, true)
	if err != nil {
		return issuer.Hand{}, err
	}
	r.mu.Lock()
	r.pic.Hand, r.quiet = h, r.now().Add(HandQuiet)
	r.mu.Unlock()
	r.poke()
	return h, nil
}

// spent reports whether an order under yes that ended with err used up a record
// somebody wrote, so the next one waits for another.
func spent(yes issuer.Yes, err error) bool {
	var f *issuer.Failure
	if !yes.Hand {
		return false
	}
	// A certificate that came and was not kept used its order up too.
	return errors.As(err, &f) && f.Spent() || errors.Is(err, keypair.ErrCertificate) || errors.Is(err, keypair.ErrKeep)
}
