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
	if r.Ahead != nil && r.Ahead() {
		return BusyWait
	}
	if _, err := r.Order(ctx, yes, nil); errors.Is(err, ErrBusy) {
		return time.Minute
	}
	return max(r.wait(r.now()), 0)
}

// GoesFirst reports whether the web places' order waits for r's, the pages',
// since r's record waits too. borte-certd stops the web places' order for the
// pages' one, and that counts as a failure, with an hour's wait after it. Both
// records are often written in one go, so r's loop looks at once when it may not
// know yet.
func (r *Renewer) GoesFirst() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	switch {
	case r.pic.Running.Valid():
		return true
	case r.pic.Hand.Zero() || r.notBefore.After(now.Add(TrySpacing)):
		return false
	case r.pic.Hand.Seen.Ready() || r.quiet.After(now):
		return true
	case now.Sub(r.hurried) < HandEvery:
		return false
	}
	r.hurried = now
	r.pokes()
	return true
}

// wrote keeps what is known of the record to write, for the gate's page.
func (r *Renewer) wrote(h issuer.Hand) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keeps(h)
}

// keeps is wrote with r.mu held. What was said of a look is over once there is
// another record to write, or the record was found.
func (r *Renewer) keeps(h issuer.Hand) {
	if h.Value != r.pic.Hand.Value || h.Seen != 0 && r.pic.Look.Err != nil {
		r.pic.Look = Try{}
	}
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
	r.keeps(h)
	r.quiet = r.now().Add(HandQuiet)
	r.mu.Unlock()
	r.poke()
	return h, nil
}

// Look asks for the records somebody writes for the certificates that rs keep,
// because an admin did on the gate's page: what to write, or how far it has
// come. rs has the pages' first, since the CA's account comes with theirs. The
// CA may take a while to answer, so Look only begins it: it goes on by itself on
// ctx, borted's own, and each one's Picture follows it. done closes at its end.
//
// An order is placed for each that has no record waiting, and record keeps who
// asked first. Look orders no certificate: each one's loop does, at once when
// its record is there.
func Look(ctx context.Context, yes issuer.Yes, rs []*Renewer, record func() error) (done <-chan struct{}, err error) {
	begun := 0
	fresh := false
	for _, r := range rs {
		if err = r.beginLook(); err != nil {
			break
		}
		begun++
		fresh = fresh || r.Picture().Hand.Zero()
	}
	if err == nil && fresh {
		err = record()
	}
	if err != nil {
		for _, r := range rs[:begun] {
			r.endLook(nil)
		}
		return nil, err
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		says := make([]func(), len(rs))
		for i, r := range rs {
			h, err := r.Certd.Hand(ctx, r.Which, yes, true)
			says[i] = func() { r.looked(h, err) }
			if err != nil {
				break
			}
		}
		// All at once, so the page shows both records or neither.
		for i, r := range rs {
			r.endLook(says[i])
		}
	}()
	return ended, nil
}

// beginLook notes that an admin's look runs, unless one or an order does.
func (r *Renewer) beginLook() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.stopped:
		return ErrStopping
	case r.pic.Looking || r.pic.Running.Valid():
		return ErrBusy
	}
	r.pic.Looking = true
	r.asked.Add(1)
	return nil
}

// endLook notes that it ended, as say says; nil when it asked nothing.
func (r *Renewer) endLook(say func()) {
	defer r.asked.Done()
	r.mu.Lock()
	r.pic.Looking = false
	if say != nil {
		say()
	}
	r.mu.Unlock()
	if say != nil {
		r.poke()
	}
}

// looked keeps how a look ended, with r.mu held: the record, or why not.
func (r *Renewer) looked(h issuer.Hand, err error) {
	now := r.now()
	if err != nil {
		r.pic.Look = Try{At: now, Err: err}
		return
	}
	again := h.Value == r.pic.Hand.Value
	r.keeps(h)
	if !h.Seen.Ready() {
		if again {
			r.pic.Look = Try{At: now}
		}
		return
	}
	r.quiet = time.Time{}
	// After a failure the loop waits an hour or more. Somebody wrote another
	// record since, so that wait is an admin's Renew now's, or what the CA asked.
	if last := r.pic.Last; last.Err != nil {
		wait := TrySpacing
		if f := (*issuer.Failure)(nil); errors.As(last.Err, &f) {
			wait = max(wait, f.Wait)
		}
		if soon := last.At.Add(wait); r.notBefore.After(soon) {
			r.notBefore = soon
		}
	}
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
