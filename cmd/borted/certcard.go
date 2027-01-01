package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/renew"
)

// pictured is what the gate's page asks of borted's renewer.
type pictured interface {
	Picture() renew.Picture
	AskFrom(got time.Time) renew.Later
}

// renewAsker is borted's renewer as an admin's Renew now asks it.
type renewAsker interface {
	Ask(ctx context.Context, got time.Time, record func() error) (<-chan struct{}, error)
}

// gotOf is when leaf, which's certificate in use, began, when it is the
// one Borte got last, and zero otherwise.
func gotOf(tx *bolt.Tx, which issuer.Which, leaf *x509.Certificate) time.Time {
	if leaf != nil && renew.Ours(tx, which, leaf) {
		return leaf.NotBefore
	}
	return time.Time{}
}

// leafOf is cert's leaf, or nil when there is no certificate.
func leafOf(cert *tls.Certificate) *x509.Certificate {
	if cert == nil {
		return nil
	}
	return cert.Leaf
}

// renewNow is an admin's Renew now for which's certificate, whose one in
// use current gives: an order on ctx, borted's own, so it does not end with
// the request, once record has kept who asked. It says why not in the
// pages' words.
func renewNow(ctx context.Context, view func(func(*bolt.Tx) error) error, which issuer.Which, current func() *x509.Certificate, r renewAsker, record func() error) error {
	var got time.Time
	if err := view(func(tx *bolt.Tx) error { got = gotOf(tx, which, current()); return nil }); err != nil {
		return err
	}
	_, err := r.Ask(ctx, got, record)
	var later *renew.Later
	switch {
	case errors.Is(err, renew.ErrBusy):
		return pages.ErrRenewRunning
	case errors.Is(err, renew.ErrNoYes):
		return pages.ErrRenewOff
	case errors.Is(err, renew.ErrHand):
		return pages.ErrRenewHand
	case errors.As(err, &later):
		return &pages.RenewLater{At: later.At, Week: later.Week}
	}
	return err
}

// handAsker is what an admin's question for the records asks: the card of each
// of the gate's certificates in tx, with its renewer. The pages' comes first.
type handAsker []struct {
	card    func(tx *bolt.Tx) (pages.Cert, bool)
	renewer *renew.Renewer
}

// ask asks for the records somebody writes by hand, or has Borte look for them,
// on ctx, borted's own. record keeps who asked for a new one. Once one is due,
// both are asked for, so they are written in one go; but not for a certificate
// Borte got less than a week ago, which the CA counts. While an order runs, it
// only looks for the other one's record.
func (h handAsker) ask(ctx context.Context, view func(func(*bolt.Tx) error) error, now time.Time, record func() error) error {
	var yes issuer.Yes
	var both, waiting []*renew.Renewer
	due, running := false, false
	if err := view(func(tx *bolt.Tx) (err error) {
		if yes, err = renew.Agreed(tx); err != nil {
			return err
		}
		for _, of := range h {
			c, shown := of.card(tx)
			if !shown || !c.Hand || c.Halted() {
				continue
			}
			if c.Running != "" {
				running = true
				continue
			}
			asks := c.Asks(now)
			due = due || asks
			if asks || c.Leaf != nil && !now.Before(c.Leaf.NotBefore.Add(renew.GotSpacing)) {
				both = append(both, of.renewer)
			}
			if c.Waits() {
				waiting = append(waiting, of.renewer)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	asked := both
	if running {
		asked = waiting
	}
	switch {
	case !yes.Hand:
		return pages.ErrRenewOff
	case running && len(asked) == 0:
		return pages.ErrRenewRunning
	case !due:
		return pages.ErrRecordEarly
	}
	_, err := renew.Look(ctx, yes, asked, record)
	if errors.Is(err, renew.ErrBusy) {
		return pages.ErrRenewRunning
	}
	return err
}

// certCard is what the gate's page says of which's certificate: leaf, the
// one in use, nil when there is none, what root said yes to as kept in tx,
// and the renewer's orders, nil when borted runs without borte-certd. With
// no yes kept, Borte orders nothing, so nothing the renewer last did is
// said.
func certCard(tx *bolt.Tx, which issuer.Which, leaf *x509.Certificate, renewer pictured) pages.Cert {
	c := pages.Cert{Places: which == issuer.Places, Leaf: leaf}
	c.Ours = renew.Ours(tx, which, c.Leaf)
	yes, err := renew.AgreedFor(tx, which)
	if err != nil || yes == (issuer.Yes{}) {
		return c
	}
	c.Orders, c.Hand = renew.CAName(yes.Directory), yes.Hand
	if renewer == nil {
		// Only an install from before borte-certd has no renewer.
		c.Failed = noCertd
		return c
	}
	p := renewer.Picture()
	if p.Running.Valid() {
		c.Running = p.Running.String()
	}
	if err := p.Last.Err; err != nil {
		c.Failed, c.FailedAt = renew.Said(which, err), p.Last.At
		var f *issuer.Failure
		c.CAARefused = errors.As(err, &f) && f.Reason == issuer.ReasonCAA
		// The web places' order waits for the account the pages' order
		// makes: no failure of theirs, and the page says so.
		c.WaitsForPages = which == issuer.Places && errors.As(err, &f) && f.Reason == issuer.ReasonNoAccount
	}
	if !p.Untold.IsZero() {
		// Without borte-certd's word on when, or the holder's on which
		// certificate it holds, the loop orders nothing: that is what stops
		// it now, not an older failure.
		c.Failed, c.FailedAt, c.CAARefused, c.WaitsForPages = untoldBy(p.UntoldBy), time.Time{}, false, false
	}
	c.Next = p.Next
	if yes.Hand {
		c.Record, c.Looking, c.Looked, c.After = p.Hand, p.Looking, p.Look.At, p.After
		if p.Look.Err != nil {
			c.Looked, c.LookFailed = time.Time{}, certdSilent(p.Look.Err)
		}
	}
	// The certificate this card shows, so both say the same.
	var got time.Time
	if c.Ours {
		got = c.Leaf.NotBefore
	}
	l := renewer.AskFrom(got)
	c.Renew, c.RenewFrom, c.RenewWeek = true, l.At, l.Week
	// An order goes through the holder of the key, so a holder that does not
	// answer would refuse it, and one by hand starts with a record: the card
	// offers none.
	if yes.Hand || !p.Untold.IsZero() && untoldBy(p.UntoldBy) != untold {
		c.Renew, c.RenewFrom, c.RenewWeek = false, time.Time{}, false
	}
	// The record names the account borte-certd has at the CA root chose,
	// and none while it orders from another.
	if p.Directory == yes.Directory {
		c.CAA = renew.CAA(p.Directory, p.Account)
	}
	return c
}
