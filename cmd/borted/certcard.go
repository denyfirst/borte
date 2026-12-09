package main

import (
	"crypto/tls"
	"errors"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/renew"
)

// pictured is what the gate's page asks of borted's renewer.
type pictured interface {
	Picture() renew.Picture
}

// certCard is what the gate's page says of the pages' certificate: the one
// in use, what root said yes to as kept in tx, and the renewer's orders,
// nil when borted runs without borte-certd. With no yes kept, Borte orders
// nothing, so nothing the renewer last did is said.
func certCard(tx *bolt.Tx, current func() *tls.Certificate, renewer pictured) pages.Cert {
	var c pages.Cert
	if cur := current(); cur != nil {
		c.Leaf = cur.Leaf
	}
	c.Ours = renew.Ours(tx, c.Leaf)
	yes, err := renew.Agreed(tx)
	if err != nil || yes == (issuer.Yes{}) {
		return c
	}
	c.Orders = renew.CAName(yes.Directory)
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
		c.Failed, c.FailedAt = renew.Said(err), p.Last.At
		var f *issuer.Failure
		c.CAARefused = errors.As(err, &f) && f.Reason == issuer.ReasonCAA
	}
	c.Next = p.Next
	// The record names the account borte-certd has at the CA root chose,
	// and none while it orders from another.
	if p.Directory == yes.Directory {
		c.CAA = renew.CAA(p.Directory, p.Account)
	}
	return c
}
