package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/webplaces"
)

// proxyAsker is borte-proxy as borted asks it. *proxyclient.Client is it.
type proxyAsker interface {
	webplaces.Proxy
	Look(ctx context.Context, at netip.AddrPort, label string) (appcert.Cert, error)
	Holds(ctx context.Context) (*x509.Certificate, error)
	Order(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error)
}

// webSide is what borted does for the web places while it runs with
// borte-proxy ([ADR 0012]): the table and the stops, the wildcard's renewer
// and its card, and the look at an app's certificate.
//
// [ADR 0012]: https://github.com/denyfirst/borte/blob/main/docs/adr/0012-borte-proxy.md
type webSide struct {
	name    string // the pages' name
	db      *store.Store
	netd    asker
	proxy   proxyAsker
	renewer *renew.Renewer
	keeper  *webplaces.Keeper
	// leaf is the wildcard borte-proxy last said it serves, for the card: a
	// page never waits for borte-proxy. The keeper asks again at least
	// every half a minute.
	leaf atomic.Pointer[x509.Certificate]
	// heard is whether borte-proxy said it since borted started.
	heard atomic.Bool
}

func newWebSide(name string, db *store.Store, netd asker, proxy proxyAsker, certd renew.Certd, log *slog.Logger) *webSide {
	w := &webSide{name: name, db: db, netd: netd, proxy: proxy}
	w.renewer = newRenewer(issuer.Places, "*."+name, db, certd, log.With("part", "the web places' certificate"))
	w.renewer.Current = w.held
	w.renewer.Get = func(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
		leaf, err := proxy.Order(ctx, yes, stage)
		if err == nil {
			w.serves(leaf)
		}
		return leaf, err
	}
	w.keeper = &webplaces.Keeper{
		Store: db, Proxy: proxy, Wake: w.renewer.Wake, Log: log.With("part", "web places"),
		Stop:     func(id string, shown appcert.Cert) error { return pages.StopPlace(db, id, shown, time.Now()) },
		Answered: func(ctx context.Context) { _, _ = w.held(ctx) },
	}
	return w
}

// offer has the admin pages, c, offer web places, look at their apps'
// certificates and show the wildcard's card, and an unlocked device's page,
// d, say while there is no wildcard yet. An admin's Renew now there runs on
// ctx, borted's own.
func (w *webSide) offer(ctx context.Context, c *pages.AdminConfig, d *pages.DeviceConfig) {
	c.Look, c.PlacesCertificate, d.PlacesCertificate = w.look, w.card, w.card
	c.RenewPlaces = func(record func() error) error {
		return renewNow(ctx, w.db.View, issuer.Places, w.leaf.Load, w.renewer, record)
	}
}

// run keeps the web places until ctx ends.
func (w *webSide) run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { w.renewer.Run(ctx) })
	w.keeper.Run(ctx)
	wg.Wait()
}

// follow has the web places' renewer look again each time pages, the pages'
// renewer, got a certificate: an account comes with the first, and the web
// places' order needs one. With records written by hand it waits for theirs.
func (w *webSide) follow(pages *renew.Renewer) {
	w.renewer.Ahead = pages.GoesFirst
	kept := pages.Kept
	pages.Kept = func(leaf *x509.Certificate, directory string) error {
		defer w.renewer.Wake()
		return kept(leaf, directory)
	}
}

// held asks borte-proxy which wildcard it serves, and keeps it for the card.
func (w *webSide) held(ctx context.Context) (*x509.Certificate, error) {
	leaf, err := w.proxy.Holds(ctx)
	if err == nil {
		w.serves(leaf)
	}
	return leaf, err
}

// serves keeps that borte-proxy serves leaf, nil when it has none yet.
func (w *webSide) serves(leaf *x509.Certificate) {
	w.leaf.Store(leaf)
	w.heard.Store(true)
}

// card is the web places' card. It is there from the first web place on, or
// once root gave a wildcard of its own.
func (w *webSide) card(tx *bolt.Tx) (pages.Cert, bool) {
	if some, err := places.HasWeb(tx); err != nil || !some && !renew.PlacesOwn(tx) {
		return pages.Cert{}, false
	}
	// heard before leaf: the other way round, a certificate said in between
	// would be drawn as none.
	heard := w.heard.Load()
	c := certCard(tx, issuer.Places, w.leaf.Load(), w.renewer)
	c.Unheard = !heard
	return c, true
}

// look has borte-proxy read the certificate the app at shows when it is
// asked for name, one label under the pages' name. borte-netd first lets
// borte-proxy reach that one address for a few seconds, and refuses one
// outside the ceiling.
func (w *webSide) look(ctx context.Context, at netip.AddrPort, name string) (appcert.Cert, error) {
	label, ok := strings.CutSuffix(name, "."+w.name)
	if !ok {
		return appcert.Cert{}, errors.New("a look is for a name under the pages' name alone")
	}
	reply, err := w.netd.Ask(ctx, netwire.Request{Verb: netwire.Look, Backend: at})
	if err != nil {
		return appcert.Cert{}, fmt.Errorf("borte-netd did not answer when asked to open the app for a look: %w", err)
	}
	if reply.Status != netwire.OK {
		return appcert.Cert{}, fmt.Errorf("borte-netd did not open the app for a look: status %d; see: journalctl -u borte-netd", reply.Status)
	}
	return w.proxy.Look(ctx, at, label)
}

// yesFor is what root said yes to for which's orders. Borte orders the web
// places' wildcard only while a web place exists, so a gate with none never
// has one in the public logs.
func yesFor(tx *bolt.Tx, which issuer.Which) (issuer.Yes, error) {
	if which == issuer.Places {
		if some, err := places.HasWeb(tx); err != nil || !some {
			return issuer.Yes{}, err
		}
	}
	return renew.AgreedFor(tx, which)
}

// newRenewer keeps which's certificate, for name, from Let's Encrypt
// through borte-certd, under the agreement root said yes to. The caller
// sets Current and Get, which ask the holder of its key.
func newRenewer(which issuer.Which, name string, db *store.Store, certd renew.Certd, log *slog.Logger) *renew.Renewer {
	return &renew.Renewer{
		Which: which,
		Name:  name,
		Certd: certd,
		Agreed: func() (yes issuer.Yes, err error) {
			err = db.View(func(tx *bolt.Tx) error {
				var err error
				yes, err = yesFor(tx, which)
				return err
			})
			return yes, err
		},
		Kept: func(leaf *x509.Certificate, directory string) error {
			return db.Update(func(tx *bolt.Tx) error { return renew.Mark(tx, which, leaf, directory) })
		},
		From: func(leaf *x509.Certificate) (directory string) {
			_ = db.View(func(tx *bolt.Tx) error { directory = renew.From(tx, which, leaf); return nil })
			return directory
		},
		Record: func(r audit.Record) error {
			return db.Update(func(tx *bolt.Tx) error {
				_, err := audit.Append(tx, r)
				return err
			})
		},
		Now: time.Now,
		Log: log,
	}
}
