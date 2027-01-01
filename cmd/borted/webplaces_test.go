package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

const webName = "gate.example.org"

// proxyFake is borte-proxy with a wildcard of its own, which it orders from
// a fake borte-certd as the real one does.
type proxyFake struct {
	certd *certdFake
	mu    sync.Mutex
	leaf  *x509.Certificate
	down  error    // when set, nothing is answered
	looks []string // each look's app and label
}

func (p *proxyFake) silent() error { p.mu.Lock(); defer p.mu.Unlock(); return p.down }

func (p *proxyFake) set(down error) { p.mu.Lock(); p.down = down; p.mu.Unlock() }

func (p *proxyFake) Table(_ context.Context, v uint64, _ []proxywire.Place) (uint64, error) {
	return v, p.silent()
}

func (p *proxyFake) Wait(ctx context.Context, have uint64) (uint64, []proxywire.Stop, error) {
	select {
	case <-time.After(proxywire.WaitFor):
	case <-ctx.Done():
	}
	return have, nil, p.silent()
}

func (p *proxyFake) Look(_ context.Context, at netip.AddrPort, label string) (appcert.Cert, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.looks = append(p.looks, at.String()+" "+label)
	return appcert.Cert{Name: label + "." + webName}, p.down
}

func (p *proxyFake) Holds(context.Context) (*x509.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down != nil {
		return nil, p.down
	}
	return p.leaf, nil
}

func (p *proxyFake) Order(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
	if err := p.silent(); err != nil {
		return nil, err
	}
	get := keypair.Getter{Name: "*." + webName, Certd: p.certd, Now: time.Now, Keep: func(_, _ []byte, cert *tls.Certificate) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.leaf = cert.Leaf
		return nil
	}}
	return get.Get(ctx, yes, stage)
}

func (f *certdFake) ordered() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.orders) }

// dueLater is a borte-certd whose certificates are all due in a month.
type dueLater struct{ *certdFake }

func (dueLater) When(context.Context, issuer.Held) (issuer.Renewal, error) {
	return issuer.Renewal{At: time.Now().Add(30 * 24 * time.Hour)}, nil
}

// webLab is a gate's web places, with root's yes kept.
type webLab struct {
	t       *testing.T
	db      *store.Store
	certd   *certdFake
	proxy   *proxyFake
	web     *webSide
	offered pages.AdminConfig  // what the admin pages were given
	device  pages.DeviceConfig // and the devices' own
}

func newWebLab(t *testing.T, netd asker) *webLab {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	l := &webLab{t: t, db: db, certd: newCertdFake(t)}
	l.proxy = &proxyFake{certd: l.certd}
	l.web = newWebSide(webName, db, netd, l.proxy, dueLater{l.certd}, slog.New(slog.DiscardHandler))
	l.web.offer(t.Context(), &l.offered, &l.device)
	l.update(func(tx *bolt.Tx) error { return renew.Agree(tx, leYes) })
	return l
}

func (l *webLab) update(f func(tx *bolt.Tx) error) {
	l.t.Helper()
	if err := l.db.Update(f); err != nil {
		l.t.Fatal(err)
	}
}

// run runs the web places until the test ends.
func (l *webLab) run() {
	ctx, cancel := context.WithCancel(l.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); l.web.run(ctx) }()
	l.t.Cleanup(func() { cancel(); <-done })
	synctest.Wait()
}

func (l *webLab) add(label string) places.Place {
	l.t.Helper()
	p := webPlace(l.t, l.db, label)
	time.Sleep(2 * time.Second)
	synctest.Wait()
	return p
}

// webPlace keeps a web place in db.
func webPlace(t *testing.T, db *store.Store, label string) (p places.Place) {
	t.Helper()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 1-65535\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		p, err = places.AddWeb(tx, c, "The "+label, places.Web{Label: label, App: places.App{At: netip.MustParseAddrPort("10.20.5.10:80")}}, "i-doc", time.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return p
}

// card is what the pages are told of the wildcard, a device's page the same
// as the admins'.
func (l *webLab) card() (c pages.Cert, shown bool) {
	l.t.Helper()
	_ = l.db.View(func(tx *bolt.Tx) error {
		c, shown = l.offered.PlacesCertificate(tx)
		if d, too := l.device.PlacesCertificate(tx); too != shown || !reflect.DeepEqual(d, c) {
			l.t.Errorf("a device's page is told %+v, %v, and the admins' %+v, %v", d, too, c, shown)
		}
		return nil
	})
	return c, shown
}

// TestTheWildcardIsOrderedOnlyWhileAWebPlaceExists: a gate with no web place
// orders none and shows no card, the first web place gets it at once, and
// root's own is never replaced.
func TestTheWildcardIsOrderedOnlyWhileAWebPlaceExists(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newWebLab(t, nil)
		l.run()
		time.Sleep(26 * time.Hour)
		synctest.Wait()
		if n := l.certd.ordered(); n != 0 {
			t.Fatalf("with no web place, %d orders ran", n)
		}
		if c, shown := l.card(); shown {
			t.Errorf("with no web place, the card is shown: %+v", c)
		}
		if err := l.offered.RenewPlaces(func() error { t.Error("recorded"); return nil }); !errors.Is(err, pages.ErrRenewOff) {
			t.Errorf("Renew now with no web place: %v", err)
		}

		wiki := l.add("wiki")
		if n := l.certd.ordered(); n != 1 {
			t.Fatalf("the first web place had %d orders run, not one", n)
		}
		c, shown := l.card()
		if !shown || !c.Places || c.Leaf == nil || !slices.Equal(c.Leaf.DNSNames, []string{"*." + webName}) || !c.Ours || c.Failed != "" || !c.Renew {
			t.Fatalf("the card with the first: shown %v, %+v", shown, c)
		}
		var said audit.Record
		_ = l.db.View(func(tx *bolt.Tx) error {
			rs, err := audit.Newest(tx, 0, 1)
			if err == nil && len(rs) == 1 {
				said = rs[0]
			}
			return err
		})
		if said.Outcome != audit.Done || !strings.HasPrefix(said.Say, "Borte got a new certificate for *."+webName+" from Let's Encrypt") {
			t.Errorf("the audit log says %+v", said)
		}

		// A borted that starts anew still counts the week from it.
		again, offered := newWebSide(webName, l.db, nil, l.proxy, dueLater{l.certd}, slog.New(slog.DiscardHandler)), pages.AdminConfig{}
		again.offer(t.Context(), &offered, &pages.DeviceConfig{})
		if _, err := again.held(t.Context()); err != nil {
			t.Fatal(err)
		}
		var later *pages.RenewLater
		if err := offered.RenewPlaces(func() error { t.Error("recorded"); return nil }); !errors.As(err, &later) || !later.Week {
			t.Errorf("Renew now the day it came, after a restart: %v", err)
		}

		// The last web place goes, and the card with it.
		l.update(func(tx *bolt.Tx) error { _, err := places.Remove(tx, wiki.ID); return err })
		if _, shown := l.card(); shown {
			t.Error("the card stayed after the last web place went")
		}

		// Root's own wildcard: shown with no web place, and never ordered.
		l.update(func(tx *bolt.Tx) error { return renew.KeepPlacesOwn(tx, time.Now()) })
		if c, shown := l.card(); !shown || c.Orders != "" {
			t.Errorf("root's own with no web place: shown %v, %+v", shown, c)
		}
		l.add("git")
		time.Sleep(45 * 24 * time.Hour)
		synctest.Wait()
		if n := l.certd.ordered(); n != 1 {
			t.Errorf("under root's own wildcard, %d more orders ran", n-1)
		}
		if c, shown := l.card(); !shown || c.Orders != "" || c.Renew {
			t.Errorf("the card under root's own: shown %v, %+v", shown, c)
		}
		if err := l.offered.RenewPlaces(func() error { t.Error("recorded"); return nil }); !errors.Is(err, pages.ErrRenewOff) {
			t.Errorf("Renew now under root's own: %v", err)
		}
	})
}

// TestThePagesCertificateBringsTheWebPlaces: the web places' first order
// finds no account while the pages have none, and runs again as soon as the
// pages' order made one.
func TestThePagesCertificateBringsTheWebPlaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newWebLab(t, nil)
		l.certd.fail = &issuer.Failure{Stage: issuer.StageAccount, Reason: issuer.ReasonNoAccount}
		var kept *x509.Certificate
		pagesRenewer := newRenewer(issuer.Pages, webName, l.db, dueLater{l.certd}, slog.New(slog.DiscardHandler))
		pagesRenewer.Current = func(context.Context) (*x509.Certificate, error) { return kept, nil }
		pagesRenewer.Get = keypair.Getter{Name: webName, Certd: l.certd, Now: time.Now,
			Keep: func(_, _ []byte, cert *tls.Certificate) error { kept = cert.Leaf; return nil }}.Get
		l.web.follow(pagesRenewer)
		l.run()
		l.add("wiki")
		if c, shown := l.card(); !shown || !c.WaitsForPages || c.Leaf != nil {
			t.Fatalf("with no account: shown %v, %+v", shown, c)
		}
		l.certd.mu.Lock()
		l.certd.fail = nil
		l.certd.mu.Unlock()
		if _, err := pagesRenewer.Order(t.Context(), leYes, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if c, _ := l.card(); c.Leaf == nil || !c.Ours || c.WaitsForPages {
			t.Errorf("once the pages had theirs: %+v", c)
		}
		// The pages' mark is kept too.
		_ = l.db.View(func(tx *bolt.Tx) error {
			if !renew.Ours(tx, issuer.Pages, kept) {
				t.Error("the pages' certificate was not marked as Borte's")
			}
			return nil
		})
	})
}

// TestTheWebPlacesWaitWhileSomebodyWritesThePagesRecord: with records written
// by hand, the web places' order stands behind the pages' one.
func TestTheWebPlacesWaitWhileSomebodyWritesThePagesRecord(t *testing.T) {
	l := newWebLab(t, nil)
	pages := &renew.Renewer{Which: issuer.Pages, Certd: &handCertd{}, Current: func(context.Context) (*x509.Certificate, error) { return nil, nil },
		Agreed: func() (issuer.Yes, error) { return issuer.Yes{}, nil }, Kept: func(*x509.Certificate, string) error { return nil }}
	l.web.follow(pages)
	if l.web.renewer.Ahead == nil || l.web.renewer.Ahead() {
		t.Fatal("they wait while nobody writes one")
	}
	if _, err := pages.Hand(t.Context(), issuer.Yes{Directory: leDir, Terms: leTerms, Hand: true}); err != nil {
		t.Fatal(err)
	}
	if !l.web.renewer.Ahead() {
		t.Error("they do not wait while root has the pages' record")
	}
}

// TestBortedSaysWhetherItHeardOfTheWildcard: until borte-proxy first said
// which certificate it serves, the card's missing one says nothing, so a
// borted that starts anew does not call the web places not ready.
func TestBortedSaysWhetherItHeardOfTheWildcard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newWebLab(t, nil)
		l.add("wiki")
		if c, shown := l.card(); !shown || !c.Unheard || c.Leaf != nil {
			t.Fatalf("before borte-proxy was asked: shown %v, %+v", shown, c)
		}
		l.proxy.set(errors.New("connection refused"))
		if _, err := l.web.held(t.Context()); err == nil {
			t.Fatal("a silent borte-proxy answered")
		}
		if c, _ := l.card(); !c.Unheard {
			t.Errorf("borte-proxy did not answer, and borted says it heard: %+v", c)
		}
		l.proxy.set(nil)
		if _, err := l.web.held(t.Context()); err != nil {
			t.Fatal(err)
		}
		if c, _ := l.card(); c.Unheard || c.Leaf != nil {
			t.Errorf("borte-proxy serves none yet, and borted says %+v", c)
		}

		// An order's own answer counts as well.
		again, offered := newWebSide(webName, l.db, nil, l.proxy, dueLater{l.certd}, slog.New(slog.DiscardHandler)), pages.AdminConfig{}
		again.offer(t.Context(), &offered, &pages.DeviceConfig{})
		if _, err := again.renewer.Get(t.Context(), leYes, nil); err != nil {
			t.Fatal(err)
		}
		_ = l.db.View(func(tx *bolt.Tx) error {
			if c, _ := offered.PlacesCertificate(tx); c.Unheard || c.Leaf == nil {
				t.Errorf("an order brought one, and borted says %+v", c)
			}
			return nil
		})
	})
}

// TestTheCardSaysWhenBorteProxyIsSilentAndWhenItIsBack within a minute each.
func TestTheCardSaysWhenBorteProxyIsSilentAndWhenItIsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newWebLab(t, nil)
		l.run()
		l.add("wiki")
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		leaf := l.proxy.leaf
		l.proxy.set(errors.New("connection refused"))
		time.Sleep(time.Minute)
		synctest.Wait()
		const silent = "borte-proxy does not say which certificate it holds; see: journalctl -u borte-proxy"
		if c, shown := l.card(); !shown || c.Failed != silent || c.Renew || c.Leaf != leaf {
			t.Errorf("a silent borte-proxy: shown %v, %+v", shown, c)
		}
		l.proxy.set(nil)
		time.Sleep(time.Minute)
		synctest.Wait()
		if c, _ := l.card(); c.Failed != "" || !c.Renew || c.Leaf != leaf {
			t.Errorf("borte-proxy answers again: %+v", c)
		}
		if n := l.certd.ordered(); n != 1 {
			t.Errorf("borte-proxy's silence had %d more orders run", n-1)
		}
		// Root gave another one: the card follows within a minute.
		l.proxy.mu.Lock()
		l.proxy.leaf = &x509.Certificate{Raw: []byte("root's own"), DNSNames: []string{"*." + webName}}
		l.proxy.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		if c, _ := l.card(); c.Leaf == leaf || c.Ours {
			t.Errorf("after root gave another: %+v", c)
		}
	})
}

// TestALookGoesThroughBorteNetdFirst: borte-proxy is asked to look only once
// borte-netd opened the address, and only for a name of the web places.
func TestALookGoesThroughBorteNetdFirst(t *testing.T) {
	app := netip.MustParseAddrPort("10.20.5.10:8443")
	var asked []netwire.Request
	reply, failure := netwire.Reply{Status: netwire.OK}, error(nil)
	l := newWebLab(t, askFunc(func(_ context.Context, req netwire.Request) (netwire.Reply, error) {
		asked = append(asked, req)
		return reply, failure
	}))
	c, err := l.offered.Look(t.Context(), app, "wiki."+webName)
	if err != nil || c.Name != "wiki."+webName {
		t.Fatalf("a look: %+v, %v", c, err)
	}
	if len(asked) != 1 || !reflect.DeepEqual(asked[0], netwire.Request{Verb: netwire.Look, Backend: app}) || !slices.Equal(l.proxy.looks, []string{app.String() + " wiki"}) {
		t.Errorf("borte-netd was asked %+v, borte-proxy %q", asked, l.proxy.looks)
	}
	for name, status := range map[string]netwire.Status{"outside the ceiling": netwire.Refused, "in the tunnel": netwire.Invalid, "the kernel failed": netwire.Failed} {
		reply.Status = status
		if _, err := l.offered.Look(t.Context(), app, "wiki."+webName); err == nil {
			t.Errorf("%s: a look borte-netd refused ran", name)
		}
	}
	reply.Status, failure = netwire.OK, errors.New("connection refused")
	if _, err := l.offered.Look(t.Context(), app, "wiki."+webName); !errors.Is(err, failure) {
		t.Errorf("a silent borte-netd: %v", err)
	}
	failure = nil
	n := len(asked)
	for _, name := range []string{"wiki.example.org", webName, "wiki" + webName, ""} {
		if _, err := l.offered.Look(t.Context(), app, name); err == nil {
			t.Errorf("a look for %q ran", name)
		}
	}
	if len(asked) != n || len(l.proxy.looks) != 1 {
		t.Errorf("after the refusals, borte-netd was asked %d times and borte-proxy looked %d times", len(asked), len(l.proxy.looks))
	}
	l.proxy.set(appcert.ErrNoAnswer)
	if _, err := l.offered.Look(t.Context(), app, "wiki."+webName); !errors.Is(err, appcert.ErrNoAnswer) {
		t.Errorf("an app that does not answer: %v", err)
	}
}
