package issuer

import (
	"context"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// TestEachCertificateKeepsItsOwnTimeInItsWindow: the gate asks about two
// certificates by turns, and each keeps the time chosen in its window,
// through the CA's outages too. What is kept is bounded.
func TestEachCertificateKeepsItsOwnTimeInItsWindow(t *testing.T) {
	ctx := context.Background()
	ca := newARICA(t)
	now := time.Now().UTC().Truncate(time.Second)
	key := newKey(t)
	issuerCert, issuerKey := testCA(t)
	made := int64(0)
	leaf := func(name string) Held {
		made++
		return HeldOf(issue(t, key.Public(), issuerCert, issuerKey, func(c *x509.Certificate) {
			c.DNSNames, c.SerialNumber = []string{name}, big.NewInt(made)
			c.NotBefore, c.NotAfter = now.Add(-15*24*time.Hour), now.Add(30*24*time.Hour)
		}))
	}
	draws := 0
	i := &Issuer{
		CA:     &acme.Client{DirectoryURL: ca.srv.URL + "/dir", HTTPClient: ca.srv.Client()},
		now:    func() time.Time { return now },
		random: func(int64) int64 { draws++; return int64(draws) * int64(time.Hour) },
	}
	start, end := now.Add(10*24*time.Hour), now.Add(12*24*time.Hour)
	ca.set(func(c *ariCA) { c.body = window(start, end) })

	pages, places := leaf(Pages.Holds(gate)), leaf(Places.Holds(gate))
	first, second := i.Renewal(ctx, pages), i.Renewal(ctx, places)
	if !first.At.Equal(start.Add(time.Hour)) || !second.At.Equal(start.Add(2*time.Hour)) {
		t.Fatalf("chose %v and %v", first.At, second.At)
	}
	for range 3 {
		if a, b := i.Renewal(ctx, pages), i.Renewal(ctx, places); !a.At.Equal(first.At) || !b.At.Equal(second.At) || draws != 2 {
			t.Fatalf("asked by turns: %v and %v after %d draws", a.At, b.At, draws)
		}
	}
	ca.set(func(c *ariCA) { c.status = 503 })
	if a, b := i.Renewal(ctx, pages), i.Renewal(ctx, places); !a.At.Equal(first.At) || !b.At.Equal(second.At) || !a.FromCA || !b.FromCA {
		t.Errorf("the CA failing: %+v and %+v", a, b)
	}
	ca.set(func(c *ariCA) { c.status = 200 })

	// Certificates replaced since are forgotten, the oldest first; the two
	// in use, asked about last, are kept.
	for range 10 {
		i.Renewal(ctx, leaf(gate))
		i.Renewal(ctx, pages)
		i.Renewal(ctx, places)
	}
	if n := len(i.ari.chosen); n != maxChosen {
		t.Errorf("%d windows are kept", n)
	}
	if a, b := i.Renewal(ctx, pages), i.Renewal(ctx, places); !a.At.Equal(first.At) || !b.At.Equal(second.At) {
		t.Errorf("after ten more: %v and %v", a.At, b.At)
	}
}
