package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// picture is the renewer as the gate's page sees it.
type picture renew.Picture

func (p picture) Picture() renew.Picture { return renew.Picture(p) }

// TestTheCardSaysWhatBortedKnows: the gate's page hears what root said yes
// to, whether the certificate in use is the one Borte got, and how the
// renewer's orders went, but nothing the renewer did once no yes is kept;
// the CAA record names borte-certd's account only at the CA root chose.
func TestTheCardSaysWhatBortedKnows(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"gate.example.org"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	inUse := func() *tls.Certificate { return &tls.Certificate{Leaf: leaf} }
	card := func(current func() *tls.Certificate, r pictured) (c pages.Cert) {
		_ = db.View(func(tx *bolt.Tx) error { c = certCard(tx, current, r); return nil })
		return c
	}
	keep := func(f func(tx *bolt.Tx) error) {
		if err := db.Update(f); err != nil {
			t.Fatal(err)
		}
	}
	const acct = "https://acme-v02.api.letsencrypt.org/acme/acct/2318477203"
	at, next := time.Unix(1_800_000_000, 0), time.Unix(1_800_003_600, 0)
	caa := &issuer.Failure{Stage: issuer.StageCheck, Reason: issuer.ReasonCAA}
	failed := picture{Last: renew.Try{At: at, Err: caa}, Next: next, Running: issuer.StageWrite, Directory: leDir, Account: acct}

	// No yes kept: root's own certificate, whatever the renewer last did.
	if c := card(inUse, failed); c.Leaf != leaf || c.Ours || c.Orders != "" || c.Failed != "" || c.Running != "" || !c.Next.IsZero() || c.CAA != "" {
		t.Errorf("with no yes: %+v", c)
	}
	if c := card(func() *tls.Certificate { return nil }, failed); c.Leaf != nil || c.Ours {
		t.Errorf("with no certificate: %+v", c)
	}

	// Root's yes, and the certificate Borte got.
	keep(func(tx *bolt.Tx) error { return renew.Agree(tx, leYes) })
	keep(func(tx *bolt.Tx) error { return renew.Mark(tx, leaf) })
	c := card(inUse, failed)
	if !c.Ours || c.Orders != "Let's Encrypt" || c.Failed != renew.Said(caa) || !c.FailedAt.Equal(at) || !c.CAARefused ||
		c.Running != issuer.StageWrite.String() || !c.Next.Equal(next) || c.CAA != renew.CAA(leDir, acct) || c.CAA == "" {
		t.Errorf("after a try the CAA record refused: %+v", c)
	}
	other := failed
	other.Last.Err, other.Running = &issuer.Failure{Stage: issuer.StageVisible, Reason: issuer.ReasonNotVisible}, 0
	if c := card(inUse, other); c.CAARefused || c.Running != "" || c.Failed == "" {
		t.Errorf("after another failure: %+v", c)
	}
	done := picture{Last: renew.Try{At: at}, Directory: leDir, Account: acct}
	if c := card(inUse, done); c.Failed != "" || !c.FailedAt.IsZero() || c.CAARefused {
		t.Errorf("after a certificate: %+v", c)
	}
	odd := done
	odd.Running = issuer.Stage(99)
	if c := card(inUse, odd); c.Running != "" {
		t.Errorf("a stage borted does not know: %q", c.Running)
	}
	stopped := done
	stopped.Last.Err = errors.New("connection refused")
	if c := card(inUse, stopped); c.Failed != renew.Said(stopped.Last.Err) {
		t.Errorf("borte-certd did not answer: %q", c.Failed)
	}

	// borte-certd at another CA than root's yes names no account.
	staging := done
	staging.Directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	if c := card(inUse, staging); c.CAA != "" {
		t.Errorf("an account at another CA: %q", c.CAA)
	}
	// Nor does one at Let's Encrypt while root's yes is for its staging
	// service: borted orders nothing there until root says yes again.
	keep(func(tx *bolt.Tx) error {
		return renew.Agree(tx, issuer.Yes{Directory: staging.Directory, Terms: leTerms})
	})
	if c := card(inUse, done); c.CAA != "" || c.Orders == "" {
		t.Errorf("an account at a CA root did not say yes to: %+v", c)
	}
	keep(func(tx *bolt.Tx) error { return renew.Agree(tx, leYes) })

	// With no renewer, borted says it cannot order.
	if c := card(inUse, nil); c.Failed != noCertd || !c.FailedAt.IsZero() || c.Orders != "Let's Encrypt" {
		t.Errorf("with no borte-certd: %+v", c)
	}

	// A yes that cannot be read is none.
	keep(func(tx *bolt.Tx) error {
		return tx.Bucket(store.Meta).Put([]byte("lets-encrypt-directory"), []byte("http://x"))
	})
	if c := card(inUse, failed); c.Orders != "" || c.Failed != "" {
		t.Errorf("with a yes that cannot be read: %+v", c)
	}
}
