package main

import (
	"context"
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

// AskFrom says back when the certificate in use began, as borted gave it.
func (p picture) AskFrom(got time.Time) renew.Later { return renew.Later{At: got, Week: !got.IsZero()} }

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
		_ = db.View(func(tx *bolt.Tx) error { c = certCard(tx, issuer.Pages, leafOf(current()), r); return nil })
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
	if c := card(inUse, failed); c.Leaf != leaf || c.Ours || c.Orders != "" || c.Failed != "" || c.Running != "" || !c.Next.IsZero() || c.CAA != "" || c.Renew {
		t.Errorf("with no yes: %+v", c)
	}
	if c := card(func() *tls.Certificate { return nil }, failed); c.Leaf != nil || c.Ours {
		t.Errorf("with no certificate: %+v", c)
	}

	// Root's yes, and the certificate Borte got.
	keep(func(tx *bolt.Tx) error { return renew.Agree(tx, leYes) })
	// Renew now counts the week from a certificate Borte got, not root's.
	if c := card(inUse, failed); c.Ours || !c.Renew || !c.RenewFrom.IsZero() || c.RenewWeek {
		t.Errorf("root's certificate under a yes: %+v", c)
	}
	keep(func(tx *bolt.Tx) error { return renew.Mark(tx, issuer.Pages, leaf, leDir) })
	c := card(inUse, failed)
	if !c.Renew || !c.RenewFrom.Equal(leaf.NotBefore) || !c.RenewWeek {
		t.Errorf("Renew now after the certificate Borte got: %+v", c)
	}
	if !c.Ours || c.Orders != "Let's Encrypt" || c.Failed != renew.Said(issuer.Pages, caa) || !c.FailedAt.Equal(at) || !c.CAARefused ||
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
	if c := card(inUse, stopped); c.Failed != renew.Said(issuer.Pages, stopped.Last.Err) {
		t.Errorf("borte-certd did not answer: %q", c.Failed)
	}
	// borte-certd not saying when to renew stops the loop, so the card says
	// that, over a failure before it, with no time and no CAA refusal.
	silent := failed
	silent.Untold, silent.Next = at.Add(time.Hour), next.Add(time.Hour)
	if c := card(inUse, silent); c.Failed != untold || !c.FailedAt.IsZero() || c.CAARefused || !c.Next.Equal(silent.Next) || !c.Renew || c.CAA == "" {
		t.Errorf("borte-certd silent on when: %+v", c)
	}
	silent.Last = renew.Try{At: at}
	if c := card(inUse, silent); c.Failed != untold || !c.FailedAt.IsZero() {
		t.Errorf("borte-certd silent on when after a certificate: %+v", c)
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
	if c := card(inUse, nil); c.Failed != noCertd || !c.FailedAt.IsZero() || c.Orders != "Let's Encrypt" || c.Renew {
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

// TestTheWebPlacesCardSaysWhatItsRenewerKnows: the web places' card is
// drawn from their own renewer and their own mark, in their own words. An
// order that found no account waits for the pages' one; a holder that does
// not say which certificate it holds is named, and then the card offers no
// Renew now, since the order would go through it.
func TestTheWebPlacesCardSaysWhatItsRenewerKnows(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"*.gate.example.org"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	card := func(which issuer.Which, leaf *x509.Certificate, r pictured) (c pages.Cert) {
		_ = db.View(func(tx *bolt.Tx) error { c = certCard(tx, which, leaf, r); return nil })
		return c
	}
	if err := db.Update(func(tx *bolt.Tx) error { return renew.Agree(tx, leYes) }); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_800_000_000, 0)
	running := picture{Running: issuer.StageVisible, Next: at, Directory: leDir}

	// None yet, the first on its way.
	if c := card(issuer.Places, nil, running); !c.Places || c.Leaf != nil || c.Ours || c.Orders != "Let's Encrypt" ||
		c.Running != issuer.StageVisible.String() || c.Failed != "" || c.WaitsForPages || !c.Renew {
		t.Errorf("the first on its way: %+v", c)
	}
	// The pages' mark is not the web places'.
	if err := db.Update(func(tx *bolt.Tx) error { return renew.Mark(tx, issuer.Pages, leaf, leDir) }); err != nil {
		t.Fatal(err)
	}
	if c := card(issuer.Places, leaf, running); c.Ours {
		t.Errorf("the pages' mark counted for the web places: %+v", c)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return renew.Mark(tx, issuer.Places, leaf, leDir) }); err != nil {
		t.Fatal(err)
	}
	if c := card(issuer.Places, leaf, running); !c.Ours || c.Leaf != leaf {
		t.Errorf("the web places' own mark: %+v", c)
	}

	// No account yet: the web places' order waits for the pages'; the
	// pages' own order finding none is a failure like any.
	noAccount := picture{Last: renew.Try{At: at, Err: &issuer.Failure{Stage: issuer.StageAccount, Reason: issuer.ReasonNoAccount}}, Next: at, Directory: leDir}
	if c := card(issuer.Places, nil, noAccount); !c.WaitsForPages || c.Failed != renew.Said(issuer.Places, noAccount.Last.Err) {
		t.Errorf("the web places with no account: %+v", c)
	}
	if c := card(issuer.Pages, leaf, noAccount); c.WaitsForPages || c.Failed == "" {
		t.Errorf("the pages with no account: %+v", c)
	}
	// Any other failure is said in the web places' words.
	gone := picture{Last: renew.Try{At: at, Err: errors.New("connection refused")}, Directory: leDir}
	if c := card(issuer.Places, nil, gone); c.WaitsForPages || c.Failed != renew.Said(issuer.Places, gone.Last.Err) || c.Failed == renew.Said(issuer.Pages, gone.Last.Err) {
		t.Errorf("a failure of the web places' order: %+v", c)
	}

	// borte-proxy silent: named, over the failure before, with no Renew now.
	silent := noAccount
	silent.Untold, silent.UntoldBy = at, "borte-proxy"
	const proxySilent = "borte-proxy does not say which certificate it holds; see: journalctl -u borte-proxy"
	if c := card(issuer.Places, leaf, silent); c.Failed != proxySilent || !c.FailedAt.IsZero() || c.WaitsForPages || c.Renew || !c.RenewFrom.IsZero() {
		t.Errorf("borte-proxy silent: %+v", c)
	}
	// borte-certd silent on when: Renew now stays, as on the pages' card.
	silent.UntoldBy = "borte-certd"
	if c := card(issuer.Places, leaf, silent); c.Failed != untold || !c.Renew {
		t.Errorf("borte-certd silent for the web places: %+v", c)
	}

	// Root's own wildcard: Borte gets none for the web places, so their
	// card offers no order and says nothing of one; the pages' card is as
	// it was. Root's next yes is for both again.
	if err := db.Update(func(tx *bolt.Tx) error { return renew.KeepPlacesOwn(tx, at) }); err != nil {
		t.Fatal(err)
	}
	if c := card(issuer.Places, leaf, running); c.Orders != "" || c.Renew || c.Running != "" || c.Failed != "" || c.Leaf != leaf {
		t.Errorf("the web places under root's own: %+v", c)
	}
	if c := card(issuer.Pages, leaf, running); c.Orders != "Let's Encrypt" || !c.Renew || c.Running != issuer.StageVisible.String() {
		t.Errorf("the pages under root's own wildcard: %+v", c)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return renew.SayYes(tx, leYes, at) }); err != nil {
		t.Fatal(err)
	}
	if c := card(issuer.Places, leaf, running); c.Orders != "Let's Encrypt" || !c.Renew {
		t.Errorf("the web places after root's next yes: %+v", c)
	}
}

// TestTheCardSaysThatRecordsAreWrittenByHand: with the next one's date, whether
// Borte looks for one, and no Renew now, since it starts with a record.
func TestTheCardSaysThatRecordsAreWrittenByHand(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	at := time.Unix(1_800_000_000, 0)
	waits := picture{Next: at, Directory: leDir, Hand: issuer.Hand{Value: "v", Seen: issuer.SeenNone}}
	for _, hand := range []bool{true, false} {
		if err := db.Update(func(tx *bolt.Tx) error {
			return renew.Agree(tx, issuer.Yes{Directory: leDir, Terms: leTerms, Hand: hand})
		}); err != nil {
			t.Fatal(err)
		}
		for _, which := range []issuer.Which{issuer.Pages, issuer.Places} {
			for name, p := range map[string]picture{"one waits": waits, "none waits": {Next: at, Directory: leDir}} {
				var c pages.Cert
				_ = db.View(func(tx *bolt.Tx) error { c = certCard(tx, which, nil, p); return nil })
				if c.Hand != hand || c.Waits != (hand && name == "one waits") || c.Renew == hand || !c.Next.Equal(at) || c.Orders != "Let's Encrypt" {
					t.Errorf("by hand %v, %v, %s: %+v", hand, which, name, c)
				}
			}
		}
	}
}

// asking is the renewer as Renew now sees it.
type asking struct {
	ctx      context.Context
	got      time.Time
	err      error
	recorded bool
}

func (a *asking) Ask(ctx context.Context, got time.Time, record func() error) (<-chan struct{}, error) {
	a.ctx, a.got = ctx, got
	if a.err != nil {
		return nil, a.err
	}
	a.recorded = record() == nil
	return nil, nil
}

// TestRenewNowReachesTheRenewer: borted asks the renewer on its own
// context, with the start of the certificate in use when it is the one
// Borte got, and says the renewer's refusals in the pages' words.
func TestRenewNowReachesTheRenewer(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Unix(1_800_000_000, 0)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"gate.example.org"},
		NotBefore: began, NotAfter: began.Add(90 * 24 * time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	inUse := func() *x509.Certificate { return leaf }
	type ours struct{}
	ctx := context.WithValue(context.Background(), ours{}, "borted")
	record := func() error { return nil }

	a := &asking{}
	if err := renewNow(ctx, db.View, issuer.Pages, inUse, a, record); err != nil || !a.recorded || a.ctx != ctx || !a.got.IsZero() {
		t.Errorf("root's certificate: %v, %+v", err, a)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return renew.Mark(tx, issuer.Pages, leaf, leDir) }); err != nil {
		t.Fatal(err)
	}
	a = &asking{}
	if err := renewNow(ctx, db.View, issuer.Pages, inUse, a, record); err != nil || !a.recorded || !a.got.Equal(began) {
		t.Errorf("the certificate Borte got: %v, %+v", err, a)
	}
	// Each certificate counts its own week: the pages' mark is none of the
	// web places', until Borte keeps one for them too.
	a = &asking{}
	if err := renewNow(ctx, db.View, issuer.Places, inUse, a, record); err != nil || !a.recorded || !a.got.IsZero() {
		t.Errorf("the web places' Renew now on the pages' mark: %v, %+v", err, a)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return renew.Mark(tx, issuer.Places, leaf, leDir) }); err != nil {
		t.Fatal(err)
	}
	a = &asking{}
	if err := renewNow(ctx, db.View, issuer.Places, inUse, a, record); err != nil || !a.recorded || !a.got.Equal(began) {
		t.Errorf("the web places' certificate Borte got: %v, %+v", err, a)
	}
	a = &asking{}
	if err := renewNow(ctx, db.View, issuer.Pages, func() *x509.Certificate { return nil }, a, record); err != nil || !a.got.IsZero() {
		t.Errorf("no certificate: %v, %+v", err, a)
	}

	at := began.Add(7 * 24 * time.Hour)
	other := errors.New("borte-certd: connection refused")
	for _, c := range []struct {
		err  error
		want func(error) bool
	}{
		{renew.ErrBusy, func(err error) bool { return err == pages.ErrRenewRunning }},
		{renew.ErrNoYes, func(err error) bool { return err == pages.ErrRenewOff }},
		{renew.ErrHand, func(err error) bool { return err == pages.ErrRenewHand }},
		{&renew.Later{At: at, Week: true}, func(err error) bool {
			l, ok := err.(*pages.RenewLater)
			return ok && l.At.Equal(at) && l.Week
		}},
		{&renew.Later{At: at}, func(err error) bool {
			l, ok := err.(*pages.RenewLater)
			return ok && l.At.Equal(at) && !l.Week
		}},
		{other, func(err error) bool { return err == other }},
	} {
		a := &asking{err: c.err}
		if err := renewNow(ctx, db.View, issuer.Pages, inUse, a, record); !c.want(err) || a.recorded {
			t.Errorf("%v: %v", c.err, err)
		}
	}

	// A store that cannot be read asks nothing.
	_ = db.Close()
	a = &asking{}
	if err := renewNow(ctx, db.View, issuer.Pages, inUse, a, record); err == nil || a.ctx != nil {
		t.Errorf("with the store closed: %v, %+v", err, a)
	}
}
