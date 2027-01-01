package renew

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// acct is an account at Let's Encrypt, as borte-certd names it.
const acct = "https://acme-v02.api.letsencrypt.org/acme/acct/2318477203"

// failure is how the fake borte-certd fails an order.
func failure(stage issuer.Stage, why issuer.Reason) func(crypto.PublicKey) ([][]byte, error) {
	return func(crypto.PublicKey) ([][]byte, error) { return nil, &issuer.Failure{Stage: stage, Reason: why} }
}

func failedAt(t *testing.T, p Picture, at time.Time, stage issuer.Stage, why issuer.Reason) {
	t.Helper()
	var f *issuer.Failure
	if !errors.As(p.Last.Err, &f) || f.Stage != stage || f.Reason != why || !p.Last.At.Equal(at) {
		t.Errorf("the last order: %+v", p.Last)
	}
}

// TestThePictureSaysHowOrdersEnded: the gate's page learns how the last
// order ended, when the loop means to order next, and borte-certd's CA and
// account, from borte-certd at start and from borted's own orders after.
func TestThePictureSaysHowOrdersEnded(t *testing.T) {
	ctx := context.Background()
	ago := t0.Add(-10 * time.Minute)

	w := newWorld(t)
	if p := w.r.Picture(); !reflect.DeepEqual(p, Picture{}) {
		t.Errorf("before anything: %+v", p)
	}
	w.certd.status = certwire.Status{Directory: dir, Account: acct, Last: certwire.Outcome{At: ago, Stage: issuer.StageVisible, Reason: issuer.ReasonNotVisible}}
	w.r.resume(ctx)
	p := w.r.Picture()
	failedAt(t, p, ago, issuer.StageVisible, issuer.ReasonNotVisible)
	if !p.Next.Equal(ago.Add(issuer.Backoff(1))) || p.Directory != dir || p.Account != acct || p.Running != 0 {
		t.Errorf("after a failure before borted started: %+v", p)
	}

	w = newWorld(t)
	w.certd.status.Last = certwire.Outcome{At: ago}
	w.r.resume(ctx)
	if p := w.r.Picture(); p.Last.Err != nil || !p.Last.At.Equal(ago) || !p.Next.IsZero() {
		t.Errorf("after a certificate before borted started: %+v", p)
	}

	// An order of borted's own: it fails, then gives a certificate, and
	// borte-certd made its account on the way.
	w = newWorld(t)
	w.certd.issue = failure(issuer.StageCheck, issuer.ReasonCAChallenge)
	if _, err := w.r.Order(ctx, yes, nil); err == nil {
		t.Fatal("the failure did not fail")
	}
	p = w.r.Picture()
	failedAt(t, p, t0, issuer.StageCheck, issuer.ReasonCAChallenge)
	if !p.Next.Equal(t0.Add(issuer.Backoff(1))) || p.Running != 0 || p.Account != "" {
		t.Errorf("after a failure: %+v", p)
	}
	w.at(2 * time.Hour)
	w.certd.mu.Lock()
	w.certd.issue = func(pub crypto.PublicKey) ([][]byte, error) {
		w.certd.mu.Lock()
		w.certd.status.Account = acct
		w.certd.mu.Unlock()
		return [][]byte{w.certd.ca.leaf(t, pub, nil), w.certd.ca.inter.Raw}, nil
	}
	w.certd.mu.Unlock()
	leaf, err := w.r.Order(ctx, yes, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Until the loop asks borte-certd, the next order is said as it would
	// be without the CA's word: two thirds into the new certificate's life.
	third := leaf.NotAfter.Sub(leaf.NotBefore) / 3
	if p := w.r.Picture(); p.Last.Err != nil || !p.Last.At.Equal(t0.Add(2*time.Hour)) || !p.Next.Equal(leaf.NotBefore.Add(2*third)) || p.Account != acct {
		t.Errorf("after a certificate: %+v", p)
	}

	// The loop's next order is at the time borte-certd suggests; with no
	// yes there is none, and with no word it is when the loop asks again.
	w.at(3 * time.Hour)
	ren := t0.Add(30 * 24 * time.Hour)
	w.certd.renewal = issuer.Renewal{At: ren}
	if w.r.Step(ctx); !w.r.Picture().Next.Equal(ren) {
		t.Errorf("the next order: %v", w.r.Picture().Next)
	}
	w.certd.mu.Lock()
	w.certd.whenErr = errors.New("connection refused")
	w.certd.mu.Unlock()
	if w.r.Step(ctx); !w.r.Picture().Next.Equal(t0.Add(3*time.Hour+Every)) || !w.r.Picture().Untold.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("with no word from borte-certd: %+v", w.r.Picture())
	}
	w.certd.mu.Lock()
	w.certd.whenErr = nil
	w.certd.mu.Unlock()
	w.r.Step(ctx)
	w.mu.Lock()
	w.agreed = issuer.Yes{}
	w.mu.Unlock()
	if w.r.Step(ctx); !w.r.Picture().Next.IsZero() {
		t.Errorf("with no yes: %v", w.r.Picture().Next)
	}
}

// TestThePictureFollowsTheOrderRunning: while an order runs, the picture
// names its step; one stopped by borted counts as nothing, so the last
// order's end stays.
func TestThePictureFollowsTheOrderRunning(t *testing.T) {
	w := newWorld(t)
	w.certd.issue = failure(issuer.StageToken, issuer.ReasonNoToken)
	if _, err := w.r.Order(context.Background(), yes, nil); err == nil {
		t.Fatal("the failure did not fail")
	}
	before := w.r.Picture().Last
	// The order is running from its start, before borte-certd names a step:
	// borted first asks borte-certd which CA it orders from.
	var asked []issuer.Stage
	w.certd.mu.Lock()
	w.certd.issue, w.certd.then = nil, issuer.StageWrite
	w.certd.block, w.certd.started = make(chan struct{}), make(chan struct{}, 1)
	w.certd.onState = func() { asked = append(asked, w.r.Picture().Running) }
	w.certd.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	var heard []issuer.Stage
	done := make(chan error, 1)
	go func() {
		_, err := w.r.Order(ctx, yes, func(s issuer.Stage) { heard = append(heard, s) })
		done <- err
	}()
	<-w.certd.started
	if got := w.r.Picture().Running; got != issuer.StageWrite {
		t.Errorf("while it writes the record: %v", got)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped: %v", err)
	}
	if p := w.r.Picture(); p.Running != 0 || p.Last != before {
		t.Errorf("after a stopped order: %+v, before %+v", p, before)
	}
	if len(heard) != 2 || heard[0] != issuer.StageRequest || heard[1] != issuer.StageWrite {
		t.Errorf("root heard %v", heard)
	}
	if len(asked) != 1 || asked[0] != issuer.StageRequest {
		t.Errorf("while borted asked borte-certd's CA: %v", asked)
	}
}

// TestKeptNotesOnlyACertificateInPlace: Borte notes a certificate as its
// own only once Keep put it in place, and a note that fails leaves it
// serving.
func TestKeptNotesOnlyACertificateInPlace(t *testing.T) {
	ctx := context.Background()
	var noted []*x509.Certificate
	var noteErr error
	world := func() *world {
		w := newWorld(t)
		noted, noteErr = nil, nil
		w.r.Kept = func(leaf *x509.Certificate, _ string) error { noted = append(noted, leaf); return noteErr }
		return w
	}

	w := world()
	leaf, err := w.r.Order(ctx, yes, nil)
	if err != nil || len(noted) != 1 || !noted[0].Equal(leaf) || !w.current.Leaf.Equal(leaf) {
		t.Errorf("a certificate in place: %v, noted %d", err, len(noted))
	}

	w = world()
	w.keepErr = errors.New("no space left on device")
	if _, err := w.r.Order(ctx, yes, nil); err == nil || len(noted) != 0 {
		t.Errorf("a certificate not written: %v, noted %d", err, len(noted))
	}

	w = world()
	w.certd.issue = func(pub crypto.PublicKey) ([][]byte, error) {
		return [][]byte{w.certd.ca.leaf(t, pub, func(c *x509.Certificate) { c.DNSNames = []string{"other.example.org"} })}, nil
	}
	if _, err := w.r.Order(ctx, yes, nil); err == nil || len(noted) != 0 {
		t.Errorf("a certificate refused: %v, noted %d", err, len(noted))
	}

	w = world()
	noteErr = errors.New("the store is closed")
	if leaf, err := w.r.Order(ctx, yes, nil); err != nil || w.current == nil || !w.current.Leaf.Equal(leaf) || w.r.Picture().Last.Err != nil {
		t.Errorf("a note that failed: %v", err)
	}
}

// TestOursIsTheLastCertificateBorteGot: only the certificate Mark kept
// last is Borte's own; one root put in place after it is not.
func TestOursIsTheLastCertificateBorteGot(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ca := newCA(t)
	first, _ := x509.ParseCertificate(ca.leaf(t, newKey(t).Public(), nil))
	second, _ := x509.ParseCertificate(ca.leaf(t, newKey(t).Public(), nil))
	ours := func(leaf *x509.Certificate) (yes bool) {
		_ = db.View(func(tx *bolt.Tx) error { yes = Ours(tx, issuer.Pages, leaf); return nil })
		return yes
	}
	if ours(first) || ours(nil) {
		t.Error("with nothing marked, a certificate is Borte's")
	}
	for _, leaf := range []*x509.Certificate{first, second} {
		if err := db.Update(func(tx *bolt.Tx) error { return Mark(tx, issuer.Pages, leaf, dir) }); err != nil {
			t.Fatal(err)
		}
	}
	if !ours(second) || ours(first) || ours(nil) {
		t.Errorf("after two: the last %v, the first %v", ours(second), ours(first))
	}
}

// TestCAAOnlyNamesAnAccountAtLetsEncryptItself: the CAA record offered
// names Borte's account at Let's Encrypt and DNS-01 alone; for any other
// CA, its staging service too, or an account a record cannot carry as it
// is, none is offered.
func TestCAAOnlyNamesAnAccountAtLetsEncryptItself(t *testing.T) {
	const staging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	if got := CAA(dir, acct); got != `0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=`+acct+`"` {
		t.Errorf("Let's Encrypt: %q", got)
	}
	for what, c := range map[string][2]string{
		"no account":                     {dir, ""},
		"the staging service":            {staging, "https://acme-staging-v02.api.letsencrypt.org/acme/acct/123"},
		"another CA":                     {"https://pebble.borte.test/dir", "https://pebble.borte.test/my-account/1"},
		"an account at another host":     {dir, "https://acme-v02.api.letsencrypt.org.example.org/acme/acct/1"},
		"an account by plain HTTP":       {dir, "http://acme-v02.api.letsencrypt.org/acme/acct/1"},
		"a quote in the account":         {dir, `https://acme-v02.api.letsencrypt.org/acme/acct/1"x`},
		"a semicolon in the account":     {dir, "https://acme-v02.api.letsencrypt.org/acme/acct/1;validationmethods=http-01"},
		"a backslash in the account":     {dir, `https://acme-v02.api.letsencrypt.org/acme/acct/1\x`},
		"a query in the account":         {dir, "https://acme-v02.api.letsencrypt.org/acme/acct/1?x=1"},
		"a space in the account":         {dir, "https://acme-v02.api.letsencrypt.org/acme/acct/1 x"},
		"no directory":                   {"", acct},
		"a directory that is not a link": {"%", acct},
	} {
		if got := CAA(c[0], c[1]); got != "" {
			t.Errorf("%s: %q", what, got)
		}
	}
}
