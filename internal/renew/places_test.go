package renew

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

const staging = "https://acme-staging-v02.api.letsencrypt.org/directory"

// TestTheWebPlacesCertificateIsKeptAndSaysSo: the web places' renewer has
// their holder order the wildcard alone, under root's yes, and records it
// by its name; what the holder keeps is the wildcard, never the pages'
// name.
func TestTheWebPlacesCertificateIsKeptAndSaysSo(t *testing.T) {
	w := newWorldOf(t, issuer.Places)
	if wait := w.r.Step(context.Background()); wait != Every {
		t.Fatalf("after a certificate, the loop waits %v", wait)
	}
	if len(w.kept) != 1 || !slices.Equal(w.certd.yeses, []issuer.Yes{yes}) {
		t.Fatalf("kept %d, ordered under %+v", len(w.kept), w.certd.yeses)
	}
	if _, err := keypair.ParseCertificate(w.kept[0][0], w.kept[0][1], "*."+gate, t0); err != nil {
		t.Fatalf("the holder would not read back what it kept: %v", err)
	}
	want := "Borte got a new certificate for *.gate.example.org from Let's Encrypt, valid until 22 January 2027, 09:00 UTC."
	if r := w.last(); r.Outcome != audit.Done || r.Say != want {
		t.Errorf("recorded %+v", r)
	}
	// A certificate for the pages' name is refused for the web places.
	w = newWorldOf(t, issuer.Places)
	w.certd.issue = func(pub crypto.PublicKey) ([][]byte, error) {
		return [][]byte{w.certd.ca.leaf(t, pub, nil), w.certd.ca.inter.Raw}, nil
	}
	if _, err := w.r.Order(context.Background(), yes, nil); !errors.Is(err, keypair.ErrCertificate) || len(w.kept) != 0 {
		t.Fatalf("the pages' name for the web places: %v", err)
	}
	if r := w.last(); r.Outcome != audit.Refused || !strings.HasPrefix(r.Say, "Borte refused the certificate Let's Encrypt sent for *.gate.example.org: ") {
		t.Errorf("recorded %+v", r)
	}
}

// TestTheWebPlacesOrderGivesWayToThePages: when borte-certd begins no
// web places' order, since another waits or runs or their last began too
// soon, it is no failure: nothing is recorded, the gate's page keeps how
// the last one ended, and the next waits only as long as borte-certd
// would, at least a minute, then runs whether or not it is due. An order
// the pages' one stopped once it began is a failure, and the pages' order
// never gives way: the same ends are its failures.
func TestTheWebPlacesOrderGivesWayToThePages(t *testing.T) {
	ctx := context.Background()
	for what, c := range map[string]struct {
		why  issuer.Reason
		said time.Duration
		wait time.Duration
	}{
		"another order runs":       {issuer.ReasonBusy, 0, BusyWait},
		"too soon":                 {issuer.ReasonTooSoon, 7 * time.Minute, 7 * time.Minute},
		"too soon, said too long":  {issuer.ReasonTooSoon, 3 * time.Hour, TrySpacing},
		"too soon, said too short": {issuer.ReasonTooSoon, time.Second, time.Minute},
	} {
		w := newWorldOf(t, issuer.Places)
		if _, err := w.r.Order(ctx, yes, nil); err != nil {
			t.Fatal(err)
		}
		before, records := w.r.Picture().Last, len(w.records)
		// Thirty days on, the certificate is not due for another thirty.
		w.at(30 * day)
		w.certd.mu.Lock()
		w.certd.renewal = issuer.Renewal{At: t0.Add(60 * day)}
		w.certd.issue = func(crypto.PublicKey) ([][]byte, error) {
			return nil, &issuer.Failure{Stage: issuer.StageRequest, Reason: c.why, Wait: c.said}
		}
		w.certd.mu.Unlock()
		if _, err := w.r.Order(ctx, yes, nil); err == nil {
			t.Fatalf("%s: no failure", what)
		}
		p := w.r.Picture()
		if p.Last != before || len(w.records) != records || !p.Next.Equal(t0.Add(30*day+c.wait)) {
			t.Errorf("%s: pictured %+v, %d records more", what, p, len(w.records)-records)
		}
		if l := w.r.AskFrom(time.Time{}); l.At.Before(t0.Add(30*day+c.wait)) || l.At.After(t0.Add(30*day+c.wait+time.Minute)) {
			t.Errorf("%s: Renew now offered from %v", what, l.At)
		}
		if wait := w.r.Step(ctx); wait != c.wait || w.certd.orders() != 2 {
			t.Errorf("%s: the loop waits %v, ordered %d", what, wait, w.certd.orders())
		}
		// Owed: it runs once the wait ends, though the certificate is not
		// due, and without asking when it is.
		w.at(30*day + c.wait)
		w.certd.mu.Lock()
		w.certd.issue = nil
		asked := len(w.certd.held)
		w.certd.mu.Unlock()
		if w.r.Step(ctx); w.certd.orders() != 3 || len(w.certd.held) != asked || w.last().Outcome != audit.Done {
			t.Errorf("%s: after the wait: ordered %d, asked when %d times", what, w.certd.orders(), len(w.certd.held)-asked)
		}
		// Then nothing is owed: the loop asks when again.
		w.at(30*day + c.wait + 2*Every)
		if w.r.Step(ctx); w.certd.orders() != 3 || len(w.certd.held) != asked+1 {
			t.Errorf("%s: once it got one: ordered %d, asked when %d times", what, w.certd.orders(), len(w.certd.held)-asked)
		}
	}
	for _, c := range []struct {
		which issuer.Which
		why   issuer.Reason
	}{{issuer.Pages, issuer.ReasonBusy}, {issuer.Pages, issuer.ReasonTooSoon}, {issuer.Pages, issuer.ReasonStopped}, {issuer.Places, issuer.ReasonStopped}} {
		w := newWorldOf(t, c.which)
		w.certd.issue = failure(issuer.StageVisible, c.why)
		_, err := w.r.Order(ctx, yes, nil)
		if p := w.r.Picture(); err == nil || w.last().Outcome != audit.Failed || w.r.wait(t0) != time.Hour || p.Last.Err == nil {
			t.Errorf("%v, %v: recorded %+v, waits %v", c.which, c.why, w.last(), w.r.wait(t0))
		}
	}
}

// TestAnOrderThatFailedIsOwed: after a failed order, the loop orders again
// when its wait ends, whatever borte-certd says of the certificate in use,
// so the gate's page and root's terminal say true when they say when Borte
// tries again. A certificate ends that; so does taking back the yes.
func TestAnOrderThatFailedIsOwed(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	if _, err := w.r.Order(ctx, yes, nil); err != nil {
		t.Fatal(err)
	}
	w.certd.renewal = issuer.Renewal{At: t0.Add(30 * day)}
	w.at(8 * day)
	w.certd.issue = failure(issuer.StageCheck, issuer.ReasonCAChallenge)
	if _, err := w.r.Order(ctx, yes, nil); err == nil {
		t.Fatal("the failure did not fail")
	}
	asked := len(w.certd.held)
	w.at(8*day + time.Hour)
	w.certd.issue = nil
	if w.r.Step(ctx); w.certd.orders() != 3 || len(w.certd.held) != asked || w.last().Outcome != audit.Done {
		t.Fatalf("at the end of the wait: ordered %d, asked when %d times", w.certd.orders(), len(w.certd.held)-asked)
	}
	w.at(8*day + 3*time.Hour)
	if w.r.Step(ctx); w.certd.orders() != 3 || len(w.certd.held) != asked+1 {
		t.Errorf("once it got one: ordered %d", w.certd.orders())
	}

	// After a restart too.
	w = newWorld(t)
	w.certd.status.Last = certwire.Outcome{At: t0.Add(-time.Hour), Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}
	w.r.resume(ctx)
	if _, err := w.r.Order(ctx, yes, nil); err != nil {
		t.Fatal(err)
	}
	w.at(2 * time.Hour)
	w.certd.renewal = issuer.Renewal{At: t0.Add(30 * day)}
	if w.r.Step(ctx); w.certd.orders() != 1 {
		t.Errorf("after a certificate, a restart's failure was still owed: ordered %d", w.certd.orders())
	}

	// With the yes taken back, nothing is owed.
	w = newWorld(t)
	w.certd.issue = failure(issuer.StageCheck, issuer.ReasonCAChallenge)
	_, _ = w.r.Order(ctx, yes, nil)
	w.mu.Lock()
	w.agreed = issuer.Yes{}
	w.mu.Unlock()
	w.at(time.Hour)
	w.r.Step(ctx)
	w.r.mu.Lock()
	owed := w.r.owed
	w.r.mu.Unlock()
	if owed {
		t.Error("an order is still owed with no yes")
	}
}

// TestACertificateFromAnotherCAIsDue: a certificate Borte got from another
// CA than the one root says yes to now is due at once, without asking
// borte-certd: root has moved from Let's Encrypt's staging service, whose
// certificates no browser trusts. One whose CA the store does not know is
// renewed when borte-certd says.
func TestACertificateFromAnotherCAIsDue(t *testing.T) {
	ctx := context.Background()
	for _, which := range []issuer.Which{issuer.Pages, issuer.Places} {
		for from, due := range map[string]bool{staging: true, dir: false, "": false} {
			w := newWorldOf(t, which)
			if _, err := w.r.Order(ctx, yes, nil); err != nil {
				t.Fatal(err)
			}
			w.r.From = func(*x509.Certificate) string { return from }
			w.certd.renewal = issuer.Renewal{At: t0.Add(30 * day)}
			w.at(2 * time.Hour)
			asked := len(w.certd.held)
			w.r.Step(ctx)
			if ordered := w.certd.orders() == 2; ordered != due || ordered == (len(w.certd.held) > asked) {
				t.Errorf("%v from %q: ordered %v, asked when %d times", which, from, ordered, len(w.certd.held)-asked)
			}
		}
	}
}

// TestKeptNamesTheCARootSaidYesTo: a new certificate is noted with the CA
// whose agreement the order ran under.
func TestKeptNamesTheCARootSaidYesTo(t *testing.T) {
	w := newWorldOf(t, issuer.Places)
	var noted []string
	w.r.Kept = func(_ *x509.Certificate, directory string) error { noted = append(noted, directory); return nil }
	if _, err := w.r.Order(context.Background(), yes, nil); err != nil || !slices.Equal(noted, []string{dir}) {
		t.Errorf("noted %v: %v", noted, err)
	}
}

// TestWakeEndsTheWaitForAnAccount: the web places' order that found no
// account waits as after any failure, until the pages' order gets a
// certificate and wakes it: then it orders at once. A wake after another
// failure ends no wait.
func TestWakeEndsTheWaitForAnAccount(t *testing.T) {
	w := newWorldOf(t, issuer.Places)
	w.certd.issue = failure(issuer.StageAccount, issuer.ReasonNoAccount)
	ctx, stop := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { w.r.Run(ctx); close(ran) }()
	defer func() { stop(); <-ran }()
	waitUntil := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	waitUntil("the loop ordered nothing", func() bool {
		return w.certd.orders() == 1 && w.r.Picture().Running == 0 && w.r.Picture().Last.Err != nil
	})
	if r := w.last(); r.Outcome != audit.Failed || !strings.Contains(r.Say, "it comes with the pages' certificate") {
		t.Errorf("recorded %+v", r)
	}
	w.certd.mu.Lock()
	w.certd.issue = failure(issuer.StageCheck, issuer.ReasonCAChallenge)
	w.certd.mu.Unlock()
	w.r.Wake()
	waitUntil("woken, the loop ordered nothing", func() bool { return w.certd.orders() == 2 && w.r.Picture().Running == 0 })
	// Another failure: a wake now ends no wait.
	waitUntil("the second failure was not pictured", func() bool {
		var f *issuer.Failure
		return errors.As(w.r.Picture().Last.Err, &f) && f.Reason == issuer.ReasonCAChallenge
	})
	w.r.Wake()
	time.Sleep(100 * time.Millisecond)
	if w.certd.orders() != 2 {
		t.Errorf("a wake after another failure ordered: %d", w.certd.orders())
	}
}

// TestAHolderThatDoesNotSayOrdersNothing: while the holder of the web
// places' key does not say which certificate it holds, nothing is
// ordered, and the gate's page hears who did not say.
func TestAHolderThatDoesNotSayOrdersNothing(t *testing.T) {
	w := newWorldOf(t, issuer.Places)
	w.r.Current = func(context.Context) (*x509.Certificate, error) { return nil, errors.New("connection refused") }
	if wait := w.r.Step(context.Background()); wait != Every || w.certd.orders() != 0 {
		t.Fatalf("waits %v, ordered %d", wait, w.certd.orders())
	}
	if p := w.r.Picture(); !p.Untold.Equal(t0) || p.UntoldBy != "borte-proxy" || !p.Next.Equal(t0.Add(Every)) {
		t.Errorf("pictured %+v", p)
	}
	// A holder that says it got one and gives none is refused, and the CA
	// is not counted as having given one.
	w = newWorldOf(t, issuer.Places)
	w.r.Get = func(context.Context, issuer.Yes, func(issuer.Stage)) (*x509.Certificate, error) { return nil, nil }
	if _, err := w.r.Order(context.Background(), yes, nil); !errors.Is(err, keypair.ErrCertificate) || w.last().Outcome != audit.Refused {
		t.Errorf("none given: %v, %+v", err, w.last())
	}
	if l := w.r.AskFrom(time.Time{}); l.Week {
		t.Errorf("none given counted as a certificate: %+v", l)
	}
}

// TestAResumedWebPlacesFailureIsOwed: after a restart, the web places'
// last order that ended without a certificate is a failure, whatever
// ended it, and the next is owed once its wait ends.
func TestAResumedWebPlacesFailureIsOwed(t *testing.T) {
	ctx := context.Background()
	for _, why := range []issuer.Reason{issuer.ReasonStopped, issuer.ReasonNoAccount} {
		w := newWorldOf(t, issuer.Places)
		w.certd.status.Last = certwire.Outcome{At: t0.Add(-5 * time.Minute), Stage: issuer.StageAccount, Reason: why}
		w.r.resume(ctx)
		failedAt(t, w.r.Picture(), t0.Add(-5*time.Minute), issuer.StageAccount, why)
		if wait := w.r.Step(ctx); wait != 55*time.Minute || w.certd.orders() != 0 {
			t.Errorf("%v: waits %v, ordered %d", why, wait, w.certd.orders())
		}
		w.certd.renewal = issuer.Renewal{At: t0.Add(30 * day)}
		w.at(55 * time.Minute)
		if w.r.Step(ctx); w.certd.orders() != 1 || len(w.certd.held) != 0 {
			t.Errorf("%v: at the end of the wait: ordered %d, asked when %d times", why, w.certd.orders(), len(w.certd.held))
		}
	}
}

// TestSaidNamesTheHolderOfTheKey: what root and the gate's page read of
// the web places' order names borte-proxy, which holds their key.
func TestSaidNamesTheHolderOfTheKey(t *testing.T) {
	for err, want := range map[error]string{
		errors.New("connection refused"):                      "borte-proxy did not answer, or borte-certd did not answer it; see: journalctl -u borte-proxy",
		errors.Join(keypair.ErrKey, errors.New("entropy")):    "borte-proxy could not make a key for the web places",
		errors.Join(keypair.ErrKeep, errors.New("disk full")): "the certificate came, but borte-proxy could not write it, so the one in use stays",
		&issuer.Failure{Stage: issuer.StageAccount, Reason: issuer.ReasonNoAccount}: `at the step "` + issuer.StageAccount.String() +
			`": there is no account at Let's Encrypt yet; it comes with the pages' certificate`,
	} {
		if got := Said(issuer.Places, err); got != want {
			t.Errorf("%v: %q", err, got)
		}
	}
	w := newWorldOf(t, issuer.Places)
	w.certd.issue = func(crypto.PublicKey) ([][]byte, error) { return nil, errors.New("connection refused") }
	_, _ = w.r.Order(context.Background(), yes, nil)
	if got := w.last().Say; got != "Borte could not get a new certificate for *.gate.example.org from Let's Encrypt. borte-proxy did not answer, or borte-certd did not answer it. It tries again in 1 hour." {
		t.Errorf("recorded %q", got)
	}
}

// TestEachCertificateIsMarkedApart: Borte notes the last certificate it
// got for each of the two apart, with the CA it came from; a note from
// before the web places, which holds the pages' SHA-256 alone, still says
// the certificate is Borte's, from a CA it does not know.
func TestEachCertificateIsMarkedApart(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ca := newCA(t)
	pages, _ := x509.ParseCertificate(ca.leaf(t, newKey(t).Public(), nil))
	places, _ := x509.ParseCertificate(ca.leaf(t, newKey(t).Public(), func(c *x509.Certificate) { c.DNSNames = []string{"*." + gate} }))
	update := func(f func(tx *bolt.Tx) error) error { return db.Update(f) }
	look := func(which issuer.Which, leaf *x509.Certificate) (ours bool, from string) {
		_ = db.View(func(tx *bolt.Tx) error { ours, from = Ours(tx, which, leaf), From(tx, which, leaf); return nil })
		return ours, from
	}
	if err := update(func(tx *bolt.Tx) error { return Mark(tx, issuer.Pages, pages, dir) }); err != nil {
		t.Fatal(err)
	}
	if err := update(func(tx *bolt.Tx) error { return Mark(tx, issuer.Places, places, staging) }); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		which issuer.Which
		leaf  *x509.Certificate
		ours  bool
		from  string
	}{{issuer.Pages, pages, true, dir}, {issuer.Places, places, true, staging}, {issuer.Pages, places, false, ""}, {issuer.Places, pages, false, ""}, {issuer.Places, nil, false, ""}, {0, pages, false, ""}} {
		if ours, from := look(c.which, c.leaf); ours != c.ours || from != c.from {
			t.Errorf("%v: ours %v, from %q", c.which, ours, from)
		}
	}
	for what, bad := range map[string]func(tx *bolt.Tx) error{
		"no CA":           func(tx *bolt.Tx) error { return Mark(tx, issuer.Pages, pages, "") },
		"a CA by HTTP":    func(tx *bolt.Tx) error { return Mark(tx, issuer.Pages, pages, "http://acme.example.org/dir") },
		"no certificate":  func(tx *bolt.Tx) error { return Mark(tx, 0, pages, dir) },
		"a third of them": func(tx *bolt.Tx) error { return Mark(tx, 3, pages, dir) },
	} {
		if err := update(bad); err == nil {
			t.Errorf("%s: marked", what)
		}
	}
	// A note from before the web places: the SHA-256 alone.
	if err := update(func(tx *bolt.Tx) error {
		sum := sha256.Sum256(pages.Raw)
		return tx.Bucket(store.Meta).Put([]byte("lets-encrypt-leaf"), sum[:])
	}); err != nil {
		t.Fatal(err)
	}
	if ours, from := look(issuer.Pages, pages); !ours || from != "" {
		t.Errorf("an older note: ours %v, from %q", ours, from)
	}
}
