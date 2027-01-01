package renew

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/store"
)

var byHand = issuer.Yes{Directory: dir, Terms: terms, Hand: true}

// holding is a world whose pages hold a certificate of 90 days from t0, and
// whose records a person writes.
func holding(t *testing.T) *world {
	w := newWorld(t)
	w.agreed = byHand
	w.certd.renewal = issuer.Renewal{At: t0.Add(60 * day), Ask: t0.Add(time.Hour)}
	w.hold(90 * day)
	return w
}

// hold puts a certificate of life from t0 in use.
func (w *world) hold(life time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.current = &tls.Certificate{Leaf: &x509.Certificate{NotBefore: t0, NotAfter: t0.Add(life)}}
}

// TestTheNextRecordIsDueTwoWeeksBeforeTheEnd: or a third of the life before it,
// when that is shorter.
func TestTheNextRecordIsDueTwoWeeksBeforeTheEnd(t *testing.T) {
	for life, want := range map[time.Duration]time.Duration{90 * day: 76 * day, 64 * day: 50 * day, 45 * day: 31 * day, 42 * day: 28 * day, 6 * day: 4 * day} {
		if got := HandDue(&x509.Certificate{NotBefore: t0, NotAfter: t0.Add(life)}).Sub(t0); got != want {
			t.Errorf("a life of %v: due after %v, want %v", life, got, want)
		}
	}
}

// TestNothingIsOrderedByHandBeforeSomebodyAsks: whatever is due, the loop asks
// for no new order, since nobody would write its record.
func TestNothingIsOrderedByHandBeforeSomebodyAsks(t *testing.T) {
	ctx := context.Background()
	w := holding(t)
	for _, at := range []time.Duration{0, 61 * day, 80 * day, 91 * day} {
		w.at(at)
		if wait := w.r.Step(ctx); wait != Every {
			t.Errorf("after %v: the next step comes in %v", at, wait)
		}
	}
	if p := w.r.Picture(); !p.Next.Equal(t0.Add(76*day)) || !p.Hand.Zero() || !p.Untold.IsZero() {
		t.Errorf("the picture: %+v", p)
	}
	w.mu.Lock()
	w.current = nil
	w.mu.Unlock()
	w.r.Step(ctx)
	if p := w.r.Picture(); !p.Next.Equal(t0.Add(91 * day)) {
		t.Errorf("with no certificate, the record is due %v", p.Next)
	}
	if fresh := w.certd.looked(); len(fresh) != 5 || slices.Contains(fresh, true) || w.certd.orders() != 0 {
		t.Errorf("%d orders, and questions %v", w.certd.orders(), fresh)
	}
}

// TestTheCAMayAskForARecordEarly: a CA that takes certificates back suggests a
// renewal long before its usual time. Its usual one, and borte-certd's own
// reckoning, are for orders that need nobody.
func TestTheCAMayAskForARecordEarly(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		renewal issuer.Renewal
		err     error
		want    time.Duration
	}{
		"at once":              {renewal: issuer.Renewal{At: t0.Add(-time.Hour), FromCA: true}, want: -time.Hour},
		"in the first half":    {renewal: issuer.Renewal{At: t0.Add(44 * day), FromCA: true}, want: 44 * day},
		"as usual":             {renewal: issuer.Renewal{At: t0.Add(60 * day), FromCA: true}, want: 76 * day},
		"not the CA's word":    {renewal: issuer.Renewal{At: t0.Add(time.Hour)}, want: 76 * day},
		"borte-certd is quiet": {err: errors.New("no answer"), want: 76 * day},
	} {
		w := holding(t)
		w.certd.renewal, w.certd.whenErr = tc.renewal, tc.err
		w.r.Step(ctx)
		if p := w.r.Picture(); !p.Next.Equal(t0.Add(tc.want)) || !p.Untold.IsZero() {
			t.Errorf("%s: due %v, untold %v", name, p.Next.Sub(t0), p.Untold)
		}
	}
	w := holding(t)
	w.r.From = func(*x509.Certificate) string { return "https://staging.example/dir" }
	w.r.Step(ctx)
	if p := w.r.Picture(); !p.Next.Equal(t0) {
		t.Errorf("a certificate of another CA: due %v", p.Next)
	}
}

// TestARecordSomebodyWroteGoesOnByItself: whoever asked for it has the time to
// look for it themselves. After that the loop looks, and orders once it is
// there, so a closed terminal or page loses nothing.
func TestARecordSomebodyWroteGoesOnByItself(t *testing.T) {
	ctx := context.Background()
	w := holding(t)
	h, err := w.r.Hand(ctx, byHand)
	if err != nil || h.Seen != issuer.SeenNone {
		t.Fatalf("%+v, %v", h, err)
	}
	if fresh := w.certd.looked(); !slices.Equal(fresh, []bool{true}) {
		t.Errorf("asked %v", fresh)
	}
	if got := w.r.Picture().Hand; got.Value != h.Value {
		t.Errorf("the picture has %+v", got)
	}
	w.certd.wrote(issuer.SeenAll)
	w.at(20 * time.Minute)
	if wait := w.r.Step(ctx); wait != HandQuiet-20*time.Minute || len(w.certd.looked()) != 0 || w.certd.orders() != 0 {
		t.Errorf("while somebody is at it, the loop waits %v and ordered %d times", wait, w.certd.orders())
	}
	w.certd.wrote(issuer.SeenSome)
	w.at(HandQuiet)
	if wait := w.r.Step(ctx); wait != HandEvery || w.certd.orders() != 0 || w.r.Picture().Hand.Seen != issuer.SeenSome {
		t.Errorf("on some servers only: the loop waits %v, ordered %d times", wait, w.certd.orders())
	}
	w.certd.wrote(issuer.SeenAll)
	w.at(HandQuiet + HandEvery)
	if wait := w.r.Step(ctx); wait != Every || w.certd.orders() != 1 || w.last().Outcome != audit.Done {
		t.Errorf("with the record there: the loop waits %v, ordered %d times: %+v", wait, w.certd.orders(), w.last())
	}
	p := w.r.Picture()
	if !p.Hand.Zero() || !p.Next.Equal(HandDue(w.current.Leaf)) {
		t.Errorf("after the certificate: %+v", p)
	}
	if w.certd.yeses[0] != byHand {
		t.Errorf("ordered under %+v", w.certd.yeses[0])
	}
}

// TestTheRecordGoesWithTheWay: once root writes none by hand, or has no yes, the
// gate's page shows none.
func TestTheRecordGoesWithTheWay(t *testing.T) {
	ctx := context.Background()
	for _, next := range []issuer.Yes{yes, {}} {
		w := holding(t)
		if _, err := w.r.Hand(ctx, byHand); err != nil || w.r.Picture().Hand.Zero() {
			t.Fatalf("no record was asked for: %v", err)
		}
		w.agreed = next
		w.r.Step(ctx)
		if h := w.r.Picture().Hand; !h.Zero() {
			t.Errorf("with %+v: %+v", next, h)
		}
	}
}

// TestWakeEndsTheQuiet: the web places' record goes on as soon as the pages'
// certificate came, which wakes their loop.
func TestWakeEndsTheQuiet(t *testing.T) {
	ctx := context.Background()
	w := newWorldOf(t, issuer.Places)
	w.agreed = byHand
	if _, err := w.r.Hand(ctx, byHand); err != nil {
		t.Fatal(err)
	}
	w.certd.wrote(issuer.SeenAll)
	if w.r.Step(ctx); w.certd.orders() != 0 {
		t.Fatal("the loop did not wait")
	}
	w.r.Wake()
	if w.r.Step(ctx); w.certd.orders() != 1 || w.last().Outcome != audit.Done {
		t.Errorf("%d orders: %+v", w.certd.orders(), w.last())
	}
}

// TestARecordThatCannotBeLookedForChangesNothing: DNS that does not answer is no
// failed order, and the loop looks again soon.
func TestARecordThatCannotBeLookedForChangesNothing(t *testing.T) {
	ctx := context.Background()
	w := holding(t)
	w.certd.wrote(issuer.SeenSome)
	w.r.Step(ctx)
	w.certd.handErr = &issuer.Failure{Stage: issuer.StageVisible, Reason: issuer.ReasonDNS}
	if wait := w.r.Step(ctx); wait != HandEvery || w.certd.orders() != 0 || w.last() != (audit.Record{}) || w.r.Picture().Hand.Zero() {
		t.Errorf("waits %v, ordered %d times, recorded %+v", wait, w.certd.orders(), w.last())
	}
	if _, err := w.r.Hand(ctx, byHand); !errors.Is(err, w.certd.handErr) {
		t.Errorf("somebody who asks hears %v", err)
	}
	// Its week is over: nothing waits any more.
	w.certd.handErr = nil
	w.certd.wrote(0)
	if wait := w.r.Step(ctx); wait != Every || !w.r.Picture().Hand.Zero() {
		t.Errorf("waits %v with %+v", wait, w.r.Picture().Hand)
	}
}

// TestAUsedUpRecordIsSaid: the audit log and root's terminal say that another
// has to be written, and only when that is so.
func TestAUsedUpRecordIsSaid(t *testing.T) {
	ctx := context.Background()
	failure := func(s issuer.Stage, r issuer.Reason) error { return &issuer.Failure{Stage: s, Reason: r} }
	for name, tc := range map[string]struct {
		yes  issuer.Yes
		err  error
		used bool
	}{
		"the CA did not find it":      {byHand, failure(issuer.StageCheck, issuer.ReasonCAChallenge), true},
		"the CA refuses the domain":   {byHand, failure(issuer.StageFinish, issuer.ReasonCAA), true},
		"none waits":                  {byHand, failure(issuer.StageFind, issuer.ReasonNoRecord), true},
		"the CA cannot be reached":    {byHand, failure(issuer.StageCheck, issuer.ReasonCAUnreachable), false},
		"the CA asks to wait":         {byHand, failure(issuer.StageFinish, issuer.ReasonCALimit), false},
		"not there yet":               {byHand, failure(issuer.StageVisible, issuer.ReasonNotWritten), false},
		"stopped":                     {byHand, failure(issuer.StageCheck, issuer.ReasonStopped), false},
		"no answer":                   {byHand, errors.New("no answer"), false},
		"no key":                      {byHand, fmt.Errorf("%w: no", keypair.ErrKey), false},
		"a certificate refused":       {byHand, fmt.Errorf("%w: no", keypair.ErrCertificate), true},
		"a certificate not kept":      {byHand, fmt.Errorf("%w: no", keypair.ErrKeep), true},
		"with a token, not found":     {yes, failure(issuer.StageCheck, issuer.ReasonCAChallenge), false},
		"with a token, one not taken": {yes, fmt.Errorf("%w: no", keypair.ErrCertificate), false},
	} {
		w := holding(t)
		if _, err := w.r.Hand(ctx, byHand); err != nil {
			t.Fatal(err)
		}
		w.certd.issue = func(crypto.PublicKey) ([][]byte, error) { return nil, tc.err }
		if errors.Is(tc.err, keypair.ErrKey) || errors.Is(tc.err, keypair.ErrKeep) || errors.Is(tc.err, keypair.ErrCertificate) {
			w.r.Get = func(context.Context, issuer.Yes, func(issuer.Stage)) (*x509.Certificate, error) { return nil, tc.err }
		}
		_, err := w.r.Order(ctx, tc.yes, nil)
		if err == nil {
			t.Fatalf("%s: a certificate came", name)
		}
		for what, c := range map[string]struct{ said, record string }{
			"the audit log": {w.last().Say, newRecordShown}, "root's terminal": {w.r.Why(tc.yes, err), newRecord}} {
			if strings.HasSuffix(c.said, c.record) != tc.used || strings.Contains(c.said, "again") == tc.used {
				t.Errorf("%s, %s: %s", name, what, c.said)
			}
		}
		if gone := w.r.Picture().Hand.Zero(); gone != tc.used {
			t.Errorf("%s: the gate's page shows no record: %v", name, gone)
		}
	}
}

// TestTheWayIsKeptWithRootsYes: and goes with it, or with a yes to another way.
func TestTheWayIsKeptWithRootsYes(t *testing.T) {
	db := openStore(t)
	update := func(f func(*bolt.Tx) error) {
		t.Helper()
		if err := db.Update(f); err != nil {
			t.Fatal(err)
		}
	}
	agreed := func() (y issuer.Yes) {
		t.Helper()
		if err := db.View(func(tx *bolt.Tx) (err error) { y, err = Agreed(tx); return err }); err != nil {
			t.Fatal(err)
		}
		return y
	}
	for _, y := range []issuer.Yes{byHand, yes, byHand} {
		update(func(tx *bolt.Tx) error { return SayYes(tx, y, t0) })
		if got := agreed(); got != y {
			t.Errorf("kept %+v, not %+v", got, y)
		}
		_, records := state(t, db)
		said := records[0].Say
		if strings.Contains(said, "with DNS records written by hand") != y.Hand {
			t.Errorf("the audit log says %q of %+v", said, y)
		}
	}
	update(func(tx *bolt.Tx) error { _, err := Withdraw(tx, t0); return err })
	update(func(tx *bolt.Tx) error {
		if tx.Bucket(store.Meta).Get(keyHand) != nil {
			t.Error("the way is there still after the yes was withdrawn")
		}
		return Agree(tx, yes)
	})
	if got := agreed(); got != yes {
		t.Errorf("after a yes was withdrawn, the next one is %+v", got)
	}
}
