package renew

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
)

const day = 24 * time.Hour

func sameLater(a, b Later) bool { return a.At.Equal(b.At) && a.Week == b.Week }

// TestRenewNowKeepsLetsEncryptsLimitsClear: an admin's Renew now waits
// fifteen minutes after the last try and a week after the last certificate
// Borte got, whichever ends later. A certificate counts from when it came,
// even one borted could not put in place, and across a restart.
func TestRenewNowKeepsLetsEncryptsLimitsClear(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	if l := w.r.AskFrom(time.Time{}); !sameLater(l, Later{}) {
		t.Errorf("before any try: %+v", l)
	}
	w.certd.issue = failure(issuer.StageToken, issuer.ReasonNoToken)
	if _, err := w.r.Order(ctx, yes, nil); err == nil {
		t.Fatal("the failure did not fail")
	}
	if l := w.r.AskFrom(time.Time{}); !sameLater(l, Later{At: t0.Add(TrySpacing)}) {
		t.Errorf("after a failed try: %+v", l)
	}
	// The certificate in use, Borte's own, began three days ago.
	if l := w.r.AskFrom(t0.Add(-3 * day)); !sameLater(l, Later{At: t0.Add(4 * day), Week: true}) {
		t.Errorf("three days after Borte's last certificate: %+v", l)
	}
	if l := w.r.AskFrom(t0.Add(-8 * day)); !sameLater(l, Later{At: t0.Add(TrySpacing)}) {
		t.Errorf("eight days after Borte's last certificate: %+v", l)
	}

	// A certificate that came but could not be written counts too.
	w.at(time.Hour)
	w.mu.Lock()
	w.keepErr = errors.New("no space left on device")
	w.mu.Unlock()
	w.certd.mu.Lock()
	w.certd.issue = nil
	w.certd.mu.Unlock()
	if _, err := w.r.Order(ctx, yes, nil); !errors.Is(err, keypair.ErrKeep) {
		t.Fatalf("a certificate not written: %v", err)
	}
	if l := w.r.AskFrom(time.Time{}); !sameLater(l, Later{At: t0.Add(time.Hour + GotSpacing), Week: true}) {
		t.Errorf("after a certificate not written: %+v", l)
	}

	// A wait ends on the minute after, never before, as the page names it.
	w.at(time.Hour + TrySpacing + time.Second)
	if _, err := w.r.Order(ctx, yes, nil); !errors.Is(err, keypair.ErrKeep) {
		t.Fatalf("a second certificate not written: %v", err)
	}
	if l := w.r.AskFrom(time.Time{}); !sameLater(l, Later{At: t0.Add(time.Hour + TrySpacing + time.Minute + GotSpacing), Week: true}) {
		t.Errorf("a wait that ends inside a minute: %+v", l)
	}

	// After a restart, borte-certd's last order counts, as a try and as a
	// certificate.
	w = newWorld(t)
	w.certd.status.Last = certwire.Outcome{At: t0.Add(-2 * day)}
	w.r.resume(ctx)
	if l := w.r.AskFrom(time.Time{}); !sameLater(l, Later{At: t0.Add(5 * day), Week: true}) {
		t.Errorf("two days after borte-certd's last certificate: %+v", l)
	}
	w = newWorld(t)
	w.certd.status.Last = certwire.Outcome{At: t0.Add(-5 * time.Minute), Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}
	w.r.resume(ctx)
	if l := w.r.AskFrom(time.Time{}); !sameLater(l, Later{At: t0.Add(10 * time.Minute)}) {
		t.Errorf("five minutes after borte-certd's last try: %+v", l)
	}
}

// TestRenewNowStartsAnOrderOnlyOnceRecorded: Renew now orders under root's
// yes only while one is kept, no order runs and the limits allow, and only
// once its record is kept, while no other order can start. The order then
// holds the lock until it ends.
func TestRenewNowStartsAnOrderOnlyOnceRecorded(t *testing.T) {
	ctx := context.Background()
	recorded := 0
	record := func() error { recorded++; return nil }
	w := newWorld(t)
	refused := func(what string, err error, want error) {
		t.Helper()
		if !errors.Is(err, want) || recorded != 0 || w.certd.orders() != 0 {
			t.Errorf("%s: %v, %d recorded, %d ordered", what, err, recorded, w.certd.orders())
		}
	}

	w.agreed = issuer.Yes{}
	_, err := w.r.Ask(ctx, time.Time{}, record)
	refused("no yes", err, ErrNoYes)
	w.agreed, w.agreedErr = yes, ErrTerms
	_, err = w.r.Ask(ctx, time.Time{}, record)
	refused("a yes that cannot be read", err, ErrNoYes)
	w.agreed, w.agreedErr = byHand, nil
	_, err = w.r.Ask(ctx, time.Time{}, record)
	refused("records written by hand", err, ErrHand)
	w.agreed = yes

	var later *Later
	if _, err := w.r.Ask(ctx, t0.Add(-day), record); !errors.As(err, &later) || !sameLater(*later, Later{At: t0.Add(6 * day), Week: true}) {
		t.Errorf("a day after Borte's last certificate: %v", err)
	}
	refused("too soon", nil, nil)

	gone := errors.New("the store is closed")
	_, err = w.r.Ask(ctx, time.Time{}, func() error { return gone })
	refused("a record not kept", err, gone)

	// While root's order runs, none starts, and nothing is recorded.
	w.certd.block, w.certd.started = make(chan struct{}), make(chan struct{}, 1)
	rootDone := make(chan error, 1)
	go func() {
		_, err := w.r.Order(ctx, yes, nil)
		rootDone <- err
	}()
	<-w.certd.started
	if _, err := w.r.Ask(ctx, time.Time{}, record); !errors.Is(err, ErrBusy) || recorded != 0 {
		t.Errorf("during root's order: %v, %d recorded", err, recorded)
	}
	close(w.certd.block)
	if err := <-rootDone; err != nil {
		t.Fatal(err)
	}

	// Kept: no order can start while the record is written, and the order
	// runs after it, holding the lock until it ends.
	w.at(8 * day)
	w.certd.mu.Lock()
	w.certd.block, w.certd.started = make(chan struct{}), make(chan struct{}, 1)
	w.certd.mu.Unlock()
	var during error
	done, err := w.r.Ask(ctx, time.Time{}, func() error {
		_, during = w.r.Order(ctx, yes, nil)
		return record()
	})
	if err != nil || !errors.Is(during, ErrBusy) || recorded != 1 {
		t.Fatalf("Renew now: %v; an order during its record: %v", err, during)
	}
	<-w.certd.started
	if w.r.Picture().Running == 0 {
		t.Error("the order is not said to run")
	}
	if _, err := w.r.Ask(ctx, time.Time{}, record); !errors.Is(err, ErrBusy) || recorded != 1 {
		t.Errorf("a second Renew now: %v", err)
	}
	if _, err := w.r.Order(ctx, yes, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("root's order during it: %v", err)
	}
	close(w.certd.block)
	<-done
	if p := w.r.Picture(); w.certd.orders() != 2 || p.Running != 0 || p.Last.Err != nil || !p.Last.At.Equal(t0.Add(8*day)) {
		t.Errorf("after it: %d orders, %+v", w.certd.orders(), p)
	}
	w.certd.mu.Lock()
	if w.certd.yeses[1] != yes {
		t.Errorf("it ordered under %+v, not root's yes", w.certd.yeses[1])
	}
	w.certd.mu.Unlock()
	// It ended, so another order may start.
	if _, err := w.r.Order(ctx, yes, nil); err != nil {
		t.Errorf("an order after it: %v", err)
	}
}

// TestRenewNowRunsOnBortedsOwnContext: the order an admin asked for ends
// only when borted stops, counts as nothing then, and borted's loop returns
// only after it has ended. Once the loop has ended, none starts.
func TestRenewNowRunsOnBortedsOwnContext(t *testing.T) {
	w := newWorld(t)
	if _, err := w.r.Order(context.Background(), yes, nil); err != nil {
		t.Fatal(err)
	}
	before := w.r.Picture().Last
	records := len(w.records)
	// Eight days on, nothing is due for a month.
	w.at(8 * day)
	w.certd.mu.Lock()
	w.certd.renewal = issuer.Renewal{At: t0.Add(38 * day)}
	w.certd.block, w.certd.started = make(chan struct{}), make(chan struct{}, 1)
	// The order takes a while to stop, so a loop that did not wait for it
	// would return first.
	w.certd.stopping = func() { time.Sleep(200 * time.Millisecond) }
	w.certd.mu.Unlock()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ran := make(chan struct{})
	go func() {
		w.r.Run(ctx)
		close(ran)
	}()
	// A refusal leaves nothing for the loop to wait for.
	gone := errors.New("the store is closed")
	if _, err := w.r.Ask(ctx, time.Time{}, func() error { return gone }); !errors.Is(err, gone) {
		t.Fatalf("a record not kept: %v", err)
	}
	done, err := w.r.Ask(ctx, time.Time{}, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	<-w.certd.started
	stop()
	select {
	case <-ran:
	case <-time.After(30 * time.Second):
		t.Fatal("borted's loop waits for an order that never started")
	}
	select {
	case <-done:
	default:
		t.Fatal("borted's loop returned before the order it ran ended")
	}
	w.mu.Lock()
	if p := w.r.Picture(); p.Last != before || p.Running != 0 || len(w.records) != records {
		t.Errorf("a stopped order counted: %+v, %d records", p, len(w.records)-records)
	}
	w.mu.Unlock()
	recorded := false
	if _, err := w.r.Ask(context.Background(), time.Time{}, func() error { recorded = true; return nil }); !errors.Is(err, ErrStopping) || recorded || w.certd.orders() != 2 {
		t.Errorf("Renew now after the loop ended: %v, recorded %v, %d orders", err, recorded, w.certd.orders())
	}
	// Nor does the refusal hold the lock.
	w.certd.mu.Lock()
	w.certd.block, w.certd.started = nil, nil
	w.certd.mu.Unlock()
	if _, err := w.r.Order(context.Background(), yes, nil); errors.Is(err, ErrBusy) {
		t.Error("the refusal kept the lock")
	}
}
