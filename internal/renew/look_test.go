package renew

import (
	"context"
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
)

// look has an admin look for the records of ws, the pages' first, and returns
// once that ended.
func look(t *testing.T, record func() error, ws ...*world) {
	t.Helper()
	done, err := Look(context.Background(), byHand, renewers(ws), record)
	if err != nil {
		t.Fatal(err)
	}
	<-done
}

func renewers(ws []*world) []*Renewer {
	var rs []*Renewer
	for _, w := range ws {
		rs = append(rs, w.r)
	}
	return rs
}

func nothing() error { return nil }

// TestAnAdminsLookShowsTheRecord: who asked for a new one is kept before the CA
// is asked, and a look for one that waits is not recorded. Neither orders a
// certificate.
func TestAnAdminsLookShowsTheRecord(t *testing.T) {
	w := holding(t)
	recorded := 0
	record := func() error {
		if recorded++; len(w.certd.looked()) != 0 || !w.r.Picture().Looking {
			t.Error("the CA was asked before the record was kept")
		}
		return nil
	}
	look(t, record, w)
	p := w.r.Picture()
	if p.Looking || p.Look != (Try{}) || p.Hand.Seen != issuer.SeenNone || recorded != 1 {
		t.Errorf("after the first: %+v, recorded %d times", p, recorded)
	}
	if fresh := w.certd.looked(); !slices.Equal(fresh, []bool{true}) {
		t.Errorf("asked %v", fresh)
	}
	for i, seen := range []issuer.Seen{issuer.SeenOther, issuer.SeenSome} {
		at := time.Duration(i+1) * time.Minute
		w.at(at)
		w.certd.wrote(seen)
		look(t, record, w)
		if p := w.r.Picture(); p.Hand.Seen != seen || !p.Look.At.Equal(t0.Add(at)) || p.Look.Err != nil || p.Looking {
			t.Errorf("a look that did not find it all: %+v", p)
		}
	}
	// Another value takes its place: what was said of the last one is over.
	w.certd.mu.Lock()
	w.certd.hand.Value = strings.Repeat("w", 43)
	w.certd.mu.Unlock()
	look(t, record, w)
	if p := w.r.Picture(); p.Look != (Try{}) || p.Hand.Value != strings.Repeat("w", 43) {
		t.Errorf("with a new value: %+v", p)
	}
	if recorded != 1 || w.certd.orders() != 0 {
		t.Errorf("recorded %d times, ordered %d times", recorded, w.certd.orders())
	}
}

// TestALookThatFailsSaysWhy: the record shown before stays, and the next answer
// ends what was said, whoever asked.
func TestALookThatFailsSaysWhy(t *testing.T) {
	ctx := context.Background()
	w := holding(t)
	silent := &issuer.Failure{Stage: issuer.StageVisible, Reason: issuer.ReasonDNS}
	for _, shown := range []bool{false, true} {
		w.certd.handErr = silent
		look(t, nothing, w)
		if p := w.r.Picture(); !errors.Is(p.Look.Err, silent) || p.Looking || p.Hand.Zero() == shown {
			t.Errorf("shown before %v: %+v", shown, p)
		}
		w.certd.handErr = nil
		look(t, nothing, w)
		if p := w.r.Picture(); p.Look.Err != nil || p.Hand.Zero() {
			t.Errorf("shown before %v, then an answer: %+v", shown, p)
		}
	}
	w.certd.handErr = silent
	look(t, nothing, w)
	w.certd.handErr = nil
	w.r.Step(ctx)
	if p := w.r.Picture(); p.Look != (Try{}) {
		t.Errorf("after the loop's own look: %+v", p.Look)
	}
}

// TestALookThatFindsTheRecordGoesOnAtOnce: also while somebody at root's
// terminal has it, and sooner than the loop's own wait after a failure: when an
// admin's Renew now could start, or when the CA asked for it.
func TestALookThatFindsTheRecordGoesOnAtOnce(t *testing.T) {
	ctx := context.Background()
	w := holding(t)
	if _, err := w.r.Hand(ctx, byHand); err != nil {
		t.Fatal(err)
	}
	w.certd.wrote(issuer.SeenOther)
	look(t, nothing, w)
	if wait := w.r.Step(ctx); wait != HandQuiet {
		t.Errorf("a look that did not find it ended the quiet: %v", wait)
	}
	w.certd.wrote(issuer.SeenAll)
	look(t, nothing, w)
	if w.r.Step(ctx); w.certd.orders() != 1 || !w.r.Picture().Hand.Zero() {
		t.Errorf("%d orders: %+v", w.certd.orders(), w.r.Picture())
	}

	for name, tc := range map[string]struct {
		failure issuer.Failure
		after   time.Duration
	}{
		"the CA did not find the last one": {issuer.Failure{Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}, TrySpacing},
		"the CA asked for forty minutes":   {issuer.Failure{Stage: issuer.StageOrder, Reason: issuer.ReasonCALimit, Wait: 40 * time.Minute}, 40 * time.Minute},
		"the CA asked for three hours":     {issuer.Failure{Stage: issuer.StageOrder, Reason: issuer.ReasonCALimit, Wait: 3 * time.Hour}, 3 * time.Hour},
	} {
		w := holding(t)
		w.certd.wrote(issuer.SeenAll)
		w.certd.issue = func(crypto.PublicKey) ([][]byte, error) { return nil, &tc.failure }
		if w.r.Step(ctx); w.certd.orders() != 1 || !w.r.Picture().After.After(t0.Add(tc.after-time.Second)) {
			t.Fatalf("%s: %d orders: %+v", name, w.certd.orders(), w.r.Picture())
		}
		w.at(5 * time.Minute)
		w.certd.wrote(issuer.SeenOther)
		look(t, nothing, w)
		if got := w.r.Picture().After.Sub(t0); got != max(time.Hour, tc.after) {
			t.Errorf("%s: with no record there, the next order may start after %v", name, got)
		}
		w.certd.wrote(issuer.SeenAll)
		look(t, nothing, w)
		if got := w.r.Picture().After.Sub(t0); got != tc.after {
			t.Errorf("%s: the next order may start after %v", name, got)
		}
		if w.r.Step(ctx); w.certd.orders() != 1 {
			t.Errorf("%s: it started at once", name)
		}
		w.at(tc.after)
		if w.r.Step(ctx); w.certd.orders() != 2 {
			t.Errorf("%s: it did not start then", name)
		}
	}
}

// TestTheLoopGoesOnAtOnceAfterALook: whatever it found. And a look never makes
// the next order wait longer than it would without one.
func TestTheLoopGoesOnAtOnceAfterALook(t *testing.T) {
	w := holding(t)
	w.certd.wrote(issuer.SeenAll)
	for _, err := range []error{nil, &issuer.Failure{Stage: issuer.StageVisible, Reason: issuer.ReasonDNS}} {
		w.certd.handErr = err
		look(t, nothing, w)
		select {
		case <-w.r.wakes():
		default:
			t.Errorf("after %v the loop sleeps on", err)
		}
	}
	w.certd.handErr = nil
	// The wait of an order that found no account ends when the account comes.
	w.certd.issue = func(crypto.PublicKey) ([][]byte, error) {
		return nil, &issuer.Failure{Stage: issuer.StageAccount, Reason: issuer.ReasonNoAccount}
	}
	w.r.Step(context.Background())
	w.r.Wake()
	look(t, nothing, w)
	if p := w.r.Picture(); p.Last.Err == nil || p.After.After(t0) {
		t.Errorf("the next order waits until %v: %v", p.After, p.Last.Err)
	}
}

// TestALookIsRefused: while an order or another look runs, once borted stops,
// and when who asked cannot be kept. Nothing is asked then, and the next one is
// taken.
func TestALookIsRefused(t *testing.T) {
	ctx := context.Background()
	full := errors.New("no space left on device")
	for name, tc := range map[string]struct {
		begin  func(*Renewer)
		record func() error
		want   error
	}{
		"an order runs":       {func(r *Renewer) { r.running(issuer.StageOrder) }, nothing, ErrBusy},
		"a look runs":         {func(r *Renewer) { r.pic.Looking = true }, nothing, ErrBusy},
		"borted stops":        {func(r *Renewer) { r.stopped = true }, nothing, ErrStopping},
		"it cannot be kept":   {func(*Renewer) {}, func() error { return full }, full},
		"the second one runs": {nil, nothing, ErrBusy},
	} {
		first, second := holding(t), newWorldOf(t, issuer.Places)
		rs := renewers([]*world{first, second})
		if tc.begin != nil {
			tc.begin(rs[0])
		} else {
			rs[1].running(issuer.StageOrder)
		}
		before := first.r.Picture().Looking
		if done, err := Look(ctx, byHand, rs, tc.record); !errors.Is(err, tc.want) || done != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(first.certd.looked())+len(second.certd.looked()) != 0 || first.r.Picture().Looking != before || second.r.Picture().Looking {
			t.Errorf("%s: something was asked, or a look still runs", name)
		}
		// Run waits for every look that began, and none did.
		first.r.asked.Wait()
		second.r.asked.Wait()
	}
}

// TestBothRecordsAreAskedForTogether: the pages' first, since the CA's account
// comes with theirs, and none of the web places' without it.
func TestBothRecordsAreAskedForTogether(t *testing.T) {
	silent := &issuer.Failure{Stage: issuer.StageOrder, Reason: issuer.ReasonCAUnreachable}
	both := func() (pages, places *world) {
		pages, places = holding(t), newWorldOf(t, issuer.Places)
		places.agreed = byHand
		return pages, places
	}
	recorded := 0
	record := func() error { recorded++; return nil }

	pages, places := both()
	look(t, record, pages, places)
	if pages.r.Picture().Hand.Zero() || places.r.Picture().Hand.Zero() || recorded != 1 {
		t.Errorf("%+v, %+v, recorded %d times", pages.r.Picture(), places.r.Picture(), recorded)
	}

	pages, places = both()
	places.certd.handErr = silent
	look(t, nothing, pages, places)
	if p, q := pages.r.Picture(), places.r.Picture(); p.Hand.Zero() || p.Look.Err != nil || !errors.Is(q.Look.Err, silent) || q.Looking {
		t.Errorf("the web places' failed: %+v, %+v", p, q)
	}

	pages, places = both()
	pages.certd.handErr = silent
	look(t, nothing, pages, places)
	if p, q := pages.r.Picture(), places.r.Picture(); !errors.Is(p.Look.Err, silent) || q.Look != (Try{}) || q.Looking || len(places.certd.looked()) != 0 {
		t.Errorf("the pages' failed: %+v, %+v", p, q)
	}
}

// TestALookEndsBeforeBortedDoes: Run waits for one that runs.
func TestALookEndsBeforeBortedDoes(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	w := holding(t)
	begun, goes, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	w.r.Certd = slowHand{w.certd, func() {
		close(begun)
		<-goes
	}}
	done, err := Look(ctx, byHand, []*Renewer{w.r}, nothing)
	if err != nil {
		t.Fatal(err)
	}
	<-begun
	if !w.r.Picture().Looking {
		t.Error("the gate's page does not say that one runs")
	}
	stop()
	go func() {
		w.r.Run(ctx)
		close(ended)
	}()
	select {
	case <-ended:
		t.Error("Run did not wait for the look")
	case <-time.After(50 * time.Millisecond):
	}
	close(goes)
	<-done
	<-ended
}

// slowHand is a borte-certd that calls first before it says what to write, when
// somebody asks.
type slowHand struct {
	*fakeCertd
	first func()
}

func (s slowHand) Hand(ctx context.Context, which issuer.Which, yes issuer.Yes, fresh bool) (issuer.Hand, error) {
	if fresh {
		s.first()
	}
	return s.fakeCertd.Hand(ctx, which, yes, fresh)
}

// TestTheWebPlacesOrderWaitsForThePagesOne: borte-certd would stop it for the
// pages' one, and a stopped order is a failure with an hour's wait.
func TestTheWebPlacesOrderWaitsForThePagesOne(t *testing.T) {
	ctx := context.Background()
	first := false
	w := newWorldOf(t, issuer.Places)
	w.agreed = byHand
	w.r.Ahead = func() bool { return first }
	w.certd.wrote(issuer.SeenSome)
	first = true
	if wait := w.r.Step(ctx); wait != HandEvery {
		t.Errorf("with its own record not there, it waits %v", wait)
	}
	w.certd.wrote(issuer.SeenAll)
	if wait := w.r.Step(ctx); wait != BusyWait || w.certd.orders() != 0 || w.r.Picture().Hand.Zero() {
		t.Errorf("it waits %v, %d orders", wait, w.certd.orders())
	}
	first = false
	if w.r.Step(ctx); w.certd.orders() != 1 {
		t.Errorf("%d orders once the pages' is over", w.certd.orders())
	}
}

// TestWhenThePagesOrderGoesFirst: while it runs or is about to, and while
// somebody is at it. When its loop has not looked for a while, it does so at
// once, and one that is not there then holds nothing up.
func TestWhenThePagesOrderGoesFirst(t *testing.T) {
	woken := func(r *Renewer) bool {
		select {
		case <-r.wakes():
			return true
		default:
			return false
		}
	}
	for name, tc := range map[string]struct {
		set               func(*Renewer)
		first, looks, two bool
	}{
		"no record waits":                {set: func(r *Renewer) { r.pic.Hand = issuer.Hand{} }},
		"its order runs":                 {set: func(r *Renewer) { r.pic.Hand, r.pic.Running = issuer.Hand{}, issuer.StageCheck }, first: true, two: true},
		"its record is there":            {set: func(r *Renewer) { r.pic.Hand.Seen = issuer.SeenAll }, first: true, two: true},
		"there, after a failure":         {set: func(r *Renewer) { r.pic.Hand.Seen, r.notBefore = issuer.SeenAll, t0.Add(TrySpacing) }, first: true, two: true},
		"there, hours after a failure":   {set: func(r *Renewer) { r.pic.Hand.Seen, r.notBefore = issuer.SeenAll, t0.Add(2*time.Hour) }},
		"somebody is at it":              {set: func(r *Renewer) { r.quiet = t0.Add(time.Minute) }, first: true, two: true},
		"not there when it last looked":  {set: func(*Renewer) {}, first: true, looks: true},
		"not there, and just looked for": {set: func(r *Renewer) { r.hurried = t0.Add(time.Minute - HandEvery) }},
		"not there, looked for long ago": {set: func(r *Renewer) { r.hurried = t0.Add(-HandEvery) }, first: true, looks: true},
	} {
		w := holding(t)
		w.r.pic.Hand = toWrite(issuer.SeenOther)
		tc.set(w.r)
		if first, looks := w.r.GoesFirst(), woken(w.r); first != tc.first || looks != tc.looks {
			t.Errorf("%s: goes first %v, looks at once %v", name, first, looks)
		}
		if again, looks := w.r.GoesFirst(), woken(w.r); again != tc.two || looks {
			t.Errorf("%s, asked again: goes first %v, looks at once %v", name, again, looks)
		}
	}
}
