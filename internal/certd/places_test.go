package certd

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
)

// askFor serves one connection on the socket for which that sends r.
func (w *world) askFor(t *testing.T, which issuer.Which, r certwire.Request) []certwire.Reply {
	t.Helper()
	c := conn(encode(t, r))
	waitFor(t, w.serve(which, c))
	return c.answers(t, r.Verb)
}

var order = certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes}

// TestTheSocketSaysWhichCertificateIsOrdered: the same bytes order the
// pages' certificate on borted's socket and the web places' on
// borte-proxy's, so neither can order the other's. How each ended is kept
// apart.
func TestTheSocketSaysWhichCertificateIsOrdered(t *testing.T) {
	w := newWorld(t)
	w.orders.stages, w.orders.chain, w.orders.account = []issuer.Stage{issuer.StageRequest}, [][]byte{{0x30, 1}}, account
	if got := w.askFor(t, issuer.Pages, order); got[len(got)-1].Kind != certwire.KindChain {
		t.Fatalf("the pages' order: %+v", got)
	}
	w.orders.err = &issuer.Failure{Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}
	if got := w.askFor(t, issuer.Places, order); got[len(got)-1].Reason != issuer.ReasonCAChallenge {
		t.Fatalf("the web places' order: %+v", got)
	}
	if o := w.orders.orders; len(o) != 2 || o[0].Which != issuer.Pages || o[1].Which != issuer.Places || o[0].Name != gate || o[1].Name != gate {
		t.Errorf("ordered %+v", o)
	}
	book, err := OpenBook(w.files)
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Second)
	for _, b := range []*Book{w.book, book} {
		if st := b.status(dir, issuer.Pages); st != (certwire.Status{Directory: dir, Account: account, Last: certwire.Outcome{At: at}}) {
			t.Errorf("the pages': %+v", st)
		}
		if st := b.status(dir, issuer.Places); st != (certwire.Status{Directory: dir, Account: account,
			Last: certwire.Outcome{At: at, Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}}) {
			t.Errorf("the web places': %+v", st)
		}
	}
	if l := w.log.String(); !strings.Contains(l, "an order failed\" for=\"the web places' certificate\"") {
		t.Errorf("logged %q", l)
	}
}

// TestBorteProxysSocketTakesOrdersAlone: borte-proxy asks nothing else of
// borte-certd: not when to renew, nor its state, nor the CA's agreement.
func TestBorteProxysSocketTakesOrdersAlone(t *testing.T) {
	w := newWorld(t)
	w.orders.terms = terms
	for what, r := range map[string]certwire.Request{
		"when":             {Verb: certwire.When, Held: held},
		"the pages' state": {Verb: certwire.State, Which: issuer.Pages},
		"its own state":    {Verb: certwire.State, Which: issuer.Places},
		"the agreement":    {Verb: certwire.Terms},
		"a record by hand": {Verb: certwire.Hand, Which: issuer.Places, Yes: issuer.Yes{Directory: dir, Terms: terms, Hand: true}, Fresh: true},
	} {
		if got := w.askFor(t, issuer.Places, r); len(got) != 0 {
			t.Errorf("%s: answered %+v", what, got)
		}
	}
	if len(w.orders.held)+len(w.orders.orders)+len(w.orders.asked) != 0 {
		t.Error("the issuer was asked")
	}
	if n := strings.Count(w.log.String(), "not for this socket"); n != 5 {
		t.Errorf("%d refusals logged", n)
	}
}

// TestStateSaysWhichOrderIsRunning: while the web places' order runs, the
// pages' state has none running, and the other way round.
func TestStateSaysWhichOrderIsRunning(t *testing.T) {
	for _, which := range []issuer.Which{issuer.Pages, issuer.Places} {
		w := newWorld(t)
		w.orders.wait, w.orders.stages = true, []issuer.Stage{issuer.StageRequest, issuer.StageToken}
		c := conn(encode(t, order))
		ended := w.serve(which, c)
		waitFor(t, func() bool { return w.book.status(dir, which).Running == issuer.StageToken })
		for _, asked := range []issuer.Which{issuer.Pages, issuer.Places} {
			got := w.ask(t, certwire.Request{Verb: certwire.State, Which: asked})
			if want := map[bool]issuer.Stage{true: issuer.StageToken}[asked == which]; len(got) != 1 || got[0].Status.Running != want {
				t.Errorf("%v running, asked about %v: %+v", which, asked, got)
			}
		}
		c.leave()
		waitFor(t, ended)
		if st := w.book.status(dir, which); st.Running != 0 || st.Last.Reason != issuer.ReasonStopped {
			t.Errorf("%v after: %+v", which, st)
		}
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it never came")
		}
	}
}

// serve serves c on the socket for which, and returns what says it ended.
func (w *world) serve(which issuer.Which, c *fakeConn) (ended func() bool) {
	done := make(chan struct{})
	go func() { defer close(done); w.s.serveConn(context.Background(), which, c) }()
	return func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
}

// oneAtATime is an issuer whose orders wait to be let go, or stopped, and
// that fails the test when two run at once. Removing the record takes a
// stopped one a while, as it does at deSEC.
type oneAtATime struct {
	fakeOrders
	t       *testing.T
	gate    sync.Mutex
	running issuer.Which
	ran     []issuer.Which
	let     chan struct{}
}

func (o *oneAtATime) Issue(ctx context.Context, ord issuer.Order, stage func(issuer.Stage)) ([][]byte, error) {
	o.gate.Lock()
	if o.running != 0 {
		o.t.Errorf("an order for %v began while one for %v ran", ord.Which, o.running)
	}
	o.running = ord.Which
	o.ran = append(o.ran, ord.Which)
	o.gate.Unlock()
	defer func() {
		o.gate.Lock()
		o.running = 0
		o.gate.Unlock()
	}()
	stage(issuer.StageRequest)
	select {
	case <-o.let:
		return [][]byte{{0x30, 1}}, nil
	case <-ctx.Done():
		time.Sleep(50 * time.Millisecond)
		return nil, &issuer.Failure{Stage: issuer.StageVisible, Reason: issuer.ReasonStopped}
	}
}

func (o *oneAtATime) now() issuer.Which {
	o.gate.Lock()
	defer o.gate.Unlock()
	return o.running
}

func (o *oneAtATime) all() []issuer.Which {
	o.gate.Lock()
	defer o.gate.Unlock()
	return slices.Clone(o.ran)
}

// TestThePagesOrderGoesFirst: an order for the pages stops the web places'
// that is running and begins once it has ended; while it waits or runs,
// none for the web places begins. So borte-proxy cannot keep the pages from
// their certificate.
func TestThePagesOrderGoesFirst(t *testing.T) {
	w := newWorld(t)
	o := &oneAtATime{t: t, let: make(chan struct{})}
	w.s.cfg.Orders = o
	places, pages := conn(encode(t, order)), conn(encode(t, order))
	placesEnded := w.serve(issuer.Places, places)
	waitFor(t, func() bool { return o.now() == issuer.Places })
	pagesEnded := w.serve(issuer.Pages, pages)
	waitFor(t, placesEnded)
	waitFor(t, func() bool { return o.now() == issuer.Pages })
	got := places.answers(t, certwire.Issue)
	if end := got[len(got)-1]; end.Kind != certwire.KindFailed || end.Reason != issuer.ReasonStopped {
		t.Errorf("the web places' order ended %+v", end)
	}
	// Another for the web places waits for no turn: it is told to come
	// back, and the pages' runs on.
	w.s.now = func() time.Time { return t0.Add(24 * time.Hour) }
	if got := w.askFor(t, issuer.Places, order); len(got) != 1 || got[0].Reason != issuer.ReasonBusy || got[0].Stage != issuer.StageRequest {
		t.Errorf("a web places' order while the pages' runs: %+v", got)
	}
	close(o.let)
	waitFor(t, pagesEnded)
	if got := pages.answers(t, certwire.Issue); got[len(got)-1].Kind != certwire.KindChain {
		t.Errorf("the pages' order ended %+v", got)
	}
	// Once the pages' has ended, the web places' may begin again.
	if got := w.askFor(t, issuer.Places, order); got[len(got)-1].Kind != certwire.KindChain {
		t.Errorf("the web places' next order: %+v", got)
	}
	if got := o.all(); !slices.Equal(got, []issuer.Which{issuer.Places, issuer.Pages, issuer.Places}) {
		t.Errorf("ran %v", got)
	}
}

// TestTheWebPlacesOrdersAreSpaced: one begins at most every fifteen
// minutes, however the last ended, and a second never runs beside the
// first. Being refused moves nothing back, writes nothing in the book and
// asks no one. borted's orders are not held to it.
func TestTheWebPlacesOrdersAreSpaced(t *testing.T) {
	w := newWorld(t)
	at := t0
	w.s.now = func() time.Time { return at }
	w.orders.stages = []issuer.Stage{issuer.StageRequest}
	w.orders.err = &issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonRequest}
	if got := w.askFor(t, issuer.Places, order); got[len(got)-1].Reason != issuer.ReasonRequest {
		t.Fatalf("the first: %+v", got)
	}
	before, err := w.files.Read(BookFile, maxFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, after := range []time.Duration{0, time.Second, 10 * time.Minute, PlacesSpacing - time.Second, -time.Hour} {
		at = t0.Add(after)
		got := w.askFor(t, issuer.Places, order)
		if want := min(PlacesSpacing-after, PlacesSpacing); len(got) != 1 || got[0].Kind != certwire.KindFailed ||
			got[0].Reason != issuer.ReasonTooSoon || got[0].Wait != want {
			t.Errorf("%v after: %+v, want a wait of %v", after, got, want)
		}
	}
	if len(w.orders.orders) != 1 {
		t.Errorf("%d orders ran", len(w.orders.orders))
	}
	if now, err := w.files.Read(BookFile, maxFile); err != nil || string(now) != string(before) {
		t.Errorf("a refusal was written in the book: %s", now)
	}
	at = t0.Add(time.Second)
	for range 3 {
		if got := w.askFor(t, issuer.Pages, order); len(got) != 2 {
			t.Errorf("the pages' order: %+v", got)
		}
	}
	at = t0.Add(PlacesSpacing)
	if got := w.askFor(t, issuer.Places, order); got[len(got)-1].Reason != issuer.ReasonRequest {
		t.Errorf("fifteen minutes after: %+v", got)
	}

	// Two at once: the second is told another runs.
	w = newWorld(t)
	w.orders.wait, w.orders.stages = true, []issuer.Stage{issuer.StageRequest}
	first := conn(encode(t, order))
	ended := w.serve(issuer.Places, first)
	waitFor(t, func() bool { return w.book.status(dir, issuer.Places).Running == issuer.StageRequest })
	w.s.now = func() time.Time { return t0.Add(24 * time.Hour) }
	if got := w.askFor(t, issuer.Places, order); len(got) != 1 || got[0].Reason != issuer.ReasonBusy {
		t.Errorf("a second at once: %+v", got)
	}
	first.leave()
	waitFor(t, ended)
}

// TestARestartForgetsNoWait: borte-certd started again spaces the web
// places' orders from the last one in its book. A time ahead of the clock
// holds nothing up, and the pages' last order neither.
func TestARestartForgetsNoWait(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		pages, places time.Duration // how long ago each one's last order ended
		want          issuer.Reason
		wait          time.Duration
	}{
		{time.Second, 0, issuer.ReasonRequest, 0}, // the web places' has none yet
		{24 * time.Hour, time.Minute, issuer.ReasonTooSoon, 14 * time.Minute},
		{24 * time.Hour, PlacesSpacing, issuer.ReasonRequest, 0},
		{time.Second, -time.Hour, issuer.ReasonRequest, 0},
	} {
		book, err := OpenBook(newFiles())
		if err != nil {
			t.Fatal(err)
		}
		if err := book.ended(issuer.Pages, certwire.Outcome{At: t0.Add(-c.pages)}, account); err != nil {
			t.Fatal(err)
		}
		if c.places != 0 {
			if err := book.ended(issuer.Places, certwire.Outcome{At: t0.Add(-c.places)}, account); err != nil {
				t.Fatal(err)
			}
		}
		w.orders.stages, w.orders.err = []issuer.Stage{issuer.StageRequest}, &issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonRequest}
		cfg := w.s.cfg
		cfg.Book = book
		w.s = newServer(cfg, func() time.Time { return t0 })
		got := w.askFor(t, issuer.Places, order)
		if end := got[len(got)-1]; end.Reason != c.want || end.Wait != c.wait {
			t.Errorf("the pages' %v ago, the web places' %v ago: %+v", c.pages, c.places, end)
		}
	}
}

// TestThePagesOrderStopsWaitingWhenBortedLeaves: a pages' order waiting for
// its turn ends with borted, and then holds no one up.
func TestThePagesOrderStopsWaitingWhenBortedLeaves(t *testing.T) {
	var ts turns
	held := make(chan struct{})
	endPlaces, refused := ts.forPlaces(func() { close(held) }, t0)
	if refused != nil {
		t.Fatal(refused)
	}
	ctx, cancel := context.WithCancel(context.Background())
	came := make(chan func(), 1)
	go func() { came <- ts.forPages(ctx) }()
	<-held // told to stop, but it has not ended
	select {
	case <-came:
		t.Fatal("the pages' order began while the web places' had not ended")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	var end func()
	waitFor(t, func() bool {
		select {
		case end = <-came:
		default:
		}
		return end != nil
	})
	endPlaces()
	if _, refused := ts.forPlaces(func() {}, t0.Add(time.Hour)); refused == nil || refused.Reason != issuer.ReasonBusy {
		t.Errorf("while the pages' order has not ended: %v", refused)
	}
	end()
	if _, refused := ts.forPlaces(func() {}, t0.Add(time.Hour)); refused != nil {
		t.Errorf("once it has: %v", refused)
	}
}

// TestABookFromBeforeTheWebPlacesIsTaken: the book of a gate that has run
// borte-certd before keeps what it says, with no order for the web places.
func TestABookFromBeforeTheWebPlacesIsTaken(t *testing.T) {
	f := newFiles()
	f.files[BookFile] = []byte(`{"account":"https://acme.test/acct/7","at":"2026-12-07T09:00:00Z","stage":2,"reason":3}`)
	b, err := OpenBook(f)
	if err != nil {
		t.Fatal(err)
	}
	failed := certwire.Outcome{At: t0, Stage: issuer.StageToken, Reason: issuer.ReasonToken}
	if st := b.status(dir, issuer.Pages); st != (certwire.Status{Directory: dir, Account: account, Last: failed}) {
		t.Errorf("the pages': %+v", st)
	}
	if st := b.status(dir, issuer.Places); st != (certwire.Status{Directory: dir, Account: account}) {
		t.Errorf("the web places': %+v", st)
	}
	// A web places' order changes nothing of the pages', and the other way
	// round; an order for neither is not kept.
	if err := b.ended(issuer.Places, certwire.Outcome{At: t0.Add(time.Hour)}, ""); err != nil {
		t.Fatal(err)
	}
	if err := b.ended(0, certwire.Outcome{At: t0.Add(2 * time.Hour)}, ""); !errors.Is(err, ErrDamaged) {
		t.Errorf("an order for neither: %v", err)
	}
	want := `{"account":"https://acme.test/acct/7","at":"2026-12-07T09:00:00Z","stage":2,"reason":3,"places":{"at":"2026-12-07T10:00:00Z"}}`
	if got := string(f.files[BookFile]); got != want {
		t.Errorf("the book holds %s", got)
	}
	for what, content := range map[string]string{
		"a reason alone":     `{"places":{"at":"2026-12-07T09:00:00Z","reason":5}}`,
		"an unknown field":   `{"places":{"token":"x"}}`,
		"another zone":       `{"places":{"at":"2026-12-07T13:00:00+04:00"}}`,
		"a part of a second": `{"places":{"at":"2026-12-07T09:00:00.5Z"}}`,
	} {
		f.files[BookFile] = []byte(content)
		if b, err := OpenBook(f); !errors.Is(err, ErrDamaged) || b.status(dir, issuer.Places) != (certwire.Status{Directory: dir}) {
			t.Errorf("%s: taken", what)
		}
	}
}

// lastWord is a connection that says whether an order's turn was still taken
// when the answer went out.
type lastWord struct {
	*fakeConn
	turns *turns
	taken []bool
}

func (c *lastWord) writePacket(b []byte, deadline time.Time) error {
	c.turns.mu.Lock()
	c.taken = append(c.taken, c.turns.pages > 0 || c.turns.places != nil)
	c.turns.mu.Unlock()
	return c.fakeConn.writePacket(b, deadline)
}

// TestTheTurnIsOverBeforeTheAnswer: the web places' order follows the pages'
// certificate at once, and would be refused while its turn is taken.
func TestTheTurnIsOverBeforeTheAnswer(t *testing.T) {
	for _, which := range []issuer.Which{issuer.Pages, issuer.Places} {
		w := newWorld(t)
		w.orders.stages = []issuer.Stage{issuer.StageRequest}
		c := &lastWord{fakeConn: conn(encode(t, order)), turns: &w.s.turns}
		w.s.serveConn(context.Background(), which, c)
		if !slices.Equal(c.taken, []bool{true, false}) {
			t.Errorf("%v: its turn was taken at each answer: %v", which, c.taken)
		}
	}
}
