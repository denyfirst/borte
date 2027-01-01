package certd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
)

const (
	gate    = "gate.borte.test"
	dir     = "https://acme.test/directory"
	account = "https://acme.test/acct/7"
	terms   = "https://acme.test/terms-v3.pdf"
)

var (
	t0   = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	csr  = []byte{0x30, 3, 1, 2, 3}
	yes  = issuer.Yes{Directory: dir, Terms: terms}
	held = issuer.Held{ID: "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", NotBefore: t0, NotAfter: t0.Add(45 * 24 * time.Hour)}
)

// fakeConn hands out queued packets; with nothing queued, a read waits for
// the next packet or Close when hold is set, and ends with io.EOF
// otherwise. It records what is written.
type fakeConn struct {
	mu       sync.Mutex
	cond     *sync.Cond
	packets  [][]byte
	errs     []error
	written  [][]byte
	writeErr error
	closed   bool
	hold     bool
}

func conn(packets ...[]byte) *fakeConn {
	c := &fakeConn{packets: packets, errs: make([]error, len(packets)), hold: true}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (f *fakeConn) readPacket(int, time.Time) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for {
		switch {
		case f.closed:
			return nil, io.EOF
		case len(f.packets) > 0:
			p, e := f.packets[0], f.errs[0]
			f.packets, f.errs = f.packets[1:], f.errs[1:]
			return p, e
		case !f.hold:
			return nil, io.EOF
		}
		f.cond.Wait()
	}
}

// push queues a packet, or a refusal, for the next read.
func (f *fakeConn) push(p []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.packets, f.errs = append(f.packets, p), append(f.errs, err)
	f.cond.Broadcast()
}

func (f *fakeConn) writePacket(b []byte, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	f.written = append(f.written, bytes.Clone(b))
	return nil
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	if f.cond != nil {
		f.cond.Broadcast()
	}
	return nil
}

// leave makes the peer go: the next read ends.
func (f *fakeConn) leave() { _ = f.Close() }

// answers decodes what was written as answers to verb.
func (f *fakeConn) answers(t *testing.T, verb certwire.Verb) []certwire.Reply {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []certwire.Reply
	for _, b := range f.written {
		r, err := certwire.DecodeReply(verb, b)
		if err != nil {
			t.Fatalf("an answer the protocol refuses: %x", b)
		}
		out = append(out, r)
	}
	return out
}

// fakeOrders answers as told and records what it was asked.
type fakeOrders struct {
	mu       sync.Mutex
	orders   []issuer.Order
	held     []issuer.Held
	stages   []issuer.Stage
	chain    [][]byte
	err      error
	wait     bool // Issue waits for its context to end
	renewal  issuer.Renewal
	terms    string
	termsErr error
	asked    []issuer.Order // Hand's
	fresh    []bool
	hand     issuer.Hand
	handErr  error
	account  string
	gotCtx   context.Context
}

func (o *fakeOrders) Issue(ctx context.Context, ord issuer.Order, stage func(issuer.Stage)) ([][]byte, error) {
	o.mu.Lock()
	o.orders = append(o.orders, ord)
	o.gotCtx = ctx
	o.mu.Unlock()
	if errors.Is(o.err, errBusy) {
		return nil, &issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonBusy}
	}
	for _, s := range o.stages {
		stage(s)
	}
	if o.wait {
		<-ctx.Done()
		return nil, &issuer.Failure{Stage: issuer.StageVisible, Reason: issuer.ReasonStopped}
	}
	return o.chain, o.err
}

var errBusy = errors.New("busy")

func (o *fakeOrders) Renewal(_ context.Context, h issuer.Held) issuer.Renewal {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.held = append(o.held, h)
	return o.renewal
}

func (o *fakeOrders) Terms(context.Context) (string, error) { return o.terms, o.termsErr }

func (o *fakeOrders) Hand(_ context.Context, ord issuer.Order, fresh bool) (issuer.Hand, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.asked, o.fresh = append(o.asked, ord), append(o.fresh, fresh)
	return o.hand, o.handErr
}

func (o *fakeOrders) Account() string { return o.account }

// memFiles keeps files in memory.
type memFiles struct {
	mu       sync.Mutex
	files    map[string][]byte
	writeErr error
	readErr  error
}

func newFiles() *memFiles { return &memFiles{files: map[string][]byte{}} }

func (m *memFiles) Read(name string, max int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return nil, m.readErr
	}
	b, ok := m.files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return bytes.Clone(b), nil
}

func (m *memFiles) Write(name string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErr != nil {
		return m.writeErr
	}
	m.files[name] = bytes.Clone(data)
	return nil
}

// logs records what is logged.
type logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type world struct {
	orders *fakeOrders
	files  *memFiles
	book   *Book
	log    *logs
	s      *server
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{orders: &fakeOrders{}, files: newFiles(), log: &logs{}}
	var err error
	if w.book, err = OpenBook(w.files); err != nil {
		t.Fatal(err)
	}
	cfg := Config{BortedUID: 981, ProxyUID: 982, Name: gate, Directory: dir, Orders: w.orders, Book: w.book,
		Log: slog.New(slog.NewTextHandler(w.log, nil))}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	w.s = newServer(cfg, func() time.Time { return t0.Add(1500 * time.Millisecond) })
	return w
}

func encode(t *testing.T, r certwire.Request) []byte {
	t.Helper()
	b, err := certwire.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ask serves one connection that sends r, and leaves once answered.
func (w *world) ask(t *testing.T, r certwire.Request) []certwire.Reply {
	t.Helper()
	c := conn(encode(t, r))
	w.s.serveConn(context.Background(), issuer.Pages, c)
	return c.answers(t, r.Verb)
}

// A renewal the issuer works out in parts of a second reaches borted in
// whole seconds, rounded the safe way, where it used to reach it as nothing.
func TestWhenAnswersARenewalInPartsOfASecondInWholeSeconds(t *testing.T) {
	w := newWorld(t)
	w.orders.renewal = issuer.Renewal{At: t0.Add(30*24*time.Hour + 700*time.Millisecond), Ask: t0.Add(6*time.Hour + 200*time.Millisecond), FromCA: true}
	got := w.ask(t, certwire.Request{Verb: certwire.When, Held: held})
	want := issuer.Renewal{At: t0.Add(30 * 24 * time.Hour), Ask: t0.Add(6*time.Hour + time.Second), FromCA: true}
	if len(got) != 1 || got[0].Kind != certwire.KindRenew || !got[0].Renewal.At.Equal(want.At) || !got[0].Renewal.Ask.Equal(want.Ask) || !got[0].Renewal.FromCA {
		t.Fatalf("answered %+v, want %+v", got, want)
	}
}

func TestWhenAnswersTheIssuersRenewal(t *testing.T) {
	w := newWorld(t)
	w.orders.renewal = issuer.Renewal{At: t0.Add(30 * 24 * time.Hour), Ask: t0.Add(6 * time.Hour), FromCA: true}
	got := w.ask(t, certwire.Request{Verb: certwire.When, Held: held})
	if len(got) != 1 || got[0].Kind != certwire.KindRenew || got[0].Renewal != w.orders.renewal {
		t.Fatalf("answered %+v", got)
	}
	if !slices.Equal(w.orders.held, []issuer.Held{held}) {
		t.Errorf("the issuer was asked about %+v", w.orders.held)
	}
}

func TestIssueSendsEachStageThenTheChain(t *testing.T) {
	w := newWorld(t)
	all := []issuer.Stage{issuer.StageRequest, issuer.StageToken, issuer.StageAccount, issuer.StageOrder, issuer.StageFind,
		issuer.StageWrite, issuer.StageVisible, issuer.StageCheck, issuer.StageRemove, issuer.StageFinish}
	w.orders.stages, w.orders.chain, w.orders.account = all, [][]byte{{0x30, 1}, {0x30, 2}}, account
	got := w.ask(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})
	if len(got) != len(all)+1 {
		t.Fatalf("%d answers", len(got))
	}
	for n, s := range all {
		if got[n].Kind != certwire.KindStage || got[n].Stage != s {
			t.Errorf("answer %d: %+v", n, got[n])
		}
	}
	if last := got[len(all)]; last.Kind != certwire.KindChain || !slices.EqualFunc(last.Chain, w.orders.chain, bytes.Equal) {
		t.Errorf("the end: %+v", last)
	}
	// The order is for the pages' name from root's unit, with borted's
	// request and the terms root agreed to.
	if want := (issuer.Order{Which: issuer.Pages, Name: gate, Request: csr, Yes: yes}); len(w.orders.orders) != 1 ||
		w.orders.orders[0].Which != want.Which || w.orders.orders[0].Name != want.Name || !bytes.Equal(w.orders.orders[0].Request, csr) || w.orders.orders[0].Yes != yes {
		t.Errorf("ordered %+v", w.orders.orders)
	}
	st := w.book.status(dir, issuer.Pages)
	if st.Running != 0 || !st.Last.Issued() || !st.Last.At.Equal(t0.Add(time.Second)) || st.Account != account {
		t.Errorf("the book says %+v", st)
	}
	again, err := OpenBook(w.files)
	if err != nil || again.status(dir, issuer.Pages) != st {
		t.Errorf("the book kept %+v, %v", again.status(dir, issuer.Pages), err)
	}
}

func TestIssueSendsAFailureAsAStageAndAReasonOnly(t *testing.T) {
	for _, c := range []struct {
		wait, want time.Duration
	}{
		{0, 0},
		{90 * time.Second, 90 * time.Second},
		{90*time.Second + time.Millisecond, 91 * time.Second},
		{30 * 24 * time.Hour, certwire.MaxWait},
		{-time.Hour, 0},
	} {
		w := newWorld(t)
		w.orders.stages = []issuer.Stage{issuer.StageRequest, issuer.StageToken, issuer.StageAccount, issuer.StageOrder}
		w.orders.err = &issuer.Failure{Stage: issuer.StageOrder, Reason: issuer.ReasonCALimit, Wait: c.wait}
		got := w.ask(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})
		end := got[len(got)-1]
		if end.Kind != certwire.KindFailed || end.Stage != issuer.StageOrder || end.Reason != issuer.ReasonCALimit || end.Wait != c.want {
			t.Errorf("a wait of %v: %+v", c.wait, end)
		}
		st := w.book.status(dir, issuer.Pages)
		if st.Last.Issued() || st.Last.Stage != issuer.StageOrder || st.Last.Reason != issuer.ReasonCALimit || st.Running != 0 {
			t.Errorf("the book says %+v", st)
		}
		if l := w.log.String(); !strings.Contains(l, "an order failed") || !strings.Contains(l, "rate limit") {
			t.Errorf("logged %q", l)
		}
	}
	// An error that is not the issuer's stops the order at the last stage
	// it began, and none of its words travels.
	w := newWorld(t)
	w.orders.stages = []issuer.Stage{issuer.StageRequest, issuer.StageToken}
	w.orders.err = errors.New("token Tk-secret was refused by deSEC")
	got := w.ask(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})
	if end := got[len(got)-1]; end.Kind != certwire.KindFailed || end.Stage != issuer.StageToken || end.Reason != issuer.ReasonStopped {
		t.Errorf("an error of another kind: %+v", end)
	}
	if strings.Contains(w.log.String(), "Tk-secret") {
		t.Error("the error's words were logged")
	}
}

func TestABusyRefusalLeavesTheBookAlone(t *testing.T) {
	w := newWorld(t)
	w.orders.err = errBusy
	got := w.ask(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})
	if len(got) != 1 || got[0].Kind != certwire.KindFailed || got[0].Reason != issuer.ReasonBusy {
		t.Fatalf("answered %+v", got)
	}
	if st := w.book.status(dir, issuer.Pages); st.Last != (certwire.Outcome{}) {
		t.Errorf("the book says %+v", st)
	}
	if _, err := w.files.Read(BookFile, maxFile); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the book was written")
	}
}

// TestTheOrderStopsWhenBortedLeavesOrSaysMore: an order runs only while
// borted waits for it, silent.
func TestTheOrderStopsWhenBortedLeavesOrSaysMore(t *testing.T) {
	for what, act := range map[string]func(*fakeConn){
		"leaves":          func(c *fakeConn) { _ = c.Close() },
		"says more":       func(c *fakeConn) { c.push([]byte{certwire.Version, byte(certwire.State), 1}, nil) },
		"sends a refused": func(c *fakeConn) { c.push(nil, errRefusedPacket) },
		"cannot be told": func(c *fakeConn) {
			c.mu.Lock()
			c.writeErr = errors.New("broken pipe")
			c.mu.Unlock()
		},
	} {
		w := newWorld(t)
		w.orders.wait = true
		w.orders.stages = []issuer.Stage{issuer.StageRequest}
		c := conn(encode(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes}))
		if what == "cannot be told" {
			act(c)
		}
		done := make(chan struct{})
		go func() { defer close(done); w.s.serveConn(context.Background(), issuer.Pages, c) }()
		if what != "cannot be told" {
			// While borted waits, silent, the order runs.
			for w.book.status(dir, issuer.Pages).Running != issuer.StageRequest {
				time.Sleep(time.Millisecond)
			}
			select {
			case <-done:
				t.Fatalf("%s: the order ended while borted waited", what)
			case <-time.After(100 * time.Millisecond):
			}
			act(c)
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("borted %s: the order runs on", what)
		}
		if st := w.book.status(dir, issuer.Pages); st.Last.Reason != issuer.ReasonStopped || st.Running != 0 {
			t.Errorf("borted %s: the book says %+v", what, st)
		}
	}
}

func TestAnOrderEndsWithBorteCertd(t *testing.T) {
	w := newWorld(t)
	w.orders.wait, w.orders.stages = true, []issuer.Stage{issuer.StageRequest}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.s.serveConn(ctx, issuer.Pages, conn(encode(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})))
	}()
	for w.book.status(dir, issuer.Pages).Running == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the order outlived borte-certd's context")
	}
	if dl, ok := w.orders.gotCtx.Deadline(); !ok || time.Until(dl) > maxOrder {
		t.Errorf("the order's deadline: %v, %v", dl, ok)
	}
}

func TestAChainThatCannotTravelIsAFailure(t *testing.T) {
	w := newWorld(t)
	w.orders.stages = []issuer.Stage{issuer.StageRequest, issuer.StageFinish}
	w.orders.chain = [][]byte{make([]byte, certwire.MaxCert+1)}
	got := w.ask(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes})
	if end := got[len(got)-1]; end.Kind != certwire.KindFailed || end.Stage != issuer.StageFinish || end.Reason != issuer.ReasonCertificate {
		t.Errorf("answered %+v", end)
	}
	if w.book.status(dir, issuer.Pages).Last.Reason != issuer.ReasonCertificate {
		t.Error("the book says it was issued")
	}
}

func TestStateSaysTheRunningStageAndTheLastOutcome(t *testing.T) {
	w := newWorld(t)
	got := w.ask(t, certwire.Request{Verb: certwire.State, Which: issuer.Pages})
	if len(got) != 1 || got[0].Status != (certwire.Status{Directory: dir}) {
		t.Fatalf("a new book: %+v", got)
	}
	w.orders.wait, w.orders.stages = true, []issuer.Stage{issuer.StageRequest, issuer.StageToken, issuer.StageAccount}
	c := conn(encode(t, certwire.Request{Verb: certwire.Issue, CSR: csr, Yes: yes}))
	done := make(chan struct{})
	go func() { defer close(done); w.s.serveConn(context.Background(), issuer.Pages, c) }()
	deadline := time.Now().Add(10 * time.Second)
	for w.book.status(dir, issuer.Pages).Running != issuer.StageAccount && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := w.ask(t, certwire.Request{Verb: certwire.State, Which: issuer.Pages}); got[0].Status.Running != issuer.StageAccount {
		t.Errorf("while running: %+v", got[0].Status)
	}
	c.leave()
	<-done
	w.orders.account = account
	got = w.ask(t, certwire.Request{Verb: certwire.State, Which: issuer.Pages})
	if s := got[0].Status; s.Running != 0 || s.Last.Reason != issuer.ReasonStopped || s.Last.Stage != issuer.StageVisible {
		t.Errorf("after: %+v", s)
	}
}

func TestTermsAnswersTheCAsTermsOrAFailure(t *testing.T) {
	w := newWorld(t)
	w.orders.terms = terms
	if got := w.ask(t, certwire.Request{Verb: certwire.Terms}); len(got) != 1 || got[0].Kind != certwire.KindTerms || got[0].Terms != terms {
		t.Errorf("answered %+v", got)
	}
	w.orders.termsErr = &issuer.Failure{Stage: issuer.StageAccount, Reason: issuer.ReasonCAUnreachable}
	if got := w.ask(t, certwire.Request{Verb: certwire.Terms}); len(got) != 1 || got[0].Kind != certwire.KindFailed ||
		got[0].Reason != issuer.ReasonCAUnreachable || got[0].Stage != issuer.StageAccount {
		t.Errorf("answered %+v", got)
	}
	// Terms the protocol does not carry are not sent, and nothing else is.
	w.orders.termsErr, w.orders.terms = nil, "https://acme.test/\x1b]8;;evil"
	if got := w.ask(t, certwire.Request{Verb: certwire.Terms}); len(got) != 0 {
		t.Errorf("answered %+v", got)
	}
}

// TestHandAnswersTheRecordToWriteOrAFailure: borted asks for either
// certificate's, and the name is root's own, as an order's is.
func TestHandAnswersTheRecordToWriteOrAFailure(t *testing.T) {
	w := newWorld(t)
	byHand := issuer.Yes{Directory: dir, Terms: terms, Hand: true}
	w.orders.hand = issuer.Hand{At: issuer.Place{Name: "_acme-challenge." + gate, Zone: "borte.test"}, Servers: []string{"ns1.borte.test"},
		Value: strings.Repeat("v", 43), Until: t0.Add(time.Hour), Seen: issuer.SeenNone}
	for n, which := range []issuer.Which{issuer.Pages, issuer.Places} {
		got := w.ask(t, certwire.Request{Verb: certwire.Hand, Which: which, Yes: byHand, Fresh: n == 1})
		if len(got) != 1 || got[0].Kind != certwire.KindHand || !reflect.DeepEqual(got[0].Hand, w.orders.hand) {
			t.Errorf("answered %+v", got)
		}
		if o := w.orders.asked[n]; o.Which != which || o.Name != gate || o.Yes != byHand || o.Request != nil || w.orders.fresh[n] != (n == 1) {
			t.Errorf("asked for %+v, fresh %v", o, w.orders.fresh[n])
		}
	}
	w.orders.handErr = &issuer.Failure{Stage: issuer.StageFind, Reason: issuer.ReasonNoRecord}
	if got := w.ask(t, certwire.Request{Verb: certwire.Hand, Which: issuer.Pages, Yes: byHand}); len(got) != 1 || got[0].Kind != certwire.KindFailed ||
		got[0].Reason != issuer.ReasonNoRecord || got[0].Stage != issuer.StageFind {
		t.Errorf("answered %+v", got)
	}
	// A record the protocol does not carry is not sent.
	w.orders.handErr, w.orders.hand.Value = nil, "\x1b]8;;evil"
	if got := w.ask(t, certwire.Request{Verb: certwire.Hand, Which: issuer.Pages, Yes: byHand}); len(got) != 0 {
		t.Errorf("answered %+v", got)
	}
	if len(w.orders.orders) != 0 {
		t.Error("a question for the record ran an order")
	}
}

func TestAnythingMalformedEndsTheConnectionUnanswered(t *testing.T) {
	w := newWorld(t)
	for what, c := range map[string]*fakeConn{
		"a refused packet":  {packets: [][]byte{nil}, errs: []error{errRefusedPacket}},
		"no packet":         {},
		"a malformed one":   conn([]byte{certwire.Version, 9}),
		"an answer as one":  conn([]byte{certwire.Version, byte(certwire.KindStage), 1}),
		"another version":   conn([]byte{certwire.Version + 1, byte(certwire.State)}),
		"version 1":         conn([]byte{1, byte(certwire.State)}),
		"version 1's order": conn(append([]byte{1, byte(certwire.Issue), 0, byte(len(csr))}, append(csr, append([]byte{0, byte(len(terms))}, terms...)...)...)),
		"State of neither":  conn([]byte{certwire.Version, byte(certwire.State), 0}),
		"a byte past State": conn([]byte{certwire.Version, byte(certwire.State), 1, 0}),
		"version 2's State": conn([]byte{2, byte(certwire.State)}),
	} {
		w.s.serveConn(context.Background(), issuer.Pages, c)
		if len(c.written) != 0 || !c.closed {
			t.Errorf("%s: answered %x, closed %v", what, c.written, c.closed)
		}
	}
	if len(w.orders.orders)+len(w.orders.held) != 0 {
		t.Error("the issuer was asked")
	}
}

func TestConfigRefusesWhatWouldBlurWhoAsksAndForWhat(t *testing.T) {
	book, _ := OpenBook(newFiles())
	good := Config{BortedUID: 981, ProxyUID: 982, Name: gate, Directory: dir, Orders: &fakeOrders{}, Book: book}
	if good.check() != nil {
		t.Fatal("a good configuration was refused")
	}
	for what, edit := range map[string]func(*Config){
		"root as borted": func(c *Config) { c.BortedUID = 0 },
		"root as proxy":  func(c *Config) { c.ProxyUID = 0 },
		"one user":       func(c *Config) { c.ProxyUID = c.BortedUID },
		"no name":        func(c *Config) { c.Name = "" },
		"a wildcard":     func(c *Config) { c.Name = "*.borte.test" },
		"an address":     func(c *Config) { c.Name = "10.77.0.1" },
		"a capital":      func(c *Config) { c.Name = "Gate.borte.test" },
		"no directory":   func(c *Config) { c.Directory = "" },
		"plain HTTP":     func(c *Config) { c.Directory = "http://acme.test/directory" },
		"no issuer":      func(c *Config) { c.Orders = nil },
		"no book":        func(c *Config) { c.Book = nil },
	} {
		c := good
		edit(&c)
		if !errors.Is(c.check(), ErrConfig) {
			t.Errorf("%s: taken", what)
		}
	}
}

// TestAWaitingConnectionEndsWithBorteCertd: a connection that has sent
// nothing yet ends when borte-certd stops, so stopping never waits on it.
func TestAWaitingConnectionEndsWithBorteCertd(t *testing.T) {
	w := newWorld(t)
	c := conn()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.s.serveConn(ctx, issuer.Pages, c) }()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a waiting connection outlived borte-certd's context")
	}
}
