package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/proxywire"
)

const gate = "gate.example.org"

var yes = issuer.Yes{Directory: "https://acme.example/directory", Terms: "https://acme.example/terms/2026"}

// leafFor is a certificate naming names, made here.
func leafFor(t testing.TB, names ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fakeConn hands out queued packets; with nothing queued, a read waits for
// the next packet or Close. It records what is written.
type fakeConn struct {
	mu       sync.Mutex
	cond     *sync.Cond
	packets  [][]byte
	errs     []error
	written  [][]byte
	writeErr error
	closed   bool
}

func conn(packets ...[]byte) *fakeConn {
	c := &fakeConn{packets: packets, errs: make([]error, len(packets))}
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
		}
		f.cond.Wait()
	}
}

// push queues a packet for the next read.
func (f *fakeConn) push(p []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.packets, f.errs = append(f.packets, p), append(f.errs, nil)
	f.cond.Broadcast()
}

func (f *fakeConn) writePacket(b []byte, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	f.written = append(f.written, bytes.Clone(b))
	f.cond.Broadcast()
	return nil
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.cond.Broadcast()
	return nil
}

// answers decodes what was written as answers to verb.
func (f *fakeConn) answers(t *testing.T, verb proxywire.Verb) []proxywire.Reply {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []proxywire.Reply
	for _, b := range f.written {
		r, err := proxywire.DecodeReply(verb, b)
		if err != nil {
			t.Fatalf("an answer the protocol refuses: %x", b)
		}
		out = append(out, r)
	}
	return out
}

// waitWritten waits until n answers are written.
func (f *fakeConn) waitWritten(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		got := len(f.written)
		f.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d answers came, not %d", got, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func request(t *testing.T, r proxywire.Request) []byte {
	t.Helper()
	b, err := proxywire.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fake is what the rest of borte-proxy answers, as each test sets it.
type fake struct {
	mu      sync.Mutex
	held    *x509.Certificate
	leaf    *x509.Certificate
	stages  []issuer.Stage
	err     error
	block   chan struct{} // Get waits for it, or its context
	orders  int           // orders begun
	ended   []error       // each order's context error when it ended
	shown   appcert.Cert
	lookErr error
	looked  []string // "address name" of each look
}

func (f *fake) config(p *Places) Config {
	return Config{
		BortedUID: 1000, Name: gate, Places: p,
		Held: func() *x509.Certificate { f.mu.Lock(); defer f.mu.Unlock(); return f.held },
		Get: func(ctx context.Context, _ issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
			f.mu.Lock()
			f.orders++
			block, stages, leaf, err := f.block, f.stages, f.leaf, f.err
			f.mu.Unlock()
			for _, st := range stages {
				stage(st)
			}
			if block != nil {
				select {
				case <-block:
				case <-ctx.Done():
				}
			}
			f.mu.Lock()
			f.ended = append(f.ended, ctx.Err())
			f.mu.Unlock()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return leaf, err
		},
		Look: func(_ context.Context, at netip.AddrPort, name string) (appcert.Cert, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.looked = append(f.looked, at.String()+" "+name)
			return f.shown, f.lookErr
		},
	}
}

// ask serves one request on a fake connection and returns the answers.
func ask(t *testing.T, s *server, r proxywire.Request) []proxywire.Reply {
	t.Helper()
	c := conn(request(t, r))
	s.serveConn(context.Background(), c)
	return c.answers(t, r.Verb)
}

func TestEachVerbIsAnswered(t *testing.T) {
	f := &fake{shown: own}
	p := NewPlaces()
	s := newServer(f.config(p))

	one := []proxywire.Place{place(5, "wiki", own)}
	if got := ask(t, s, part(3, 0, 1, one)); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindServed, Table: 3}}) {
		t.Fatalf("Table: %+v", got)
	}
	if got := ask(t, s, part(2, 0, 1, nil)); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindServed, Table: 3}}) {
		t.Fatalf("an older table: %+v", got)
	}

	if got := ask(t, s, proxywire.Request{Verb: proxywire.Holds}); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindHeld}}) {
		t.Fatalf("Holds with none: %+v", got)
	}
	f.held = leafFor(t, "*."+gate)
	if got := ask(t, s, proxywire.Request{Verb: proxywire.Holds}); len(got) != 1 || !bytes.Equal(got[0].Leaf, f.held.Raw) {
		t.Fatalf("Holds: %+v", got)
	}

	app := netip.MustParseAddrPort("10.20.5.10:443")
	look := proxywire.Request{Verb: proxywire.Look, App: app, Label: "wiki"}
	if got := ask(t, s, look); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindShown, Cert: own}}) {
		t.Fatalf("Look: %+v", got)
	}
	if !reflect.DeepEqual(f.looked, []string{"10.20.5.10:443 wiki." + gate}) {
		t.Fatalf("looked %v", f.looked)
	}
	for err, why := range map[error]proxywire.LookWhy{
		fmt.Errorf("%w: refused", appcert.ErrNoAnswer): proxywire.NoAnswer,
		fmt.Errorf("%w: plain", appcert.ErrNotHTTPS):   proxywire.NotHTTPS,
		errors.New("anything else"):                    proxywire.LookFailed,
	} {
		f.lookErr = err
		if got := ask(t, s, look); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindLookFailed, Why: why}}) {
			t.Errorf("a look that failed with %v: %+v", err, got)
		}
	}
	f.lookErr, f.shown = nil, appcert.Cert{SHA256: [32]byte{1}}
	if got := ask(t, s, look); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindLookFailed, Why: proxywire.LookFailed}}) {
		t.Errorf("a look that read a damaged certificate: %+v", got)
	}
	// A name too long under the pages' name is not looked under.
	long := newServer(f.config(p))
	long.cfg.Name = fmt.Sprintf("%s.%s.%s.%s.org", bytes.Repeat([]byte("a"), 63), bytes.Repeat([]byte("b"), 63), bytes.Repeat([]byte("c"), 63), bytes.Repeat([]byte("d"), 55))
	if len(long.cfg.Name) != 251 || len("wiki."+long.cfg.Name) <= 253 {
		t.Fatalf("the long name is %d bytes", len(long.cfg.Name))
	}
	looked := len(f.looked)
	if got := ask(t, long, look); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindLookFailed, Why: proxywire.LookFailed}}) || len(f.looked) != looked {
		t.Errorf("a look under a name too long: %+v", got)
	}

	f.leaf, f.stages = leafFor(t, "*."+gate), []issuer.Stage{issuer.StageRequest, issuer.StageRequest, issuer.StageFinish, 0, 99}
	got := ask(t, s, proxywire.Request{Verb: proxywire.Order, Yes: yes})
	want := []proxywire.Reply{
		{Kind: proxywire.KindStage, Stage: issuer.StageRequest},
		{Kind: proxywire.KindStage, Stage: issuer.StageFinish},
		{Kind: proxywire.KindHeld, Leaf: f.leaf.Raw},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Order: %+v", got)
	}
}

func TestAnOrdersFailureComesBackAsItsClass(t *testing.T) {
	f := &fake{}
	s := newServer(f.config(NewPlaces()))
	ca := &issuer.Failure{Stage: issuer.StageFinish, Reason: issuer.ReasonTooSoon, Wait: 90*time.Minute + 300*time.Millisecond}
	for err, want := range map[error]proxywire.Reply{
		ca: {Kind: proxywire.KindFailed, Fail: proxywire.FailCA, Stage: issuer.StageFinish, Reason: issuer.ReasonTooSoon, Wait: 90*time.Minute + time.Second},
		&issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonBusy, Wait: 400 * 24 * time.Hour}: {Kind: proxywire.KindFailed, Fail: proxywire.FailCA, Stage: issuer.StageRequest, Reason: issuer.ReasonBusy, Wait: certwire.MaxWait},
		&issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonBusy, Wait: -time.Hour}:           {Kind: proxywire.KindFailed, Fail: proxywire.FailCA, Stage: issuer.StageRequest, Reason: issuer.ReasonBusy},
		&issuer.Failure{Stage: 0, Reason: issuer.ReasonBusy}:                                               {Kind: proxywire.KindFailed, Fail: proxywire.FailNoAnswer},
		certwire.ErrMalformed:                                        {Kind: proxywire.KindFailed, Fail: proxywire.FailCertd},
		fmt.Errorf("%w: no entropy", keypair.ErrKey):                 {Kind: proxywire.KindFailed, Fail: proxywire.FailKey},
		fmt.Errorf("%w: disk full", keypair.ErrKeep):                 {Kind: proxywire.KindFailed, Fail: proxywire.FailKeep},
		fmt.Errorf("%w: it names x.example", keypair.ErrCertificate): {Kind: proxywire.KindFailed, Fail: proxywire.FailCertificate},
		errors.New("dial unixpacket: no such file"):                  {Kind: proxywire.KindFailed, Fail: proxywire.FailNoAnswer},
	} {
		f.err = err
		if got := ask(t, s, proxywire.Request{Verb: proxywire.Order, Yes: yes}); !reflect.DeepEqual(got, []proxywire.Reply{want}) {
			t.Errorf("%v: %+v", err, got)
		}
	}
	f.err, f.leaf = nil, nil
	if got := ask(t, s, proxywire.Request{Verb: proxywire.Order, Yes: yes}); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindFailed, Fail: proxywire.FailNoAnswer}}) {
		t.Errorf("an order that gave nothing: %+v", got)
	}
}

func TestOrdersRunOneAtATimeAndStopWhenBortedLeaves(t *testing.T) {
	f := &fake{block: make(chan struct{}), leaf: leafFor(t, "*."+gate), stages: []issuer.Stage{issuer.StageRequest}}
	s := newServer(f.config(NewPlaces()))
	order := request(t, proxywire.Request{Verb: proxywire.Order, Yes: yes})
	first, second := conn(order), conn(order)
	var wg sync.WaitGroup
	wg.Go(func() { s.serveConn(context.Background(), first) })
	first.waitWritten(t, 1)
	wg.Go(func() { s.serveConn(context.Background(), second) })
	time.Sleep(100 * time.Millisecond)
	f.mu.Lock()
	if f.orders != 1 {
		t.Errorf("%d orders run at once", f.orders)
	}
	f.mu.Unlock()
	close(f.block)
	wg.Wait()
	if got := second.answers(t, proxywire.Order); len(got) != 2 || got[1].Kind != proxywire.KindHeld {
		t.Fatalf("the second order, once the first ended: %+v", got)
	}

	// borted leaving, or saying anything more, stops the order.
	for name, end := range map[string]func(*fakeConn){
		"leaving":     func(c *fakeConn) { _ = c.Close() },
		"saying more": func(c *fakeConn) { c.push([]byte{1}) },
	} {
		f.mu.Lock()
		f.block, f.ended = make(chan struct{}), nil
		f.mu.Unlock()
		c := conn(order)
		done := make(chan struct{})
		go func() { s.serveConn(context.Background(), c); close(done) }()
		c.waitWritten(t, 1)
		end(c)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not stop the order", name)
		}
		f.mu.Lock()
		if len(f.ended) != 1 || !errors.Is(f.ended[0], context.Canceled) {
			t.Errorf("%s: the order ended with %v", name, f.ended)
		}
		f.mu.Unlock()
	}

	// An order that cannot tell borted a stage stops.
	f.mu.Lock()
	f.block, f.ended = make(chan struct{}), nil
	f.mu.Unlock()
	c := conn(order)
	c.writeErr = errors.New("borted is gone")
	done := make(chan struct{})
	go func() { s.serveConn(context.Background(), c); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("an order with no one to tell went on")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.ended) != 1 || !errors.Is(f.ended[0], context.Canceled) {
		t.Errorf("an order with no one to tell ended with %v", f.ended)
	}
}

func TestAWaitAnswersNewsAtOnceOrAfterAWhile(t *testing.T) {
	f := &fake{}
	p := NewPlaces()
	s := newServer(f.config(p))
	s.waitFor = 300 * time.Millisecond
	wiki := place(5, "wiki", own)
	send(p, 2, []proxywire.Place{wiki})

	// borted that heard of another table is told at once.
	start := time.Now()
	if got := ask(t, s, proxywire.Request{Verb: proxywire.Wait}); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindNews, Table: 2}}) || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("a wait with old news: %+v after %v", got, time.Since(start))
	}
	// With no news, after the wait.
	start = time.Now()
	if got := ask(t, s, proxywire.Request{Verb: proxywire.Wait, Table: 2}); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindNews, Table: 2}}) || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("a wait with no news: %+v after %v", got, time.Since(start))
	}
	// A stop is news as it comes, and heard once it is sent.
	s.waitFor = time.Minute
	c := conn(request(t, proxywire.Request{Verb: proxywire.Wait, Table: 2}))
	done := make(chan struct{})
	go func() { s.serveConn(context.Background(), c); close(done) }()
	time.Sleep(50 * time.Millisecond)
	p.Stop(wiki.Number, own, other)
	<-done
	if got := c.answers(t, proxywire.Wait); !reflect.DeepEqual(got, []proxywire.Reply{{Kind: proxywire.KindNews, Table: 2, Stops: []proxywire.Stop{{Number: 5, Shown: other}}}}) {
		t.Fatalf("a stop while waiting: %+v", got)
	}
	if _, stops, _ := p.news(2); stops != nil {
		t.Fatal("a stop sent is still unheard")
	}
	// A stop that could not be sent is still unheard.
	send(p, 3, []proxywire.Place{wiki})
	p.Stop(wiki.Number, own, third)
	c = conn(request(t, proxywire.Request{Verb: proxywire.Wait, Table: 3}))
	c.writeErr = errors.New("borted is gone")
	s.serveConn(context.Background(), c)
	if _, stops, _ := p.news(3); len(stops) != 1 {
		t.Fatal("a stop that was not sent was heard")
	}
	// borted leaving, or saying more, ends the wait unanswered.
	p.heard([]proxywire.Stop{{Number: 5, Shown: third}})
	for name, end := range map[string]func(*fakeConn){
		"leaving":     func(c *fakeConn) { _ = c.Close() },
		"saying more": func(c *fakeConn) { c.push([]byte{1}) },
	} {
		c := conn(request(t, proxywire.Request{Verb: proxywire.Wait, Table: 3}))
		done := make(chan struct{})
		go func() { s.serveConn(context.Background(), c); close(done) }()
		time.Sleep(50 * time.Millisecond)
		end(c)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not end the wait", name)
		}
		if got := c.answers(t, proxywire.Wait); got != nil {
			t.Errorf("%s: answered %+v", name, got)
		}
	}
}

func TestAnythingMalformedForBorteProxyEndsUnanswered(t *testing.T) {
	f := &fake{shown: own}
	s := newServer(f.config(NewPlaces()))
	look := request(t, proxywire.Request{Verb: proxywire.Look, App: netip.MustParseAddrPort("10.20.5.10:443"), Label: "wiki"})
	for name, c := range map[string]*fakeConn{
		"a malformed request": conn([]byte{proxywire.Version, byte(proxywire.Look), 4}),
		"another version":     conn(append([]byte{proxywire.Version + 1}, look[1:]...)),
		"a refused packet": func() *fakeConn {
			c := conn(look)
			c.errs[0] = errRefusedPacket
			return c
		}(),
		"nothing": conn(),
	} {
		if name == "nothing" {
			_ = c.Close()
		}
		s.serveConn(context.Background(), c)
		if c.written != nil || !c.closed {
			t.Errorf("%s: answered %x, closed %v", name, c.written, c.closed)
		}
	}
	if f.looked != nil {
		t.Errorf("a malformed request was looked at: %v", f.looked)
	}
}

func TestTheConfigurationNamesBortedAndEverythingAsked(t *testing.T) {
	f := &fake{}
	good := f.config(NewPlaces())
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"root as borted":  func(c *Config) { c.BortedUID = 0 },
		"no name":         func(c *Config) { c.Name = "" },
		"an address":      func(c *Config) { c.Name = "203.0.113.7" },
		"no table":        func(c *Config) { c.Places = nil },
		"no wildcard":     func(c *Config) { c.Held = nil },
		"no way to order": func(c *Config) { c.Get = nil },
		"no way to look":  func(c *Config) { c.Look = nil },
	} {
		c := good
		change(&c)
		if !errors.Is(c.check(), ErrConfig) {
			t.Errorf("%s was taken", name)
		}
	}
}
