package proxyclient

import (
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
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/internal/renew"
)

const gate = "gate.example.org"

var (
	yes = issuer.Yes{Directory: "https://acme.example/directory", Terms: "https://acme.example/terms/2026"}
	own = appcert.Cert{SHA256: [32]byte{0xab, 1}, For: "wiki.lab", By: "Lab CA", Until: 1893456000}
	app = netip.MustParseAddrPort("10.20.5.10:443")
)

// leafFor is the DER of a certificate made here, naming names and ips.
func leafFor(t testing.TB, names []string, ips ...net.IP) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "web places"}, DNSNames: names, IPAddresses: ips,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// fakeConn answers with the messages it holds, one per read, and then
// waits until it is closed.
type fakeConn struct {
	mu      sync.Mutex
	cond    *sync.Cond
	answers [][]byte
	written [][]byte
	closed  bool
}

func newConn(answers ...[]byte) *fakeConn {
	c := &fakeConn{answers: answers}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *fakeConn) read(limit int, _ time.Time) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.answers) == 0 && !c.closed {
		c.cond.Wait()
	}
	if c.closed {
		return nil, io.EOF
	}
	a := c.answers[0]
	c.answers = c.answers[1:]
	if len(a) > limit {
		return nil, errors.New("too long")
	}
	return a, nil
}

func (c *fakeConn) write(b []byte, _ time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, slices.Clone(b))
	return nil
}

func (c *fakeConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.cond.Broadcast()
	return nil
}

func (c *fakeConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// client dials each of conns in turn, one per request.
func client(conns ...*fakeConn) (*Client, *int) {
	n := 0
	var mu sync.Mutex
	return &Client{wildcard: "*." + gate, dial: func(context.Context, time.Time) (conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if n == len(conns) {
			return nil, errors.New("no more connections")
		}
		n++
		return conns[n-1], nil
	}}, &n
}

func reply(t *testing.T, verb proxywire.Verb, r proxywire.Reply) []byte {
	t.Helper()
	b, err := proxywire.EncodeReply(verb, r)
	if err != nil {
		t.Fatalf("EncodeReply(%d, %+v): %v", verb, r, err)
	}
	return b
}

// sent decodes the one request c was sent.
func sent(t *testing.T, c *fakeConn) proxywire.Request {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.written) != 1 {
		t.Fatalf("%d requests on one connection", len(c.written))
	}
	r, err := proxywire.Decode(c.written[0])
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func places(n int) []proxywire.Place {
	out := make([]proxywire.Place, n)
	for i := range out {
		out[i] = proxywire.Place{Number: uint32(i + 1), Label: fmt.Sprintf("place-%d", i), Name: fmt.Sprintf("Place %d", i), Icon: "i-globe", App: app, TLS: true, Cert: own}
	}
	return out
}

func TestBortedSendsEachVerbInItsOneForm(t *testing.T) {
	ctx := context.Background()
	leaf := leafFor(t, []string{"*." + gate})

	c := newConn(reply(t, proxywire.Table, proxywire.Reply{Kind: proxywire.KindServed, Table: 4}))
	cl, _ := client(c)
	if served, err := cl.Table(ctx, 4, places(3)); err != nil || served != 4 {
		t.Fatalf("Table: %d, %v", served, err)
	}
	if got := sent(t, c); !reflect.DeepEqual(got, proxywire.Request{Verb: proxywire.Table, Table: 4, Parts: 1, Places: places(3)}) {
		t.Fatalf("Table sent %+v", got)
	}

	stops := []proxywire.Stop{{Number: 3, Shown: own}}
	c = newConn(reply(t, proxywire.Wait, proxywire.Reply{Kind: proxywire.KindNews, Table: 4, Stops: stops}))
	cl, _ = client(c)
	if served, got, err := cl.Wait(ctx, 2); err != nil || served != 4 || !reflect.DeepEqual(got, stops) {
		t.Fatalf("Wait: %d %+v %v", served, got, err)
	}
	if got := sent(t, c); !reflect.DeepEqual(got, proxywire.Request{Verb: proxywire.Wait, Table: 2}) {
		t.Fatalf("Wait sent %+v", got)
	}

	c = newConn(reply(t, proxywire.Look, proxywire.Reply{Kind: proxywire.KindShown, Cert: own}))
	cl, _ = client(c)
	if got, err := cl.Look(ctx, app, "wiki"); err != nil || got != own {
		t.Fatalf("Look: %+v %v", got, err)
	}
	if got := sent(t, c); !reflect.DeepEqual(got, proxywire.Request{Verb: proxywire.Look, App: app, Label: "wiki"}) {
		t.Fatalf("Look sent %+v", got)
	}

	c = newConn(reply(t, proxywire.Holds, proxywire.Reply{Kind: proxywire.KindHeld, Leaf: leaf}))
	cl, _ = client(c)
	if got, err := cl.Holds(ctx); err != nil || got == nil || !slices.Equal(got.Raw, leaf) {
		t.Fatalf("Holds: %v", err)
	}
	c = newConn(reply(t, proxywire.Holds, proxywire.Reply{Kind: proxywire.KindHeld}))
	cl, _ = client(c)
	if got, err := cl.Holds(ctx); err != nil || got != nil {
		t.Fatalf("Holds with none: %v, %v", got, err)
	}

	c = newConn(
		reply(t, proxywire.Order, proxywire.Reply{Kind: proxywire.KindStage, Stage: issuer.StageRequest}),
		reply(t, proxywire.Order, proxywire.Reply{Kind: proxywire.KindStage, Stage: issuer.StageFinish}),
		reply(t, proxywire.Order, proxywire.Reply{Kind: proxywire.KindHeld, Leaf: leaf}),
	)
	cl, _ = client(c)
	var heard []issuer.Stage
	got, err := cl.Order(ctx, yes, func(st issuer.Stage) { heard = append(heard, st) })
	if err != nil || got == nil || !slices.Equal(got.Raw, leaf) || !slices.Equal(heard, []issuer.Stage{issuer.StageRequest, issuer.StageFinish}) {
		t.Fatalf("Order: %v, heard %v", err, heard)
	}
	if got := sent(t, c); !reflect.DeepEqual(got, proxywire.Request{Verb: proxywire.Order, Yes: yes}) {
		t.Fatalf("Order sent %+v", got)
	}
	if !c.isClosed() {
		t.Fatal("the connection was left open")
	}
}

// The renewer's Current and Get are the client's Holds and Order.
var (
	_ = renew.Renewer{Current: (*Client)(nil).Holds, Get: (*Client)(nil).Order}
)

func TestATableGoesInItsPartsAndOnlyWhole(t *testing.T) {
	ctx := context.Background()
	table := places(2*proxywire.PerPart + 1)
	served := func(v uint64) []byte {
		return reply(t, proxywire.Table, proxywire.Reply{Kind: proxywire.KindServed, Table: v})
	}
	conns := []*fakeConn{newConn(served(2)), newConn(served(2)), newConn(served(5))}
	cl, n := client(conns...)
	if got, err := cl.Table(ctx, 5, table); err != nil || got != 5 || *n != 3 {
		t.Fatalf("a table of three parts: %d, %v over %d connections", got, err, *n)
	}
	var back []proxywire.Place
	for i, c := range conns {
		r := sent(t, c)
		if r.Table != 5 || r.Part != i || r.Parts != 3 {
			t.Fatalf("part %d was sent as %d of %d, table %d", i, r.Part, r.Parts, r.Table)
		}
		back = append(back, r.Places...)
	}
	if !reflect.DeepEqual(back, table) {
		t.Fatal("the parts are not the table")
	}

	// borte-proxy serving a table as new already: the rest is not sent.
	cl, n = client(newConn(served(9)), newConn(served(9)))
	if got, err := cl.Table(ctx, 5, table); err != nil || got != 9 || *n != 1 {
		t.Fatalf("a table older than the one served: %d, %v over %d connections", got, err, *n)
	}

	// A table not valid whole is not sent at all.
	twice := places(proxywire.PerPart + 1)
	twice[proxywire.PerPart].Label = twice[0].Label
	cl, n = client(newConn(served(5)))
	for name, try := range map[string]func() (uint64, error){
		"a label twice across parts": func() (uint64, error) { return cl.Table(ctx, 5, twice) },
		"table 0":                    func() (uint64, error) { return cl.Table(ctx, 0, table) },
		"too many places":            func() (uint64, error) { return cl.Table(ctx, 5, places(proxywire.MaxPlaces+1)) },
	} {
		if _, err := try(); !errors.Is(err, proxywire.ErrMalformed) || *n != 0 {
			t.Errorf("%s: %v, %d connections", name, err, *n)
		}
	}
}

func TestAFailedOrderComesBackAsTheRenewersOwn(t *testing.T) {
	ca := &issuer.Failure{Stage: issuer.StageFinish, Reason: issuer.ReasonTooSoon, Wait: time.Hour}
	for class, want := range map[proxywire.Fail]struct {
		is   error
		says string
	}{
		proxywire.FailCA:          {ca, `at the step "` + issuer.StageFinish.String() + `": ` + issuer.ReasonTooSoon.String()},
		proxywire.FailCertd:       {certwire.ErrMalformed, "borte-certd answered in a form Borte does not take"},
		proxywire.FailKey:         {keypair.ErrKey, "borte-proxy could not make a key for the web places"},
		proxywire.FailKeep:        {keypair.ErrKeep, "the certificate came, but borte-proxy could not write it, so the one in use stays"},
		proxywire.FailCertificate: {keypair.ErrCertificate, "Borte refused the certificate the CA sent: borte-proxy's checks refused it; see: journalctl -u borte-proxy"},
		proxywire.FailNoAnswer:    {nil, "borte-proxy did not answer, or borte-certd did not answer it; see: journalctl -u borte-proxy"},
	} {
		r := proxywire.Reply{Kind: proxywire.KindFailed, Fail: class}
		if class == proxywire.FailCA {
			r.Stage, r.Reason, r.Wait = ca.Stage, ca.Reason, ca.Wait
		}
		cl, _ := client(newConn(reply(t, proxywire.Order, r)))
		got, err := cl.Order(context.Background(), yes, nil)
		if got != nil || err == nil {
			t.Fatalf("class %d: %v, %v", class, got, err)
		}
		if want.is != nil && !errors.Is(err, want.is) {
			var f *issuer.Failure
			if !errors.As(err, &f) || *f != *ca {
				t.Errorf("class %d came back as %v", class, err)
			}
		}
		if says := renew.Said(issuer.Places, err); says != want.says {
			t.Errorf("class %d: the renewer says %q", class, says)
		}
	}
}

func TestOnlyTheWebPlacesWildcardIsTaken(t *testing.T) {
	for name, der := range map[string][]byte{
		"another name":             leafFor(t, []string{"*.other.example.org"}),
		"the pages' name":          leafFor(t, []string{gate}),
		"the wildcard and more":    leafFor(t, []string{"*." + gate, gate}),
		"the wildcard, an address": leafFor(t, []string{"*." + gate}, net.ParseIP("203.0.113.7")),
		"no name":                  leafFor(t, nil, net.ParseIP("203.0.113.7")),
		"no certificate at all":    {0x30, 3, 1, 2, 3},
	} {
		cl, _ := client(newConn(reply(t, proxywire.Holds, proxywire.Reply{Kind: proxywire.KindHeld, Leaf: der})))
		if got, err := cl.Holds(context.Background()); got != nil || !errors.Is(err, ErrLeaf) {
			t.Errorf("Holds of %s: %v, %v", name, got, err)
		}
		cl, _ = client(newConn(reply(t, proxywire.Order, proxywire.Reply{Kind: proxywire.KindHeld, Leaf: der})))
		if got, err := cl.Order(context.Background(), yes, nil); got != nil || !errors.Is(err, keypair.ErrCertificate) || !errors.Is(err, ErrLeaf) {
			t.Errorf("an order that gave %s: %v, %v", name, got, err)
		}
	}
}

func TestALookThatFailsSaysWhyAsAppcertDoes(t *testing.T) {
	for why, want := range map[proxywire.LookWhy]error{
		proxywire.NoAnswer:   appcert.ErrNoAnswer,
		proxywire.NotHTTPS:   appcert.ErrNotHTTPS,
		proxywire.LookFailed: ErrLook,
	} {
		cl, _ := client(newConn(reply(t, proxywire.Look, proxywire.Reply{Kind: proxywire.KindLookFailed, Why: why})))
		if got, err := cl.Look(context.Background(), app, "wiki"); got != (appcert.Cert{}) || !errors.Is(err, want) {
			t.Errorf("why %d: %+v, %v", why, got, err)
		}
	}
	// A look the protocol cannot carry is not sent.
	cl, n := client(newConn())
	for name, try := range map[string]func() error{
		"a label with a dot": func() error { _, err := cl.Look(context.Background(), app, "wiki.lab"); return err },
		"a loopback address": func() error {
			_, err := cl.Look(context.Background(), netip.MustParseAddrPort("127.0.0.1:443"), "wiki")
			return err
		},
	} {
		if err := try(); !errors.Is(err, proxywire.ErrMalformed) || *n != 0 {
			t.Errorf("%s: %v over %d connections", name, err, *n)
		}
	}
}

func TestAnOrderTakesStagesOnlyOnceAndInOrder(t *testing.T) {
	stage := func(st issuer.Stage) []byte {
		return reply(t, proxywire.Order, proxywire.Reply{Kind: proxywire.KindStage, Stage: st})
	}
	for name, answers := range map[string][][]byte{
		"a stage twice":      {stage(issuer.StageRequest), stage(issuer.StageRequest)},
		"a stage going back": {stage(issuer.StageFinish), stage(issuer.StageRequest)},
	} {
		c := newConn(answers...)
		cl, _ := client(c)
		var heard int
		done := make(chan error, 1)
		go func() {
			_, err := cl.Order(context.Background(), yes, func(issuer.Stage) { heard++ })
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, proxywire.ErrMalformed) || heard != 1 || !c.isClosed() {
				t.Errorf("%s: %v, heard %d", name, err, heard)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s was taken, and the order waited for more", name)
		}
	}
}

func TestAnAnswerOfAnotherVerbEndsBortedsRequest(t *testing.T) {
	for name, answer := range map[string][]byte{
		"an answer to Table": reply(t, proxywire.Table, proxywire.Reply{Kind: proxywire.KindServed, Table: 1}),
		"another version":    {proxywire.Version + 1, byte(proxywire.KindHeld), 0, 0},
		"a byte too many":    append(reply(t, proxywire.Holds, proxywire.Reply{Kind: proxywire.KindHeld}), 0),
		"an empty answer":    {},
	} {
		c := newConn(answer)
		cl, _ := client(c)
		if got, err := cl.Holds(context.Background()); got != nil || !errors.Is(err, proxywire.ErrMalformed) || !c.isClosed() {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	// No answer at all.
	c := newConn()
	_ = c.Close()
	cl, _ := client(c)
	if _, err := cl.Holds(context.Background()); !errors.Is(err, io.EOF) {
		t.Errorf("no answer: %v", err)
	}
}

func TestLeavingStopsTheOrderAndTheWait(t *testing.T) {
	for name, ask := range map[string]func(context.Context, *Client) error{
		"an order": func(ctx context.Context, cl *Client) error { _, err := cl.Order(ctx, yes, nil); return err },
		"a wait":   func(ctx context.Context, cl *Client) error { _, _, err := cl.Wait(ctx, 1); return err },
	} {
		c := newConn()
		cl, _ := client(c)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- ask(ctx, cl) }()
		time.Sleep(50 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) || !c.isClosed() {
				t.Errorf("%s: %v, closed %v", name, err, c.isClosed())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("leaving did not stop %s", name)
		}
	}
	// Each verb is bounded in time.
	if askTimeout > time.Minute || waitTimeout <= proxywire.WaitFor || lookTimeout <= appcert.Wait || orderTimeout <= 32*time.Minute {
		t.Error("a request is bounded wrongly")
	}
	if !strings.Contains(errRefused.Error(), "journalctl -u borte-proxy") {
		t.Error("a refused certificate does not say where to read why")
	}
}
