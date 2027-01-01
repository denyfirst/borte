package certclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
)

var (
	t0    = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	held  = issuer.Held{ID: "AQ.AQ", NotBefore: t0, NotAfter: t0.Add(45 * 24 * time.Hour)}
	terms = "https://letsencrypt.org/documents/LE-SA-v1.6-August-18-2025.pdf"
	dir   = "https://acme-v02.api.letsencrypt.org/directory"
	yes   = issuer.Yes{Directory: dir, Terms: terms}
)

// fakeConn answers with the messages it holds, one per read, and then
// waits until it is closed.
type fakeConn struct {
	mu      sync.Mutex
	cond    *sync.Cond
	answers [][]byte
	written [][]byte
	closed  bool
	readErr error
}

func newConn(answers ...[]byte) *fakeConn {
	c := &fakeConn{answers: answers}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *fakeConn) read(limit int, _ time.Time) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.answers) == 0 && !c.closed && c.readErr == nil {
		c.cond.Wait()
	}
	switch {
	case c.closed:
		return nil, io.EOF
	case c.readErr != nil:
		return nil, c.readErr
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

func client(c *fakeConn) *Client {
	return &Client{dial: func(context.Context, time.Time) (conn, error) { return c, nil }}
}

func reply(t *testing.T, verb certwire.Verb, r certwire.Reply) []byte {
	t.Helper()
	b, err := certwire.EncodeReply(verb, r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func request(t *testing.T, r certwire.Request) []byte {
	t.Helper()
	b, err := certwire.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEachVerbSendsItsOneFormAndTakesItsAnswer(t *testing.T) {
	ctx := context.Background()
	ren := issuer.Renewal{At: t0.Add(30 * 24 * time.Hour), Ask: t0.Add(6 * time.Hour), FromCA: true}
	c := newConn(reply(t, certwire.When, certwire.Reply{Kind: certwire.KindRenew, Renewal: ren}))
	if got, err := client(c).When(ctx, held); err != nil || got != ren {
		t.Fatalf("When: %+v, %v", got, err)
	}
	if !bytes.Equal(c.written[0], request(t, certwire.Request{Verb: certwire.When, Held: held})) || len(c.written) != 1 || !c.isClosed() {
		t.Errorf("When wrote %x", c.written)
	}

	st := certwire.Status{Directory: dir, Running: issuer.StageVisible, Last: certwire.Outcome{At: t0}}
	c = newConn(reply(t, certwire.State, certwire.Reply{Kind: certwire.KindStatus, Status: st}))
	if got, err := client(c).State(ctx, issuer.Pages); err != nil || got != st {
		t.Fatalf("State: %+v, %v", got, err)
	}
	if !bytes.Equal(c.written[0], request(t, certwire.Request{Verb: certwire.State, Which: issuer.Pages})) {
		t.Errorf("State wrote %x", c.written)
	}

	c = newConn(reply(t, certwire.Terms, certwire.Reply{Kind: certwire.KindTerms, Terms: terms}))
	if got, err := client(c).Terms(ctx); err != nil || got != terms {
		t.Fatalf("Terms: %q, %v", got, err)
	}

	byHand := issuer.Yes{Directory: dir, Terms: terms, Hand: true}
	record := issuer.Hand{At: issuer.Place{Name: "_acme-challenge.gate.example.org", Zone: "example.org"}, Servers: []string{"ns1.example.net"},
		Value: strings.Repeat("v", 43), Until: t0.Add(time.Hour), Seen: issuer.SeenOther}
	c = newConn(reply(t, certwire.Hand, certwire.Reply{Kind: certwire.KindHand, Hand: record}))
	if got, err := client(c).Hand(ctx, issuer.Places, byHand, true); err != nil || !reflect.DeepEqual(got, record) {
		t.Fatalf("Hand: %+v, %v", got, err)
	}
	if !bytes.Equal(c.written[0], request(t, certwire.Request{Verb: certwire.Hand, Which: issuer.Places, Yes: byHand, Fresh: true})) {
		t.Errorf("Hand wrote %x", c.written)
	}

	chain := [][]byte{{0x30, 1}, {0x30, 2}}
	c = newConn(
		reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindStage, Stage: issuer.StageRequest}),
		reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindStage, Stage: issuer.StageToken}),
		reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindStage, Stage: issuer.StageFinish}),
		reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindChain, Chain: chain}),
	)
	var stages []issuer.Stage
	got, err := client(c).Issue(ctx, []byte{0x30, 9}, yes, func(s issuer.Stage) { stages = append(stages, s) })
	if err != nil || !slices.EqualFunc(got, chain, bytes.Equal) {
		t.Fatalf("Issue: %x, %v", got, err)
	}
	if !slices.Equal(stages, []issuer.Stage{issuer.StageRequest, issuer.StageToken, issuer.StageFinish}) {
		t.Errorf("heard %v", stages)
	}
	if !bytes.Equal(c.written[0], request(t, certwire.Request{Verb: certwire.Issue, CSR: []byte{0x30, 9}, Yes: yes})) || !c.isClosed() {
		t.Errorf("Issue wrote %x", c.written)
	}
}

func TestAFailureComesBackAsTheIssuersOwn(t *testing.T) {
	ctx := context.Background()
	c := newConn(
		reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindStage, Stage: issuer.StageRequest}),
		reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindFailed, Stage: issuer.StageCheck, Reason: issuer.ReasonCALimit, Wait: 3 * time.Hour}),
	)
	chain, err := client(c).Issue(ctx, []byte{0x30}, yes, nil)
	var f *issuer.Failure
	if !errors.As(err, &f) || chain != nil || f.Stage != issuer.StageCheck || f.Reason != issuer.ReasonCALimit || f.Wait != 3*time.Hour {
		t.Fatalf("got %x, %v", chain, err)
	}
	c = newConn(reply(t, certwire.Terms, certwire.Reply{Kind: certwire.KindFailed, Stage: issuer.StageAccount, Reason: issuer.ReasonCANoTerms}))
	if got, err := client(c).Terms(ctx); !errors.As(err, &f) || got != "" || f.Reason != issuer.ReasonCANoTerms {
		t.Fatalf("Terms: %q, %v", got, err)
	}
	c = newConn(reply(t, certwire.Hand, certwire.Reply{Kind: certwire.KindFailed, Stage: issuer.StageFind, Reason: issuer.ReasonNoRecord}))
	got, err := client(c).Hand(ctx, issuer.Pages, issuer.Yes{Directory: dir, Terms: terms, Hand: true}, false)
	if !errors.As(err, &f) || !got.Zero() || f.Reason != issuer.ReasonNoRecord {
		t.Fatalf("Hand: %+v, %v", got, err)
	}
}

func TestIssueTakesStagesOnlyOnceAndInOrder(t *testing.T) {
	stage := func(s issuer.Stage) []byte {
		return reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindStage, Stage: s})
	}
	final := reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindChain, Chain: [][]byte{{0x30}}})
	for what, answers := range map[string][][]byte{
		"a stage twice":      {stage(issuer.StageRequest), stage(issuer.StageRequest), final},
		"a stage gone back":  {stage(issuer.StageWrite), stage(issuer.StageOrder), final},
		"the last, then one": {stage(issuer.StageFinish), stage(issuer.StageRequest), final},
	} {
		c := newConn(answers...)
		var heard int
		chain, err := client(c).Issue(context.Background(), []byte{0x30}, yes, func(issuer.Stage) { heard++ })
		if !errors.Is(err, certwire.ErrMalformed) || chain != nil || !c.isClosed() {
			t.Errorf("%s: %x, %v", what, chain, err)
		}
		if heard != 1 {
			t.Errorf("%s: heard %d stages", what, heard)
		}
	}
}

func TestAnAnswerOfAnotherVerbOrFormEndsTheRequest(t *testing.T) {
	ctx := context.Background()
	termsAnswer := reply(t, certwire.Terms, certwire.Reply{Kind: certwire.KindTerms, Terms: terms})
	renewal := reply(t, certwire.When, certwire.Reply{Kind: certwire.KindRenew, Renewal: issuer.Renewal{At: t0, Ask: t0}})
	for what, ask := range map[string]func(*Client) error{
		"When answered with terms": func(c *Client) error { _, err := c.When(ctx, held); return err },
		"State answered with when": func(c *Client) error {
			_, err := c.State(ctx, issuer.Pages)
			return err
		},
		"Issue answered with terms": func(c *Client) error { _, err := c.Issue(ctx, []byte{0x30}, yes, nil); return err },
	} {
		answer := termsAnswer
		if what == "State answered with when" {
			answer = renewal
		}
		c := newConn(answer)
		if err := ask(client(c)); !errors.Is(err, certwire.ErrMalformed) || !c.isClosed() {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, answer := range map[string][]byte{
		"another version": append([]byte{certwire.Version + 1}, termsAnswer[1:]...),
		"nothing":         {},
		"a byte more":     append(slices.Clone(termsAnswer), 0),
	} {
		c := newConn(answer)
		if _, err := client(c).Terms(ctx); !errors.Is(err, certwire.ErrMalformed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// A request the protocol cannot carry is never sent.
	c := newConn()
	if _, err := client(c).Issue(ctx, nil, yes, nil); !errors.Is(err, certwire.ErrMalformed) || len(c.written) != 0 {
		t.Errorf("an empty request: %v, wrote %x", err, c.written)
	}
}

func TestLeavingStopsTheOrder(t *testing.T) {
	c := newConn(reply(t, certwire.Issue, certwire.Reply{Kind: certwire.KindStage, Stage: issuer.StageRequest}))
	ctx, cancel := context.WithCancel(context.Background())
	heard := make(chan issuer.Stage, 1)
	done := make(chan error, 1)
	go func() {
		_, err := client(c).Issue(ctx, []byte{0x30}, yes, func(s issuer.Stage) { heard <- s })
		done <- err
	}()
	<-heard
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !c.isClosed() {
			t.Errorf("left: %v, closed %v", err, c.isClosed())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the order went on after borted left")
	}
}

func TestAConnectionThatFailsSaysSo(t *testing.T) {
	ctx := context.Background()
	refused := errors.New("connection refused")
	cl := &Client{dial: func(context.Context, time.Time) (conn, error) { return nil, refused }}
	if _, err := cl.State(ctx, issuer.Pages); !errors.Is(err, refused) {
		t.Errorf("dial: %v", err)
	}
	c := newConn()
	c.readErr = errors.New("reset")
	if _, err := client(c).When(ctx, held); !errors.Is(err, c.readErr) || !c.isClosed() {
		t.Errorf("read: %v", err)
	}
	// The other end closing before the answer is no answer.
	c = newConn()
	_ = c.Close()
	if _, err := client(c).When(ctx, held); !errors.Is(err, io.EOF) {
		t.Errorf("closed: %v", err)
	}
}
