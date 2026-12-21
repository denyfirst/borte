package netclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
)

// fake is one connection whose writes are recorded and whose reads return
// what the test queued.
type fake struct {
	writeErr    error
	replies     [][]byte
	readErr     error
	waitForStop bool // read blocks until interrupted
	interrupted chan struct{}
	writes      [][]byte
	deadlines   []time.Time
	closed      bool
}

func (f *fake) write(msg []byte, deadline time.Time) error {
	f.deadlines = append(f.deadlines, deadline)
	if f.writeErr != nil {
		return f.writeErr
	}
	f.writes = append(f.writes, bytes.Clone(msg))
	return nil
}

func (f *fake) read(time.Time) ([]byte, error) {
	if f.waitForStop {
		<-f.interrupted
		return nil, errors.New("i/o timeout")
	}
	if f.readErr != nil {
		return nil, f.readErr
	}
	if len(f.replies) == 0 {
		return nil, io.EOF
	}
	r := f.replies[0]
	f.replies = f.replies[1:]
	return r, nil
}

func (f *fake) interrupt() {
	if f.interrupted != nil {
		close(f.interrupted)
	}
}

func (f *fake) close() { f.closed = true }

type harness struct {
	c     *Client
	conns []*fake
	next  func() *fake
	now   time.Time
}

func newHarness(next func() *fake) *harness {
	h := &harness{next: next, now: time.Unix(1764666000, 0)}
	h.c = &Client{now: func() time.Time { return h.now }}
	h.c.dial = func(time.Time) (conn, error) {
		f := h.next()
		if f == nil {
			return nil, errors.New("borte-netd is not answering")
		}
		h.conns = append(h.conns, f)
		return f, nil
	}
	return h
}

var peers = netwire.Request{Verb: netwire.Peers}

func okReply(t *testing.T, req netwire.Request, r netwire.Reply) []byte {
	t.Helper()
	b, err := netwire.EncodeReply(req, r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func onePeer() netwire.Reply {
	return netwire.Reply{Status: netwire.OK, Peers: []netwire.PeerInfo{{Key: [32]byte{7}, Addr: netip.MustParseAddr("10.77.0.5")}}}
}

// borted sends borte-netd only the main socket's verbs; the proxy's
// question never leaves through it.
func TestAskSendsOnlyTheMainSocketsVerbs(t *testing.T) {
	h := newHarness(func() *fake { return &fake{} })
	for _, v := range []netwire.Verb{netwire.May, 0, 17, 31, 33, 255} {
		if _, err := h.c.Ask(context.Background(), netwire.Request{Verb: v}); !errors.Is(err, ErrVerb) {
			t.Errorf("verb %d: %v", v, err)
		}
	}
	if len(h.conns) != 0 {
		t.Fatal("a refused verb opened a connection")
	}
	// A request its verb does not take is refused by the protocol before
	// any connection.
	if _, err := h.c.Ask(context.Background(), netwire.Request{Verb: netwire.Peers, Key: [32]byte{1}}); err == nil || len(h.conns) != 0 {
		t.Fatalf("a malformed request: %v, %d connections", err, len(h.conns))
	}
}

// A look at an app is borted's to ask, on the main socket, as written.
func TestAskSendsALook(t *testing.T) {
	look := netwire.Request{Verb: netwire.Look, Backend: netip.MustParseAddrPort("10.20.5.10:443")}
	f := &fake{replies: [][]byte{okReply(t, look, netwire.Reply{Status: netwire.Refused})}}
	h := newHarness(func() *fake { return f })
	got, err := h.c.Ask(context.Background(), look)
	want, _ := netwire.Encode(look)
	if err != nil || got.Status != netwire.Refused || len(f.writes) != 1 || !bytes.Equal(f.writes[0], want) {
		t.Fatalf("Look: %+v, %v, sent %x", got, err, f.writes)
	}
}

// One connection carries request after request, each answered whole.
func TestAskKeepsOneConnectionForManyRequests(t *testing.T) {
	r := okReply(t, peers, onePeer())
	f := &fake{replies: [][]byte{r, r, r}}
	h := newHarness(func() *fake { return f })
	for i := range 3 {
		got, err := h.c.Ask(context.Background(), peers)
		if err != nil || got.Status != netwire.OK || len(got.Peers) != 1 || got.Peers[0].Key != ([32]byte{7}) {
			t.Fatalf("request %d: %+v, %v", i, got, err)
		}
		h.now = h.now.Add(10 * time.Second)
	}
	want, _ := netwire.Encode(peers)
	if len(h.conns) != 1 || len(f.writes) != 3 || !bytes.Equal(f.writes[2], want) {
		t.Fatalf("%d connections, writes %x", len(h.conns), f.writes)
	}
}

// A reply that does not answer the request ends the connection; the next
// request makes a new one.
func TestAskRefusesAReplyThatDoesNotAnswer(t *testing.T) {
	removal := netwire.Request{Verb: netwire.RemovePeer, Key: [32]byte{7}}
	for name, reply := range map[string][]byte{
		"garbage":               {0xff, 0, 0, 0},
		"a version from later":  {2, 2, 0},
		"another verb's answer": okReply(t, netwire.Request{Verb: netwire.RotateServerKey}, netwire.Reply{Status: netwire.OK, ServerKey: [32]byte{9}}),
		"a page for a removal":  okReply(t, peers, onePeer()),
		"nothing at all":        {},
	} {
		h := newHarness(func() *fake { return &fake{replies: [][]byte{reply}} })
		if _, err := h.c.Ask(context.Background(), removal); err == nil {
			t.Errorf("%s: taken", name)
			continue
		}
		if !h.conns[0].closed {
			t.Errorf("%s: the connection stayed open", name)
		}
		if _, err := h.c.Ask(context.Background(), removal); err == nil || len(h.conns) != 2 {
			t.Errorf("%s: the next request did not make a new connection (%d)", name, len(h.conns))
		}
	}
}

// A connection unused for half a minute is closed before borte-netd would
// close it, and a new one carries the request.
func TestAskMakesANewConnectionAfterIdling(t *testing.T) {
	h := newHarness(func() *fake { return &fake{replies: [][]byte{okReply(t, peers, onePeer())}} })
	if _, err := h.c.Ask(context.Background(), peers); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(idleClose + time.Second)
	if _, err := h.c.Ask(context.Background(), peers); err != nil {
		t.Fatal(err)
	}
	if len(h.conns) != 2 || !h.conns[0].closed || len(h.conns[0].writes) != 1 {
		t.Fatalf("%d connections; the first closed %v", len(h.conns), h.conns[0].closed)
	}
}

// A request is sent again only when borte-netd cannot have taken it: the
// write to an old connection failed. A request that may have been taken is
// never sent twice.
func TestAskSendsAgainOnlyWhatWasNeverTaken(t *testing.T) {
	// The old connection refuses the write: sent once more on a new one.
	h := newHarness(func() *fake { return &fake{replies: [][]byte{okReply(t, peers, onePeer())}} })
	if _, err := h.c.Ask(context.Background(), peers); err != nil {
		t.Fatal(err)
	}
	h.conns[0].writeErr = errors.New("broken pipe")
	if _, err := h.c.Ask(context.Background(), peers); err != nil || len(h.conns) != 2 || len(h.conns[1].writes) != 1 {
		t.Fatalf("after a broken old connection: %v, %d connections", err, len(h.conns))
	}
	// A new connection refuses the write: no third try.
	h = newHarness(func() *fake { return &fake{writeErr: errors.New("broken pipe")} })
	if _, err := h.c.Ask(context.Background(), peers); err == nil || len(h.conns) != 1 {
		t.Fatalf("a new connection's failed write: %v, %d connections", err, len(h.conns))
	}
	// The write went out and no answer came: borte-netd may have acted, so
	// nothing is sent again.
	h = newHarness(func() *fake { return &fake{replies: [][]byte{okReply(t, peers, onePeer())}} })
	if _, err := h.c.Ask(context.Background(), peers); err != nil {
		t.Fatal(err)
	}
	h.conns[0].readErr = io.EOF
	if _, err := h.c.Ask(context.Background(), peers); err == nil || len(h.conns) != 1 || len(h.conns[0].writes) != 2 {
		t.Fatalf("an unanswered request: %v, %d connections, %d writes", err, len(h.conns), len(h.conns[0].writes))
	}
	// borte-netd not answering at all.
	h = newHarness(func() *fake { return nil })
	if _, err := h.c.Ask(context.Background(), peers); err == nil {
		t.Fatal("no connection, yet an answer")
	}
}

// A request waits no longer than the caller allows, and never longer than
// ten seconds.
func TestAskWaitsNoLongerThanTheCallerAllows(t *testing.T) {
	h := newHarness(func() *fake { return &fake{replies: [][]byte{okReply(t, peers, onePeer())}} })
	h.now = time.Now() // the caller's deadline below is a real one
	if _, err := h.c.Ask(context.Background(), peers); err != nil {
		t.Fatal(err)
	}
	if d := h.conns[0].deadlines[0]; !d.Equal(h.now.Add(askTimeout)) {
		t.Fatalf("deadline %v", d)
	}
	h.conns[0].replies = append(h.conns[0].replies, okReply(t, peers, onePeer()))
	ctx, cancel := context.WithDeadline(context.Background(), h.now.Add(time.Second))
	defer cancel()
	if _, err := h.c.Ask(ctx, peers); err != nil {
		t.Fatal(err)
	}
	if d := h.conns[0].deadlines[1]; !d.Equal(h.now.Add(time.Second)) {
		t.Fatalf("deadline %v, want the caller's", d)
	}

	// The caller gives up while borte-netd thinks: the wait ends at once
	// and the connection with it.
	h = newHarness(func() *fake { return &fake{waitForStop: true, interrupted: make(chan struct{})} })
	ctx, cancel = context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := h.c.Ask(ctx, peers); done <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a cancelled request: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled request kept waiting")
	}
	if !h.conns[0].closed {
		t.Fatal("the connection of a cancelled request stayed open")
	}
	if _, err := h.c.Ask(ctx, peers); !errors.Is(err, context.Canceled) || len(h.conns) != 1 {
		t.Fatalf("a request already cancelled: %v", err)
	}
}

func TestAskAfterCloseFails(t *testing.T) {
	h := newHarness(func() *fake { return &fake{replies: [][]byte{okReply(t, peers, onePeer())}} })
	if _, err := h.c.Ask(context.Background(), peers); err != nil {
		t.Fatal(err)
	}
	h.c.Close()
	if !h.conns[0].closed {
		t.Fatal("Close left the connection open")
	}
	if _, err := h.c.Ask(context.Background(), peers); !errors.Is(err, ErrClosed) || len(h.conns) != 1 {
		t.Fatalf("after Close: %v", err)
	}
}

// borte-proxy's question goes out as written and is answered in one of
// three ways; anything else is no answer.
func TestTheQuestionIsAskedAndAnsweredWhole(t *testing.T) {
	phone := netip.MustParseAddr("10.77.0.14")
	req := netwire.Request{Verb: netwire.May, Addr: phone, Place: 5}
	want, err := netwire.Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []netwire.Reply{{Status: netwire.OK, Until: 1764700000}, {Status: netwire.Locked}, {Status: netwire.Refused}} {
		f := &fake{replies: [][]byte{okReply(t, req, r)}}
		q := newQuestions(1, func(time.Time) (conn, error) { return f, nil })
		got, err := q.May(context.Background(), phone, 5)
		if err != nil || got.Status != r.Status || got.Until != r.Until || len(f.writes) != 1 || !bytes.Equal(f.writes[0], want) {
			t.Errorf("%+v: %+v, %v, sent %x", r, got, err, f.writes)
		}
	}
	for name, reply := range map[string][]byte{
		"garbage":             {0xff, 0, 0},
		"nothing at all":      {},
		"an answer to Peers":  okReply(t, peers, onePeer()),
		"a status not May's":  {netwire.Version, byte(netwire.May), byte(netwire.Failed)},
		"a yes with no until": {netwire.Version, byte(netwire.May), byte(netwire.OK)},
	} {
		f := &fake{replies: [][]byte{reply}}
		q := newQuestions(1, func(time.Time) (conn, error) { return f, nil })
		if got, err := q.May(context.Background(), phone, 5); err == nil || got.Status != netwire.OK || got.Until != 0 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if !f.closed {
			t.Errorf("%s: the connection stayed open", name)
		}
	}
	// A place's number is never 0, and a device has an address: neither
	// question leaves.
	q := newQuestions(1, func(time.Time) (conn, error) { t.Error("a connection was made"); return nil, io.EOF })
	for _, r := range []netwire.Request{{Addr: phone}, {Place: 5}} {
		if _, err := q.May(context.Background(), r.Addr, r.Place); err == nil {
			t.Errorf("%+v was asked", r)
		}
	}
}

// Questions go side by side, a connection each and no more than there are;
// the rest wait, no longer than their callers do. After Close none is
// asked.
func TestQuestionsShareAFewConnections(t *testing.T) {
	phone := netip.MustParseAddr("10.77.0.14")
	req := netwire.Request{Verb: netwire.May, Addr: phone, Place: 5}
	yes := okReply(t, req, netwire.Reply{Status: netwire.OK})
	made := make(chan *held, 8)
	q := newQuestions(2, func(time.Time) (conn, error) {
		h := &held{reply: yes, reading: make(chan struct{}, 8), answer: make(chan struct{}, 8)}
		made <- h
		return h, nil
	})
	done := make(chan error, 3)
	for range 3 {
		go func() { _, err := q.May(context.Background(), phone, 5); done <- err }()
	}
	first, second := <-made, <-made
	<-first.reading
	<-second.reading
	select {
	case <-made:
		t.Fatal("a third connection was made")
	case <-first.reading:
		t.Fatal("a second question went out on a connection in use")
	case <-second.reading:
		t.Fatal("a second question went out on a connection in use")
	case <-time.After(50 * time.Millisecond):
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := q.May(ctx, phone, 5); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a question that waited too long: %v", err)
	}
	first.answer <- struct{}{} // frees the first for the third
	<-first.reading
	first.answer <- struct{}{}
	second.answer <- struct{}{}
	for range 3 {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a question was never answered")
		}
	}
	q.Close()
	if _, err := q.May(context.Background(), phone, 5); !errors.Is(err, ErrClosed) || !first.closed || !second.closed {
		t.Fatalf("after Close: %v, closed %v and %v", err, first.closed, second.closed)
	}
}

// held is a connection that answers when the test says so.
type held struct {
	reply           []byte
	reading, answer chan struct{}
	closed          bool
}

func (h *held) write([]byte, time.Time) error { return nil }
func (h *held) read(time.Time) ([]byte, error) {
	h.reading <- struct{}{}
	select {
	case <-h.answer:
		return h.reply, nil
	case <-time.After(5 * time.Second):
		return nil, errors.New("never answered")
	}
}
func (h *held) interrupt() {}
func (h *held) close()     { h.closed = true }
