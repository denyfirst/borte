package lookup

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/dnswire"
)

// packed is a query as borted passes it on.
func packed(t testing.TB, id uint16, name string, edns bool) (dnswire.Query, []byte) {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	if edns {
		_ = b.StartAdditionals()
		var rh dnsmessage.ResourceHeader
		_ = rh.SetEDNS0(4096, dnsmessage.RCodeSuccess, true)
		_ = b.OPTResource(rh, dnsmessage.OPTResource{})
	}
	device, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	q, err := dnswire.Parse(device)
	if err != nil {
		t.Fatal(err)
	}
	out, err := q.Pack(id)
	if err != nil {
		t.Fatal(err)
	}
	return q, out
}

// answer builds a resolver's answer to msg, changed by f.
func answer(t testing.TB, msg []byte, f func(*dnsmessage.Header, *dnsmessage.Question)) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		t.Fatal(err)
	}
	question, err := p.Question()
	if err != nil {
		t.Fatal(err)
	}
	h.Response, h.RecursionAvailable = true, true
	if f != nil {
		f(&h, &question)
	}
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartQuestions()
	_ = b.Question(question)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRequestsCarryOnlyAQueryAsPackBuildsIt(t *testing.T) {
	q, msg := packed(t, 0x1111, "Example.org.", true)
	for _, tcp := range []bool{false, true} {
		req, err := encodeRequest(tcp, msg)
		if err != nil {
			t.Fatal(err)
		}
		gotTCP, got, err := decodeRequest(req)
		if err != nil || gotTCP != tcp || got.Question != q.Question || got.ID != 0x1111 {
			t.Fatalf("over TCP %v: read %v %+v %v", tcp, gotTCP, got, err)
		}
	}
	device := append([]byte(nil), msg...)
	device[2] &^= 0x01 // no recursion: Pack would ask for it
	withOption := func() []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(q.Question)
		_ = b.StartAdditionals()
		var rh dnsmessage.ResourceHeader
		_ = rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		_ = b.OPTResource(rh, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 10, Data: []byte("cookie!!")}}})
		out, _ := b.Finish()
		return out
	}()
	for why, req := range map[string][]byte{
		"nothing":            nil,
		"a way and no query": {overUDP},
		"another way":        append([]byte{'X'}, msg...),
		"too long":           append(append([]byte{overUDP}, msg...), make([]byte, maxRequest)...),
		"a byte after it":    append(append([]byte{overUDP}, msg...), 0),
		"without recursion":  append([]byte{overTCP}, device...),
		"with an option":     append([]byte{overUDP}, withOption...),
		"a response":         append([]byte{overUDP}, answer(t, msg, nil)...),
		"half a query":       append([]byte{overUDP}, msg[:20]...),
		"a query for CHAOS":  append([]byte{overUDP}, chaos(t)...),
		"a header alone":     append([]byte{overUDP}, msg[:12]...),
	} {
		if _, _, err := decodeRequest(req); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: taken", why)
		}
	}
	if _, err := encodeRequest(false, make([]byte, maxQuery+1)); err == nil {
		t.Error("a request over the limit was built")
	}
	if _, err := encodeRequest(false, nil); err == nil {
		t.Error("an empty request was built")
	}
}

func chaos(t *testing.T) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("version.bind."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassCHAOS})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRepliesAreAnAnswerOrFailure(t *testing.T) {
	if got, err := decodeReply(encodeReply([]byte("answer"))); err != nil || string(got) != "answer" {
		t.Errorf("an answer read back as %q, %v", got, err)
	}
	if _, err := decodeReply(encodeReply(nil)); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("failure read back as %v", err)
	}
	for why, reply := range map[string][]byte{
		"nothing":            nil,
		"A alone":            {answered},
		"F with data":        {failed, 1},
		"another first byte": {'X', 1, 2},
		"too long":           append([]byte{answered}, make([]byte, maxReply)...),
	} {
		if _, err := decodeReply(reply); !errors.Is(err, ErrReply) {
			t.Errorf("%s: %v", why, err)
		}
	}
}

func TestOnlyPlainResolversAreTaken(t *testing.T) {
	for _, s := range []string{"127.0.0.53:53", "127.0.0.54:53", "192.0.2.1:53", "[2001:db8::1]:53", "10.0.0.1:5353"} {
		if !ValidUpstream(netip.MustParseAddrPort(s)) {
			t.Errorf("%s refused", s)
		}
	}
	for _, s := range []string{"0.0.0.0:53", "[::]:53", "127.0.0.53:0", "224.0.0.251:53", "[ff02::fb]:53", "[fe80::1%eth0]:53", "[::ffff:127.0.0.53]:53"} {
		if ValidUpstream(netip.MustParseAddrPort(s)) {
			t.Errorf("%s taken", s)
		}
	}
	if ValidUpstream(netip.AddrPort{}) {
		t.Error("no address taken")
	}
	ok := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")}
	for why, cfg := range map[string]Config{
		"root as the peer": {BortedUID: 0, Upstreams: ok},
		"no resolver":      {BortedUID: 991},
		"four resolvers": {BortedUID: 991, Upstreams: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53"),
			netip.MustParseAddrPort("192.0.2.2:53"), netip.MustParseAddrPort("192.0.2.3:53"), netip.MustParseAddrPort("192.0.2.4:53")}},
		"one twice":     {BortedUID: 991, Upstreams: append(append([]netip.AddrPort(nil), ok...), ok...)},
		"every address": {BortedUID: 991, Upstreams: []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")}},
	} {
		if err := cfg.check(); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: taken", why)
		}
	}
	if err := (Config{BortedUID: 991, Upstreams: ok}).check(); err != nil {
		t.Error(err)
	}
}

// resolver is a fake resolver on loopback, over UDP and TCP, that answers
// with reply.
type resolver struct {
	udp   *net.UDPConn
	tcp   *net.TCPListener
	mu    sync.Mutex
	seen  [][]byte
	reply func(query []byte) [][]byte // the datagrams or messages to send back
	short int                         // bytes a TCP message is cut short of its length
}

func newResolver(t *testing.T, reply func([]byte) [][]byte) *resolver {
	t.Helper()
	r := &resolver{reply: reply}
	// One port for both, as a resolver has. Windows reserves wide ranges of
	// both (Hyper-V does), and hands out ports in order, so a port's twin
	// over the other protocol can be refused many times running. The tries
	// take turns at which protocol picks the port.
	loopback := net.IPv4(127, 0, 0, 1)
	for i := range 100 {
		var udp *net.UDPConn
		var tcp *net.TCPListener
		var err error
		if i%2 == 0 {
			if tcp, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback}); err != nil {
				t.Fatal(err)
			}
			udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: loopback, Port: tcp.Addr().(*net.TCPAddr).Port})
		} else {
			if udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: loopback}); err != nil {
				t.Fatal(err)
			}
			tcp, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback, Port: udp.LocalAddr().(*net.UDPAddr).Port})
		}
		if err == nil {
			r.udp, r.tcp = udp, tcp
			break
		}
		if tcp != nil {
			_ = tcp.Close()
		}
		if udp != nil {
			_ = udp.Close()
		}
	}
	if r.udp == nil {
		t.Fatal("no loopback port was free over both UDP and TCP")
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := r.udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			for _, out := range r.answer(buf[:n]) {
				_, _ = r.udp.WriteToUDPAddrPort(out, from)
			}
		}
	})
	wg.Go(func() {
		for {
			c, err := r.tcp.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				for _, out := range r.answer(msg) {
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out[:len(out)-r.short]...))
				}
			})
		}
	})
	t.Cleanup(func() {
		_, _ = r.udp.Close(), r.tcp.Close()
		wg.Wait()
	})
	return r
}

func (r *resolver) answer(msg []byte) [][]byte {
	r.mu.Lock()
	r.seen = append(r.seen, append([]byte(nil), msg...))
	r.mu.Unlock()
	return r.reply(msg)
}

func (r *resolver) addr() netip.AddrPort { return r.udp.LocalAddr().(*net.UDPAddr).AddrPort() }

func (r *resolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

// silent is an address where nothing answers: a UDP socket that reads
// nothing, so a query waits for the try to end.
func silent(t *testing.T) netip.AddrPort {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func fixedIDs(ids ...uint16) func() uint16 {
	var i atomic.Int32
	return func() uint16 { return ids[int(i.Add(1)-1)%len(ids)] }
}

func TestExchangeSendsAFreshIDAndPutsTheQuerysBack(t *testing.T) {
	r := newResolver(t, func(q []byte) [][]byte { return [][]byte{answer(t, q, nil)} })
	q, _ := packed(t, 0xd00d, "example.org.", true)
	for _, tcp := range []bool{false, true} {
		x := exchanger{upstreams: []netip.AddrPort{r.addr()}, try: time.Second, newID: fixedIDs(0x0102)}
		out, err := x.exchange(context.Background(), q, tcp)
		if err != nil {
			t.Fatalf("over TCP %v: %v", tcp, err)
		}
		if binary.BigEndian.Uint16(out) != 0xd00d || !q.Answers(0xd00d, out) {
			t.Errorf("over TCP %v: the answer did not get the query's ID back", tcp)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, seen := range r.seen {
		if binary.BigEndian.Uint16(seen) != 0x0102 {
			t.Errorf("the resolver saw ID %#x, not the fresh one", binary.BigEndian.Uint16(seen))
		}
	}
	if a, b := randomID(), randomID(); a == b && randomID() == a {
		t.Error("three random IDs in a row were the same")
	}
}

func TestAskAsksOneServerWithAFreshIDOverWhatItIsTold(t *testing.T) {
	q, _ := packed(t, 0xbeef, "example.org.", true)
	// Over UDP a datagram that is not the answer is passed over; over TCP
	// the one message is the answer or nothing.
	wrongFirst := newResolver(t, func(msg []byte) [][]byte {
		return [][]byte{answer(t, msg, func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.ID ^= 1 }), answer(t, msg, nil)}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	if _, err := Ask(ctx, wrongFirst.addr(), q, false); err != nil {
		t.Errorf("over UDP the answer after another was not taken: %v", err)
	}
	if _, err := Ask(ctx, wrongFirst.addr(), q, true); err == nil {
		t.Error("over TCP a message that is not the answer was taken")
	}
	cancel()

	r := newResolver(t, func(msg []byte) [][]byte { return [][]byte{answer(t, msg, nil)} })
	for _, tcp := range []bool{false, true} {
		before := r.count()
		out, err := Ask(context.Background(), r.addr(), q, tcp)
		if err != nil {
			t.Fatalf("over TCP %v: %v", tcp, err)
		}
		if binary.BigEndian.Uint16(out) != 0xbeef || !q.Answers(0xbeef, out) {
			t.Errorf("over TCP %v: the answer did not get the query's ID back", tcp)
		}
		if r.count() != before+1 {
			t.Errorf("over TCP %v: the server was asked %d times", tcp, r.count()-before)
		}
	}
	r.mu.Lock()
	if a, b := binary.BigEndian.Uint16(r.seen[0]), binary.BigEndian.Uint16(r.seen[1]); a == 0xbeef || b == 0xbeef {
		t.Error("the query's own ID left the gate")
	}
	r.mu.Unlock()

	// A server that does not answer ends the try at the context's end.
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Ask(ctx, silent(t), q, false); err == nil {
		t.Error("a silent server answered")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("the try outlived its context: %v", time.Since(start))
	}
	if _, err := Ask(context.Background(), r.addr(), dnswire.Query{}, false); err == nil {
		t.Error("a query with no question was sent")
	}
}

func TestExchangeTakesOnlyTheAnswerToItsQuestion(t *testing.T) {
	q, _ := packed(t, 7, "example.org.", false)
	r := newResolver(t, func(msg []byte) [][]byte {
		return [][]byte{
			answer(t, msg, func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.ID ^= 1 }),
			answer(t, msg, func(_ *dnsmessage.Header, q *dnsmessage.Question) { q.Name = dnsmessage.MustNewName("example.com.") }),
			answer(t, msg, func(_ *dnsmessage.Header, q *dnsmessage.Question) { q.Type = dnsmessage.TypeAAAA }),
			answer(t, msg, func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.Response = false }),
			append(answer(t, msg, nil), make([]byte, dnswire.MinUDP)...), // longer than was offered
			answer(t, msg, nil),
		}
	})
	x := exchanger{upstreams: []netip.AddrPort{r.addr()}, try: 2 * time.Second, newID: fixedIDs(0x0a0a)}
	out, err := x.exchange(context.Background(), q, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, func() []byte { a := answer(t, mustPack(t, q, 7), nil); return a }()) {
		t.Errorf("took %x", out)
	}

	wrongOnly := newResolver(t, func(msg []byte) [][]byte {
		return [][]byte{answer(t, msg, func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.ID ^= 1 })}
	})
	for _, tcp := range []bool{false, true} {
		x := exchanger{upstreams: []netip.AddrPort{wrongOnly.addr()}, try: 300 * time.Millisecond, newID: randomID}
		if _, err := x.exchange(context.Background(), q, tcp); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("over TCP %v: a wrong answer was taken (%v)", tcp, err)
		}
	}
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func mustPack(t *testing.T, q dnswire.Query, id uint16) []byte {
	out, err := q.Pack(id)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExchangeMovesToTheNextResolver(t *testing.T) {
	q, _ := packed(t, 9, "example.org.", false)
	good := newResolver(t, func(msg []byte) [][]byte { return [][]byte{answer(t, msg, nil)} })
	x := exchanger{upstreams: []netip.AddrPort{silent(t), good.addr()}, try: 300 * time.Millisecond, newID: randomID}
	start := time.Now()
	if _, err := x.exchange(context.Background(), q, false); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("moving on took %v", time.Since(start))
	}
	x = exchanger{upstreams: []netip.AddrPort{silent(t), silent(t)}, try: 200 * time.Millisecond, newID: randomID}
	if _, err := x.exchange(context.Background(), q, false); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("no resolver answered, yet: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	x = exchanger{upstreams: []netip.AddrPort{good.addr()}, try: time.Second, newID: randomID}
	if _, err := x.exchange(ctx, q, false); err == nil {
		t.Error("an exchange ran after its context ended")
	}
}

func TestExchangeOverTCPRefusesAMessageCutShort(t *testing.T) {
	q, _ := packed(t, 9, "example.org.", false)
	r := newResolver(t, func(msg []byte) [][]byte { return [][]byte{answer(t, msg, nil)} })
	r.short = 3
	x := exchanger{upstreams: []netip.AddrPort{r.addr()}, try: 500 * time.Millisecond, newID: randomID}
	if _, err := x.exchange(context.Background(), q, true); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a cut answer was taken: %v", err)
	}
}

// fakeConn is a packetConn that holds one request and records the reply.
type fakeConn struct {
	in     []byte
	err    error
	out    [][]byte
	closed bool
}

func (f *fakeConn) readPacket(limit int, _ time.Time) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	if len(f.in) > limit {
		return nil, errRefusedPacket
	}
	return f.in, nil
}

func (f *fakeConn) writePacket(b []byte, _ time.Time) error {
	f.out = append(f.out, append([]byte(nil), b...))
	return nil
}

func (f *fakeConn) Close() error { f.closed = true; return nil }

func TestServeConnAnswersOneWellFormedRequest(t *testing.T) {
	q, msg := packed(t, 0x2222, "example.org.", false)
	r := newResolver(t, func(m []byte) [][]byte { return [][]byte{answer(t, m, nil)} })
	x := exchanger{upstreams: []netip.AddrPort{r.addr()}, try: time.Second, newID: randomID}
	req, _ := encodeRequest(false, msg)
	c := &fakeConn{in: req}
	serveConn(context.Background(), c, x, discard())
	if !c.closed || len(c.out) != 1 || c.out[0][0] != answered || !q.Answers(0x2222, c.out[0][1:]) {
		t.Fatalf("replied %x", c.out)
	}

	none := exchanger{upstreams: []netip.AddrPort{silent(t)}, try: 100 * time.Millisecond, newID: randomID}
	c = &fakeConn{in: req}
	serveConn(context.Background(), c, none, discard())
	if len(c.out) != 1 || !bytes.Equal(c.out[0], []byte{failed}) {
		t.Errorf("with no answer, replied %x", c.out)
	}

	before := r.count()
	for why, conn := range map[string]*fakeConn{
		"a malformed request": {in: append([]byte{overUDP}, msg[:15]...)},
		"a refused packet":    {err: errRefusedPacket},
		"a peer that left":    {err: io.EOF},
		"a request too long":  {in: append(req, make([]byte, maxRequest)...)},
	} {
		serveConn(context.Background(), conn, x, discard())
		if len(conn.out) != 0 || !conn.closed {
			t.Errorf("%s: replied %x, closed %v", why, conn.out, conn.closed)
		}
	}
	if r.count() != before {
		t.Error("a refused request reached the resolver")
	}
}
