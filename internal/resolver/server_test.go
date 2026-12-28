package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/dnswire"
)

// loopNames are names on loopback, so a test's sockets are devices.
var loopNames = Names{
	Name:   "gate.borte.test",
	Block:  netip.MustParsePrefix("127.0.0.0/24"),
	Pages:  netip.MustParseAddr("127.0.0.1"),
	Admin:  netip.MustParseAddr("127.0.0.2"),
	Places: netip.MustParseAddr("127.0.0.3"),
}

// fakeLookup records what is passed on and answers with answer.
type fakeLookup struct {
	mu     sync.Mutex
	got    [][]byte
	tcp    []bool
	answer func(query []byte) ([]byte, error)
	hold   chan struct{} // when set, Look waits for it to close
}

func (f *fakeLookup) Look(ctx context.Context, tcp bool, query []byte) ([]byte, error) {
	f.mu.Lock()
	f.got = append(f.got, append([]byte(nil), query...))
	f.tcp = append(f.tcp, tcp)
	hold := f.hold
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.answer(query)
}

func (f *fakeLookup) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

// answerWith answers a query with the given addresses and texts.
func answerWith(t testing.TB, records ...any) func([]byte) ([]byte, error) {
	return func(query []byte) ([]byte, error) {
		q, err := dnswire.Parse(query)
		if err != nil {
			t.Error("the lookup got a query it cannot read")
			return nil, err
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(q.Question)
		_ = b.StartAnswers()
		rh := dnsmessage.ResourceHeader{Name: q.Question.Name, Class: dnsmessage.ClassINET, TTL: 300}
		for _, r := range records {
			switch r := r.(type) {
			case netip.Addr:
				_ = b.AResource(rh, dnsmessage.AResource{A: r.As4()})
			case string:
				_ = b.TXTResource(rh, dnsmessage.TXTResource{TXT: []string{r}})
			}
		}
		return b.Finish()
	}
}

type testServer struct {
	srv    *Server
	lookup *fakeLookup
	udp    *net.UDPConn
	tcp    *net.TCPListener
	admin  atomic.Bool
	mu     sync.Mutex
	asked  []netip.Addr // the devices the server told of, in order
}

// serve runs a Server on loopback for names, over UDP and TCP.
func serve(t *testing.T, names Names, lookup *fakeLookup) *testServer {
	t.Helper()
	ts := &testServer{lookup: lookup}
	srv, err := New(Config{Names: names, Lookup: lookup, IsAdmin: func(netip.Addr) bool { return ts.admin.Load() }, Asked: func(from netip.Addr) {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		ts.asked = append(ts.asked, from)
	}})
	if err != nil {
		t.Fatal(err)
	}
	ts.srv = srv
	if ts.udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	if ts.tcp, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := srv.ServeUDP(ctx, ts.udp); err != nil {
			t.Errorf("ServeUDP: %v", err)
		}
	})
	wg.Go(func() {
		if err := srv.ServeTCP(ctx, ts.tcp); err != nil {
			t.Errorf("ServeTCP: %v", err)
		}
	})
	t.Cleanup(func() {
		if lookup.hold != nil {
			select {
			case <-lookup.hold:
			default:
				close(lookup.hold)
			}
		}
		cancel()
		wg.Wait()
	})
	return ts
}

// query builds a query with id for name and type.
func query(t testing.TB, id uint16, name string, typ dnsmessage.Type, edns bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
	if edns {
		_ = b.StartAdditionals()
		var rh dnsmessage.ResourceHeader
		_ = rh.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
		_ = b.OPTResource(rh, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 10, Data: []byte("cookie!!")}}})
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// udpAsk sends msg over UDP and returns the answer, or nil when none comes
// within wait.
func (ts *testServer) udpAsk(t *testing.T, msg []byte, wait time.Duration) []byte {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, ts.udp.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 65536)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func (ts *testServer) dialTCP(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp4", ts.tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// tcpAsk sends msg framed on c and returns the answer, or the error that
// ended the connection.
func tcpAsk(c net.Conn, msg []byte) ([]byte, error) {
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	if _, err := c.Write(append(framed, msg...)); err != nil {
		return nil, err
	}
	return tcpRead(c)
}

func tcpRead(c net.Conn) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	out := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(c, out)
	return out, err
}

func rcodeOf(t *testing.T, msg []byte) dnsmessage.RCode {
	t.Helper()
	h, _ := read(t, msg)
	return h.RCode
}

func TestServerAnswersBortesNamesItself(t *testing.T) {
	ts := serve(t, loopNames, &fakeLookup{answer: answerWith(t)})
	if _, addrs := read(t, ts.udpAsk(t, query(t, 1, "gate.borte.test.", dnsmessage.TypeA, false), 5*time.Second)); len(addrs) != 1 || addrs[0] != loopNames.Pages {
		t.Errorf("the pages' name led to %v", addrs)
	}
	ts.admin.Store(true)
	if _, addrs := read(t, ts.udpAsk(t, query(t, 2, "gate.borte.test.", dnsmessage.TypeA, false), 5*time.Second)); len(addrs) != 1 || addrs[0] != loopNames.Admin {
		t.Errorf("the pages' name led an admin device to %v", addrs)
	}
	out, err := tcpAsk(ts.dialTCP(t), query(t, 3, "wiki.gate.borte.test.", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, addrs := read(t, out); len(addrs) != 1 || addrs[0] != loopNames.Places {
		t.Errorf("a place's name over TCP led to %v", addrs)
	}
	if ts.lookup.count() != 0 {
		t.Error("Borte's own names were passed on")
	}
}

// What a device asks elsewhere is nobody's business: the server tells that a
// device asked only when it asked for one of the gate's own names, and then
// not which one.
func TestServerTellsOnlyWhoAskedForAnOwnName(t *testing.T) {
	ts := serve(t, loopNames, &fakeLookup{answer: answerWith(t, netip.MustParseAddr("192.0.2.7"))})
	from, c := netip.MustParseAddr("127.0.0.1"), ts.dialTCP(t)
	own := loopNames.Name + "."
	for i, tc := range []struct {
		name string
		typ  dnsmessage.Type
		told bool
	}{
		{"example.org.", dnsmessage.TypeA, false},
		{own + "example.", dnsmessage.TypeA, false},
		{"x" + own, dnsmessage.TypeA, false},
		{"localhost.", dnsmessage.TypeA, false},
		{own, dnsmessage.TypeA, true},
		{"wiki." + own, dnsmessage.TypeA, true},
		{"none." + strings.ToUpper(own), dnsmessage.TypeAAAA, true},
		{own, dnsmessage.TypeHTTPS, true},
	} {
		for _, over := range []string{"UDP", "TCP"} {
			msg := query(t, uint16(i+1), tc.name, tc.typ, false)
			var out []byte
			if over == "UDP" {
				out = ts.udpAsk(t, msg, 5*time.Second)
			} else {
				out, _ = tcpAsk(c, msg)
			}
			if out == nil {
				t.Fatalf("%s over %s: no answer", tc.name, over)
			}
			ts.mu.Lock()
			got := ts.asked
			ts.asked = nil
			ts.mu.Unlock()
			if told := len(got) == 1 && got[0] == from; told != tc.told || len(got) > 1 {
				t.Errorf("%s %v over %s: told of %v", tc.name, tc.typ, over, got)
			}
		}
	}
	// Neither a query it cannot read nor one from outside the block counts.
	ctx := context.Background()
	whole := query(t, 9, own, dnsmessage.TypeA, false)
	ts.srv.answer(ctx, from, whole[:len(whole)-3], false)
	outside := serve(t, Names{Name: loopNames.Name, Block: netip.MustParsePrefix("10.77.0.0/24"), Pages: netip.MustParseAddr("10.77.0.1"),
		Admin: netip.MustParseAddr("10.77.0.2"), Places: netip.MustParseAddr("10.77.0.3")}, &fakeLookup{answer: answerWith(t)})
	if out := outside.udpAsk(t, whole, 300*time.Millisecond); out != nil {
		t.Fatal("someone outside the block got an answer")
	}
	for _, s := range []*testServer{ts, outside} {
		s.mu.Lock()
		if len(s.asked) != 0 {
			t.Errorf("told of %v", s.asked)
		}
		s.mu.Unlock()
	}
}

func TestServerPassesOnOnlyTheRebuiltQuery(t *testing.T) {
	outside := netip.MustParseAddr("192.0.2.7")
	ts := serve(t, loopNames, &fakeLookup{answer: answerWith(t, outside)})
	device := query(t, 0x5151, "Example.org.", dnsmessage.TypeA, true)
	out := ts.udpAsk(t, device, 5*time.Second)
	h, addrs := read(t, out)
	if h.ID != 0x5151 || len(addrs) != 1 || addrs[0] != outside {
		t.Fatalf("got %+v %v", h, addrs)
	}
	c := ts.dialTCP(t)
	for id := range uint16(2) {
		if out, err := tcpAsk(c, query(t, 0x6000+id, "example.org.", dnsmessage.TypeA, false)); err != nil || rcodeOf(t, out) != dnsmessage.RCodeSuccess {
			t.Fatalf("query %d on one connection: %v", id, err)
		}
	}
	q, _ := dnswire.Parse(device)
	want, _ := q.Pack(0x5151)
	ts.lookup.mu.Lock()
	defer ts.lookup.mu.Unlock()
	if len(ts.lookup.got) != 3 || !bytes.Equal(ts.lookup.got[0], want) || ts.lookup.tcp[0] || !ts.lookup.tcp[1] || !ts.lookup.tcp[2] {
		t.Errorf("passed on %x over TCP %v", ts.lookup.got, ts.lookup.tcp)
	}
	if bytes.Contains(ts.lookup.got[0], []byte("cookie!!")) {
		t.Error("the device's cookie was passed on")
	}
}

func TestServerFailsWhatCannotBeAnswered(t *testing.T) {
	for why, answer := range map[string]func([]byte) ([]byte, error){
		"an address inside the gate": answerWith(t, netip.MustParseAddr("127.0.0.2")),
		"no resolver answered":       func([]byte) ([]byte, error) { return nil, errors.New("none") },
		"an answer with another ID": func(q []byte) ([]byte, error) {
			out, err := answerWith(t)(q)
			out[0] ^= 0xff
			return out, err
		},
		"an answer to another question": func([]byte) ([]byte, error) {
			return answerWith(t)(query(t, 0x5151, "example.com.", dnsmessage.TypeA, false))
		},
	} {
		ts := serve(t, loopNames, &fakeLookup{answer: answer})
		out := ts.udpAsk(t, query(t, 0x5151, "example.org.", dnsmessage.TypeA, false), 5*time.Second)
		if h, addrs := read(t, out); h.RCode != dnsmessage.RCodeServerFailure || len(addrs) != 0 || h.ID != 0x5151 {
			t.Errorf("%s: got %v %v", why, h.RCode, addrs)
		}
	}
}

func TestServerSendsLongAnswersToTCP(t *testing.T) {
	ts := serve(t, loopNames, &fakeLookup{answer: answerWith(t, strings.Repeat("x", 250), strings.Repeat("y", 250), "z")})
	h, _ := read(t, ts.udpAsk(t, query(t, 7, "example.org.", dnsmessage.TypeTXT, false), 5*time.Second))
	if !h.Truncated {
		t.Error("a long answer over UDP was not truncated")
	}
	out, err := tcpAsk(ts.dialTCP(t), query(t, 8, "example.org.", dnsmessage.TypeTXT, false))
	if err != nil || len(out) <= dnswire.MinUDP {
		t.Errorf("the long answer over TCP: %d bytes, %v", len(out), err)
	}
}

func TestServerIgnoresAnyoneOutsideTheBlock(t *testing.T) {
	names := testNames // 10.229.120.0/24, which loopback is not in
	lookup := &fakeLookup{answer: answerWith(t)}
	ts := serve(t, names, lookup)
	if out := ts.udpAsk(t, query(t, 1, "gate.borte.test.", dnsmessage.TypeA, false), 300*time.Millisecond); out != nil {
		t.Error("a query from outside the block was answered over UDP")
	}
	c := ts.dialTCP(t)
	if _, err := tcpAsk(c, query(t, 2, "example.org.", dnsmessage.TypeA, false)); err == nil {
		t.Error("a query from outside the block was answered over TCP")
	}
	if lookup.count() != 0 {
		t.Error("a query from outside the block was passed on")
	}
}

func TestServerEndsTCPConnectionsThatMisbehave(t *testing.T) {
	ts := serve(t, loopNames, &fakeLookup{answer: answerWith(t)})
	response := query(t, 1, "example.org.", dnsmessage.TypeA, false)
	response[2] |= 0x80
	for why, framed := range map[string][]byte{
		"an empty message":        {0, 0},
		"a message over MaxQuery": binary.BigEndian.AppendUint16(nil, dnswire.MaxQuery+1),
		"a response":              append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...),
	} {
		c := ts.dialTCP(t)
		if _, err := c.Write(framed); err != nil {
			t.Fatal(err)
		}
		var timeout net.Error
		if _, err := tcpRead(c); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Errorf("%s: the connection stayed open (%v)", why, err)
		}
	}
}

func TestServerClosesIdleTCPConnections(t *testing.T) {
	idleTimeout = 200 * time.Millisecond
	t.Cleanup(func() { idleTimeout = 10 * time.Second })
	ts := serve(t, loopNames, &fakeLookup{answer: answerWith(t)})
	c := ts.dialTCP(t)
	if _, err := c.Write([]byte{0}); err != nil { // half a length, then nothing
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := tcpRead(c); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("an idle connection stayed open: %v after %v", err, time.Since(start))
	}
}

func TestServerLimitsEachDevicesTCPConnections(t *testing.T) {
	ts := serve(t, loopNames, &fakeLookup{answer: answerWith(t)})
	for i := range maxConnsEach {
		if _, err := tcpAsk(ts.dialTCP(t), query(t, uint16(i), "gate.borte.test.", dnsmessage.TypeA, false)); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	if _, err := tcpAsk(ts.dialTCP(t), query(t, 9, "gate.borte.test.", dnsmessage.TypeA, false)); err == nil {
		t.Error("a connection over the device's limit was answered")
	}
}

func TestServerLimitsEachDevicesQueriesInFlight(t *testing.T) {
	lookup := &fakeLookup{answer: answerWith(t), hold: make(chan struct{})}
	ts := serve(t, loopNames, lookup)
	c, err := net.DialUDP("udp4", nil, ts.udp.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range maxPassingEach {
		if _, err := c.Write(query(t, uint16(i), "example.org.", dnsmessage.TypeA, false)); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); lookup.count() < maxPassingEach; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("only %d queries reached the lookup", lookup.count())
		}
	}
	if _, err := c.Write(query(t, 999, "example.org.", dnsmessage.TypeA, false)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := read(t, buf[:n]); h.ID != 999 || h.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("the query over the limit got %+v", h)
	}
	if lookup.count() != maxPassingEach {
		t.Errorf("%d queries were passed on", lookup.count())
	}
	close(lookup.hold)
	for range maxPassingEach {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if rcodeOf(t, buf[:n]) != dnsmessage.RCodeSuccess {
			t.Error("a held query was not answered once released")
		}
	}
}

func TestQuotaCountsEachDeviceAndAll(t *testing.T) {
	a, b, c := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	q := newQuota(3, 2)
	first, second, third := q.take(a), q.take(a), q.take(a)
	if !first || !second || third {
		t.Fatal("the limit for each is not held")
	}
	if !q.take(b) || q.take(c) {
		t.Fatal("the limit in all is not held")
	}
	q.give(a)
	if !q.take(c) {
		t.Fatal("a returned claim was not freed")
	}
	q.give(netip.MustParseAddr("10.0.0.9")) // never claimed: nothing changes
	if q.take(c) || q.used != 3 {
		t.Fatalf("giving back what was never taken freed a claim (%d used)", q.used)
	}
	for _, x := range []netip.Addr{a, b, c} {
		q.give(x)
	}
	if q.used != 0 || len(q.by) != 0 {
		t.Errorf("after all were given back: %d used, %v", q.used, q.by)
	}
}

func TestNewRefusesAnIncompleteConfig(t *testing.T) {
	isAdmin, asked := func(netip.Addr) bool { return false }, func(netip.Addr) {}
	lookup := &fakeLookup{}
	bad := loopNames
	bad.Admin = bad.Pages
	for why, cfg := range map[string]Config{
		"no admin test":     {Names: loopNames, Lookup: lookup, Asked: asked},
		"no lookup":         {Names: loopNames, IsAdmin: isAdmin, Asked: asked},
		"nobody told of it": {Names: loopNames, IsAdmin: isAdmin, Lookup: lookup},
		"bad names":         {Names: bad, IsAdmin: isAdmin, Lookup: lookup, Asked: asked},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", why, err)
		}
	}
	srv, err := New(Config{Names: loopNames, IsAdmin: isAdmin, Lookup: lookup, Asked: asked})
	if err != nil {
		t.Fatal(err)
	}
	if srv.ServeUDP(context.Background(), nil) == nil || srv.ServeTCP(context.Background(), nil) == nil {
		t.Error("serving no socket was taken")
	}
}
