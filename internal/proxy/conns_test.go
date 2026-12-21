package proxy

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"github.com/denyfirst/borte/internal/proxywire"
)

// from is a connection from an address, and queue a listener that hands
// out connections.
type from struct {
	net.Conn
	addr   string
	closed bool
}

type fromAddr string

func (fromAddr) Network() string  { return "tcp" }
func (a fromAddr) String() string { return string(a) }

func (f *from) RemoteAddr() net.Addr        { return fromAddr(f.addr) }
func (f *from) Close() error                { f.closed = true; return nil }
func (f *from) Read(b []byte) (int, error)  { return min(len(b), 3), nil }
func (f *from) Write(b []byte) (int, error) { return len(b), nil }

type queue struct {
	net.Listener
	next []*from
}

func (q *queue) Accept() (net.Conn, error) {
	if len(q.next) == 0 {
		return nil, io.EOF
	}
	c := q.next[0]
	q.next = q.next[1:]
	return c, nil
}

// A device holds 64 connections at most, over both listeners, and all
// devices 2,048: one more is closed at once, and the next is taken once
// another ends.
func TestADeviceHoldsOnlySoManyConnections(t *testing.T) {
	if maxPerDevice != 64 || maxOpen != 2048 {
		t.Fatalf("%d and %d", maxPerDevice, maxOpen)
	}
	q := &queue{}
	count := newOpen()
	log := slog.New(slog.DiscardHandler)
	https, plain := &listener{q, count, log}, &listener{q, count, log}
	dial := func(ln *listener, addr string) (*from, net.Conn) {
		t.Helper()
		f := &from{addr: addr}
		q.next = []*from{f}
		c, err := ln.Accept()
		if err != nil {
			c = nil
		}
		if (c == nil) != f.closed {
			t.Fatalf("%s: taken %v, closed %v", addr, c != nil, f.closed)
		}
		return f, c
	}
	var mine []net.Conn
	for i := range maxPerDevice {
		ln := https
		if i%2 == 1 {
			ln = plain
		}
		// Every other one in the form a dual-stack listener gives IPv4.
		addr := "10.77.0.14:%d"
		if i%3 == 0 {
			addr = "[::ffff:10.77.0.14]:%d"
		}
		_, c := dial(ln, fmt.Sprintf(addr, 50000+i))
		if c == nil {
			t.Fatalf("connection %d was refused", i+1)
		}
		mine = append(mine, c)
	}
	for _, ln := range []*listener{https, plain} {
		if _, c := dial(ln, "10.77.0.14:60000"); c != nil {
			t.Fatal("a 65th connection was taken")
		}
	}
	if _, c := dial(https, "10.77.0.15:60000"); c == nil {
		t.Fatal("another device was refused")
	}
	// Closing twice frees one place, not two.
	_, _ = mine[0].Close(), mine[0].Close()
	if _, c := dial(https, "10.77.0.14:60001"); c == nil {
		t.Fatal("no place after one ended")
	}
	if _, c := dial(https, "10.77.0.14:60002"); c != nil {
		t.Fatal("two places after one ended")
	}
	if _, c := dial(https, "not an address"); c != nil {
		t.Fatal("a connection from no device was taken")
	}

	count = newOpen()
	https = &listener{q, count, log}
	base := netip.MustParseAddr("10.80.0.0").As4()
	addr := func(n int) string {
		a := base
		a[2], a[3] = byte(n>>8), byte(n)
		return netip.AddrPortFrom(netip.AddrFrom4(a), 50000).String()
	}
	var last net.Conn
	for n := range maxOpen {
		if _, last = dial(https, addr(n)); last == nil {
			t.Fatalf("connection %d in all was refused", n+1)
		}
	}
	if _, c := dial(https, addr(maxOpen)); c != nil {
		t.Fatal("one over the limit for all was taken")
	}
	_ = last.Close()
	if _, c := dial(https, addr(maxOpen)); c == nil {
		t.Fatal("no place after one ended")
	}
	if len(count.by) != maxOpen {
		t.Errorf("%d devices counted, want %d", len(count.by), maxOpen)
	}
}

// What is asked about a name no place has is asked under a number no place
// has, whatever numbers they have.
func TestTheNumberForNoPlaceIsNoPlaces(t *testing.T) {
	p := NewPlaces()
	for v, numbers := range [][]uint32{{}, {1}, {1, 2, 3, 5}, {2}, {4294967295}, {}} {
		var table []proxywire.Place
		for _, n := range numbers {
			table = append(table, place(n, fmt.Sprintf("p%d", n), own))
		}
		send(p, uint64(v+1), table)
		pl, ok := p.Place("nothing")
		if ok || pl != (proxywire.Place{Number: pl.Number}) || pl.Number == 0 {
			t.Fatalf("%v: %+v, %v", numbers, pl, ok)
		}
		for _, n := range numbers {
			if n == pl.Number {
				t.Errorf("%v: %d is a place's", numbers, n)
			}
			if got, ok := p.Place(fmt.Sprintf("p%d", n)); !ok || got.Number != n {
				t.Errorf("%v: %d is not served", numbers, n)
			}
		}
	}
}
