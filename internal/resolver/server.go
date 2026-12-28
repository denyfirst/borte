package resolver

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/dnswire"
)

// Lookup passes a query on and returns the answer that came back. tcp says
// whether the device asked over TCP, so a truncated answer over UDP can
// send it there.
type Lookup interface {
	Look(ctx context.Context, tcp bool, query []byte) ([]byte, error)
}

// Config is what a Server answers with.
type Config struct {
	Names   Names
	IsAdmin func(netip.Addr) bool // whether a device is in the admin-device set
	Lookup  Lookup
	// Asked is told that a device asked for one of the gate's own names,
	// and never which one. It is called for each such query, so it returns
	// at once.
	Asked func(netip.Addr)
	Log   *slog.Logger // nil discards
}

// Limits.
const (
	// maxPassing bounds the queries being passed on at once, and
	// maxPassingEach those of one device, so one device cannot take every
	// way out from the others.
	maxPassing     = 256
	maxPassingEach = 32
	// maxConns bounds the TCP connections, and maxConnsEach those of one
	// device.
	maxConns     = 64
	maxConnsEach = 4
	// lookTimeout bounds one query passed on, inside the time a device's
	// own resolver waits.
	lookTimeout = 5 * time.Second
	// writeTimeout bounds writing one answer over TCP.
	writeTimeout = 10 * time.Second
)

// idleTimeout closes a TCP connection that sends no whole query this long.
// Only this package's tests change it.
var idleTimeout = 10 * time.Second

// Server answers devices' queries.
type Server struct {
	table   table
	isAdmin func(netip.Addr) bool
	lookup  Lookup
	asked   func(netip.Addr)
	log     *slog.Logger
	passing *quota
	conns   *quota
}

// New checks cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	t, err := newTable(cfg.Names)
	if err != nil {
		return nil, err
	}
	if cfg.IsAdmin == nil || cfg.Lookup == nil || cfg.Asked == nil {
		return nil, ErrConfig
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	return &Server{
		table: t, isAdmin: cfg.IsAdmin, lookup: cfg.Lookup, asked: cfg.Asked, log: log,
		passing: newQuota(maxPassing, maxPassingEach), conns: newQuota(maxConns, maxConnsEach),
	}, nil
}

// device is the tunnel address a query came from, or false for anyone
// else: systemd lets only devices' addresses reach the sockets, and this
// is the same rule held again.
func (s *Server) device(from netip.Addr) (netip.Addr, bool) {
	from = from.Unmap()
	return from, from.Zone() == "" && s.table.Block.Contains(from)
}

// decide says what to do with a device's query. One for a name of the
// gate's own is answered as any other reply, once Asked was told who sent
// it.
func (s *Server) decide(from netip.Addr, msg []byte) (action, dnswire.Query, []byte) {
	act, q, out := s.table.decide(msg, s.isAdmin(from))
	if act == own {
		s.asked(from)
		act = reply
	}
	return act, q, out
}

// answer returns the answer to msg from a device, or nil for none. A query
// passed on waits for its answer, holding one of the device's passing
// slots; when none is free the device gets SERVFAIL at once.
func (s *Server) answer(ctx context.Context, from netip.Addr, msg []byte, tcp bool) []byte {
	act, q, out := s.decide(from, msg)
	switch act {
	case drop:
		return nil
	case reply:
		return out
	}
	if !s.passing.take(from) {
		return q.Fail()
	}
	defer s.passing.give(from)
	return s.passOn(ctx, q, tcp)
}

// passOn passes q on and returns what the device gets back.
func (s *Server) passOn(ctx context.Context, q dnswire.Query, tcp bool) []byte {
	query, err := q.Pack(q.ID)
	if err != nil {
		return q.Fail()
	}
	ctx, cancel := context.WithTimeout(ctx, lookTimeout)
	defer cancel()
	resp, err := s.lookup.Look(ctx, tcp, query)
	if err != nil {
		return q.Fail()
	}
	out, err := q.Passed(resp, s.table.Block, !tcp)
	if err != nil {
		return q.Fail()
	}
	return out
}

// ServeUDP answers on a UDP socket until ctx ends or the socket fails.
// Each query passed on is answered from a goroutine of its own, so a slow
// resolver never holds up the others.
func (s *Server) ServeUDP(ctx context.Context, conn *net.UDPConn) error {
	if conn == nil {
		return ErrConfig
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var passing sync.WaitGroup
	defer passing.Wait()
	buf := make([]byte, dnswire.MaxQuery+1)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		from, ok := s.device(src.Addr())
		if !ok || n > dnswire.MaxQuery {
			continue
		}
		act, q, out := s.decide(from, buf[:n])
		switch {
		case act == drop:
			continue
		case act == reply:
		case !s.passing.take(from):
			out = q.Fail()
		default:
			passing.Go(func() {
				defer s.passing.give(from)
				if out := s.passOn(ctx, q, false); out != nil {
					_, _ = conn.WriteToUDPAddrPort(out, src)
				}
			})
			continue
		}
		if out != nil {
			_, _ = conn.WriteToUDPAddrPort(out, src)
		}
	}
}

// ServeTCP answers on a TCP listener until ctx ends or the listener fails.
// A connection's queries are answered one after another, each framed by
// its two-byte length (RFC 7766).
func (s *Server) ServeTCP(ctx context.Context, ln *net.TCPListener) error {
	if ln == nil {
		return ErrConfig
	}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var conns sync.WaitGroup
	defer conns.Wait()
	for {
		c, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		from, ok := s.device(addrOf(c.RemoteAddr()))
		if !ok || !s.conns.take(from) {
			_ = c.Close()
			continue
		}
		conns.Go(func() {
			defer s.conns.give(from)
			s.serveConn(ctx, from, c)
		})
	}
}

// serveConn answers one TCP connection until the device leaves, idles, or
// sends something that gets no answer.
func (s *Server) serveConn(ctx context.Context, from netip.Addr, c net.Conn) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	buf := make([]byte, dnswire.MaxQuery)
	for ctx.Err() == nil {
		if c.SetReadDeadline(time.Now().Add(idleTimeout)) != nil {
			return
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n == 0 || n > dnswire.MaxQuery {
			return
		}
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return
		}
		out := s.answer(ctx, from, buf[:n], true)
		if out == nil || len(out) > dnswire.MaxTCP {
			return
		}
		framed := make([]byte, 2+len(out))
		binary.BigEndian.PutUint16(framed, uint16(len(out))) // #nosec G115 -- at most MaxTCP, checked above.
		copy(framed[2:], out)
		if c.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
			return
		}
		if _, err := c.Write(framed); err != nil {
			return
		}
	}
}

// addrOf is a TCP peer's address; anything else has none.
func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort().Addr()
	}
	return netip.Addr{}
}

// quota counts what each device holds, up to a limit in all and a limit
// for each.
type quota struct {
	mu        sync.Mutex
	all, each int
	used      int
	by        map[netip.Addr]int
}

func newQuota(all, each int) *quota {
	return &quota{all: all, each: each, by: make(map[netip.Addr]int)}
}

// take claims one for a device, or reports false when either limit is
// reached.
func (q *quota) take(a netip.Addr) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.used >= q.all || q.by[a] >= q.each {
		return false
	}
	q.used++
	q.by[a]++
	return true
}

// give returns one a device claimed.
func (q *quota) give(a netip.Addr) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.by[a] <= 0 {
		return
	}
	q.used--
	if q.by[a]--; q.by[a] == 0 {
		delete(q.by, a)
	}
}
