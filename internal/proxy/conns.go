package proxy

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Limits on the connections devices hold open, over both listeners.
const (
	maxOpen      = 2048
	maxPerDevice = 64
)

// open counts the connections open: in all, and from each device.
type open struct {
	mu  sync.Mutex
	all int
	by  map[netip.Addr]int
}

func newOpen() *open { return &open{by: map[netip.Addr]int{}} }

// take counts one more from device, or reports that it is one too many.
func (o *open) take(device netip.Addr) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.all == maxOpen || o.by[device] == maxPerDevice {
		return false
	}
	o.all++
	o.by[device]++
	return true
}

func (o *open) leave(device netip.Addr) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.all--
	if o.by[device]--; o.by[device] == 0 {
		delete(o.by, device)
	}
}

// listener takes connections from devices: it closes one over a limit at
// once, and logs every other as it ends.
type listener struct {
	net.Listener
	open *open
	log  *slog.Logger
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		device := deviceOf(c.RemoteAddr().String())
		if !device.IsValid() || !l.open.take(device) {
			l.log.Warn("proxy: refused a connection over the limit", "device", device.String())
			_ = c.Close()
			continue
		}
		return &deviceConn{Conn: c, device: device, began: time.Now(), open: l.open, log: l.log}, nil
	}
}

// deviceOf is the device a connection from addr is from: WireGuard takes a
// device's packets only from its own tunnel address. It is no address for
// one that is not read.
func deviceOf(addr string) netip.Addr {
	at, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.Addr{}
	}
	return at.Addr().Unmap()
}

// deviceConn is one connection from a device. As it ends, the journal gets one
// line of it: the device, the web places, when it began, and the bytes each
// way. A name that is no web place's is left out, since it would show what
// a person typed; so is everything asked for.
type deviceConn struct {
	net.Conn
	device     netip.Addr
	began      time.Time
	read, sent atomic.Int64
	open       *open
	log        *slog.Logger
	ended      sync.Once
	mu         sync.Mutex
	places     []string       // each web place asked for, by its label
	ways       map[string]way // the way to each one's app, by its label
}

// way is one device connection's own way to one place's app.
type way struct {
	to   app
	over *http.Transport
}

// at notes a web place asked for on c.
func (c *deviceConn) at(label string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Contains(c.places, label) {
		c.places = append(c.places, label)
	}
}

// way returns c's own way to a's app, which made makes when c has none or
// the place's app changed. No other device's requests go over it, and no
// other place's.
func (c *deviceConn) way(a app, made func() *http.Transport) *http.Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	had, ok := c.ways[a.label]
	if ok && had.to == a {
		return had.over
	}
	if ok {
		had.over.CloseIdleConnections()
	}
	if c.ways == nil {
		c.ways = map[string]way{}
	}
	c.ways[a.label] = way{a, made()}
	return c.ways[a.label].over
}

func (c *deviceConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

func (c *deviceConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent.Add(int64(n))
	return n, err
}

// cut ends c at once, with a reset, for a device whose access ended. It
// waits for no device that reads nothing, as TLS's own goodbye would, and the
// system drops what the device had yet to take instead of sending it on.
func (c *deviceConn) cut() {
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = c.Close()
}

func (c *deviceConn) Close() error {
	err := c.Conn.Close()
	c.ended.Do(func() {
		c.open.leave(c.device)
		c.mu.Lock()
		for _, w := range c.ways {
			w.over.CloseIdleConnections()
		}
		line := []any{"device", c.device.String(), "began", c.began.UTC().Format(time.RFC3339), "received", c.read.Load(), "sent", c.sent.Load()}
		if len(c.places) != 0 {
			line = append(line, "place", strings.Join(c.places, ","))
		}
		c.mu.Unlock()
		c.log.Info("proxy: a connection ended", line...)
	})
	return err
}
