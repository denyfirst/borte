package proxy

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/proxywire"
)

const (
	// askAgain is how often borte-netd is asked about the requests still
	// running: often enough that one whose access ended is over within a
	// second, the answer's time included.
	askAgain = 750 * time.Millisecond
	// maxRunning is the most requests one device may have on their way to
	// apps at once. Each holds a connection to an app.
	maxRunning = 512
)

// app is what a request holds on to while it runs: the web place, where its
// app is and what the app is held to. When any of it changes, the request
// is over.
type app struct {
	number uint32
	label  string
	at     netip.AddrPort
	tls    bool
	cert   appcert.Cert
}

func appOf(pl proxywire.Place) app {
	return app{number: pl.Number, label: pl.Label, at: pl.App, tls: pl.TLS, cert: pl.Cert}
}

// pass is one device at one app: what borte-netd is asked about.
type pass struct {
	device netip.Addr
	app    app
}

// group is every request running under one pass. Its context ends when
// access does, with over as its cause.
type group struct {
	ctx  context.Context
	end  context.CancelCauseFunc
	n    int
	left chan struct{} // closed as the last request leaves
}

// over is why requests end before the app is done: the state the device is
// in now.
type over struct{ state state }

func (o over) Error() string { return "access ended: " + string(o.state) }

// requests is every request on its way to an app or back. While a pass has
// one, borte-netd is asked about it again and again, once for all of them.
type requests struct {
	still func(pass) state // opens, or what the device gets instead
	mu    sync.Mutex
	ended bool
	by    map[netip.Addr]int // requests, by device
	pass  map[pass]*group
	all   sync.WaitGroup // the requests and the questions about them
}

func newRequests(still func(pass) state) *requests {
	return &requests{still: still, by: map[netip.Addr]int{}, pass: map[pass]*group{}}
}

// join counts one more request under p, or returns nil when the device has
// too many or borte-proxy is stopping.
func (r *requests) join(p pass) *group {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended || r.by[p.device] == maxRunning {
		return nil
	}
	g := r.pass[p]
	if g == nil {
		g = &group{left: make(chan struct{})}
		g.ctx, g.end = context.WithCancelCause(context.Background())
		r.pass[p] = g
		r.all.Go(func() { r.watch(p, g) })
	}
	g.n++
	r.by[p.device]++
	r.all.Add(1)
	return g
}

// leave counts a request that joined g under p out.
func (r *requests) leave(p pass, g *group) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.by[p.device]--; r.by[p.device] == 0 {
		delete(r.by, p.device)
	}
	if g.n--; g.n == 0 {
		if r.pass[p] == g {
			delete(r.pass, p)
		}
		close(g.left)
	}
	r.all.Done()
}

// watch asks about p until its last request leaves, and ends them all at the
// first answer that is not yes. A request that comes later is asked about
// anew, in a group of its own.
func (r *requests) watch(p pass, g *group) {
	defer g.end(nil)
	again := time.NewTicker(askAgain)
	defer again.Stop()
	for {
		select {
		case <-g.left:
			return
		case <-again.C:
		}
		if st := r.still(p); st != opens {
			r.mu.Lock()
			if r.pass[p] == g {
				delete(r.pass, p)
			}
			r.mu.Unlock()
			g.end(over{st})
			return
		}
	}
}

// stop ends every request still running and waits for them, no longer than
// ctx lasts. None joins after it.
func (r *requests) stop(ctx context.Context) {
	r.mu.Lock()
	r.ended = true
	for _, g := range r.pass {
		g.end(over{stalled})
	}
	r.mu.Unlock()
	gone := make(chan struct{})
	go func() { r.all.Wait(); close(gone) }()
	select {
	case <-gone:
	case <-ctx.Done():
	}
}
