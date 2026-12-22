package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/proxywire"
)

// flowing is an app with a request of each kind that goes on until its
// connection ends, which gone counts.
func flowing(gone *atomic.Int64) http.HandlerFunc {
	return func(w http.ResponseWriter, q *http.Request) {
		defer gone.Add(1)
		rc := http.NewResponseController(w)
		switch q.URL.Path {
		case "/stream", "/flood":
			tick, part := 20*time.Millisecond, []byte("data\n")
			if q.URL.Path == "/flood" {
				tick, part = 0, make([]byte, 1<<20)
			}
			for q.Context().Err() == nil {
				if _, err := w.Write(part); err != nil || rc.Flush() != nil {
					return
				}
				time.Sleep(tick)
			}
		case "/upload":
			_, _ = io.Copy(io.Discard, q.Body)
		case "/wait":
			<-q.Context().Done()
		case "/ws":
			echo(w, q)
		}
	}
}

// begin starts one kind of request at grafana and returns once it runs, with
// what blocks until the device's side of it is over and says what the
// device got; nil for a device that reads nothing more.
type begin func(t *testing.T, r *running, h2 bool) (over func() string)

const cut = "cut short"

// streams asks for path and reads its beginning.
func streams(path string, reads bool) begin {
	return func(t *testing.T, r *running, h2 bool) func() string {
		c := r.client(t, h2)
		c.Timeout = 0
		res, err := c.Get("https://grafana." + gate + path)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("%s: %v, %v", path, res, err)
		}
		t.Cleanup(func() { _ = res.Body.Close() })
		if _, err := io.ReadFull(res.Body, make([]byte, 5)); err != nil {
			t.Fatal(err)
		}
		if !reads {
			r.mu.Lock()
			defer r.mu.Unlock()
			for _, d := range r.devices {
				d.stopped.Store(true)
			}
			return nil
		}
		return func() string {
			if _, err := io.Copy(io.Discard, res.Body); err != nil {
				return cut
			}
			return "a whole answer"
		}
	}
}

// answered waits for the answer to a request that has a page for one.
func answered(c *http.Client, method, path string, body io.Reader) func() string {
	got := make(chan string, 1)
	go func() {
		q, err := http.NewRequest(method, "https://grafana."+gate+path, body)
		if err != nil {
			got <- err.Error()
			return
		}
		res, err := c.Do(q)
		if err != nil {
			got <- cut
			return
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		_, title, _ := strings.Cut(string(b), "<h1>")
		title, _, _ = strings.Cut(title, "</h1>")
		if title == "" {
			title, _, _ = strings.Cut(string(b), ".")
		}
		got <- fmt.Sprint(res.StatusCode, " ", title)
	}()
	return func() string { return <-got }
}

func uploads(t *testing.T, r *running, h2 bool) func() string {
	body, more := io.Pipe()
	c := r.client(t, h2)
	c.Timeout = 0
	over := answered(c, "POST", "/upload", body)
	for range 3 {
		if _, err := io.WriteString(more, "some of it"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = more.Close() })
	return over
}

func waits(t *testing.T, r *running, h2 bool) func() string {
	return answered(r.client(t, h2), "GET", "/wait", nil)
}

func sockets(t *testing.T, r *running, _ bool) func() string {
	c, br, res := r.socket(t, "grafana", "GET", "websocket", "\r\n")
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%d", res.StatusCode)
	}
	_, _ = io.WriteString(c, "hello")
	if _, err := io.ReadFull(br, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	return func() string {
		_, err := io.Copy(io.Discard, br)
		var late net.Error
		if errors.As(err, &late) && late.Timeout() {
			return "an open connection"
		}
		return cut
	}
}

// Access that ends ends what runs, whatever it is and whoever is slow,
// within one second: borte-netd is asked again while it does. A device that
// got nothing yet is told why.
func TestAccessThatEndsEndsItsRequestsWithinASecond(t *testing.T) {
	if askAgain > 750*time.Millisecond {
		t.Errorf("borte-netd is asked again only every %v", askAgain)
	}
	lock := func(r *running) { r.netd.set(func(f *fakeNetd) { f.lockedAll = true }) }
	table := func(edit func(*proxywire.Place)) func(*running) {
		return func(r *running) {
			pl := place(9, "grafana", appcert.Cert{})
			edit(&pl)
			send(r.places, r.places.Served()+1, []proxywire.Place{pl})
		}
	}
	for _, x := range []struct {
		what  string
		h2    bool
		begin begin
		end   func(*running)
		want  string // what the device got, "" for one that reads nothing
	}{
		{"a stream, locked", true, streams("/stream", true), lock, cut},
		{"a stream, locked", false, streams("/stream", true), lock, cut},
		{"a stream no one reads, locked", true, streams("/flood", false), lock, ""},
		{"a stream no one reads, locked", false, streams("/flood", false), lock, ""},
		{"an upload, locked", true, uploads, lock, "403 Locked"},
		{"an upload, locked", false, uploads, lock, "403 Locked"},
		{"a WebSocket, locked", false, sockets, lock, cut},
		{"a request not answered, locked", true, waits, lock, "403 Locked"},
		{"a request not answered, locked", false, waits, lock, "403 Locked"},
		{"a request not answered, taken back", true, waits, func(r *running) { r.netd.set(func(*fakeNetd) {}) }, "404 No place here"},
		{"a request not answered, borte-netd gone", true, waits, func(r *running) { r.netd.set(func(f *fakeNetd) { f.fail = true }) }, "404 No place here"},
		{"a request not answered, no place any more", true, waits, table(func(p *proxywire.Place) { p.Label, p.Number = "other", 10 }), "404 No place here"},
		{"a request not answered, stopped", true, waits, table(func(p *proxywire.Place) {
			p.App, p.TLS, p.Cert, p.Stopped = netip.MustParseAddrPort(wikiApp), true, own, true
		}), "503 Place grafana is stopped"},
		{"a request not answered, moved", true, waits, table(func(p *proxywire.Place) { p.App = netip.MustParseAddrPort("10.20.5.12:3000") }), "502 Place grafana is not answering"},
		{"a stream, another place at its name", true, streams("/stream", true), table(func(p *proxywire.Place) { p.Number = 5 }), cut},
		{"a WebSocket, moved", false, sockets, table(func(p *proxywire.Place) { p.App = netip.MustParseAddrPort("10.20.5.11:3001") }), cut},
	} {
		t.Run(fmt.Sprintf("%s, HTTP/2 %v", x.what, x.h2), func(t *testing.T) {
			t.Parallel()
			// A computer with much to do may lose a moment. What is never
			// in time in three is borte-proxy.
			for try := 1; ; try++ {
				r := serveWeb(t)
				r.open()
				var gone atomic.Int64
				r.behind(t, grafanaApp, nil, flowing(&gone))
				over := x.begin(t, r, x.h2)
				// It goes on while access does.
				time.Sleep(askAgain + 100*time.Millisecond)
				if gone.Load() != 0 {
					t.Fatal("it ended before its access did")
				}
				start := time.Now()
				x.end(r)
				got := ""
				if over != nil {
					got = over()
				} else {
					wait(t, "the device's connection ends", func() bool { return strings.Contains(r.journal.String(), "a connection ended") })
				}
				wait(t, "the app's side ends", func() bool { return gone.Load() == 1 })
				took := time.Since(start)
				if got != x.want {
					t.Fatalf("the device got %q; want %q", got, x.want)
				}
				// Nothing of it is left, or borte-proxy could not stop at
				// once.
				stopping := time.Now()
				if err := r.stop(); err != nil || time.Since(stopping) > 2*time.Second {
					t.Fatalf("a request was still there after %v, %v", time.Since(stopping), err)
				}
				if took < time.Second {
					return
				}
				if try == 3 {
					t.Fatalf("it ended after %v", took)
				}
			}
		})
	}
}

// A connection whose access ended is reset. Closed in the ordinary way, the
// system would go on sending what a slow device had yet to take, megabytes
// of it, for as long as the device liked.
func TestADeviceGetsNothingMoreOnceItsAccessEnded(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		t.Run(fmt.Sprintf("a stream no one reads, HTTP/2 %v", h2), func(t *testing.T) {
			t.Parallel()
			r := serveWeb(t)
			r.open()
			var gone atomic.Int64
			r.behind(t, grafanaApp, nil, flowing(&gone))
			streams("/flood", false)(t, r, h2)
			r.netd.set(func(f *fakeNetd) { f.lockedAll = true })
			wait(t, "the device's connection ends", func() bool { return strings.Contains(r.journal.String(), "a connection ended") })
			r.mu.Lock()
			device := r.devices[0].Conn
			r.mu.Unlock()
			wasReset(t, device)
		})
	}
	t.Run("a WebSocket", func(t *testing.T) {
		t.Parallel()
		r := serveWeb(t)
		r.open()
		var gone atomic.Int64
		r.behind(t, grafanaApp, nil, flowing(&gone))
		c, _, res := r.socket(t, "grafana", "GET", "websocket", "\r\n")
		if res.StatusCode != http.StatusSwitchingProtocols {
			t.Fatal(res.StatusCode)
		}
		r.netd.set(func(f *fakeNetd) { f.lockedAll = true })
		wait(t, "the device's connection ends", func() bool { return strings.Contains(r.journal.String(), "a connection ended") })
		wasReset(t, c.NetConn())
	})
}

// wasReset fails unless c, read to its end, was reset.
func wasReset(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := io.Copy(io.Discard, c)
	const onWindows = syscall.Errno(10054) // WSAECONNRESET
	if !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, onWindows) {
		t.Errorf("after %d more bytes the device's connection ended with %v, not a reset", n, err)
	}
}

// A device's requests at one place are asked about once between them, and
// each place on its own: what ends one ends no other. Nothing is asked once
// none runs.
func TestOneQuestionIsAskedForAllOfAPlacesRequests(t *testing.T) {
	r := serveWeb(t)
	r.open()
	var gone, goneWiki atomic.Int64
	mine, held := ownCert(t)
	r.hold(held)
	r.behind(t, grafanaApp, nil, flowing(&gone))
	r.behind(t, wikiApp, &mine, flowing(&goneWiki))
	clients := []*http.Client{r.client(t, true), r.client(t, true)}
	var bodies []io.Closer
	for i := range 20 {
		c := clients[i%2]
		c.Timeout = 0
		res, err := c.Get("https://" + []string{"grafana", "wiki"}[i%2] + "." + gate + "/stream")
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("%v, %v", res, err)
		}
		defer res.Body.Close()
		bodies = append(bodies, res.Body)
	}
	r.netd.questions()
	time.Sleep(4*askAgain + askAgain/2)
	count := map[uint32]int{}
	for _, q := range r.netd.questions() {
		if q.device != loop {
			t.Errorf("asked about %v", q)
		}
		count[q.place]++
	}
	if len(count) != 2 || count[5] < 3 || count[5] > 6 || count[9] < 3 || count[9] > 6 {
		t.Errorf("asked %v times in %v", count, 4*askAgain+askAgain/2)
	}
	r.netd.set(func(f *fakeNetd) { f.status[5] = netwire.OK }) // grafana is taken back
	wait(t, "grafana's end", func() bool { return gone.Load() == 10 })
	time.Sleep(askAgain)
	if n := goneWiki.Load(); n != 0 {
		t.Errorf("%d of wiki's ended with them", n)
	}
	for _, b := range bodies {
		_ = b.Close()
	}
	wait(t, "the device's leaving reaches the app", func() bool { return goneWiki.Load() == 10 })
	time.Sleep(50 * time.Millisecond)
	r.netd.questions()
	time.Sleep(2 * askAgain)
	if q := r.netd.questions(); len(q) != 0 {
		t.Errorf("with nothing running it asked %v", q)
	}
}

// Access given again after it ended is new: a request that comes while an
// old one is still on its way out is not ended with it, and is asked about.
func TestAccessGivenAgainIsAskedAboutAnew(t *testing.T) {
	var answer atomic.Value
	answer.Store(locked)
	var asked atomic.Int64
	rs := newRequests(func(pass) state { asked.Add(1); return answer.Load().(state) })
	p := pass{device: phone, app: app{number: 1, label: "one"}}
	old := rs.join(p)
	select {
	case <-old.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("it went on")
	}
	var why over
	if !errors.As(context.Cause(old.ctx), &why) || why.state != locked {
		t.Errorf("it ended for %v", context.Cause(old.ctx))
	}
	answer.Store(opens)
	again := rs.join(p)
	if again == old || again.ctx.Err() != nil {
		t.Fatal("a new request ended with the old one")
	}
	rs.leave(p, old)
	before := asked.Load()
	wait(t, "a question about the new one", func() bool { return asked.Load() > before })
	if again.ctx.Err() != nil {
		t.Error("the new one ended")
	}
	rs.leave(p, again)
	if len(rs.pass) != 0 || len(rs.by) != 0 {
		t.Errorf("left behind: %v, %v", rs.pass, rs.by)
	}
}

// A device has only so many requests at apps at once, whatever others have.
func TestADeviceHasOnlySoManyRequestsAtApps(t *testing.T) {
	r := serveWeb(t)
	r.open()
	s := r.site(t)
	r.behind(t, grafanaApp, nil, func(http.ResponseWriter, *http.Request) {})
	ps := [2]pass{{device: loop, app: app{number: 1, label: "one"}}, {device: loop, app: app{number: 2, label: "two"}}}
	var groups []*group
	for i := range maxRunning {
		g := s.running.join(ps[i%2])
		if g == nil {
			t.Fatalf("request %d was refused", i)
		}
		groups = append(groups, g)
	}
	if s.running.join(ps[0]) != nil {
		t.Error("one more was taken")
	}
	w := httptest.NewRecorder()
	r.asked(t, s, w, "grafana")
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("one more was answered %d", w.Code)
	}
	other := pass{device: phone, app: ps[0].app}
	g := s.running.join(other)
	if g == nil {
		t.Fatal("another device was refused")
	}
	s.running.leave(other, g)
	s.running.leave(ps[0], groups[0])
	w = httptest.NewRecorder()
	r.asked(t, s, w, "grafana")
	if w.Code != 200 {
		t.Errorf("after one left: %d", w.Code)
	}
	for i := 1; i < len(groups); i++ {
		s.running.leave(ps[i%2], groups[i])
	}
	if len(s.running.by) != 0 || len(s.running.pass) != 0 {
		t.Errorf("left behind: %v, %v", s.running.by, s.running.pass)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.running.stop(ctx)
	if ctx.Err() != nil || s.running.join(ps[0]) != nil {
		t.Errorf("after stop: %v", ctx.Err())
	}
}

// borte-proxy that stops ends what runs, a WebSocket included, which is no
// HTTP server's any more, and the journal has its line.
func TestStoppingEndsWebSockets(t *testing.T) {
	r := serveWeb(t)
	r.open()
	var gone atomic.Int64
	r.behind(t, grafanaApp, nil, flowing(&gone))
	over := sockets(t, r, false)
	start := time.Now()
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("it took %v", took)
	}
	if got := over(); got != cut {
		t.Errorf("the device got %q", got)
	}
	wait(t, "the app's side ends", func() bool { return gone.Load() == 1 })
	if said := r.journal.String(); !strings.Contains(said, "a connection ended") || !strings.Contains(said, "place=grafana") {
		t.Errorf("the journal says\n%s", said)
	}
}
