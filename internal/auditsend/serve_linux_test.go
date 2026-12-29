//go:build linux

package auditsend

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/seqpacket"
)

func me() uint32 { return uint32(os.Getuid()) } // #nosec G115 -- a Linux UID fits in uint32.

// listen has a server that sends with f answer bortedUID, and returns its
// socket's path and what it logs.
func listen(t *testing.T, f *fake, bortedUID uint32) (string, *journal) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	s, j := testServer(f)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.serve(ctx, bortedUID, ln); err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return path, j
}

func dial(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// What borted hands over comes to the log server record by record, and how it
// ended comes back.
func TestBortedHasItsRecordsSent(t *testing.T) {
	rs := some(t, MaxRecords)
	f := &fake{result: logserver.Closed}
	path, _ := listen(t, f, me())
	c := NewClient(path, me())
	if r, err := c.Send(t.Context(), rs); err != nil || r != logserver.Closed {
		t.Errorf("result %d (%v)", r, err)
	}
	f.ends(logserver.Another)
	if r, err := c.SendLast(t.Context(), 100, [32]byte{1, 2}); err != nil || r != logserver.Another {
		t.Errorf("result %d (%v)", r, err)
	}
	if s, err := c.Where(t.Context()); err != nil || s != theServer() {
		t.Errorf("%+v (%v)", s, err)
	}
	if sent, lasts := f.calls(); !slices.Equal(sent, []int{MaxRecords}) || !slices.Equal(lasts, []uint64{100}) || !slices.Equal(f.records[0], rs) {
		t.Errorf("the log server got %v and %v", sent, lasts)
	}
	if r, err := c.Send(t.Context(), nil); !errors.Is(err, ErrMalformed) || r != 0 {
		t.Errorf("no records: result %d (%v)", r, err)
	}
}

func TestNobodyButBortedIsAnswered(t *testing.T) {
	f := &fake{result: logserver.Arrived}
	path, j := listen(t, f, me()+1)
	c := NewClient(path, me())
	if r, err := c.Send(t.Context(), some(t, 1)); err == nil {
		t.Errorf("another user's records: result %d", r)
	}
	if s, err := c.Where(t.Context()); err == nil {
		t.Errorf("another user hears of %+v", s)
	}
	if sent, lasts := f.calls(); len(sent)+len(lasts) != 0 {
		t.Errorf("the log server got %v and %v of another user", sent, lasts)
	}
	if said := strings.Join(j.lines(), "\n"); !strings.Contains(said, "refused a peer") {
		t.Errorf("the journal says %q", said)
	}
}

// borted hands its log to nobody but the socket systemd made, and knows a gate
// whose log has no copy by the socket that is not there.
func TestBortedSpeaksOnlyToBorteLog(t *testing.T) {
	f := &fake{result: logserver.Arrived}
	path, _ := listen(t, f, me())
	rs := some(t, 1)
	if r, err := NewClient(path, me()+1).Send(t.Context(), rs); !errors.Is(err, ErrServer) || r != 0 {
		t.Errorf("a socket another user made: result %d (%v)", r, err)
	}
	if sent, _ := f.calls(); len(sent) != 0 {
		t.Errorf("it got %v", sent)
	}
	off := NewClient(filepath.Join(t.TempDir(), "log.sock"), me())
	if _, err := off.Send(t.Context(), rs); !errors.Is(err, ErrOff) {
		t.Errorf("no socket: %v", err)
	}
	if _, err := off.Where(t.Context()); !errors.Is(err, ErrOff) {
		t.Errorf("no socket: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewClient(path, me()).Send(ctx, rs); !errors.Is(err, context.Canceled) {
		t.Errorf("a call that is over: %v", err)
	}
}

func TestWhatIsNotOneWholeRequestIsRefused(t *testing.T) {
	f := &fake{result: logserver.Arrived}
	path, j := listen(t, f, me())
	good, err := request{verb: records, records: some(t, 2)}.encode()
	if err != nil {
		t.Fatal(err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for name, c := range map[string]struct {
		send func(*net.UnixConn) error
		says string
	}{
		"a request with a file": {func(c *net.UnixConn) error {
			_, _, err := c.WriteMsgUnix(good, unix.UnixRights(int(null.Fd())), nil)
			return err
		}, "refused a packet"},
		"a request over the limit": {func(c *net.UnixConn) error {
			_, err := c.Write(append(slices.Clone(good), make([]byte, maxMessage)...))
			return err
		}, "refused a packet"},
		"a request cut short": {func(c *net.UnixConn) error {
			_, err := c.Write(good[:len(good)-1])
			return err
		}, "refused a malformed request"},
		"nothing": {func(c *net.UnixConn) error { return c.CloseWrite() }, ""},
	} {
		conn := dial(t, path)
		before := strings.Join(j.lines(), "\n")
		if err := c.send(conn); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if b, err := seqpacket.Read(conn, maxMessage, time.Now().Add(10*time.Second)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: answered with %x (%v)", name, b, err)
		}
		if after := strings.TrimPrefix(strings.Join(j.lines(), "\n"), before); strings.Contains(after, "refused") != (c.says != "") || !strings.Contains(after, c.says) {
			t.Errorf("%s: the journal says %q", name, after)
		}
	}
	if sent, lasts := f.calls(); len(sent)+len(lasts) != 0 {
		t.Errorf("the log server got %v and %v", sent, lasts)
	}
	// One connection carries one request: a second behind it goes nowhere.
	conn := dial(t, path)
	for range 2 {
		_ = seqpacket.Write(conn, good, time.Now().Add(5*time.Second))
	}
	for range 3 { // an answer, a reset for what nobody read, and the end
		if _, err := seqpacket.Read(conn, maxMessage, time.Now().Add(10*time.Second)); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("the connection stays open after its answer")
		}
	}
	if sent, _ := f.calls(); !slices.Equal(sent, []int{2}) {
		t.Errorf("the log server got %v", sent)
	}
}

// A log server that hangs holds up a few requests and no more, and the end of
// the service ends them.
func TestOnlySoManyRequestsAreInHand(t *testing.T) {
	f := &fake{result: logserver.Arrived, hold: make(chan struct{})}
	path, _ := listen(t, f, me())
	rs := some(t, 1)
	msg, err := request{verb: records, records: rs}.encode()
	if err != nil {
		t.Fatal(err)
	}
	var held []*net.UnixConn
	for range maxConns {
		c := dial(t, path)
		if err := seqpacket.Write(c, msg, time.Now().Add(5*time.Second)); err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		if sent, _ := f.calls(); len(sent) == maxConns {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("the requests are not taken")
		}
	}
	over := dial(t, path) // one that says nothing would be left readTimeout after
	if _, err := seqpacket.Read(over, maxMessage, time.Now().Add(readTimeout/2)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("one over the limit is held: %v", err)
	}
	close(f.hold)
	for _, c := range held {
		if b, err := seqpacket.Read(c, maxMessage, time.Now().Add(10*time.Second)); err != nil || len(b) != 3 {
			t.Errorf("one in hand is answered with %x (%v)", b, err)
		}
	}
	if s, err := NewClient(path, me()).Where(t.Context()); err != nil || s != theServer() {
		t.Errorf("afterwards: %+v (%v)", s, err)
	}
}

// borted stops waiting when it is told to, as when it ends itself.
func TestBortedLeavesALogServerThatHangs(t *testing.T) {
	f := &fake{result: logserver.Arrived, hold: make(chan struct{})}
	defer close(f.hold)
	path, _ := listen(t, f, me())
	ctx, cancel := context.WithCancel(t.Context())
	start := time.Now()
	time.AfterFunc(100*time.Millisecond, cancel)
	if r, err := NewClient(path, me()).Send(ctx, some(t, 1)); !errors.Is(err, context.Canceled) || r != 0 {
		t.Errorf("result %d (%v)", r, err)
	}
	if after := time.Since(start); after > 10*time.Second {
		t.Errorf("it waited %v", after)
	}
}

func TestServeRefusesAConfigurationOrSocketItCannotServe(t *testing.T) {
	good := Config{BortedUID: 991, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sender: &logserver.Sender{Gate: "gate.example.org", Server: theServer(), Dial: (&net.Dialer{}).DialContext}}
	if err := Serve(t.Context(), good, nil); !errors.Is(err, ErrConfig) {
		t.Errorf("no listener: %v", err)
	}
	stream, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := Serve(t.Context(), good, stream); !errors.Is(err, ErrConfig) {
		t.Errorf("a stream socket: %v", err)
	}
	packets, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "p"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()
	if err := Serve(t.Context(), Config{}, packets); !errors.Is(err, ErrConfig) {
		t.Errorf("no configuration: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Serve(ctx, good, packets); err != nil {
		t.Errorf("a service that is stopped: %v", err)
	}
}
