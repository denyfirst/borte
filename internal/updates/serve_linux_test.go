//go:build linux

package updates

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/seqpacket"
)

func me() uint32 { return uint32(os.Getuid()) } // #nosec G115 -- a Linux UID fits in uint32.

// socket is one that somebody else keeps, as systemd does: what serves on it
// comes and goes.
type socket struct {
	path string
	file *os.File
}

func newSocket(t *testing.T) *socket {
	t.Helper()
	path := filepath.Join(t.TempDir(), "updates.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errors.Join(ln.Close(), f.Close()) })
	return &socket{path: path, file: f}
}

func (k *socket) listener(t *testing.T) *net.UnixListener {
	t.Helper()
	ln, err := net.FileListener(k.file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.(*net.UnixListener)
}

// serving has s answer users on a socket until the test ends.
func serving(t *testing.T, s *server, users ...uint32) string {
	t.Helper()
	k := newSocket(t)
	ln := k.listener(t)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.serve(ctx, ln, time.Minute, users...); err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return k.path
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

// closed reports whether the other end closes c without an answer.
func closed(c *net.UnixConn) bool {
	_, err := seqpacket.Read(c, maxMessage, time.Now().Add(5*time.Second))
	return errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET)
}

func eventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !is(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not yet: %s", what)
		}
	}
}

func TestWhoeverMayAskHearsWhatGitHubSaid(t *testing.T) {
	for _, want := range theAnswers() {
		s, g, _ := testServer(want)
		c := NewClient(serving(t, s, me()+1, me()), me())
		for range 3 {
			if a, err := c.Newest(t.Context()); err != nil || a != want {
				t.Errorf("%+v (%v), not %+v", a, err, want)
			}
		}
		if g.times() != 1 {
			t.Errorf("GitHub was asked %d times", g.times())
		}
	}
}

func TestNobodyElseHasGitHubAsked(t *testing.T) {
	s, g, j := testServer(Answer{Result: NoRelease})
	path := serving(t, s, me()+1, me()+2)
	if a, err := NewClient(path, me()).Newest(t.Context()); err == nil || a != (Answer{}) {
		t.Errorf("another user hears %+v (%v)", a, err)
	}
	if g.times() != 0 || !strings.Contains(j.String(), "refused a peer") {
		t.Errorf("asked %d times, and the journal says %q", g.times(), j)
	}
	// Nor for anything but a look, nor for one that carries something.
	s, g, j = testServer(Answer{Result: NoRelease})
	path = serving(t, s, me())
	for _, b := range []string{"\x01\x02", "\x02\x01", "\x01\x01x", "\x01", strings.Repeat("\x01", maxMessage+1)} {
		c := dial(t, path)
		if err := seqpacket.Write(c, []byte(b), time.Now().Add(time.Second)); err != nil || !closed(c) {
			t.Errorf("%.10q: %v, or it was answered", b, err)
		}
	}
	c := dial(t, path)
	if _, _, err := c.WriteMsgUnix([]byte{wire, look}, unix.UnixRights(0), nil); err != nil || !closed(c) {
		t.Errorf("a file with it: %v, or it was answered", err)
	}
	if g.times() != 0 || strings.Count(j.String(), "refused a malformed request") != 6 {
		t.Errorf("asked %d times, and the journal says %s", g.times(), j)
	}
}

// borted and root believe only a socket that systemd made, and only an answer
// that is one.
func TestAnAnswerIsTakenOnlyFromBorteUpdates(t *testing.T) {
	s, g, _ := testServer(Answer{Result: Found, Release: "v9.9.9"})
	path := serving(t, s, me())
	if a, err := NewClient(path, me()+1).Newest(t.Context()); !errors.Is(err, ErrServer) || a != (Answer{}) || g.times() != 0 {
		t.Errorf("a socket another user made: %+v (%v)", a, err)
	}
	if a, err := NewClient(path+"-none", me()).Newest(t.Context()); !errors.Is(err, fs.ErrNotExist) || a != (Answer{}) {
		t.Errorf("no socket: %+v (%v)", a, err)
	}
	k := newSocket(t)
	ln := k.listener(t)
	go func() {
		for _, says := range []string{"\x01\x01v0.2.0-rc1", "\x01\x01v0.2.0\x00", "\x01" + strings.Repeat("\x01", maxMessage), ""} {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			_, _ = seqpacket.Read(c, maxMessage, time.Now().Add(time.Second))
			_, _ = c.Write([]byte(says))
			_ = c.Close()
		}
	}()
	for i := range 4 {
		if a, err := NewClient(k.path, me()).Newest(t.Context()); err == nil || a != (Answer{}) {
			t.Errorf("answer %d is taken: %+v", i, a)
		}
	}
	// Nobody waits longer than they said they would.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := NewClient(k.path, me()).Newest(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no answer: %v", err)
	}
}

// Who asked may leave. The look goes on, and the next one hears of it.
func TestALookGoesOnWhenItsAskerLeaves(t *testing.T) {
	s, g, _ := testServer(Answer{Result: Found, Release: "v0.2.0"}, Answer{Result: Odd})
	g.hold = make(chan struct{})
	c := NewClient(serving(t, s, me()), me())
	ctx, cancel := context.WithCancel(t.Context())
	left := make(chan error, 1)
	go func() { _, err := c.Newest(ctx); left <- err }()
	eventually(t, "a look", func() bool { return g.times() == 1 })
	cancel()
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Errorf("who left heard %v", err)
	}
	close(g.hold)
	if a, err := c.Newest(t.Context()); err != nil || a.Release != "v0.2.0" || g.times() != 1 {
		t.Errorf("the next hears %+v (%v), after %d looks", a, err, g.times())
	}
}

// borte-updates runs only while somebody asks. Who asks just as it ends is
// answered by the one systemd starts next.
func TestItEndsWhenNobodyAsks(t *testing.T) {
	const idle = 150 * time.Millisecond
	k := newSocket(t)
	s, g, _ := testServer(Answer{Result: NoRelease})
	g.hold = make(chan struct{})
	ended := make(chan error, 1)
	go func(ln *net.UnixListener) { ended <- s.serve(context.Background(), ln, idle, me()); _ = ln.Close() }(k.listener(t))
	first := make(chan error, 1)
	go func() { _, err := NewClient(k.path, me()).Newest(context.Background()); first <- err }()
	eventually(t, "a look", func() bool { return g.times() == 1 })
	select {
	case err := <-ended:
		t.Fatalf("it ended with a look in hand (%v)", err)
	case <-time.After(4 * idle):
	}
	close(g.hold)
	if err := <-first; err != nil {
		t.Errorf("who asked heard %v", err)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("it ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it runs on with nobody asking")
	}

	late := make(chan error, 1)
	go func() { _, err := NewClient(k.path, me()).Newest(context.Background()); late <- err }()
	time.Sleep(idle) // it waits at the socket
	next, _, _ := testServer(Answer{Result: NoRelease})
	go func(ln *net.UnixListener) { ended <- next.serve(context.Background(), ln, idle, me()) }(k.listener(t))
	if err := <-late; err != nil {
		t.Errorf("who asked between the two heard %v", err)
	}
	if err := <-ended; err != nil {
		t.Errorf("the second ended with %v", err)
	}
	// One that starts anew remembers no look, so none may start within a
	// minute of the last: it outlives that, and the longest look.
	if idleWait < every+45*time.Second+readWait {
		t.Errorf("it ends after %v", idleWait)
	}
}

func TestServeRefusesWhatItCannotServe(t *testing.T) {
	ask, log := func(context.Context) Answer { return Answer{} }, slog.New(slog.DiscardHandler)
	stream, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	ln := newSocket(t).listener(t)
	for name, c := range map[string]struct {
		cfg Config
		ln  *net.UnixListener
	}{
		"root as borted":   {Config{Ask: ask, Log: log}, ln},
		"nobody to ask":    {Config{BortedUID: 981, Log: log}, ln},
		"no journal":       {Config{BortedUID: 981, Ask: ask}, ln},
		"no socket":        {Config{BortedUID: 981, Ask: ask, Log: log}, nil},
		"another socket's": {Config{BortedUID: 981, Ask: ask, Log: log}, stream},
	} {
		if err := Serve(t.Context(), c.cfg, c.ln); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Serve(ctx, Config{BortedUID: 981, Ask: ask, Log: log}, ln); err != nil {
		t.Errorf("one that is stopped: %v", err)
	}
}

// A borted that was taken over holds every connection it can get. Root still
// hears whether there is a newer release: that may be the cure.
func TestKernelBortedCannotKeepRootOut(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Getuid() != 0 {
		t.Skip("connects as two users")
	}
	const borted = 4101
	s, _, j := testServer(Answer{Result: Found, Release: "v0.2.0"})
	dir, err := os.MkdirTemp("/tmp", "borte-updates-") // one that borted's user may walk into
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err := errors.Join(err, os.Chmod(dir, 0o755), os.Chmod(path, 0o666)); err != nil { // #nosec G302 -- the test's own.
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { _ = s.serve(ctx, ln, time.Minute, borted, 0) })
	defer func() { cancel(); wg.Wait() }()

	// held are connections of borted's that ask nothing.
	held := make(chan []int, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread, and its user, end with this goroutine
		if _, _, no := unix.RawSyscall(unix.SYS_SETRESUID, ^uintptr(0), borted, ^uintptr(0)); no != 0 {
			held <- nil
			return
		}
		var fds []int
		for range maxConns + 3 {
			fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil || unix.Connect(fd, &unix.SockaddrUnix{Name: path}) != nil {
				break
			}
			fds = append(fds, fd)
		}
		held <- fds
	}()
	fds := <-held
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	if len(fds) != maxConns+3 {
		t.Fatalf("borted has %d connections", len(fds))
	}
	eventually(t, "borted's third connection refused", func() bool {
		return strings.Count(j.String(), "over the limit\" uid=4101") == 3
	})
	if a, err := NewClient(path, 0).Newest(t.Context()); err != nil || a.Release != "v0.2.0" {
		t.Errorf("root hears %+v (%v)", a, err)
	}
}
