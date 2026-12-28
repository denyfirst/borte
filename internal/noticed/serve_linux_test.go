//go:build linux

package noticed

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

func me() uint32 { return uint32(os.Getuid()) } // #nosec G115 -- a Linux UID fits in uint32.

func socket(t *testing.T, name string) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(t.TempDir(), name), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// listen serves b on two sockets, one that takes bortedUID and one rootUID, and
// returns their paths.
func listen(t *testing.T, b *bench, bortedUID, rootUID uint32) (borted, root string) {
	t.Helper()
	lnBorted, lnRoot := socket(t, "notice.sock"), socket(t, "root.sock")
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := b.serve(ctx, lnBorted, bortedUID, lnRoot, rootUID); err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return lnBorted.Addr().String(), lnRoot.Addr().String()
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

func in5s() time.Time { return time.Now().Add(5 * time.Second) }

// ask sends req over a connection of its own and returns the one answer.
func ask(t *testing.T, path string, req noticewire.Request) (noticewire.Reply, error) {
	t.Helper()
	c := dial(t, path)
	b, err := noticewire.Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := seqpacket.Write(c, b, in5s()); err != nil {
		return noticewire.Reply{}, err
	}
	m, err := seqpacket.Read(c, noticewire.MaxMessage, in5s())
	if err != nil {
		return noticewire.Reply{}, err
	}
	r, err := noticewire.DecodeReply(req.Verb, m)
	if err != nil {
		t.Fatalf("an answer the protocol refuses: %x", m)
	}
	if _, err := seqpacket.Read(c, noticewire.MaxMessage, in5s()); !errors.Is(err, io.EOF) {
		t.Errorf("the connection goes on after its answer: %v", err)
	}
	return r, nil
}

// asks are one request of each verb but State, borted's and root's.
func asks(t *testing.T, b *bench) (borteds, roots []noticewire.Request) {
	return []noticewire.Request{{Verb: noticewire.Tell, Channel: notice.Mail, Message: b.happened(notice.Device)}},
		[]noticewire.Request{{Verb: noticewire.Find, Token: theBot.Token}, {Verb: noticewire.Join, Token: theBot.Token, Code: oneCode},
			{Verb: noticewire.Try, Channel: notice.Mail, Settings: keptAccount(t)}, {Verb: noticewire.Test, Channel: notice.Telegram}}
}

// borted has no way to turn a channel on or to have a message tried with
// settings of its own, and root's socket tells nobody what happened. Neither
// takes anybody else.
func TestEachAskerHasItsOwnSocketAndItsOwnQuestions(t *testing.T) {
	for what, who := range map[string]struct {
		bortedUID, rootUID uint32
		borted, root       bool // whose socket this test's user may ask on
	}{
		"borted":      {me(), me() + 1, true, false},
		"root":        {me() + 1, me(), false, true},
		"anyone else": {me() + 1, me() + 2, false, false},
	} {
		b := newBench(t, nil)
		borted, root := listen(t, b, who.bortedUID, who.rootUID)
		borteds, roots := asks(t, b)
		both := []noticewire.Request{{Verb: noticewire.State}}
		for _, c := range []struct {
			path   string
			reqs   []noticewire.Request
			may    bool
			socket string
		}{
			{borted, borteds, who.borted, "borted's"}, {borted, roots, false, "borted's"},
			{root, roots, who.root, "root's"}, {root, borteds, false, "root's"},
			{borted, both, who.borted, "borted's"}, {root, both, who.root, "root's"},
		} {
			for _, req := range c.reqs {
				r, err := ask(t, c.path, req)
				if c.may != (err == nil) || c.may && !r.Result.Arrived() {
					t.Errorf("%s asks %d on %s socket: %+v, %v", what, req.Verb, c.socket, r, err)
				}
			}
		}
		want := 0
		switch {
		case who.borted:
			want = 1 // State needs nobody
		case who.root:
			want = 4
		}
		if out := b.reach.went(); len(out) != want {
			t.Errorf("%s had %d go out: %q", what, len(out), out)
		}
	}
}

// Serve itself holds the second socket to root.
func TestOnlyRootIsRoot(t *testing.T) {
	b := newBench(t, nil)
	lnBorted, lnRoot := socket(t, "notice.sock"), socket(t, "root.sock")
	path := lnRoot.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	cfg := Config{BortedUID: me() + 1, Name: theGate, Telegram: keptBot(t), Reach: b.reach, Log: slog.New(slog.DiscardHandler)}
	go func() { done <- Serve(ctx, cfg, lnBorted, lnRoot) }()
	_, err := ask(t, path, noticewire.Request{Verb: noticewire.Test, Channel: notice.Telegram})
	if isRoot := me() == 0; isRoot != (err == nil) {
		t.Errorf("UID %d on root's socket: %v", me(), err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
}

func TestServeTakesOnlyTwoSeqpacketSockets(t *testing.T) {
	cfg := Config{BortedUID: 981, Name: theGate, Reach: &fakeReach{}, Log: slog.New(slog.DiscardHandler)}
	stream, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	good := socket(t, "good.sock")
	defer good.Close()
	for what, ln := range map[string][2]*net.UnixListener{"none for borted": {nil, good}, "none for root": {good, nil}, "a stream": {good, stream}} {
		if err := Serve(context.Background(), cfg, ln[0], ln[1]); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// One that fails ends both.
	bad, other := socket(t, "bad.sock"), socket(t, "other.sock")
	_ = bad.Close()
	if err := Serve(context.Background(), cfg, bad, other); err == nil {
		t.Error("a closed socket is served")
	}
	if _, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: other.Addr().String(), Net: "unixpacket"}); err == nil {
		t.Error("the other socket is still open")
	}
}

// A wait for a chat ends with root's command, for Telegram answers one reader
// of a bot at a time.
func TestWhatRunsEndsWhenItsAskerLeaves(t *testing.T) {
	b := newBench(t, nil)
	b.reach.hold = true
	_, root := listen(t, b, me()+1, me())
	req, err := noticewire.Encode(noticewire.Request{Verb: noticewire.Join, Token: theBot.Token, Code: oneCode})
	if err != nil {
		t.Fatal(err)
	}
	// As many as are held at once, and then more: each that leaves makes room.
	for i := range 3 * rootConns {
		c := dial(t, root)
		if err := seqpacket.Write(c, req, in5s()); err != nil {
			t.Fatal(err)
		}
		for end := in5s(); len(b.reach.went()) <= i; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("wait %d never began: an earlier one still runs", i+1)
			}
		}
		if i%2 == 0 {
			_ = c.Close()
		} else if err := seqpacket.Write(c, []byte("anything"), in5s()); err != nil { // one that speaks again is done too
			t.Fatal(err)
		}
	}
}

func TestConnectionsAreBounded(t *testing.T) {
	b := newBench(t, nil)
	b.reach.hold = true
	borted, _ := listen(t, b, me(), me()+1)
	tell, err := noticewire.Encode(noticewire.Request{Verb: noticewire.Tell, Channel: notice.Mail, Message: b.happened(notice.Device)})
	if err != nil {
		t.Fatal(err)
	}
	for i := range bortedConns {
		if err := seqpacket.Write(dial(t, borted), tell, in5s()); err != nil {
			t.Fatal(err)
		}
		for end := in5s(); len(b.reach.went()) <= i; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("message %d never began", i+1)
			}
		}
	}
	if r, err := ask(t, borted, noticewire.Request{Verb: noticewire.State}); err == nil {
		t.Errorf("one connection too many was answered: %+v", r)
	}
}

func TestWhatIsNoRequestIsNotAnswered(t *testing.T) {
	b := newBench(t, nil)
	borted, _ := listen(t, b, me(), me()+1)
	state, err := noticewire.Encode(noticewire.Request{Verb: noticewire.State})
	if err != nil {
		t.Fatal(err)
	}
	for what, send := range map[string]func(c *net.UnixConn) error{
		"noise":        func(c *net.UnixConn) error { return seqpacket.Write(c, []byte("hello"), in5s()) },
		"one too long": func(c *net.UnixConn) error { return seqpacket.Write(c, make([]byte, noticewire.MaxMessage+1), in5s()) },
		"a descriptor": func(c *net.UnixConn) error {
			_, _, err := c.WriteMsgUnix(state, unix.UnixRights(int(os.Stdin.Fd())), nil) // #nosec G115 -- a descriptor fits in int.
			return err
		},
	} {
		c := dial(t, borted)
		if err := send(c); err != nil {
			t.Fatal(err)
		}
		if m, err := seqpacket.Read(c, noticewire.MaxMessage, in5s()); !errors.Is(err, io.EOF) {
			t.Errorf("%s: answered %x, %v", what, m, err)
		}
	}
	if r, err := ask(t, borted, noticewire.Request{Verb: noticewire.State}); err != nil || r.Telegram != "The admins" {
		t.Errorf("a request after them: %+v, %v", r, err)
	}
}
