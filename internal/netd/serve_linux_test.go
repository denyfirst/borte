//go:build linux

package netd

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/netwire"
)

// count reads the number of calls under the lock: a reply that arrived over a
// socket orders nothing for the race detector.
func (h *fakeHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.calls)
}

func me(t *testing.T) uint32 {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the peer checks need a UID other than root")
	}
	return uint32(uid) // #nosec G115 -- a Linux UID fits in uint32.
}

func listen(t *testing.T, network string) (*net.UnixListener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.ListenUnix(network, &net.UnixAddr{Name: path, Net: network})
	if err != nil {
		t.Fatal(err)
	}
	return ln, path
}

// serve starts Serve with the test's own UID on the main socket and a
// different UID on the question socket, so the question socket refuses it.
func serve(t *testing.T, h Handler) (mainPath, questionPath string) {
	t.Helper()
	uid := me(t)
	mainLn, mainPath := listen(t, "unixpacket")
	questionLn, questionPath := listen(t, "unixpacket")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, Config{MainUID: uid, QuestionUID: uid + 1, Handler: h}, mainLn, questionLn) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not stop with its context")
		}
	})
	return mainPath, questionPath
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

// ask sends one request and returns the reply, or the read error if the
// server ended the connection instead.
func ask(t *testing.T, c *net.UnixConn, msg []byte, rights []byte) ([]byte, error) {
	t.Helper()
	if _, _, err := c.WriteMsgUnix(msg, rights, nil); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, netwire.MaxMessage)
	n, err := c.Read(buf)
	if err == nil && n == 0 {
		err = errors.New("empty read")
	}
	return buf[:n], err
}

func TestServeAdmitsOnlyTheRightPeerAndVerbs(t *testing.T) {
	h := &fakeHandler{reply: netwire.Reply{Status: netwire.OK}}
	mainPath, questionPath := serve(t, h)
	lock := netwire.Request{Verb: netwire.Lock, Addr: device}

	// Success: borted's UID on the main socket, a main-socket verb.
	c := dial(t, mainPath)
	reply, err := ask(t, c, encode(t, lock), nil)
	if err != nil {
		t.Fatalf("main socket: %v", err)
	}
	if r, err := netwire.DecodeReply(lock, reply); err != nil || r.Status != netwire.OK {
		t.Fatalf("reply %+v, %v", r, err)
	}
	// The same connection keeps working for the next request.
	if _, err := ask(t, c, encode(t, lock), nil); err != nil {
		t.Fatalf("second request: %v", err)
	}

	// Refusal: a UID the question socket does not admit is cut off unanswered.
	may := netwire.Request{Verb: netwire.May, Addr: device, Place: 7}
	if _, err := ask(t, dial(t, questionPath), encode(t, may), nil); err == nil {
		t.Fatal("the question socket answered a peer it does not admit")
	}

	// Abuse on an admitted connection: each ends it without an answer.
	big := make([]byte, netwire.MaxMessage+1)
	big[0], big[1] = netwire.Version, byte(netwire.Lock)
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeR.Close()
	defer pipeW.Close()
	for name, c := range map[string]struct {
		msg, rights []byte
	}{
		"the question on the main socket": {encode(t, may), nil},
		"a message over the limit":        {big, nil},
		"a passed file descriptor":        {encode(t, lock), unix.UnixRights(int(pipeW.Fd()))}, // #nosec G115 -- a descriptor fits in int.
		"a malformed message":             {[]byte{netwire.Version, 99}, nil},
	} {
		calls := h.count()
		conn := dial(t, mainPath)
		if _, err := ask(t, conn, c.msg, c.rights); err == nil {
			t.Errorf("%s: answered", name)
		}
		if h.count() != calls {
			t.Errorf("%s: reached the handler", name)
		}
	}
}

func TestServeLimitsConnectionsPerSocket(t *testing.T) {
	h := &fakeHandler{reply: netwire.Reply{Status: netwire.OK}}
	mainPath, _ := serve(t, h)
	lock := encode(t, netwire.Request{Verb: netwire.Lock, Addr: device})
	var held []*net.UnixConn
	for range maxMainConns {
		c := dial(t, mainPath)
		if _, err := ask(t, c, lock, nil); err != nil { // admitted and served
			t.Fatal(err)
		}
		held = append(held, c)
	}
	if _, err := ask(t, dial(t, mainPath), lock, nil); err == nil {
		t.Fatal("a connection over the limit was served")
	}
	// The held ones still work, and a slot frees when one leaves.
	if _, err := ask(t, held[0], lock, nil); err != nil {
		t.Fatalf("a held connection stopped: %v", err)
	}
	_ = held[1].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := ask(t, dial(t, mainPath), lock, nil); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a freed slot was never reused")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestServeRefusesListenersThatAreNotSeqpacket(t *testing.T) {
	uid := me(t)
	stream, _ := listen(t, "unix")
	packet, _ := listen(t, "unixpacket")
	defer stream.Close()
	defer packet.Close()
	cfg := Config{MainUID: uid, QuestionUID: uid + 1, Handler: &fakeHandler{}}
	if err := Serve(t.Context(), cfg, stream, packet); !errors.Is(err, ErrConfig) {
		t.Fatalf("a stream listener was served: %v", err)
	}
	if err := Serve(t.Context(), cfg, packet, nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("a missing listener was accepted: %v", err)
	}
	if err := Serve(t.Context(), Config{MainUID: uid, QuestionUID: uid, Handler: &fakeHandler{}}, packet, packet); !errors.Is(err, ErrConfig) {
		t.Fatalf("one UID on both sockets was accepted: %v", err)
	}
}
