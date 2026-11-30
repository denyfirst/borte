package netd

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
)

var (
	key    = [32]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28}
	device = netip.MustParseAddr("10.77.0.5")
)

func encode(t *testing.T, r netwire.Request) []byte {
	t.Helper()
	b, err := netwire.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeConn hands out queued packets, then io.EOF, and records what is
// written. Once closed, reads end.
type fakeConn struct {
	mu      sync.Mutex
	packets [][]byte
	errs    []error
	written [][]byte
	closed  bool
	block   chan struct{} // if set, a read with nothing queued waits for Close
}

func (f *fakeConn) readPacket(time.Time) ([]byte, error) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil, io.EOF
	}
	if len(f.packets) > 0 {
		p, e := f.packets[0], f.errs[0]
		f.packets, f.errs = f.packets[1:], f.errs[1:]
		f.mu.Unlock()
		return p, e
	}
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	return nil, io.EOF
}

func (f *fakeConn) writePacket(b []byte, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written = append(f.written, bytes.Clone(b))
	return nil
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed && f.block != nil {
		close(f.block)
	}
	f.closed = true
	return nil
}

func (f *fakeConn) queue(p []byte, err error) *fakeConn {
	f.packets, f.errs = append(f.packets, p), append(f.errs, err)
	return f
}

type fakeHandler struct {
	mu    sync.Mutex
	calls []netwire.Request
	reply netwire.Reply
}

func (h *fakeHandler) Handle(_ context.Context, socket netwire.Socket, req netwire.Request) netwire.Reply {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, req)
	return h.reply
}

func TestServeConnAnswersEachRequestOnItsSocket(t *testing.T) {
	lock := netwire.Request{Verb: netwire.Lock, Addr: device}
	grant := netwire.Request{Verb: netwire.Grant, Addr: device, Proto: ceiling.TCP,
		Network: netip.MustParsePrefix("10.20.0.0/16"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}}
	conn := (&fakeConn{}).queue(encode(t, lock), nil).queue(encode(t, grant), nil)
	h := &fakeHandler{reply: netwire.Reply{Status: netwire.OK}}
	serveConn(t.Context(), netwire.MainSocket, conn, h, slog.New(slog.DiscardHandler))
	if len(h.calls) != 2 || h.calls[0].Verb != netwire.Lock || h.calls[1].Verb != netwire.Grant {
		t.Fatalf("handler saw %+v", h.calls)
	}
	if len(conn.written) != 2 || !conn.closed {
		t.Fatalf("wrote %d replies, closed %v", len(conn.written), conn.closed)
	}
	for i, req := range []netwire.Request{lock, grant} {
		if r, err := netwire.DecodeReply(req, conn.written[i]); err != nil || r.Status != netwire.OK {
			t.Fatalf("reply %d: %+v, %v", i, r, err)
		}
	}

	// The proxy's question, on its own socket.
	may := netwire.Request{Verb: netwire.May, Addr: device, Place: 7}
	conn = (&fakeConn{}).queue(encode(t, may), nil)
	h = &fakeHandler{reply: netwire.Reply{Status: netwire.OK, Until: 1893456000}}
	serveConn(t.Context(), netwire.QuestionSocket, conn, h, slog.New(slog.DiscardHandler))
	if r, err := netwire.DecodeReply(may, conn.written[0]); len(h.calls) != 1 || err != nil || r.Until != 1893456000 {
		t.Fatalf("question: %+v, %v", r, err)
	}
}

func TestServeConnEndsOnAnyRefusal(t *testing.T) {
	lock := encode(t, netwire.Request{Verb: netwire.Lock, Addr: device})
	addPeer := encode(t, netwire.Request{Verb: netwire.AddPeer, Key: key, Addr: device})
	may := encode(t, netwire.Request{Verb: netwire.May, Addr: device, Place: 7})
	for _, c := range []struct {
		name   string
		socket netwire.Socket
		first  []byte
		err    error
	}{
		{"malformed message", netwire.MainSocket, []byte{netwire.Version, 99}, nil},
		{"truncated message", netwire.MainSocket, lock[:len(lock)-1], nil},
		{"the question on the main socket", netwire.MainSocket, may, nil},
		{"AddPeer on the question socket", netwire.QuestionSocket, addPeer, nil},
		{"Lock on the question socket", netwire.QuestionSocket, lock, nil},
		{"a refused packet", netwire.MainSocket, nil, errRefusedPacket},
		{"a read error", netwire.MainSocket, nil, errors.New("boom")},
	} {
		// A valid request queued after the refused one must never be read.
		conn := (&fakeConn{}).queue(c.first, c.err).queue(lock, nil)
		h := &fakeHandler{reply: netwire.Reply{Status: netwire.OK}}
		serveConn(t.Context(), c.socket, conn, h, slog.New(slog.DiscardHandler))
		if len(h.calls) != 0 || len(conn.written) != 0 || !conn.closed || len(conn.packets) != 1 {
			t.Errorf("%s: handler calls %d, replies %d, closed %v, unread %d", c.name, len(h.calls), len(conn.written), conn.closed, len(conn.packets))
		}
	}
}

func TestServeConnNeverSendsAReplyTheProtocolForbids(t *testing.T) {
	remove := encode(t, netwire.Request{Verb: netwire.RemovePeer, Key: key})
	may := encode(t, netwire.Request{Verb: netwire.May, Addr: device, Place: 7})
	for name, c := range map[string]struct {
		socket netwire.Socket
		req    []byte
		reply  netwire.Reply
	}{
		"a preshared key on RemovePeer": {netwire.MainSocket, remove, netwire.Reply{Status: netwire.OK, PSK: key}},
		"a server key on RemovePeer":    {netwire.MainSocket, remove, netwire.Reply{Status: netwire.OK, ServerKey: key}},
		"May saying NotFound":           {netwire.QuestionSocket, may, netwire.Reply{Status: netwire.NotFound}},
	} {
		conn := (&fakeConn{}).queue(c.req, nil)
		h := &fakeHandler{reply: c.reply}
		serveConn(t.Context(), c.socket, conn, h, slog.New(slog.DiscardHandler))
		if len(h.calls) != 1 || len(conn.written) != 0 || !conn.closed {
			t.Errorf("%s: calls %d, written %d, closed %v", name, len(h.calls), len(conn.written), conn.closed)
		}
	}
}

// recorder keeps every log record, so a test can check its attributes.
type recorder struct {
	mu      sync.Mutex
	records []slog.Record
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *recorder) WithGroup(string) slog.Handler            { return r }
func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, rec.Clone())
	return nil
}

func TestServeConnNeverLogsMessageContents(t *testing.T) {
	var logs bytes.Buffer
	rec := &recorder{}
	log := slog.New(slog.NewMultiHandler(slog.NewTextHandler(&logs, nil), rec))
	addPeer := encode(t, netwire.Request{Verb: netwire.AddPeer, Key: key, Addr: device})
	for _, c := range []struct {
		socket netwire.Socket
		data   []byte
	}{
		{netwire.QuestionSocket, addPeer},                     // wrong socket
		{netwire.MainSocket, append(bytes.Clone(addPeer), 0)}, // malformed
	} {
		serveConn(t.Context(), c.socket, (&fakeConn{}).queue(c.data, nil), &fakeHandler{}, log)
	}
	h := &fakeHandler{reply: netwire.Reply{Status: netwire.OK, PSK: key}} // forbidden without WithPSK
	serveConn(t.Context(), netwire.MainSocket, (&fakeConn{}).queue(addPeer, nil), h, log)
	text := logs.String()
	if text == "" {
		t.Fatal("refusals were not logged")
	}
	for _, secret := range []string{hex.EncodeToString(key[:]), hex.EncodeToString(key[:4]), string(key[:4]), device.String()} {
		if bytes.Contains([]byte(text), []byte(secret)) {
			t.Fatalf("a log line repeats message contents: %q", text)
		}
	}
	// Whatever a future line adds, it may name only the socket and the verb,
	// and only as numbers.
	if len(rec.records) != 3 {
		t.Fatalf("%d log records, want one per refusal", len(rec.records))
	}
	for _, r := range rec.records {
		r.Attrs(func(a slog.Attr) bool {
			if (a.Key != "socket" && a.Key != "verb") || a.Value.Kind() != slog.KindInt64 {
				t.Errorf("log record %q carries %s=%v", r.Message, a.Key, a.Value)
			}
			return true
		})
	}
}

func TestServeConnStopsWhenTheContextEnds(t *testing.T) {
	conn := &fakeConn{block: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		serveConn(ctx, netwire.MainSocket, conn, &fakeHandler{}, slog.New(slog.DiscardHandler))
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serveConn kept a connection after its context ended")
	}
}

func TestConfigRefusesBlurredSockets(t *testing.T) {
	h := &fakeHandler{}
	for name, c := range map[string]Config{
		"no handler":           {MainUID: 1001, QuestionUID: 1002},
		"root on the main":     {MainUID: 0, QuestionUID: 1002, Handler: h},
		"root on the question": {MainUID: 1001, QuestionUID: 0, Handler: h},
		"one UID on both":      {MainUID: 1001, QuestionUID: 1001, Handler: h},
	} {
		if !errors.Is(c.check(), ErrConfig) {
			t.Errorf("%s: accepted", name)
		}
	}
	good := Config{MainUID: 1001, QuestionUID: 1002, Handler: h}
	if good.check() != nil || good.allowedUID(netwire.MainSocket) != 1001 || good.allowedUID(netwire.QuestionSocket) != 1002 {
		t.Fatal("a sound configuration was refused or mixed up")
	}
}
