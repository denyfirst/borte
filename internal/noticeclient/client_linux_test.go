//go:build linux

package noticeclient

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticed"
	"github.com/denyfirst/borte/internal/noticewire"
)

// post keeps what borte-notice would send.
type post struct {
	mu   sync.Mutex
	sent []notice.Text
}

func (p *post) Telegram(_ context.Context, _ notice.Bot, t notice.Text) notice.Result {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sent = append(p.sent, t)
	return notice.Sent
}

// out is what went out so far.
func (p *post) out() []notice.Text {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.sent)
}

func (p *post) Mail(context.Context, notice.Account, notice.Text) notice.Result {
	return notice.Unreachable
}
func (p *post) Bot(context.Context, string) (string, notice.Result) { return "", notice.Unreachable }
func (p *post) Join(context.Context, string, noticewire.Code) (int64, string, notice.Result) {
	return 0, "", notice.Unreachable
}

// serve runs borte-notice's two sockets with this test's user as borted's,
// and returns their paths.
func serve(t *testing.T, p *post) (borted, root string) {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-notice never takes root for borted, so this runs as another user")
	}
	dir := t.TempDir()
	var lns []*net.UnixListener
	for _, name := range []string{"notice.sock", "root.sock"} {
		ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(dir, name), Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
	}
	kept, err := notice.Bot{Token: "12345:" + strings.Repeat("x", 35), Name: "example_gate_bot", Chat: 77, Title: "IT on call"}.Keep()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		cfg := noticed.Config{BortedUID: uint32(uid), Name: "gate.example.org", Telegram: kept, Reach: p, Log: slog.New(slog.DiscardHandler)} // #nosec G115 -- a Linux UID fits in uint32.
		if err := noticed.Serve(ctx, cfg, lns[0], lns[1]); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return lns[0].Addr().String(), lns[1].Addr().String()
}

func TestTheClientTalksToBorteNotice(t *testing.T) {
	p := &post{}
	borted, root := serve(t, p)
	c := New(borted, uint32(os.Getuid())) // #nosec G115 -- a Linux UID fits in uint32.
	on, err := c.On(t.Context())
	if err != nil || len(on) != 1 || on[notice.Telegram] != "IT on call" {
		t.Fatalf("on: %v, %v", on, err)
	}
	if r, err := c.Tell(t.Context(), notice.Telegram, message); r != notice.Sent || err != nil {
		t.Errorf("by Telegram: %v, %v", r, err)
	}
	if r, err := c.Tell(t.Context(), notice.Mail, message); r != notice.Off || err != nil {
		t.Errorf("by mail, which is off: %v, %v", r, err)
	}
	if out := p.out(); len(out) != 1 || out[0].Lines[0].Text != "Two new devices joined." {
		t.Errorf("went out: %+v", out)
	}
	// Root's socket answers borted nothing.
	if _, err := New(root, uint32(os.Getuid())).On(t.Context()); err == nil { // #nosec G115 -- a Linux UID fits in uint32.
		t.Error("root's socket answered")
	}
}

func TestTheClientTalksOnlyToASocketSystemdMade(t *testing.T) {
	p := &post{}
	borted, _ := serve(t, p)
	if _, err := New(borted, uint32(os.Getuid())+1).Tell(t.Context(), notice.Telegram, message); !errors.Is(err, ErrServer) || len(p.out()) != 0 { // #nosec G115 -- a Linux UID fits in uint32.
		t.Errorf("another user's socket: %v, sent %d", err, len(p.out()))
	}
	if _, err := New(filepath.Join(t.TempDir(), "notice.sock"), 0).On(t.Context()); !errors.Is(err, ErrOff) {
		t.Errorf("no socket: %v", err)
	}
	// One that nobody listens on is not a gate without notices.
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "notice.sock"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if _, err := New(ln.Addr().String(), 0).On(t.Context()); err == nil || errors.Is(err, ErrOff) {
		t.Errorf("a dead socket: %v", err)
	}
}
