//go:build linux

package certclient

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/certd"
	"github.com/denyfirst/borte/internal/issuer"
)

const gate = "gate.example.org"

// orders answers as the issuer would, for whatever request it is given.
type orders struct {
	mu    sync.Mutex
	asked []issuer.Order
}

func (o *orders) Issue(_ context.Context, order issuer.Order, stage func(issuer.Stage)) ([][]byte, error) {
	o.mu.Lock()
	o.asked = append(o.asked, order)
	o.mu.Unlock()
	stage(issuer.StageRequest)
	stage(issuer.StageFinish)
	return [][]byte{{0x30, 1}, {0x30, 2}}, nil
}

// taken returns the orders asked so far.
func (o *orders) taken() []issuer.Order {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.asked)
}

func (o *orders) Renewal(context.Context, issuer.Held) issuer.Renewal {
	return issuer.Renewal{At: t0.Add(30 * 24 * time.Hour), Ask: t0.Add(time.Hour)}
}

func (o *orders) Terms(context.Context) (string, error) { return terms, nil }
func (o *orders) Account() string                       { return "" }

// files keeps borte-certd's book in memory.
type files struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (f *files) Read(name string, _ int64) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return bytes.Clone(b), nil
}

func (f *files) Write(name string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[name] = bytes.Clone(data)
	return nil
}

// serve runs borte-certd's socket for this test's user and returns its
// path.
func serve(t *testing.T, o *orders) string {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-certd never admits root, so this runs as another user")
	}
	path := filepath.Join(t.TempDir(), "certd.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	book, err := certd.OpenBook(&files{m: map[string][]byte{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		cfg := certd.Config{BortedUID: uint32(uid), Name: gate, Directory: dir, Orders: o, Book: book} // #nosec G115 -- a Linux UID fits in uint32.
		if err := certd.Serve(ctx, cfg, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return path
}

func TestTheClientTalksToBorteCertd(t *testing.T) {
	o := &orders{}
	path := serve(t, o)
	c := New(path, uint32(os.Getuid())) // #nosec G115 -- a Linux UID fits in uint32.
	ctx := context.Background()
	if ren, err := c.When(ctx, held); err != nil || ren.At != t0.Add(30*24*time.Hour) {
		t.Fatalf("When: %+v, %v", ren, err)
	}
	if got, err := c.Terms(ctx); err != nil || got != terms {
		t.Fatalf("Terms: %q, %v", got, err)
	}
	var stages []issuer.Stage
	chain, err := c.Issue(ctx, []byte{0x30, 9}, terms, func(s issuer.Stage) { stages = append(stages, s) })
	if err != nil || len(chain) != 2 || !slices.Equal(stages, []issuer.Stage{issuer.StageRequest, issuer.StageFinish}) {
		t.Fatalf("Issue: %x, %v, heard %v", chain, err, stages)
	}
	if asked := o.taken(); len(asked) != 1 || asked[0].Name != gate || !bytes.Equal(asked[0].Request, []byte{0x30, 9}) || asked[0].Terms != terms {
		t.Errorf("borte-certd was asked %+v", asked)
	}
	st, err := c.State(ctx)
	if err != nil || st.Directory != dir || !st.Last.Issued() {
		t.Fatalf("State: %+v, %v", st, err)
	}
}

func TestTheClientTalksOnlyToASocketSystemdMade(t *testing.T) {
	path := serve(t, &orders{})
	other := uint32(os.Getuid()) + 1 // #nosec G115 -- a Linux UID fits in uint32.
	if _, err := New(path, other).State(context.Background()); !errors.Is(err, ErrServer) {
		t.Errorf("a socket of another user: %v", err)
	}
	if _, err := New(filepath.Join(t.TempDir(), "none.sock"), 0).State(context.Background()); err == nil {
		t.Error("no socket: answered")
	}
}
