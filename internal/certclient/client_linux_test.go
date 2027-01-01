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
func (o *orders) Hand(context.Context, issuer.Order, bool) (issuer.Hand, error) {
	return issuer.Hand{}, &issuer.Failure{Stage: issuer.StageFind, Reason: issuer.ReasonNoRecord}
}
func (o *orders) Account() string { return "" }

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

// serve runs borte-certd's sockets with this test's user as which's, and
// returns the path of that one's socket.
func serve(t *testing.T, o *orders, which issuer.Which) string {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-certd never admits root, so this runs as another user")
	}
	at := t.TempDir()
	paths := map[issuer.Which]string{issuer.Pages: filepath.Join(at, "certd.sock"), issuer.Places: filepath.Join(at, "places.sock")}
	lns := map[issuer.Which]*net.UnixListener{}
	for w, path := range paths {
		ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		lns[w] = ln
	}
	me := uint32(uid) // #nosec G115 -- a Linux UID fits in uint32.
	borted, proxy := me, me+1
	if which == issuer.Places {
		borted, proxy = me+1, me
	}
	book, err := certd.OpenBook(&files{m: map[string][]byte{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		cfg := certd.Config{BortedUID: borted, ProxyUID: proxy, Name: gate, Directory: dir, Orders: o, Book: book}
		if err := certd.Serve(ctx, cfg, lns[issuer.Pages], lns[issuer.Places]); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return paths[which]
}

func TestTheClientTalksToBorteCertd(t *testing.T) {
	o := &orders{}
	path := serve(t, o, issuer.Pages)
	c := New(path, uint32(os.Getuid())) // #nosec G115 -- a Linux UID fits in uint32.
	ctx := context.Background()
	if ren, err := c.When(ctx, held); err != nil || ren.At != t0.Add(30*24*time.Hour) {
		t.Fatalf("When: %+v, %v", ren, err)
	}
	if got, err := c.Terms(ctx); err != nil || got != terms {
		t.Fatalf("Terms: %q, %v", got, err)
	}
	var stages []issuer.Stage
	chain, err := c.Issue(ctx, []byte{0x30, 9}, yes, func(s issuer.Stage) { stages = append(stages, s) })
	if err != nil || len(chain) != 2 || !slices.Equal(stages, []issuer.Stage{issuer.StageRequest, issuer.StageFinish}) {
		t.Fatalf("Issue: %x, %v, heard %v", chain, err, stages)
	}
	if asked := o.taken(); len(asked) != 1 || asked[0].Which != issuer.Pages || asked[0].Name != gate || !bytes.Equal(asked[0].Request, []byte{0x30, 9}) || asked[0].Yes != yes {
		t.Errorf("borte-certd was asked %+v", asked)
	}
	st, err := c.State(ctx, issuer.Pages)
	if err != nil || st.Directory != dir || !st.Last.Issued() {
		t.Fatalf("State: %+v, %v", st, err)
	}
}

// TestBorteProxysClientOrdersTheWebPlacesCertificateAlone: the same client
// on borte-proxy's socket orders the web places' certificate, and every
// other question of its is left unanswered.
func TestBorteProxysClientOrdersTheWebPlacesCertificateAlone(t *testing.T) {
	o := &orders{}
	c := New(serve(t, o, issuer.Places), uint32(os.Getuid())) // #nosec G115 -- a Linux UID fits in uint32.
	ctx := context.Background()
	chain, err := c.Issue(ctx, []byte{0x30, 9}, yes, nil)
	if err != nil || len(chain) != 2 {
		t.Fatalf("Issue: %x, %v", chain, err)
	}
	if asked := o.taken(); len(asked) != 1 || asked[0].Which != issuer.Places || asked[0].Name != gate {
		t.Errorf("borte-certd was asked %+v", asked)
	}
	if _, err := c.When(ctx, held); err == nil {
		t.Error("When was answered")
	}
	if _, err := c.Terms(ctx); err == nil {
		t.Error("Terms was answered")
	}
	for _, which := range []issuer.Which{issuer.Pages, issuer.Places} {
		if _, err := c.State(ctx, which); err == nil {
			t.Errorf("State was answered about %v", which)
		}
	}
	// A second order soon after the first is refused, with how long to
	// wait, and reaches no one.
	var f *issuer.Failure
	if _, err := c.Issue(ctx, []byte{0x30, 9}, yes, nil); !errors.As(err, &f) || f.Reason != issuer.ReasonTooSoon ||
		f.Wait <= 0 || f.Wait > certd.PlacesSpacing || len(o.taken()) != 1 {
		t.Errorf("a second order at once: %v", err)
	}
}

func TestTheClientTalksOnlyToASocketSystemdMade(t *testing.T) {
	path := serve(t, &orders{}, issuer.Pages)
	other := uint32(os.Getuid()) + 1 // #nosec G115 -- a Linux UID fits in uint32.
	if _, err := New(path, other).State(context.Background(), issuer.Pages); !errors.Is(err, ErrServer) {
		t.Errorf("a socket of another user: %v", err)
	}
	if _, err := New(filepath.Join(t.TempDir(), "none.sock"), 0).State(context.Background(), issuer.Pages); err == nil {
		t.Error("no socket: answered")
	}
}
