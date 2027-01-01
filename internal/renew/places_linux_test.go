//go:build linux

package renew

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/certclient"
	"github.com/denyfirst/borte/internal/certd"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
)

// signer is the CA behind borte-certd: it signs each request it is given
// for the name the request holds, after the issuer's own checks, and can
// hold an order until it is let go.
type signer struct {
	t  *testing.T
	ca *testCA

	mu    sync.Mutex
	taken []issuer.Order
	hold  chan struct{} // when set, the web places' order waits for it
	held  chan struct{} // when set, closed once that order waits
}

func (s *signer) Issue(ctx context.Context, o issuer.Order, stage func(issuer.Stage)) ([][]byte, error) {
	s.mu.Lock()
	s.taken = append(s.taken, o)
	hold, held := s.hold, s.held
	s.mu.Unlock()
	req, err := issuer.CheckRequest(o.Request, o.Which, o.Name)
	if err != nil || o.Yes != yes {
		s.t.Errorf("borte-certd let through an order the issuer refuses: %v, under %+v", err, o.Yes)
		return nil, &issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonRequest}
	}
	stage(issuer.StageOrder)
	if o.Which == issuer.Places && hold != nil {
		close(held)
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	now := time.Now()
	leaf := s.ca.leaf(s.t, req.PublicKey, func(c *x509.Certificate) {
		c.DNSNames = []string{o.Which.Holds(o.Name)}
		c.NotBefore, c.NotAfter = now.Add(-time.Minute), now.Add(90*24*time.Hour)
	})
	return [][]byte{leaf, s.ca.inter.Raw}, nil
}

// orders returns the orders taken so far.
func (s *signer) orders() []issuer.Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.taken)
}

func (s *signer) Renewal(_ context.Context, h issuer.Held) issuer.Renewal {
	return issuer.Renewal{At: h.NotBefore.Add(60 * 24 * time.Hour), Ask: time.Now().Add(time.Hour)}
}

func (s *signer) Hand(context.Context, issuer.Order, bool) (issuer.Hand, error) {
	return toWrite(issuer.SeenNone), nil
}

func (s *signer) Terms(context.Context) (string, error) { return terms, nil }
func (s *signer) Account() string                       { return "https://acme-v02.api.letsencrypt.org/acme/acct/1" }

// memFiles keeps borte-certd's book in memory.
type memFiles struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (f *memFiles) Read(name string, _ int64) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return bytes.Clone(b), nil
}

func (f *memFiles) Write(name string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[name] = bytes.Clone(data)
	return nil
}

// sockets runs borte-certd twice on one book, for this test's one user:
// once with it as borted, once with it as borte-proxy. It returns borted's
// socket of the one and borte-proxy's of the other.
func sockets(t *testing.T, s *signer) (bortedSock, proxySock string) {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-certd never admits root, so this runs as another user")
	}
	me := uint32(uid) // #nosec G115 -- a Linux UID fits in uint32.
	book, err := certd.OpenBook(&memFiles{m: map[string][]byte{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	serve := func(borted, proxy uint32) (string, string) {
		at := t.TempDir()
		var lns []*net.UnixListener
		var paths []string
		for _, name := range []string{"certd.sock", "places.sock"} {
			path := filepath.Join(at, name)
			ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			lns, paths = append(lns, ln), append(paths, path)
		}
		wg.Go(func() {
			cfg := certd.Config{BortedUID: borted, ProxyUID: proxy, Name: gate, Directory: dir, Orders: s, Book: book}
			if err := certd.Serve(ctx, cfg, lns[0], lns[1]); err != nil {
				t.Errorf("Serve: %v", err)
			}
		})
		return paths[0], paths[1]
	}
	bortedSock, _ = serve(me, me+1)
	_, proxySock = serve(me+1, me)
	return bortedSock, proxySock
}

// TestBothCertificatesComeThroughBorteCertd: through borte-certd's two
// sockets, borted's renewer of the web places' certificate has their
// holder ask for the wildcard alone, with a key of its own, on borte-proxy's
// socket; the holder keeps it in its own files, apart from the pages', and
// borted hears how the order ended on its own socket. When borte-certd
// begins no order, since another runs or the last began too soon, the
// wait it names comes through, and the order gives way without a record.
// The pages' renewer, on borted's socket, is held to none of that.
func TestBothCertificatesComeThroughBorteCertd(t *testing.T) {
	s := &signer{t: t, ca: newCA(t)}
	bortedSock, proxySock := sockets(t, s)
	me := uint32(os.Getuid()) // #nosec G115 -- a Linux UID fits in uint32.
	ctx := context.Background()
	holderDir := t.TempDir()
	if err := os.Chmod(holderDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var records []audit.Record
	var mu sync.Mutex
	renewer := func(which issuer.Which, sock string) (*Renewer, *keypair.Holder) {
		h := keypair.NewHolder(which.Holds(gate), holderDir, me, map[issuer.Which]keypair.Files{issuer.Pages: keypair.PagesFiles, issuer.Places: keypair.PlacesFiles}[which], nil)
		get := keypair.Getter{Name: which.Holds(gate), Certd: certclient.New(sock, me), Keep: h.Keep, Now: time.Now}
		return &Renewer{
			Which: which, Name: which.Holds(gate), Certd: certclient.New(bortedSock, me), Get: get.Get,
			Agreed: func() (issuer.Yes, error) { return yes, nil },
			Current: func(context.Context) (*x509.Certificate, error) {
				if c := h.Current(); c != nil {
					return c.Leaf, nil
				}
				return nil, nil
			},
			Record: func(r audit.Record) error {
				mu.Lock()
				defer mu.Unlock()
				records = append(records, r)
				return nil
			},
		}, h
	}
	places, placesHolder := renewer(issuer.Places, proxySock)
	if wait := places.Step(ctx); wait <= 59*time.Minute || len(records) != 1 || records[0].Outcome != audit.Done {
		t.Fatalf("the web places' order: waits %v, recorded %+v", wait, records)
	}
	if o := s.orders()[0]; o.Which != issuer.Places || o.Name != gate {
		t.Errorf("borte-certd ordered %v for %q", o.Which, o.Name)
	}
	kept, err := keypair.Read(holderDir, me, keypair.PlacesFiles, "*."+gate, time.Now())
	if err != nil || !kept.Leaf.Equal(placesHolder.Current().Leaf) {
		t.Fatalf("the web places' files: %v", err)
	}
	if _, err := keypair.Read(holderDir, me, keypair.PagesFiles, gate, time.Now()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the pages' files: %v", err)
	}
	// borted hears of it on its own socket: a renewer started again owes
	// nothing and asks borte-certd when to renew.
	again, _ := renewer(issuer.Places, proxySock)
	again.Current = places.Current
	again.resume(ctx)
	if p := again.Picture(); p.Last.Err != nil || p.Last.At.IsZero() || p.Directory != dir {
		t.Errorf("borted heard %+v", p)
	}
	if wait := again.Step(ctx); wait < 59*24*time.Hour || len(s.orders()) != 1 {
		t.Errorf("started again: waits %v, ordered %d", wait, len(s.orders()))
	}

	// Too soon: the wait borte-certd names comes through.
	before := time.Now()
	var f *issuer.Failure
	if _, err := places.Order(ctx, yes, nil); !errors.As(err, &f) || f.Reason != issuer.ReasonTooSoon || len(s.orders()) != 1 {
		t.Fatalf("an order too soon: %v", err)
	}
	if next := places.Picture().Next; next.Before(before.Add(certd.PlacesSpacing-time.Minute)) || next.After(time.Now().Add(TrySpacing)) {
		t.Errorf("too soon: the next order is at %v, %v from now", next, time.Until(next))
	}
	if len(records) != 1 || places.Picture().Last.Err != nil {
		t.Errorf("an order that gave way was recorded: %+v", records[1:])
	}

	// The pages' order is held to none of it.
	pagesR, pagesHolder := renewer(issuer.Pages, bortedSock)
	if _, err := pagesR.Order(ctx, yes, nil); err != nil || pagesHolder.Current() == nil {
		t.Fatalf("the pages' order: %v", err)
	}
	if o := s.orders()[1]; o.Which != issuer.Pages || o.Name != gate {
		t.Errorf("borte-certd ordered %v for %q", o.Which, o.Name)
	}
	if _, err := keypair.Read(holderDir, me, keypair.PagesFiles, gate, time.Now()); err != nil {
		t.Errorf("the pages' files: %v", err)
	}

	// Another runs: the web places' order gives way for a minute. On a
	// borte-certd of its own, with nothing too soon, one order is held
	// while borted's renewer asks.
	s2 := &signer{t: t, ca: s.ca, hold: make(chan struct{}), held: make(chan struct{})}
	bortedSock2, proxySock2 := sockets(t, s2)
	bortedSock = bortedSock2
	other, _ := renewer(issuer.Places, proxySock2)
	ran := make(chan error, 1)
	go func() { _, err := other.Order(ctx, yes, nil); ran <- err }()
	<-s2.held
	busy, _ := renewer(issuer.Places, proxySock2)
	before = time.Now()
	if _, err := busy.Order(ctx, yes, nil); !errors.As(err, &f) || f.Reason != issuer.ReasonBusy {
		t.Errorf("while another runs: %v", err)
	}
	if next := busy.Picture().Next; next.Before(before.Add(BusyWait)) || next.After(time.Now().Add(BusyWait)) {
		t.Errorf("while another runs: the next order is at %v", next)
	}
	close(s2.hold)
	if err := <-ran; err != nil {
		t.Errorf("the order held: %v", err)
	}
}
