//go:build linux

package proxyclient

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/proxy"
	"github.com/denyfirst/borte/internal/proxywire"
)

func me(t *testing.T) uint32 {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("borte-proxy never admits root, so this runs as another user")
	}
	return uint32(uid) // #nosec G115 -- a Linux UID fits in uint32.
}

// serve runs borte-proxy's socket for borted, this test's user, and
// returns its path and its table.
func serve(t *testing.T, leaf *x509.Certificate) (string, *proxy.Places) {
	t.Helper()
	uid := me(t)
	path := filepath.Join(t.TempDir(), "borted.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	places := proxy.NewPlaces()
	cfg := proxy.Config{
		BortedUID: uid, Name: gate, Places: places,
		Held: func() *x509.Certificate { return leaf },
		Get: func(_ context.Context, y issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
			if y != yes {
				return nil, errors.New("another yes")
			}
			stage(issuer.StageRequest)
			stage(issuer.StageFinish)
			return leaf, nil
		},
		Look: func(_ context.Context, at netip.AddrPort, name string) (appcert.Cert, error) {
			if at != app || name != "wiki."+gate {
				return appcert.Cert{}, appcert.ErrNoAnswer
			}
			return own, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := proxy.Serve(ctx, cfg, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	return path, places
}

func TestBortedTalksToBorteProxy(t *testing.T) {
	leaf, err := x509.ParseCertificate(leafFor(t, []string{"*." + gate}))
	if err != nil {
		t.Fatal(err)
	}
	path, places := serve(t, leaf)
	cl := New(path, me(t), gate)
	ctx := context.Background()

	table := placesN(2*proxywire.PerPart + 3)
	if served, err := cl.Table(ctx, 1, table); err != nil || served != 1 {
		t.Fatalf("Table: %d, %v", served, err)
	}
	if got, ok := places.Place(table[40].Label); !ok || !reflect.DeepEqual(got, table[40]) {
		t.Fatalf("borte-proxy serves %+v, %v", got, ok)
	}
	if served, err := cl.Table(ctx, 1, table[:1]); err != nil || served != 1 {
		t.Fatalf("the same table again: %d, %v", served, err)
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		places.Stop(table[3].Number, own, appcert.Cert{SHA256: [32]byte{9}, Until: 1893456000})
	}()
	served, stops, err := cl.Wait(ctx, 1)
	if err != nil || served != 1 || len(stops) != 1 || stops[0].Number != table[3].Number {
		t.Fatalf("Wait: %d %+v %v", served, stops, err)
	}

	if got, err := cl.Look(ctx, app, "wiki"); err != nil || got != own {
		t.Fatalf("Look: %+v, %v", got, err)
	}
	if _, err := cl.Look(ctx, app, "git"); !errors.Is(err, appcert.ErrNoAnswer) {
		t.Fatalf("a look where nothing answers: %v", err)
	}
	if got, err := cl.Holds(ctx); err != nil || !slices.Equal(got.Raw, leaf.Raw) {
		t.Fatalf("Holds: %v", err)
	}
	var heard []issuer.Stage
	if got, err := cl.Order(ctx, yes, func(st issuer.Stage) { heard = append(heard, st) }); err != nil || !slices.Equal(got.Raw, leaf.Raw) || len(heard) != 2 {
		t.Fatalf("Order: %v, heard %v", err, heard)
	}
}

func TestBortedAsksBorteProxyOnlyOverASocketSystemdMade(t *testing.T) {
	path, _ := serve(t, nil)
	cl := New(path, 0, gate) // systemd's sockets are root's; this one is not
	if _, err := cl.Holds(context.Background()); !errors.Is(err, ErrServer) {
		t.Fatalf("a socket another user made was asked: %v", err)
	}
}

func placesN(n int) []proxywire.Place { return places(n) }
