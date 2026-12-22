//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/proxy"
	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// serveProxy answers borted at path as borte-proxy does, with a table of
// its own, until the function it returns is called.
func serveProxy(t *testing.T, path string) (*proxy.Places, func()) {
	t.Helper()
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	table := proxy.NewPlaces()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- proxy.Serve(ctx, proxy.Config{
			BortedUID: uint32(os.Geteuid()), Name: testName, Places: table, // #nosec G115 -- a Linux UID fits in uint32.
			Held: func() *x509.Certificate { return nil },
			Get: func(context.Context, issuer.Yes, func(issuer.Stage)) (*x509.Certificate, error) {
				return nil, errors.New("not ordered in this test")
			},
			Look: func(context.Context, netip.AddrPort, string) (appcert.Cert, error) {
				return appcert.Cert{}, appcert.ErrNoAnswer
			},
		}, ln)
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("borte-proxy's side stopped with %v", err)
		}
	}
	t.Cleanup(stop)
	return table, stop
}

// has waits until table holds the place label, stopped or not.
func has(t *testing.T, c *child, table *proxy.Places, label string, stopped bool) proxywire.Place {
	t.Helper()
	for range 200 {
		if p, ok := table.Place(label); ok && p.Stopped == stopped {
			return p
		}
		time.Sleep(50 * time.Millisecond)
	}
	p, ok := table.Place(label)
	t.Fatalf("borte-proxy never had %q with stopped %v; it has %v, %+v:\n%s", label, stopped, ok, p, c.log())
	return p
}

// TestBortedKeepsBorteProxysTable: borted as a process sends borte-proxy's
// own code the web places its store keeps, keeps the stop borte-proxy
// tells, and gives both to a borte-proxy that starts anew.
func TestBortedKeepsBorteProxysTable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root")
	}
	dir := storetest.Dir(t)
	held, shown := appcert.Cert{SHA256: [32]byte{0x3a}, Until: 1_900_000_000}, appcert.Cert{SHA256: [32]byte{0x5e}, Until: 1_900_000_000}
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	limit, err := ceiling.Parse([]byte(testCeiling))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := places.AddWeb(tx, limit, "Wiki", places.Web{Label: "wiki", App: places.App{At: netip.MustParseAddrPort("10.20.5.10:443"), TLS: true},
			Cert: held, Trusted: time.Now().Unix()}, "i-doc", time.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "borted.sock")
	table, stop := serveProxy(t, path)
	s := allSockets(t)
	c := startBorted(t, dir, s.files(), socketNames, s.rootPath, s.port, s.dnsPort, childMore+"=-certd "+filepath.Join(t.TempDir(), "certd.sock")+" -proxy "+path)
	p := has(t, c, table, "wiki", false)
	if p.Name != "Wiki" || p.Icon != "i-doc" || p.App != netip.MustParseAddrPort("10.20.5.10:443") || !p.TLS || p.Cert != held {
		t.Errorf("borte-proxy has %+v", p)
	}
	served := table.Served()
	if !table.Stop(p.Number, held, shown) {
		t.Fatal("the place did not stop")
	}
	for range 200 {
		if table.Served() > served {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if table.Served() <= served {
		t.Fatalf("borted sent no table after the stop:\n%s", c.log())
	}
	has(t, c, table, "wiki", true)

	// A borte-proxy that starts anew has the place, stopped, from borted.
	stop()
	table, _ = serveProxy(t, path)
	has(t, c, table, "wiki", true)
	c.stop(t)
	if strings.Contains(c.log(), "level=ERROR") {
		t.Errorf("borted said an error:\n%s", c.log())
	}

	if db, err = store.Open(dir); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.View(func(tx *bolt.Tx) error {
		rs, err := audit.Newest(tx, 0, 1)
		if err != nil || len(rs) != 1 || rs[0].Action != "place-stop" || rs[0].Actor != "Borte" {
			t.Errorf("the audit log ends with %+v, %v", rs, err)
		}
		return nil
	})
}
