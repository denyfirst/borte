package appcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"slices"
	"testing"
	"time"
)

// An app opens only under the certificate it is held to: its own by
// SHA-256, a public one by its name, whoever renewed it. Every other one is
// said, as a look would say it, but for a public one whose time is not now
// or that cannot be judged: nothing is known to have changed there.
func TestCheckTakesOnlyTheCertificateHeld(t *testing.T) {
	root := (*maker)(nil).make(t, authority("Example Root"))
	mid := root.make(t, authority("Example Issuing"))
	rogue := (*maker)(nil).make(t, authority("Example Root"))
	server := func(m *maker, until time.Time, names ...string) maker {
		return m.make(t, x509.Certificate{DNSNames: names, NotAfter: until, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	}
	never := time.Time{}
	mine := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{CommonName: "appliance"}, DNSNames: []string{"wiki.example.org"}})
	again := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{CommonName: "appliance"}, DNSNames: []string{"wiki.example.org"}})
	ended := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{CommonName: "old"}, NotAfter: now.Add(-time.Hour)})
	roots := pool(root.cert)
	held := func(m maker) Cert { return judge([]*x509.Certificate{m.cert}, nil, now) }
	wiki, every := Cert{Name: "wiki.example.org"}, Cert{Name: "*.example.org"}

	good, later := server(&mid, never, "wiki.example.org"), server(&mid, never, "other.example.org", "Wiki.Example.org")
	star, tomorrow := server(&mid, never, "*.example.org"), server(&mid, now.Add(400*24*time.Hour), "wiki.example.org")
	old, client := server(&mid, now.Add(-time.Hour), "wiki.example.org"), mid.make(t, x509.Certificate{DNSNames: []string{"wiki.example.org"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	other, forged, stale := server(&mid, never, "git.example.org"), server(&rogue, never, "wiki.example.org"), server(&rogue, now.Add(-time.Hour), "wiki.example.org")
	for _, x := range []struct {
		what  string
		held  Cert
		chain []*x509.Certificate
		roots *x509.CertPool
		want  error // nil opens; ErrNotHTTPS, ErrEnded, ErrNoRoots; or an *OtherError with what is shown
	}{
		{"its own", held(mine), []*x509.Certificate{mine.cert}, roots, nil},
		{"its own, without roots", held(mine), []*x509.Certificate{mine.cert}, nil, nil},
		{"its own that ended", held(ended), []*x509.Certificate{ended.cert}, roots, nil},
		{"a new one saying the same of itself", held(mine), []*x509.Certificate{again.cert}, roots, &OtherError{held(again)}},
		{"its own behind another", held(mine), []*x509.Certificate{again.cert, mine.cert}, roots, &OtherError{held(again)}},
		{"a public one in place of its own", held(mine), []*x509.Certificate{good.cert, mid.cert}, roots, &OtherError{wiki}},
		{"a public one", wiki, []*x509.Certificate{good.cert, mid.cert}, roots, nil},
		{"a renewed public one, another name first", wiki, []*x509.Certificate{later.cert, mid.cert}, roots, nil},
		{"a public one for every name there", wiki, []*x509.Certificate{star.cert, mid.cert}, roots, nil},
		{"the wildcard held", every, []*x509.Certificate{star.cert, mid.cert}, roots, nil},
		{"one name in place of the wildcard", every, []*x509.Certificate{good.cert, mid.cert}, roots, &OtherError{wiki}},
		{"another name", wiki, []*x509.Certificate{other.cert, mid.cert}, roots, &OtherError{Cert{Name: "git.example.org"}}},
		{"an authority not trusted", wiki, []*x509.Certificate{forged.cert, rogue.cert}, roots, &OtherError{judge([]*x509.Certificate{forged.cert}, nil, now)}},
		{"no way to its authority", wiki, []*x509.Certificate{good.cert}, roots, &OtherError{judge([]*x509.Certificate{good.cert}, nil, now)}},
		{"one not for servers", wiki, []*x509.Certificate{client.cert, mid.cert}, roots, &OtherError{judge([]*x509.Certificate{client.cert}, nil, now)}},
		{"one it made itself", wiki, []*x509.Certificate{mine.cert}, roots, &OtherError{held(mine)}},
		{"one that ended", wiki, []*x509.Certificate{old.cert, mid.cert}, roots, ErrEnded},
		{"one not yet valid", wiki, []*x509.Certificate{tomorrow.cert, mid.cert}, roots, ErrEnded},
		{"one that ended, of an authority not trusted", wiki, []*x509.Certificate{stale.cert, rogue.cert}, roots, &OtherError{judge([]*x509.Certificate{stale.cert}, nil, now)}},
		{"a public one, without roots", wiki, []*x509.Certificate{good.cert, mid.cert}, nil, ErrNoRoots},
		{"nothing", wiki, nil, roots, ErrNotHTTPS},
		{"nothing, held to its own", held(mine), nil, roots, ErrNotHTTPS},
		{"more than Borte reads", held(mine), slices.Repeat([]*x509.Certificate{mine.cert}, maxChain+1), roots, ErrNotHTTPS},
	} {
		err := x.held.Check(x.chain, x.roots, now)
		var got, want *OtherError
		switch {
		case errors.As(x.want, &want):
			if !errors.As(err, &got) || got.Shown != want.Shown || !got.Shown.Valid() || got.Shown.ID() == x.held.ID() {
				t.Errorf("%s: %v; want %v", x.what, err, x.want)
			}
		case !errors.Is(err, x.want):
			t.Errorf("%s: %v; want %v", x.what, err, x.want)
		}
	}
}

// Over a real handshake the app is asked for the place's name, reads
// nothing unless it shows the certificate it is held to, and must hold its
// key: a certificate anyone can copy opens nothing.
func TestTheHandshakeEndsAtAnyOtherCertificate(t *testing.T) {
	mine := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{CommonName: "appliance"}})
	thief := (*maker)(nil).make(t, x509.Certificate{Subject: pkix.Name{CommonName: "appliance"}})
	held := judge([]*x509.Certificate{mine.cert}, nil, now)
	for _, x := range []struct {
		what         string
		key          *ecdsa.PrivateKey
		cert         *x509.Certificate
		opens, other bool
	}{
		{"its own", mine.key, mine.cert, true, false},
		{"another", thief.key, thief.cert, false, true},
		{"its own, with another key", thief.key, mine.cert, false, false},
	} {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			at, asked, inside := app(t, x.key, x.cert)
			conn, err := net.Dial("tcp", at.String())
			if err != nil {
				t.Fatal(err)
			}
			cfg := held.VerifyingConfig("wiki.gate.example.org", nil)
			cfg.MaxVersion = version
			c := tls.Client(conn, cfg)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			err = c.HandshakeContext(ctx)
			cancel()
			if err == nil {
				_, _ = c.Write([]byte("secret"))
			}
			_ = c.Close()
			var other *OtherError
			if (err == nil) != x.opens || errors.As(err, &other) != x.other {
				t.Errorf("%s, version %x: %v", x.what, version, err)
			}
			if x.other && other.Shown != judge([]*x509.Certificate{x.cert}, nil, now) {
				t.Errorf("%s: %+v was shown", x.what, other.Shown)
			}
			if name := asked.Load(); name != "wiki.gate.example.org" {
				t.Errorf("%s: it was asked for %v", x.what, name)
			}
			until := time.Now().Add(5 * time.Second)
			for x.opens && inside.Load() == 0 && time.Now().Before(until) {
				time.Sleep(time.Millisecond)
			}
			if n := inside.Load(); x.opens && n != int64(len("secret"))+1 || !x.opens && n != 0 {
				t.Errorf("%s: the app read %d bytes", x.what, n)
			}
		}
	}
}
