package pages

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/proxy"
	"github.com/denyfirst/borte/internal/proxywire"
)

// TestBrowserALockedAppDoesNotComeBack: an app behind borte-proxy, in an
// ordinary window, whose pages say that a browser may keep them. Once the
// device locks, a reload and a link show Locked, and so does every "back"
// from there, the page just left included. A browser that has no whole page
// left in its memory, as after a restart, shows Locked at once. Unlocked,
// the app knows the person again, and what they typed before the lock is
// still in its form.
func TestBrowserALockedAppDoesNotComeBack(t *testing.T) {
	const name = "gate.example.org"
	chain, key, _ := pagestest.Issue(t, "*."+name)
	cert, err := keypair.ParseCertificate(chain, key, "*."+name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certs := keypair.NewCertificates("*." + name)
	certs.Set(cert)
	first, _ := pem.Decode(chain)
	leaf, err := x509.ParseCertificate(first.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, _ := r.Cookie("who")
		if who == nil {
			http.SetCookie(w, &http.Cookie{Name: "who", Value: "Rauf", Path: "/", MaxAge: 3600, Secure: true, HttpOnly: true})
			who = &http.Cookie{Value: "nobody yet"}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = fmt.Fprintf(w, `<!doctype html><title>The wiki</title><p>%s</p><form method="post" action="/save"><input name="note"></form>`, who.Value)
	}))
	t.Cleanup(app.Close)

	places := proxy.NewPlaces()
	table := []proxywire.Place{{Number: 5, Label: "wiki", Name: "Wiki", Icon: "i-doc", App: netip.MustParseAddrPort("10.20.5.10:3000")}}
	if places.Take(proxywire.Request{Verb: proxywire.Table, Table: 1, Parts: 1, Places: table}) != 1 {
		t.Fatal("borte-proxy did not take the wiki")
	}
	var locked atomic.Bool
	var lns [2]net.Listener
	for i := range lns {
		if lns[i], err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		ended <- proxy.ServeWeb(ctx, proxy.Web{
			Name: name, Places: places, Certs: certs,
			May: func(context.Context, netip.Addr, uint32) (netwire.Reply, error) {
				if locked.Load() {
					return netwire.Reply{Status: netwire.Locked}, nil
				}
				return netwire.Reply{Status: netwire.OK}, nil
			},
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, app.Listener.Addr().String())
			},
		}, lns[0], lns[1])
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	})

	for _, x := range []struct {
		name  string
		whole bool // it keeps whole pages in its memory, as it does until it ends
		flags []string
	}{
		{"with pages kept whole", true, nil},
		{"with no page kept whole", false, []string{"--disable-features=BackForwardCache"}},
	} {
		t.Run(x.name, func(t *testing.T) {
			br := startBrowser(t, append(x.flags,
				"--host-resolver-rules=MAP *."+name+" "+lns[0].Addr().String(),
				"--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(spki[:]))...)
			br.ordinary = true
			p := br.open(t, "https://wiki."+name, phoneScreen, false)
			// shows waits for the page at path, which is the app's or Locked.
			shows := func(path string, app bool, when string) {
				t.Helper()
				title := "Locked · borte"
				if app {
					title = "The wiki"
				}
				p.waitFor(`document.readyState === "complete" && location.pathname === `+quoted(path)+` && document.title === `+quoted(title), when+", "+path+" as "+title)
			}
			do := func(js string) { t.Helper(); p.must(p.eval(js, nil)) }
			opens := func() {
				t.Helper()
				locked.Store(false)
				for _, path := range []string{"/a", "/b", "/c"} {
					p.visit(path)
					shows(path, true, "unlocked")
				}
			}

			opens()
			do(`history.back()`)
			shows("/b", true, "unlocked, back")
			do(`history.forward()`)
			shows("/c", true, "unlocked, forward")
			locked.Store(true)
			do(`location.reload()`)
			shows("/c", false, "locked, a reload")
			do(`history.back()`)
			shows("/b", false, "a reload, then back")
			do(`history.back()`)
			shows("/a", false, "a reload, then back twice")

			locked.Store(false)
			p.visit("/a")
			shows("/a", true, "unlocked again")
			if got := p.text("p", false); got != "Rauf" {
				t.Errorf("after the lock the app knows %q", got)
			}
			opens()
			locked.Store(true)
			do(`location.href = "/d"`)
			shows("/d", false, "locked, a link")
			do(`history.back()`)
			shows("/c", false, "a link, then back")
			do(`history.back()`)
			shows("/b", false, "a link, then back twice")

			opens()
			p.fill(`input[name="note"]`, 0, "half a page")
			locked.Store(true)
			do(`document.querySelector("form").submit()`)
			shows("/save", false, "locked, a form sent")
			locked.Store(false)
			do(`history.back()`)
			shows("/c", true, "unlocked, back to the form")
			// The browser puts the text back a moment after the page is complete.
			p.waitFor(`document.querySelector("input").value === "half a page"`, "what was typed in the form")

			if !x.whole {
				opens()
				locked.Store(true)
				do(`history.back()`)
				shows("/b", false, "locked, back at once")
			}
		})
	}
}
