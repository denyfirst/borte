package places

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/proxywire"
)

// borte-proxy takes every web place Borte keeps: as many as Borte keeps,
// each name in the browser ParseLabel gives, each icon, and each app ParseApp gives,
// so no place an admin added is one the proxy's table refuses.
func TestBorteProxyTakesEveryWebPlaceBorteKeeps(t *testing.T) {
	if MaxLabel != proxywire.MaxLabel || MaxPlaces != proxywire.MaxPlaces {
		t.Fatalf("Borte keeps %d places with names of %d; borte-proxy takes %d with %d",
			MaxPlaces, MaxLabel, proxywire.MaxPlaces, proxywire.MaxLabel)
	}
	// It draws the icons Borte keeps, and no other.
	var kept []string
	for _, i := range Icons() {
		kept = append(kept, i.ID)
	}
	if !slices.Equal(kept, proxywire.Icons[:]) {
		t.Errorf("Borte keeps the icons %v; borte-proxy takes %v", kept, proxywire.Icons)
	}
	// Every string of up to five of these, typed, and some longer ones.
	alphabet := []string{"a", "Z", "0", "-", ".", " ", "x", "n", "ш"}
	typed := []string{"", strings.Repeat("w", MaxLabel), strings.Repeat("W", MaxLabel+1), "xn--80ak6aa92e", "HELP-desk", "wiki\u200b"}
	var grow func(s string, n int)
	grow = func(s string, n int) {
		typed = append(typed, s)
		if n == 0 {
			return
		}
		for _, c := range alphabet {
			grow(s+c, n-1)
		}
	}
	grow("", 5)
	taken := 0
	for _, s := range typed {
		l, err := ParseLabel(s)
		if err != nil {
			continue
		}
		taken++
		if !proxywire.ValidLabel(l) {
			t.Errorf("ParseLabel(%q) = %q, which borte-proxy refuses", s, l)
		}
	}
	if taken < 1000 {
		t.Fatalf("only %d names were taken; the test proves little", taken)
	}

	for _, s := range []string{
		"http://10.20.1.88", "http://10.20.1.88:8080", "https://10.20.1.88", "https://[2001:db8::10]:8443",
		"http://[fd20:1::5]", "http://127.0.0.1", "https://[::1]", "http://169.254.1.1", "http://[fe80::1]",
		"http://0.0.0.0", "http://224.0.0.1", "http://255.255.255.255", "http://[::ffff:10.20.1.88]", "http://10.20.1.88:0",
	} {
		app, err := ParseApp(s)
		if err != nil {
			continue
		}
		p := proxywire.Place{Number: 1, Label: "wiki", Name: "Wiki", Icon: "i-doc", App: app.At, TLS: app.TLS}
		if app.TLS {
			p.Cert = appcert.Cert{Name: "wiki.example.org"}
		}
		if !p.Valid() {
			t.Errorf("ParseApp(%q) = %v, which borte-proxy refuses", s, app)
		}
	}

	// What a web place is held to, in each state Borte keeps it in.
	at := netip.MustParseAddrPort("10.20.1.88:443")
	shown := appcert.Cert{SHA256: [32]byte{0x5e}, Until: 1_900_000_000}
	for _, w := range []Web{
		{Label: "wiki", App: App{At: netip.MustParseAddrPort("10.20.1.88:80")}},
		{Label: "wiki", App: App{At: at, TLS: true}, Cert: ownCert, Trusted: 1_800_000_000},
		{Label: "wiki", App: App{At: at, TLS: true}, Cert: appcert.Cert{Name: "wiki.example.org"}, Trusted: 1_800_000_000},
		{Label: "wiki", App: App{At: at, TLS: true}, Cert: ownCert, Trusted: 1_800_000_000, Shown: shown, Stopped: 1_800_000_100},
	} {
		if !w.held() {
			t.Fatalf("%+v: not a state Borte keeps", w)
		}
		p := proxywire.Place{Number: 1, Label: w.Label, Name: "Wiki", Icon: "i-doc", App: w.App.At, TLS: w.App.TLS, Cert: w.Cert, Stopped: w.Stopped != 0}
		if !p.Valid() {
			t.Errorf("%+v: borte-proxy refuses it", w)
		}
	}
}
