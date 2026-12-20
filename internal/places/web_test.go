package places

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/names"
	"github.com/denyfirst/borte/internal/store"
)

// webAt is a web place as an admin types it.
func webAt(t testing.TB, label, app string) Web {
	t.Helper()
	l, err := ParseLabel(label)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseApp(app)
	if err != nil {
		t.Fatal(err)
	}
	return Web{Label: l, App: a}
}

func addWeb(t *testing.T, s *store.Store, name string, w Web) (Place, error) {
	t.Helper()
	c := mustCeiling(t, office)
	var p Place
	err := s.Update(func(tx *bolt.Tx) error {
		var err error
		p, err = AddWeb(tx, c, name, w, "i-globe", now)
		return err
	})
	return p, err
}

func TestParseLabelReadsOneSafeLabel(t *testing.T) {
	for typed, want := range map[string]string{
		"wiki": "wiki", "  Wiki ": "wiki", "HELP-desk": "help-desk", "a": "a", "7": "7", "git2": "git2", "a--b": "a--b",
		strings.Repeat("w", MaxLabel): strings.Repeat("w", MaxLabel),
	} {
		if got, err := ParseLabel(typed); err != nil || got != want {
			t.Errorf("%q: %q %v", typed, got, err)
		}
	}
	const rule = "Use 1 to 40 letters, digits and hyphens, with no hyphen at either end."
	const secret = "That looks like a key or a code. Choose a name people would read."
	const other = "Browsers show a name that starts with xn-- as another name. Choose one without it."
	for _, tc := range []struct{ typed, say string }{
		{"", "Give it a name in the browser, as wiki."},
		{"   ", "Give it a name in the browser, as wiki."},
		{"-wiki", rule}, {"wiki-", rule}, {"-", rule},
		{"wi ki", rule}, {"wiki.git", rule}, {"wiki.", rule}, {"wi_ki", rule}, {"wiki/", rule}, {"wiki:80", rule}, {"*", rule},
		{"wi\x00ki", rule}, {"wiki\u200b", rule}, {"вики", rule}, {"wikı", rule},
		{"wi\u212ai", rule}, // the Kelvin sign, which strings.ToLower makes a k
		{"wiki\" onmouseover=\"x", rule},
		{strings.Repeat("w", MaxLabel+1), rule},
		{"xn--80ak6aa92e", other}, {"XN--wiki", other},
		{"wiki-123456", secret}, {strings.Repeat("ab12", 8), secret}, {strings.Repeat("abcdefg-1", 4) + "wiki", secret},
	} {
		got, err := ParseLabel(tc.typed)
		if !errors.Is(err, ErrLabel) || Say(err) != tc.say || got != "" {
			t.Errorf("%q: %q %v", tc.typed, got, err)
		}
	}
}

// ownCert is an app's own certificate, as a look at it returns.
var ownCert = appcert.Cert{SHA256: [32]byte{0x4c, 31: 0x93}, For: "monitoring.office.lan", By: "Office CA", Until: 1_900_000_000}

func TestParseAppReadsAnAddressAndAPort(t *testing.T) {
	for _, tc := range []struct{ typed, want, at string }{
		{"http://10.20.1.88", "http://10.20.1.88", "10.20.1.88:80"},
		{"  HTTP://10.20.1.88/ ", "http://10.20.1.88", "10.20.1.88:80"},
		{"http://10.20.1.88:80", "http://10.20.1.88", "10.20.1.88:80"},
		{"http://10.20.1.88:8080/", "http://10.20.1.88:8080", "10.20.1.88:8080"},
		{"http://10.20.1.88:443", "http://10.20.1.88:443", "10.20.1.88:443"},
		{"http://[2001:db8::10]", "http://[2001:db8::10]", "[2001:db8::10]:80"},
		{"http://[2001:DB8:0::10]:8080", "http://[2001:db8::10]:8080", "[2001:db8::10]:8080"},
		{"https://10.20.1.88", "https://10.20.1.88", "10.20.1.88:443"},
		{" HTTPS://10.20.1.88:443/", "https://10.20.1.88", "10.20.1.88:443"},
		{"https://10.20.1.88:80", "https://10.20.1.88:80", "10.20.1.88:80"},
		{"https://[2001:db8::10]", "https://[2001:db8::10]", "[2001:db8::10]:443"},
		{"https://[2001:db8::10]:8443", "https://[2001:db8::10]:8443", "[2001:db8::10]:8443"},
	} {
		a, err := ParseApp(tc.typed)
		if err != nil || a.String() != tc.want || a.At != netip.MustParseAddrPort(tc.at) || a.TLS != strings.HasPrefix(tc.want, "https") {
			t.Errorf("%q: %v %v", tc.typed, a, err)
		}
		if again, err := ParseApp(a.String()); err != nil || again != a {
			t.Errorf("%q reads back as %v, %v", a, again, err)
		}
	}
}

func TestParseAppRefusesWhatLeadsElsewhere(t *testing.T) {
	const (
		start   = "Start with http:// or https://, as http://10.20.1.88:8080."
		name    = "Use the app's IP address, as http://10.20.1.88. A name could lead Borte elsewhere later."
		after   = "Leave out everything after the address and its port, as http://10.20.1.88:8080."
		user    = "Leave out everything before the @: Borte never signs in to an app."
		portSay = "A port is a number from 1 to 65535, as 8080."
		never   = "Borte never opens loopback, link-local, multicast or reserved addresses, or a cloud's metadata address."
		bracket = "After an IPv6 address in brackets comes a colon and the port, as http://[2001:db8::10]:8080."
	)
	for _, tc := range []struct{ typed, say string }{
		{"", "Type where the app is, as http://10.20.1.88:8080."},
		{"http://" + strings.Repeat("1", MaxTyped), "That is longer than any app's address."},
		{"10.20.1.88", start}, {"10.20.1.88:8080", start}, {"//10.20.1.88", start}, {"ftp://10.20.1.88", start},
		{"file:///etc/passwd", start}, {"unix:///run/borte.sock", start}, {"javascript:alert(1)", start}, {" ://10.20.1.88", start},
		{"httpss://10.20.1.88", start}, {"https:10.20.1.88", start}, {"https://wiki.office.lan", name}, {"https://10.20.1.88/login", after},
		{"https://admin:admin@10.20.1.88", user}, {"https://127.0.0.1", never}, {"https://10.20.1.88:", portSay},
		{"http://", name}, {"http:///", name}, {"http://wiki.office.lan", name}, {"http://localhost:8080", name}, {"http://10.20.1", name},
		{"http://010.020.001.088", name}, {"http://0x0a140158", name}, {"http://169083224", name}, {"http://10.20.1.88.", name}, {"http://10.20.1.88%00", name},
		{"http://10.20.1.88 ", ""}, {"http:// 10.20.1.88", name}, {"http://10.20.1.88\t:80", name},
		{"http://10.20.1.88/wiki", after}, {"http://10.20.1.88//", after}, {"http://10.20.1.88?x=1", after}, {"http://10.20.1.88/#top", after},
		{`http://10.20.1.88\..\x`, after}, {"http://10.20.1.0/24", after},
		{"http://admin:admin@10.20.1.88", user}, {"http://10.20.1.88@10.99.0.1", user},
		{"http://10.20.1.88:", portSay}, {"http://10.20.1.88:0", portSay}, {"http://10.20.1.88:65536", portSay}, {"http://10.20.1.88:080", portSay},
		{"http://10.20.1.88:80,443", portSay}, {"http://10.20.1.88:+80", portSay}, {"http://10.20.1.88:80-90", portSay},
		{"http://2001:db8::10", "Write an IPv6 address in brackets, as http://[2001:db8::10]:8080."},
		{"http://[2001:db8::10", bracket}, {"http://[2001:db8::10]8080", bracket}, {"http://[2001:db8::10]]", bracket},
		{"http://[10.20.1.88]:80", "Brackets are for an IPv6 address. Write an IPv4 address without them."},
		{"http://[2001:db8::10%25eth0]", name}, {"http://[2001:db8::10%eth0]", name},
		{"http://[::ffff:10.20.1.88]", "Write an IPv4 address as IPv4, as http://10.20.1.88."},
		{"http://127.0.0.1:8080", never}, {"http://[::1]:8080", never}, {"http://0.0.0.0", never}, {"http://169.254.169.254", never},
		{"http://168.63.129.16", never}, {"http://[fe80::1]", never}, {"http://224.0.0.1", never}, {"http://255.255.255.255", never},
		{"http://[64:ff9b::7f00:1]", never}, {"http://[fd00:ec2::254]", never},
	} {
		a, err := ParseApp(tc.typed)
		if tc.say == "" {
			if err != nil {
				t.Errorf("%q: %v", tc.typed, err)
			}
			continue
		}
		if !errors.Is(err, ErrApp) || Say(err) != tc.say || a != (App{}) {
			t.Errorf("%q: %v %v", tc.typed, a, err)
		}
	}
}

// Whatever is typed, an app ParseApp takes is one address and one port it
// reads back as itself, never one Borte refuses, and the ceiling's sentence
// agrees with the ceiling.
func FuzzParseApp(f *testing.F) {
	for _, s := range []string{"http://10.20.1.88", "HTTP://10.20.1.88:8080/", "http://[2001:db8::10]:80", "https://10.20.1.88", "http://a@10.20.1.88", "http://127.0.0.1",
		"http://10.20.1.88:08", "http://[::ffff:10.20.1.88]", "http://[fe80::1%25eth0]", "http://10.40.7.9:9000"} {
		f.Add(s)
	}
	c := mustCeiling(f, office)
	f.Fuzz(func(t *testing.T, typed string) {
		a, err := ParseApp(typed)
		if err != nil {
			if !errors.Is(err, ErrApp) || Say(err) == "" {
				t.Fatalf("%q: %v", typed, err)
			}
			return
		}
		if w := (Web{Label: "wiki", App: a}); !w.valid() || ceiling.Refused(a.where().Network) || a.At.Addr().Zone() != "" || a.At.Port() == 0 {
			t.Fatalf("%q: %v", typed, a)
		}
		if again, err := ParseApp(a.String()); err != nil || again != a {
			t.Fatalf("%q: %q read back as %v, %v", typed, a, again, err)
		}
		if p := (Place{Web: &Web{Label: "wiki", App: a}}); (p.Outside(c) == "") != c.Allows(ceiling.TCP, a.At) {
			t.Fatalf("%q: the sentence and the ceiling disagree", typed)
		}
	})
}

// A web place is kept with its name in the browser and its app, and with no
// address for devices: nothing in it could make a grant.
func TestAWebPlaceIsKeptWithNoAddressForDevices(t *testing.T) {
	s := open(t)
	wiki, err := addWeb(t, s, "Wiki", webAt(t, "wiki", "http://10.20.1.81"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := add(t, s, "Intranet", "10.20.1.80:443"); err != nil {
		t.Fatal(err)
	}
	all := list(t, s)
	if len(all) != 2 || all[0].Web != nil || all[0].Kind() != "A web app over HTTPS" {
		t.Fatalf("%+v", all)
	}
	for _, p := range []Place{wiki, all[1]} {
		if p.ID != wiki.ID || p.Name != "Wiki" || p.Icon != "i-globe" || p.Added != now.Unix() || p.Web == nil || p.Web.Label != "wiki" ||
			p.Web.App.String() != "http://10.20.1.81" || p.Kind() != "A web app Borte opens" || p.Outside(mustCeiling(t, office)) != "" {
			t.Fatalf("%+v %+v", p, p.Web)
		}
		if p.Where.Network.IsValid() || p.Where.Proto != 0 || p.Where.Ports != nil || p.Where.valid() {
			t.Fatalf("a web place holds an address for devices: %+v", p.Where)
		}
	}
	var stored map[string]any
	_ = s.View(func(tx *bolt.Tx) error { return json.Unmarshal(tx.Bucket(store.Places).Get([]byte(wiki.ID)), &stored) })
	if w, ok := stored["web"].(map[string]any); !ok || len(stored) != 4 || len(w) != 2 || w["label"] != "wiki" || w["app"] != "http://10.20.1.81" {
		t.Fatalf("%v", stored)
	}
}

func TestAddWebRefusesWhatCannotBeAWebPlace(t *testing.T) {
	s := open(t)
	if _, err := addWeb(t, s, "Wiki", webAt(t, "wiki", "http://10.20.1.81")); err != nil {
		t.Fatal(err)
	}
	if _, err := add(t, s, "Intranet", "10.20.1.80:80"); err != nil {
		t.Fatal(err)
	}
	good := webAt(t, "git", "http://10.20.1.90")
	at := func(addr string) App { return App{At: netip.MustParseAddrPort(addr)} }
	for _, tc := range []struct {
		name string
		web  Web
		err  error
		say  string
	}{
		{"WIKI", good, ErrTaken, ""},
		{"intranet", good, ErrTaken, ""},
		{"Docs", webAt(t, "WIKI", "http://10.20.1.90"), ErrLabelTaken, "Wiki has that name in the browser. Choose another."},
		{"Docs", webAt(t, "docs", "http://10.20.1.90:8080"), ErrOutside, "Outside the ceiling: root allowed TCP 22, 80, 443, 445 and 631 on 10.20.0.0/16, not 8080. Ask root to widen it on the server."},
		{"Docs", webAt(t, "docs", "http://10.99.0.1"), ErrOutside, "Outside the ceiling: root allowed nothing at 10.99.0.1. Ask root to widen it on the server."},
		{"Docs", webAt(t, "docs", "https://10.99.0.1"), ErrOutside, ""}, // refused before any look at its certificate
		{"Docs", webAt(t, "docs", "https://10.20.1.90"), ErrCert, ""},
		{"Docs", Web{Label: "docs", App: App{At: good.App.At, TLS: true}, Cert: ownCert}, ErrCert, ""},
		{"Docs", Web{Label: "docs", App: App{At: good.App.At, TLS: true}, Trusted: 1}, ErrCert, ""},
		{"Docs", Web{Label: "docs", App: App{At: good.App.At, TLS: true}, Cert: appcert.Cert{Name: "wiki"}, Trusted: 1}, ErrCert, ""},
		{"Docs", Web{Label: "docs", App: good.App, Cert: ownCert, Trusted: 1}, ErrCert, ""},
		{"Docs", Web{Label: "docs", App: good.App, Trusted: 1}, ErrCert, ""},
		{"Docs", Web{Label: "docs", App: good.App, Shown: ownCert, Stopped: 1}, ErrCert, ""},
		// A place is added open, never stopped.
		{"Docs", Web{Label: "docs", App: App{At: good.App.At, TLS: true}, Cert: ownCert, Trusted: 1, Shown: appcert.Cert{Name: "wiki.example.com"}, Stopped: 1}, ErrCert, ""},
		{"Docs", webAt(t, "docs", "http://10.20.0.53:53"), ErrOutside, ""}, // UDP 53 is not TCP 53
		{"", good, ErrName, ""},
		{"Docs\n", good, ErrName, ""},
		{"Docs", Web{}, ErrInput, ""},
		{"Docs", Web{Label: "docs"}, ErrInput, ""},
		{"Docs", Web{App: good.App}, ErrInput, ""},
		{"Docs", Web{Label: "Docs", App: good.App}, ErrInput, ""},
		{"Docs", Web{Label: "docs.evil", App: good.App}, ErrInput, ""},
		{"Docs", Web{Label: "docs", App: at("127.0.0.1:80")}, ErrInput, ""},
		{"Docs", Web{Label: "docs", App: at("10.20.1.90:0")}, ErrInput, ""},
		{"Docs", Web{Label: "docs", App: at("[::ffff:10.20.1.90]:80")}, ErrInput, ""},
		{"Docs", Web{Label: "docs", App: at("[fd00:20::1%eth0]:80")}, ErrInput, ""},
	} {
		if _, err := addWeb(t, s, tc.name, tc.web); !errors.Is(err, tc.err) || tc.say != "" && Say(err) != tc.say {
			t.Errorf("%q %+v: %v", tc.name, tc.web, err)
		}
	}
	if all := list(t, s); len(all) != 2 {
		t.Fatalf("a refused web place was kept: %+v", all)
	}
	// One app may answer at two names, and at an address devices reach too.
	for name, w := range map[string]Web{"Docs": webAt(t, "docs", "http://10.20.1.81"), "Portal": webAt(t, "portal", "http://10.20.1.80")} {
		if _, err := addWeb(t, s, name, w); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An HTTPS app's place keeps the certificate it is held to, and reads it
// back whole.
func TestAnHTTPSAppIsKeptWithItsCertificate(t *testing.T) {
	s := open(t)
	public := appcert.Cert{Name: "*.example.com"}
	for name, c := range map[string]appcert.Cert{"Monitoring": ownCert, "Wiki": public} {
		w := webAt(t, strings.ToLower(name), "https://10.20.1.95")
		w.Cert, w.Trusted = c, now.Unix()
		if p, err := addWeb(t, s, name, w); err != nil || *p.Web != w {
			t.Fatalf("%+v, %v", p.Web, err)
		}
	}
	all := list(t, s)
	if len(all) != 2 || all[0].Web.Cert != ownCert || all[1].Web.Cert != public || all[0].Web.Trusted != now.Unix() || all[0].Web.App.String() != "https://10.20.1.95" {
		t.Fatalf("%+v %+v", all[0].Web, all[1].Web)
	}
	for _, p := range all {
		if p.Where.valid() || p.Where.Network.IsValid() {
			t.Fatalf("%+v", p.Where)
		}
	}
}

// A stopped place keeps the first certificate that was not the one it is
// held to, through every later report, until an admin decides. It then opens
// held to the one decided on, and one it was held to before stays trusted
// since it was.
func TestAStoppedPlaceWaitsForAnAdmin(t *testing.T) {
	s := open(t)
	held := webAt(t, "git", "https://10.20.1.90")
	held.Cert, held.Trusted = ownCert, now.Unix()
	git, err := addWeb(t, s, "Git", held)
	if err != nil {
		t.Fatal(err)
	}
	renewed, public := ownCert, appcert.Cert{Name: "git.example.com"}
	renewed.SHA256[0]++
	minute := func(n int) time.Time { return now.Add(time.Duration(n) * time.Minute) }
	stop := func(c appcert.Cert, at time.Time) (stopped bool, err error) {
		err = s.Update(func(tx *bolt.Tx) error { var err error; _, stopped, err = Stop(tx, git.ID, c, at); return err })
		return stopped, err
	}
	trust := func(c appcert.Cert, at time.Time) (anew bool, err error) {
		err = s.Update(func(tx *bolt.Tx) error { var err error; _, anew, err = Trust(tx, git.ID, c, at); return err })
		return anew, err
	}
	is := func(step string, want Web) {
		t.Helper()
		if all := list(t, s); len(all) != 1 || *all[0].Web != want || all[0].ID != git.ID || all[0].Name != "Git" || all[0].Icon != git.Icon || all[0].Added != git.Added {
			t.Fatalf("%s: %+v", step, *all[0].Web)
		}
	}
	// Nothing stops a place whose app shows what it is held to, whatever else
	// a report says of it; and a place that is open has nothing to decide.
	same := ownCert
	same.For = "another.office.lan"
	if on, err := stop(same, minute(1)); on || err != nil {
		t.Fatal(on, err)
	}
	if _, err := trust(renewed, minute(1)); !errors.Is(err, ErrNotStopped) {
		t.Fatal(err)
	}
	is("open", held)
	if on, err := stop(renewed, minute(2)); !on || err != nil {
		t.Fatal(on, err)
	}
	stopped := held
	stopped.Shown, stopped.Stopped = renewed, minute(2).Unix()
	is("stopped", stopped)
	// Later reports change nothing, the trusted certificate's included.
	for _, c := range []appcert.Cert{public, renewed, ownCert} {
		if on, err := stop(c, minute(3)); on || err != nil {
			t.Fatal(on, err)
		}
		is("reported again", stopped)
	}
	// What no look returns is neither a report nor a decision.
	for _, c := range []appcert.Cert{{}, {Name: "git"}, {SHA256: [32]byte{1}}, {Name: "git.example.com", For: "git"}} {
		if _, err := stop(c, minute(3)); !errors.Is(err, ErrCert) {
			t.Fatalf("%+v: %v", c, err)
		}
		if _, err := trust(c, minute(3)); !errors.Is(err, ErrCert) {
			t.Fatalf("%+v: %v", c, err)
		}
	}
	if _, err := trust(renewed, time.Unix(0, 0)); !errors.Is(err, ErrCert) {
		t.Fatal(err)
	}
	is("still stopped", stopped)
	if anew, err := trust(renewed, minute(4)); !anew || err != nil {
		t.Fatal(anew, err)
	}
	held.Cert, held.Trusted = renewed, minute(4).Unix()
	is("trusted anew", held)
	// The certificate it was held to before is another one now.
	if on, err := stop(ownCert, minute(5)); !on || err != nil {
		t.Fatal(on, err)
	}
	if anew, err := trust(renewed, minute(6)); anew || err != nil {
		t.Fatal(anew, err)
	}
	is("back", held)
	// A public certificate takes the place of one of the app's own.
	if on, err := stop(public, minute(7)); !on || err != nil {
		t.Fatal(on, err)
	}
	if anew, err := trust(public, minute(8)); !anew || err != nil {
		t.Fatal(anew, err)
	}
	held.Cert, held.Trusted = public, minute(8).Unix()
	is("held to a name", held)
}

// Only a place held to a certificate can stop, or be trusted again.
func TestOnlyAnHTTPSPlaceStops(t *testing.T) {
	s := open(t)
	wiki, err := addWeb(t, s, "Wiki", webAt(t, "wiki", "http://10.20.1.81"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := add(t, s, "Files", "10.20.1.20:445")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id          string
		stop, trust error
	}{
		{wiki.ID, ErrCert, ErrNotStopped}, {files.ID, ErrCert, ErrNotStopped},
		{strings.Repeat("a", 32), ErrNotFound, ErrNotFound}, {"", ErrNotFound, ErrNotFound},
	} {
		_ = s.Update(func(tx *bolt.Tx) error {
			if _, on, err := Stop(tx, tc.id, ownCert, now); on || !errors.Is(err, tc.stop) {
				t.Errorf("stop %q: %v %v", tc.id, on, err)
			}
			if _, on, err := Trust(tx, tc.id, ownCert, now); on || !errors.Is(err, tc.trust) {
				t.Errorf("trust %q: %v %v", tc.id, on, err)
			}
			return nil
		})
	}
}

// The longest stopped place there can be, with two certificates whose every
// character JSON writes as six, reads back whole.
func TestTheLongestStoppedPlaceReadsBack(t *testing.T) {
	s := open(t)
	long := strings.Repeat("<", names.Max)
	w := webAt(t, strings.Repeat("wiki-app", MaxLabel/8), "https://[2001:db8:1111:2222:3333:4444:5555:6666]:65535")
	w.Cert, w.Trusted = appcert.Cert{SHA256: [32]byte{1}, For: long, By: long, Until: 1 << 40}, now.Unix()
	var p Place
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		if p, err = AddWeb(tx, mustCeiling(t, "allow 2001:db8::/32 tcp 65535\n"), long, w, "i-terminal", now); err != nil {
			return err
		}
		shown := w.Cert
		shown.SHA256[0]++
		p, _, err = Stop(tx, p.ID, shown, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if all := list(t, s); len(all) != 1 || *all[0].Web != *p.Web || all[0].Web.Stopped == 0 {
		t.Fatalf("%+v", all)
	}
}

// What an HTTPS app is held to is read only as AddWeb writes it: no
// certificate, or half of one, is damage, never an app opened unchecked.
func TestADamagedCertificateFailsTheList(t *testing.T) {
	sum := strings.Repeat("4c9e", 16)
	own := `{"name":"Wiki","icon":"i-doc","web":{"label":"wiki","app":"https://10.20.1.81","cert":{"sha256":"` + sum + `","for":"wiki.office.lan","by":"Office CA","until":1800000000,"at":1800000000}},"added":1800000000}`
	public := `{"name":"Wiki","icon":"i-doc","web":{"label":"wiki","app":"https://10.20.1.81","cert":{"name":"wiki.example.com","at":1800000000}},"added":1800000000}`
	id := strings.Repeat("a", 32)
	put := func(v string) error {
		s := open(t)
		_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Places).Put([]byte(id), []byte(v)) })
		return s.View(func(tx *bolt.Tx) error { _, err := List(tx); return err })
	}
	stopped := strings.Replace(public, `}},"added"`, `},"stopped":{"sha256":"`+sum+`","until":1800000000,"at":1800000001}},"added"`, 1)
	for _, good := range []string{own, public, stopped} {
		if err := put(good); err != nil {
			t.Fatalf("%s: %v", good, err)
		}
	}
	for _, tc := range [][3]string{
		{own, `https://`, `http://`},
		{own, `"sha256":"` + sum + `",`, ``},
		{own, sum, sum[2:]},
		{own, sum, sum + "00"},
		{own, sum, strings.ToUpper(sum)},
		{own, sum, strings.Repeat("0", 64)},
		{own, sum, strings.Repeat("g", 64)},
		{own, `"sha256"`, `"name":"wiki.example.com","sha256"`},
		{own, `wiki.office.lan`, `wiki\noffice`},
		{own, `Office CA`, ` Office CA`},
		{own, `"until":1800000000,`, ``},
		{own, `,"at":1800000000`, ``},
		{own, `"at":1800000000`, `"at":-1`},
		{own, `"at":1800000000`, `"at":1800000000,"verify":false`},
		{public, `https://`, `http://`},
		{public, `"name":"wiki.example.com",`, ``},
		{public, `wiki.example.com`, `wiki`},
		{public, `wiki.example.com`, `WIKI.example.com`},
		{public, `"cert":{"name":"wiki.example.com","at":1800000000}`, `"cert":null`},
		{public, `,"cert":{"name":"wiki.example.com","at":1800000000}`, ``},
		{public, `"cert":{"name":"wiki.example.com","at":1800000000}`, `"cert":{}`},
		{stopped, `https://`, `http://`},
		{stopped, `"cert":{"name":"wiki.example.com","at":1800000000},`, ``},
		{stopped, `,"at":1800000001`, ``},
		{stopped, `"at":1800000001`, `"at":0`},
		{stopped, `"at":1800000001`, `"at":-1`},
		{stopped, sum, sum[2:]},
		{stopped, sum, strings.ToUpper(sum)},
		{stopped, sum, strings.Repeat("0", 64)},
		{stopped, `"until":1800000000,`, ``},
		{stopped, `"sha256":"` + sum + `","until":1800000000`, `"name":"wiki.example.com"`}, // the one it is held to
		{stopped, `"stopped":{"sha256":"` + sum + `","until":1800000000,"at":1800000001}`, `"stopped":{}`},
		{stopped, `"stopped":{`, `"stopped":{"open":true,`},
	} {
		bad := strings.Replace(tc[0], tc[1], tc[2], 1)
		if bad == tc[0] {
			t.Fatalf("%q changes nothing", tc[1])
		}
		if err := put(bad); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// A web place's record is read only as AddWeb writes one: a place reached
// both ways, or neither, is damage.
func TestADamagedWebRecordFailsTheList(t *testing.T) {
	good := `{"name":"Wiki","icon":"i-doc","web":{"label":"wiki","app":"http://10.20.1.81"},"added":1800000000}`
	id := strings.Repeat("a", 32)
	put := func(v string) error {
		s := open(t)
		_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Places).Put([]byte(id), []byte(v)) })
		return s.View(func(tx *bolt.Tx) error { _, err := List(tx); return err })
	}
	if err := put(good); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{`"web":{`, `"proto":6,"network":"10.20.1.81/32","ports":[[80,80]],"web":{`},
		{`"web":{`, `"network":"10.20.1.81/32","web":{`},
		{`"web":{`, `"proto":6,"web":{`},
		{`"web":{`, `"ports":[],"web":{`},
		{`"web":{"label":"wiki","app":"http://10.20.1.81"}`, `"web":null`},
		{`"web":{"label":"wiki","app":"http://10.20.1.81"}`, `"web":{}`},
		{`"web":{"label":"wiki","app":"http://10.20.1.81"}`, `"web":"wiki"`},
		{`"label":"wiki",`, ``},
		{`"label":"wiki"`, `"label":"Wiki"`},
		{`"label":"wiki"`, `"label":" wiki"`},
		{`"label":"wiki"`, `"label":"wiki.evil"`},
		{`"label":"wiki"`, `"label":"xn--wiki"`},
		{`"app":"http://10.20.1.81"`, `"app":""`},
		{`http://10.20.1.81`, `http://10.20.1.81:80`},
		{`http://10.20.1.81`, `http://10.20.1.81/`},
		{`http://10.20.1.81`, `https://10.20.1.81`},
		{`http://10.20.1.81`, `http://127.0.0.1`},
		{`"app":"http://10.20.1.81"`, `"app":"http://10.20.1.81","verify":false`},
	} {
		bad := strings.Replace(good, change[0], change[1], 1)
		if bad == good {
			t.Fatalf("%q changes nothing", change[0])
		}
		if err := put(bad); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
