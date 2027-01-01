package pages

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/places"
)

// The words both pages use while the web places' first certificate is not
// there, and the page's mark beside each.
const (
	comingSaid = `<p class="check"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-clock"/></svg><span>Not open yet: Borte is getting its certificate, which takes about 6 minutes.</span></p>`
	failedSaid = `<p class="check warn"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-alert"/></svg><span>Not open yet: Borte could not get its certificate. <a href="/gate#certificates">See why</a></span></p>`
	noneSaid   = `<p class="check warn"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-alert"/></svg><span>Not open yet: it has no certificate. <a href="/gate#certificates">See why</a></span></p>`
	soonSaid   = `<use href="/assets/icons.svg#i-clock"/></svg>Ready in a few minutes</p>`
	notYetSaid = `<use href="/assets/icons.svg#i-clock"/></svg>Not ready yet</p>`
)

// waits are what borted may say of the web places' wildcard, and what the
// Places page and an unlocked device's page say of it: both "" when the
// names are links, as ever.
func waits(l *lab) map[string]struct {
	cert         *Cert // nil when borted says nothing
	card, person string
} {
	le, minute := "Let's Encrypt", time.Minute
	type w = struct {
		cert         *Cert
		card, person string
	}
	return map[string]w{
		"an order runs":                 {&Cert{Orders: le, Running: "Waiting"}, comingSaid, soonSaid},
		"an order runs after a failure": {&Cert{Orders: le, Running: "Waiting", Failed: "no", FailedAt: l.now}, comingSaid, soonSaid},
		"an order starts at once":       {&Cert{Orders: le}, comingSaid, soonSaid},
		"an order starts in a minute":   {&Cert{Orders: le, Next: l.now.Add(minute)}, comingSaid, soonSaid},
		"an order starts in an hour":    {&Cert{Orders: le, Next: l.now.Add(60 * minute)}, noneSaid, notYetSaid},
		"the last order failed":         {&Cert{Orders: le, Failed: "no", FailedAt: l.now, Next: l.now.Add(15 * minute)}, failedSaid, notYetSaid},
		"borte-proxy never answered":    {&Cert{Orders: le, Failed: "silent", Unheard: true}, failedSaid, notYetSaid},
		"it waits for the pages'":       {&Cert{Orders: le, WaitsForPages: true, Failed: "no account", FailedAt: l.now}, noneSaid, notYetSaid},
		"renewals are off":              {&Cert{}, noneSaid, notYetSaid},
		"its record is not written":     {&Cert{Orders: le, Hand: true}, noneSaid, notYetSaid},
		"borted just started":           {&Cert{Orders: le, Unheard: true}, "", ""},
		"it just started, root's own":   {&Cert{Unheard: true}, "", ""},
		"there is one":                  {&Cert{Orders: le, Leaf: leafFrom(l.t, letsEncrypt, []string{"*." + name}, l.now.Add(60*day), nil)}, "", ""},
		"one, and a renewal runs":       {&Cert{Orders: le, Running: "Waiting", Leaf: leafFrom(l.t, letsEncrypt, []string{"*." + name}, l.now.Add(60*day), nil)}, "", ""},
		"one, and a renewal failed":     {&Cert{Orders: le, Failed: "no", FailedAt: l.now, Leaf: leafFrom(l.t, letsEncrypt, []string{"*." + name}, l.now.Add(60*day), nil)}, "", ""},
		"borted says nothing":           {nil, "", ""},
	}
}

func (l *lab) says(c *Cert) {
	l.placesCert = func(*bolt.Tx) (Cert, bool) {
		if c == nil {
			return Cert{}, false
		}
		return *c, true
	}
}

// TestAPlacesCardSaysWhenNoBrowserOpensItYet: while the web places' first
// certificate is not there, a web place's name on the Places page is text
// and not a link, since a browser would show an error, and one line under
// it says whether it comes on its own or where to see why it does not. Any
// other time the name is a link and no such line is there. A place devices
// connect to says nothing of it, and a stopped one says only that it stopped.
func TestAPlacesCardSaysWhenNoBrowserOpensItYet(t *testing.T) {
	l, _ := webLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/places", wikiBody)
	l.keeps(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-folder","how":"direct"}`)
	host := strings.ReplaceAll("wiki."+name, ".", ".<wbr>")
	from := `<span class="how-from">from http://10.20.1.81</span></p>`
	text, link := `<p class="how-where web"><b>`+host+`</b>`+from, `<p class="how-where web"><a href="https://wiki.`+name+`">`+host+`</a>`+from
	for what, c := range waits(l) {
		l.says(c.cert)
		l.serve()
		page := l.page(token, "/places")
		want, not := link, []string{text, "Not open yet"}
		if c.card != "" {
			want, not = text, []string{link, `href="https://`}
		}
		shows(t, what, page, want, c.card)
		showsNot(t, what, page, not...)
		if n := strings.Count(page, "Not open yet"); c.card != "" && n != 1 {
			t.Errorf("%s: %d places say it, not the web place alone", what, n)
		}
	}

	// An app with a certificate of its own: while Borte's is not there, the
	// card speaks of that one alone, so the two are not taken for each other.
	var own places.Place
	if err := l.db.Update(func(tx *bolt.Tx) error {
		for _, p := range l.places() {
			if _, err := places.Remove(tx, p.ID); err != nil {
				return err
			}
		}
		var err error
		own, err = places.AddWeb(tx, l.ceiling, "Monitoring", places.Web{Label: "monitoring", App: places.App{At: netip.MustParseAddrPort("10.20.1.95:443"), TLS: true},
			Cert: ownCert, Trusted: l.now.Unix()}, "i-chart", l.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	coming := &Cert{Orders: "Let's Encrypt", Running: "Waiting"}
	at := func(c *Cert) string { l.says(c); l.serve(); return l.page(token, "/places") }
	page := at(coming)
	shows(t, "its own certificate, waiting", page, comingSaid)
	showsNot(t, "its own certificate, waiting", page, "Its own certificate, trusted", `href="https://`)
	page = at(nil)
	shows(t, "its own certificate, ready", page, "Its own certificate, trusted", `<a href="https://monitoring.`+name+`">`)
	showsNot(t, "its own certificate, ready", page, "Not open yet")

	if err := StopPlace(l.db, own.ID, appcert.Cert{Name: "wiki.example.com"}, l.now); err != nil {
		t.Fatal(err)
	}
	page = at(coming)
	shows(t, "stopped", page, "Stopped at ", "data-look-again")
	showsNot(t, "stopped", page, "Not open yet", `href="https://`)
}

// TestAnUnlockedDevicesPageSaysWhatIsNotReadyYet: a web place whose
// certificate is not there stands apart on an unlocked device's page, with
// no link and no address of its own, and is not counted among the open
// ones; what its person is told is only that it is not ready, never why.
// Before the unlock the page says none of it, whatever borted says, and a
// device with no web place never does.
func TestAnUnlockedDevicesPageSaysWhatIsNotReadyYet(t *testing.T) {
	u := newUnlockLab(t)
	u.addsWeb(map[string]string{"wiki": "Wiki", "git-web": "<i>Code</i>"})
	all := waits(u.lab)
	locked := u.page(hisAt)
	for what, c := range all {
		u.says(c.cert)
		if page := u.page(hisAt); page != locked {
			t.Errorf("%s: the locked page is another one:\n%s", what, page)
		}
	}
	if w := u.unlock(hisAt, u.codeOf(u.rauf)); w.Code != http.StatusOK {
		t.Fatalf("Rauf's code: %d %s", w.Code, w.Body)
	}
	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatalf("Nigar's code: %d %s", w.Code, w.Body)
	}
	u.says(nil)
	nigars := u.page(phoneAt)
	chip := func(n string) string {
		return `<span class="chip"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-doc"/></svg>` + n + `</span>`
	}
	for what, c := range all {
		u.says(c.cert)
		page := u.page(hisAt)
		if c.person == "" {
			shows(t, what, page, webLink("wiki", "Wiki"), webLink("git-web", "&lt;i&gt;Code&lt;/i&gt;"), `<span class="tunnel-name">4 places</span>`, `<span class="tunnel-addr">open now</span>`)
			showsNot(t, what, page, "Ready in a few minutes", "Not ready yet")
		} else {
			shows(t, what, page, c.person, chip("Wiki"), chip("&lt;i&gt;Code&lt;/i&gt;"), ">Git</span>", ">Printer</span>", `<span class="tunnel-name">2 places</span>`, `<span class="tunnel-addr">open now</span>`)
			showsNot(t, what, page, `<a class="chip`, "https://", "wiki.", "git-web", "certificate", "10.20.6.", "stalled")
			if soon, not := strings.Contains(page, soonSaid), strings.Contains(page, notYetSaid); soon == not {
				t.Errorf("%s: soon %v, not yet %v", what, soon, not)
			}
			// With the code's own places first, then these, then the others.
			if a, b, d := strings.Index(page, "Open with your "), strings.Index(page, c.person), strings.Index(page, "Always open</p>"); a < 0 || b < a || d < b {
				t.Errorf("%s: the places stand at %d, %d and %d", what, a, b, d)
			}
		}
		if page := u.page(phoneAt); page != nigars {
			t.Errorf("%s: Nigar, with no web place, sees another page:\n%s", what, page)
		}
	}
}

// TestAPageWithOnlyUnreadyPlacesSaysNoneIsOpen: when every place the code
// opens waits for the certificate, the page does not say any is open now.
func TestAPageWithOnlyUnreadyPlacesSaysNoneIsOpen(t *testing.T) {
	u := newUnlockLab(t)
	u.addsWeb(map[string]string{"wiki": "Wiki"})
	u.onlyWeb()
	u.says(&Cert{Orders: "Let's Encrypt", Running: "Waiting"})
	if w := u.unlock(hisAt, u.codeOf(u.rauf)); w.Code != http.StatusOK {
		t.Fatalf("Rauf's code: %d %s", w.Code, w.Body)
	}
	page := u.page(hisAt)
	shows(t, "all of them unready", page, "<h1>Open until ", soonSaid, `<span class="kind places stalled">`,
		`<span class="tunnel-name">1 place</span>`, `<span class="tunnel-addr">not ready yet</span>`)
	showsNot(t, "all of them unready", page, "open now", "Open with your ", "0 places")
	u.says(nil)
	page = u.page(hisAt)
	shows(t, "once it is there", page, webLink("wiki", "Wiki"), "open now", "Open with your ")
	showsNot(t, "once it is there", page, "stalled", "ready")
}

// The minutes the Places page names are the ones an order waits for the
// name servers, and one more for the rest of it.
func TestTheWaitNamedIsTheOneAnOrderTakes(t *testing.T) {
	want := fmt.Sprintf("about %d minutes", int(issuer.DefaultSettle/time.Minute)+1)
	if got := regexp.MustCompile(`about \d+ minutes`).FindString(comingSaid); got != want {
		t.Errorf("the page says %q, and an order takes %q", got, want)
	}
}
