package pages

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/ceilings"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/why"
)

// whyLab is a gate whose person Aysel holds a phone, seen from Leyla's
// session. Her group opens Wiki, an app Borte opens, Printer, always open,
// and nothing else. Nothing the gate sees stops the phone.
type whyLab struct {
	*lab
	apps        *apps
	token, csrf string
	staff       people.Group
	aysel       people.Person
	phone       people.Device
	seed        factor.Seed // her code
}

const phoneKey = 21

func newWhyLab(t *testing.T) *whyLab {
	t.Helper()
	l, p := webLab(t)
	x := &whyLab{lab: l, apps: p}
	x.token, x.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(x.token, x.csrf, "/api/places", wikiBody)
	l.keeps(x.token, x.csrf, "/api/places", `{"name":"Printer","where":"10.20.1.60:631","icon":"i-printer","how":"direct"}`)
	l.keeps(x.token, x.csrf, "/api/groups", `{"window":"4","name":"Staff","places":`+strs(l.placeID("Wiki"), l.placeID("Printer"))+`,"open":`+strs(l.placeID("Printer"))+`}`)
	x.staff = l.groups()[0]
	l.keeps(x.token, x.csrf, "/api/people", `{"name":"Aysel Karimova","groups":`+strs(x.staff.ID)+`}`)
	x.aysel = l.everyone()[0]
	l.enrol(device(phoneKey, 0)) // Borte kept no handshake of it yet
	x.phone = l.devices()[0]
	l.keeps(x.token, x.csrf, "/api/devices/assign", `{"id":"`+x.phone.ID+`","person":"`+x.aysel.ID+`","name":"Phone"}`)
	x.phone = l.devices()[0]
	x.seed = l.giveCode(x.aysel.ID, x.phone.ID, 0)
	l.peers[0].Received, l.peers[0].Handshake, l.peers[0].Unlocked = 5000, l.now.Unix()-30, l.now.Add(4*time.Hour).Unix()
	x.remembers(why.Signs{Since: l.now.Add(-24 * time.Hour), Read: l.now, Heard: l.now.Add(-5 * time.Second), Asked: l.now.Add(-10 * time.Minute)})
	l.netd.took()
	return x
}

// remembers has borted remember s of the phone.
func (x *whyLab) remembers(s why.Signs) {
	x.signs = map[signsOf]why.Signs{{x.phone.Addr, x.phone.Key}: s}
}

func (x *whyLab) path() string { return whyPath + "?device=" + x.phone.ID }

// changePerson gives Aysel another end, or takes her groups.
func (x *whyLab) changePerson(change func(*people.Details)) {
	x.t.Helper()
	d := people.Details{Name: x.aysel.Name, Groups: []string{x.staff.ID}}
	change(&d)
	if err := x.db.Update(func(tx *bolt.Tx) error { _, _, err := people.Change(tx, x.aysel.ID, d, x.now); return err }); err != nil {
		x.t.Fatal(err)
	}
}

var (
	stopLine  = regexp.MustCompile(`<li class="stop([^"]*)">.*?<span class="stop-name">([^<]*)(?:<span class="visually-hidden">([^<]*)</span>)?</span><span class="stop-say">(.*?)</span></li>`)
	tagOrTime = regexp.MustCompile(`<time datetime="([^"]*)" data-local="([^"]*)"( data-ticks)?>[^<]*</time>|<[^>]*>`)
	tryLine   = regexp.MustCompile(`(?s)<ol class="tries">(.*?)</ol>`)
)

// read is html as the tests read it: no tags, and a time as how it is said
// and how far from now it is.
func (x *whyLab) read(s string) string {
	return html.UnescapeString(tagOrTime.ReplaceAllStringFunc(s, func(m string) string {
		p := tagOrTime.FindStringSubmatch(m)
		if p[1] == "" {
			return ""
		}
		at, err := time.Parse(time.RFC3339, p[1])
		if err != nil {
			x.t.Fatal(err)
		}
		return "<" + p[2] + " " + at.Sub(x.now).String() + ">"
	}))
}

// between is what stands on the page between two marks, read.
func (x *whyLab) between(page, from, to string) string {
	x.t.Helper()
	_, rest, ok := strings.Cut(page, from)
	in, _, more := strings.Cut(rest, to)
	if !ok || !more {
		x.t.Fatalf("nothing stands between %q and %q:\n%s", from, to, page)
	}
	return x.read(in)
}

// TestThePageSaysHowFarADeviceGets: what the store, borte-netd and borted
// know of a device reaches the page: which stop it ends at, what is known at
// each before it, and the answer. What each answer says is package why's to
// test.
func TestThePageSaysHowFarADeviceGets(t *testing.T) {
	const wellTo4 = "Let in: No end date|Heard: Just now|Tunnel: On now|Names: Asked <lately -10m0s>"
	for name, tc := range map[string]struct {
		change func(x *whyLab)
		stops  string // up to the one it ends at
		head   string
		try    string // in one of the things to try
	}{
		"nothing stops it": {func(*whyLab) {}, wellTo4 + "|Unlocked: Until <soon 4h0m0s>", "It does connect. Which place does not open?", ""},
		"never heard": {func(x *whyLab) {
			x.peers[0].Received, x.peers[0].Handshake = 0, 0
			x.remembers(why.Signs{Since: x.now.Add(-time.Hour), Read: x.now})
		}, "Let in: No end date|Heard: Nothing yet", "Nothing from this phone has reached the gate yet", "the tunnel's Endpoint is gate.example.org:51820."},
		"it calls, and takes no answer": {func(x *whyLab) { x.peers[0].Handshake = 0 }, "Let in: No end date|Heard: Just now|Tunnel: Never came on",
			"It calls the gate, and the gate's answers get nowhere", "Remove the phone and add it again"},
		"it called before borted began": {func(x *whyLab) {
			x.peers[0].Handshake = 0
			x.remembers(why.Signs{Since: x.now.Add(-time.Hour), Read: x.now})
		}, "Let in: No end date|Heard: Earlier", "It is silent now, and its tunnel never came on", "switch the tunnel on"},
		"its tunnel was on, as Borte kept": {func(x *whyLab) {
			x.enrol(device(phoneKey, x.now.Unix()-30)) // kept
			x.now = x.now.Add(2 * time.Hour)
			x.peers[0].Handshake = 0 // borte-netd started again
			x.remembers(why.Signs{Since: x.now.Add(-time.Hour), Read: x.now})
		}, "Let in: No end date|Heard: <lately -2h0m30s>", "Its tunnel is off, or its network stops it", "switch the tunnel on"},
		"borte-netd is silent": {func(x *whyLab) {
			x.remembers(why.Signs{Since: x.now.Add(-time.Hour), Read: x.now.Add(-3 * time.Minute)})
		},
			"Let in: No end date|Heard: Cannot be seen", "The gate cannot see its tunnels right now", "sudo systemctl status borte-netd"},
		"it asked for no name": {func(x *whyLab) { x.remembers(why.Signs{Since: x.now.Add(-time.Hour), Read: x.now, Heard: x.now}) },
			"Let in: No end date|Heard: Just now|Tunnel: On now|Names: Not asked yet", "It has not asked the gate for a name yet", "https://gate.example.org"},
		"locked": {func(x *whyLab) { x.peers[0].Unlocked = 0 }, wellTo4 + "|Unlocked: Locked", "It connects. Aysel's code is what is missing", "with the code Aysel's app shows or a passkey"},
		"closed after wrong codes": {func(x *whyLab) {
			x.peers[0].Unlocked = 0
			for range admins.FreeWrong {
				if _, err := x.proveOn(x.aysel.ID, x.phone.ID, badCode(x.seed, x.lab)); err != nil {
					x.t.Fatal(err)
				}
			}
		}, wellTo4 + "|Unlocked: Closed until <soon 15m0s>", "It connects. Wrong codes closed Aysel's unlocking", "end the wait on the People page"},
		"no code": {func(x *whyLab) {
			x.peers[0].Unlocked = 0
			x.makes("/api/people/code/reset", `{"id":"`+x.aysel.ID+`"}`)
		}, wellTo4 + "|Unlocked: No code yet", "It connects. Aysel has no code yet", "Set up Aysel's code on the People page."},
		"a setup code waits":          {func(x *whyLab) { x.setup(false) }, wellTo4 + "|Unlocked: Setup code waits", "It connects. Aysel's setup code waits to be used", "It is good until <soon 24h0m0s>."},
		"it began to set up the code": {func(x *whyLab) { x.setup(true) }, wellTo4 + "|Unlocked: Setup has begun", "It connects. Aysel began to set up the code", "On the phone, type the code Aysel's app shows."},
		"her end has passed": {func(x *whyLab) {
			x.changePerson(func(d *people.Details) { d.Until = x.now.Add(time.Hour).Unix() })
			x.now = x.now.Add(2 * time.Hour)
			x.remembers(why.Signs{Since: x.now.Add(-time.Hour), Read: x.now, Heard: x.now})
		}, "Let in: Ended <short -1h0m0s>", "Aysel's access has ended", "on the People page"},
		"its own end has passed": {func(x *whyLab) {
			x.changePerson(func(d *people.Details) { d.Until = x.now.Add(9 * time.Hour).Unix() })
			if err := x.db.Update(func(tx *bolt.Tx) error {
				_, _, err := people.SetUntil(tx, x.phone.ID, x.now.Add(time.Hour).Unix(), x.now)
				return err
			}); err != nil {
				x.t.Fatal(err)
			}
			x.now = x.now.Add(2 * time.Hour)
		}, "Let in: Ended <short -1h0m0s>", "This phone's own access has ended", "on the Devices page"},
		"an end to come": {func(x *whyLab) {
			x.changePerson(func(d *people.Details) { d.Until = x.now.Add(48 * time.Hour).Unix() })
			x.peers[0].Unlocked = 0
		}, "Let in: Until <short 48h0m0s>|" + wellTo4[len("Let in: No end date|"):] + "|Unlocked: Locked", "It connects. Aysel's code is what is missing", "unlock it"},
		"in no group": {func(x *whyLab) { x.changePerson(func(d *people.Details) { d.Groups = nil }) },
			"Let in: No place yet", "Aysel's groups open no place yet", "Put Aysel in a group"},
		"every place outside the ceiling": {func(x *whyLab) { x.under("allow 10.99.0.0/16 tcp 443") },
			"Let in: No place the gate may open", "The gate may open none of Aysel's places", "Look at the Places page"},
		"no person": {func(x *whyLab) {
			x.enrol(append(x.peers, device(22, 0))...)
			x.phone = x.devices()[1]
		}, "Let in: No person yet", "This device has no person yet", "Assign it to a person"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newWhyLab(t)
			tc.change(x)
			page := x.asked()
			var stops []string
			ended := false
			for _, m := range stopLine.FindAllStringSubmatch(page, -1) {
				kind, hidden, say := m[1], m[3], x.read(m[4])
				switch {
				case ended:
					if kind != " dark" || hidden != ": not reached yet" || say != "" {
						t.Errorf("past its end, %s is %q %q %q", m[2], kind, hidden, say)
					}
					continue
				case kind == " ends":
					ended = true
					if hidden != ": it stops here" {
						t.Errorf("a screen reader hears %q", hidden)
					}
				case kind != "" || hidden != "":
					t.Errorf("before its end, %s is %q %q", m[2], kind, hidden)
				}
				stops = append(stops, m[2]+": "+say)
			}
			if got := strings.Join(stops, "|"); got != tc.stops {
				t.Errorf("the stops: %s\nwant:      %s", got, tc.stops)
			}
			if got := x.between(page, `<div class="answer">`, "</h2>"); strings.TrimSpace(got) != tc.head {
				t.Errorf("it answers %q", got)
			}
			if tries := tryLine.FindString(page); !strings.Contains(x.read(tries), tc.try) || (tries == "") == (ended && tc.try != "") {
				t.Errorf("it says to try: %s", x.read(tries))
			}
			if strings.Contains(page, `class="may"`) != !ended {
				t.Error("the places are listed before the device gets to them, or not then")
			}
			if len(x.netd.took()) != 0 {
				t.Error("the page asked borte-netd to change something")
			}
		})
	}
}

// asked is the page as Leyla sees it now.
func (x *whyLab) asked() string {
	x.t.Helper()
	if w := x.check(x.token, x.path(), leylaAt); w.Code == http.StatusSeeOther {
		// Her session ended long ago by the lab's clock.
		x.token, x.csrf = x.signIn("Leyla Aliyeva", leylaAt)
	}
	x.netd.took()
	return x.page(x.token, x.path())
}

// makes sends a change that leads nowhere else.
func (x *whyLab) makes(path, body string) {
	x.t.Helper()
	if w := x.change(x.token, x.csrf, path, body); w.Code != http.StatusOK {
		x.t.Fatalf("%s %s: %d %s", path, body, w.Code, w.Body)
	}
}

// setup makes a setup code for Aysel, and has her phone use it when used.
func (x *whyLab) setup(used bool) {
	x.t.Helper()
	x.peers[0].Unlocked = 0
	x.makes("/api/people/code/reset", `{"id":"`+x.aysel.ID+`"}`)
	if err := x.db.Update(func(tx *bolt.Tx) error {
		s, _, err := unlock.MakeSetup(tx, x.keys, x.aysel.ID, x.now)
		if err == nil && used {
			_, _, err = unlock.UseSetup(tx, x.keys, x.aysel.ID, x.phone.ID, string(s), x.now)
		}
		return err
	}); err != nil {
		x.t.Fatal(err)
	}
}

// under puts the gate under another ceiling.
func (x *whyLab) under(rules string) {
	x.t.Helper()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\n" + rules + "\n"))
	if err != nil {
		x.t.Fatal(err)
	}
	x.ceiling = c
	x.serve()
}

// TestThePageAsksOfADeviceByItsName: the question calls the device as a
// sentence does, whatever it was named, and only as text.
func TestThePageAsksOfADeviceByItsName(t *testing.T) {
	held := func(name string) people.Device { return people.Device{Person: "p", Name: name} }
	for _, tc := range []struct {
		d             people.Device
		person, admin string
		want          string
	}{
		{held("Phone"), "Aysel Karimova", "", "Aysel's phone"},
		{held("Work laptop"), "Aysel Karimova", "Aysel Karimova", "Aysel's work laptop"},
		{held("ThinkPad X1"), "Aysel", "", "Aysel's ThinkPad X1"},
		{held("Phoneix"), "Aysel", "", "Aysel's Phoneix"},
		{held("Aysel's iPhone"), "Aysel Karimova", "", "Aysel's iPhone"},
		{held("aysel-laptop"), "Aysel Karimova", "", "aysel-laptop"},
		{held("Alienware"), "Ali", "", "Ali's Alienware"},
		{held("-"), "Ali", "", "Ali's -"},
		{people.Device{}, "", "Leyla Aliyeva", "Leyla Aliyeva's admin device"},
		{people.Device{}, "", "", "this device"},
	} {
		if got := calledIn(tc.d, tc.person, tc.admin); got != tc.want {
			t.Errorf("%q of %q: %q, want %q", tc.d.Name, tc.person, got, tc.want)
		}
	}
	x := newWhyLab(t)
	holds(t, x.asked(), "<title>Why can&#39;t Aysel&#39;s phone connect? · borte</title>", "<h1>Why can&#39;t Aysel&#39;s phone connect?</h1>",
		`>AK</span>Aysel Karimova<span class="mono">10.77.0.21</span></p>`, `<a class="back" href="/devices">`)
	x.enrol(append(x.peers, device(22, 0))...)
	x.phone = x.devices()[1]
	x.keeps(x.token, x.csrf, "/api/devices/assign", `{"id":"`+x.phone.ID+`","person":"`+x.aysel.ID+`","name":"<b>&\"it"}`)
	holds(t, x.asked(), "<h1>Why can&#39;t Aysel&#39;s &lt;b&gt;&amp;&#34;it connect?</h1>")
}

// TestAnAdminsDeviceIsAnsweredForToo: an admin's device opens the admin
// pages with no person, and then no place; it always needs the gate's
// names.
func TestAnAdminsDeviceIsAnsweredForToo(t *testing.T) {
	x := newWhyLab(t)
	own, _ := x.adminDevices()
	for i := range x.peers {
		x.peers[i].Handshake, x.peers[i].Received = x.now.Unix()-20, 900
	}
	key := signsOf{leylaAt, [32]byte{1, 9}}
	x.signs[key] = why.Signs{Since: x.now.Add(-time.Hour), Read: x.now, Heard: x.now}
	page := x.page(x.token, whyPath+"?device="+own)
	holds(t, page, "Why can&#39;t Leyla Aliyeva&#39;s admin device connect?", "An admin&#39;s device", "It has not asked the gate for a name yet")
	x.signs[key] = why.Signs{Since: x.now.Add(-time.Hour), Read: x.now, Heard: x.now, Asked: x.now}
	page = x.page(x.token, whyPath+"?device="+own)
	holds(t, page, "<h2>It does connect</h2>", "It opens these pages, and no place: it has no person.", "No code needed")
	if strings.Contains(page, `class="may"`) {
		t.Error("a device that opens no place has places listed")
	}
}

// TestADirectPlaceNeedsNoName: a device whose places are all reached
// directly and always open needs neither the gate's names nor a code, and
// any other needs its names.
func TestADirectPlaceNeedsNoName(t *testing.T) {
	x := newWhyLab(t)
	x.remembers(why.Signs{Since: x.now.Add(-time.Hour), Read: x.now, Heard: x.now})
	x.peers[0].Unlocked = 0
	x.keeps(x.token, x.csrf, "/api/groups/change", `{"id":"`+x.staff.ID+`","window":"4","name":"Staff","places":`+strs(x.placeID("Printer"))+`,"open":`+strs(x.placeID("Printer"))+`,"people":`+strs(x.aysel.ID)+`}`)
	holds(t, x.asked(), "Not needed", "No code needed", "It does connect. Which place does not open?")
	x.keeps(x.token, x.csrf, "/api/groups/change", `{"id":"`+x.staff.ID+`","window":"4","name":"Staff","places":`+strs(x.placeID("Printer"))+`,"open":[],"people":`+strs(x.aysel.ID)+`}`)
	holds(t, x.asked(), "Not asked yet", "It has not asked the gate for a name yet")
}

// placeLines are the places the page lists, each as its name, what it says,
// its state with its mark, and what the admin may do, with bars between.
func (x *whyLab) placeLines(page string) []string {
	x.t.Helper()
	list := regexp.MustCompile(`(?s)<ul class="may">(.*?)</ul>`).FindStringSubmatch(page)
	if list == nil {
		x.t.Fatalf("no places are listed:\n%s", page)
	}
	var out []string
	for _, li := range strings.Split(list[1], "<li>")[1:] {
		part := func(re string) string {
			if m := regexp.MustCompile(re).FindStringSubmatch(li); m != nil {
				return x.read(strings.Join(m[1:], ":"))
			}
			return "-"
		}
		out = append(out, strings.Join([]string{part(`icons\.svg#(i-\w+)`), part(`cell-title">(.*?)</span>`), part(`cell-sub">(.*?)</span>`),
			part(`<span class="state (\w+)">(.*?)</span>`), part(`data-ask-app="[^"]+">(.*?)</button>`), part(`<a class="btn secondary small" href="([^"]*)">(.*?)</a>`)}, "|"))
	}
	return out
}

// TestThePageSaysWhatTheGateKnowsOfEachPlace: once nothing stops the
// device, each place its person's groups open is there by name with what the
// gate knows of it, and the others are in one row.
func TestThePageSaysWhatTheGateKnowsOfEachPlace(t *testing.T) {
	x := newWhyLab(t)
	wants := func(name string, want ...string) {
		t.Helper()
		if got := strings.Join(x.placeLines(x.asked()), "\n"); got != strings.Join(want, "\n") {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, strings.Join(want, "\n"))
		}
	}
	printer := "i-printer|Printer|Direct: the gate lets it through, and cannot see whether it answers|on:Let through|-|-"
	wiki := "i-doc|Wiki|wiki." + name + "|-|Ask the app: Wiki|-"
	wants("a web place and a direct one", printer, wiki)

	x.keeps(x.token, x.csrf, "/api/places", `{"name":"customer database","where":"10.20.1.90:443","icon":"i-database","how":"direct"}`)
	wants("one that no group of hers opens", printer, wiki, "i-database|customer database|None of Aysel's groups opens it|-|-|/people:Change groups")
	x.keeps(x.token, x.csrf, "/api/places", `{"name":"Archive","where":"10.20.1.91:443","icon":"i-folder","how":"direct"}`)
	wants("two", printer, wiki, "i-places|Archive and customer database|None of Aysel's groups opens them|-|-|/people:Change groups")

	// The web places' certificate is not there yet.
	x.serve()
	for cert, want := range map[*Cert]string{
		{Orders: "Let's Encrypt", Running: "Waiting"}:                                        "i-doc|Wiki|Not open yet: Borte is getting its certificate, which takes about 6 minutes|-|-|-",
		{Orders: "Let's Encrypt", Failed: "no", FailedAt: x.now, Next: x.now.Add(time.Hour)}: "i-doc|Wiki|Not open yet: Borte could not get its certificate|-|-|/gate#certificates:See why",
		{}: "i-doc|Wiki|Not open yet: it has no certificate|-|-|/gate#certificates:See why",
	} {
		x.says(cert)
		x.serve()
		wants("no certificate yet", printer, want, "i-places|Archive and customer database|None of Aysel's groups opens them|-|-|/people:Change groups")
	}
	x.says(nil)

	// borted runs without borte-proxy: nobody can ask an app.
	x.look = nil
	x.serve()
	wants("with nothing to ask with", printer, "i-doc|Wiki|wiki."+name+"|-|-|-", "i-places|Archive and customer database|None of Aysel's groups opens them|-|-|/people:Change groups")
	x.look = x.apps.look

	// The ceiling covers one of the two no more.
	x.under("allow 10.20.1.60/32 tcp 631")
	wants("outside the ceiling", printer, "i-doc|Wiki|Outside the ceiling root set on the server, so the gate does not open it|-|-|/places:Look at it",
		"i-places|Archive and customer database|None of Aysel's groups opens them|-|-|/people:Change groups")
}

// A stopped place leads to the Places page, where an admin decides, and
// offers no question to its app.
func TestThePageLeadsToAStoppedPlace(t *testing.T) {
	x := newWhyLab(t)
	x.opensMonitoring()
	if got := x.placeLines(x.asked())[0]; got != "i-chart|Monitoring|monitoring."+name+"|-|Ask the app: Monitoring|-" {
		t.Fatal(got)
	}
	x.stop("Monitoring", renewed)
	if got := x.placeLines(x.asked())[0]; got != "i-chart|Monitoring|Stopped: its app shows another certificate|-|-|/places:Look at it" {
		t.Fatal(got)
	}
	if w := x.ask(x.placeID("Monitoring")); w.Code != http.StatusConflict || said(t, w).Say != sayNotOpened || len(x.apps.asked) != 0 {
		t.Fatalf("a stopped place's app is asked: %d %s, %d looks", w.Code, w.Body, len(x.apps.asked))
	}
}

// TestWhatAnAppShowedIsForgottenOnceItIsTrusted: an app shows another
// certificate, Borte stops its place, and an admin trusts the new one. The
// page does not say any more that the app shows another.
func TestWhatAnAppShowedIsForgottenOnceItIsTrusted(t *testing.T) {
	x := newWhyLab(t)
	x.opensMonitoring()
	id := x.placeID("Monitoring")
	x.apps.shows["10.20.1.95:443"] = renewed
	if w := x.ask(id); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if got := x.placeLines(x.asked())[0]; !strings.Contains(got, "|warn:Another certificate|") {
		t.Fatal(got)
	}
	x.stop("Monitoring", renewed)
	x.keeps(x.token, x.csrf, "/api/places/trust", `{"id":"`+id+`","cert":"`+renewed.ID()+`"}`)
	if got := x.placeLines(x.asked())[0]; got != "i-chart|Monitoring|monitoring."+name+"|-|Ask the app: Monitoring|-" {
		t.Fatal(got)
	}
}

// opensMonitoring has Aysel's group open an https:// app that shows a
// certificate of its own.
func (x *whyLab) opensMonitoring() {
	x.t.Helper()
	if err := x.db.Update(func(tx *bolt.Tx) error {
		web := places.Web{Label: "monitoring", App: places.App{At: netip.MustParseAddrPort("10.20.1.95:443"), TLS: true}, Cert: ownCert, Trusted: x.now.Unix()}
		_, err := places.AddWeb(tx, x.ceiling, "Monitoring", web, "i-chart", x.now)
		return err
	}); err != nil {
		x.t.Fatal(err)
	}
	x.keeps(x.token, x.csrf, "/api/groups/change", `{"id":"`+x.staff.ID+`","window":"4","name":"Staff","places":`+strs(x.placeID("Wiki"), x.placeID("Printer"), x.placeID("Monitoring"))+
		`,"open":`+strs(x.placeID("Printer"))+`,"people":`+strs(x.aysel.ID)+`}`)
}

// TestAPlaceOfAnotherAddressFamilyIsNotLetThrough: borte-netd lets no IPv6
// device have an IPv4 place, and the page says so.
func TestAPlaceOfAnotherAddressFamilyIsNotLetThrough(t *testing.T) {
	x := newWhyLab(t)
	x.under("allow 10.20.0.0/16 tcp 22,80,443,445,631\nallow 2001:db8:20::/64 tcp 631")
	x.keeps(x.token, x.csrf, "/api/places", `{"name":"Attic printer","where":"[2001:db8:20::60]:631","icon":"i-printer","how":"direct"}`)
	x.keeps(x.token, x.csrf, "/api/groups/change", `{"id":"`+x.staff.ID+`","window":"4","name":"Staff","places":`+strs(x.placeID("Wiki"), x.placeID("Printer"), x.placeID("Attic printer"))+
		`,"open":`+strs(x.placeID("Printer"))+`,"people":`+strs(x.aysel.ID)+`}`)
	if got := x.placeLines(x.asked())[0]; got != "i-printer|Attic printer|It has an IPv6 address and this phone an IPv4 one, so the gate cannot let it through|warn:Not let through|-|-" {
		t.Fatal(got)
	}
}

// TestAPlaceADeviceDoesNotSendToIsSaidSo: root put a network into the ceiling
// after the phone was added. The gate lets it through, but the phone's own
// tunnel does not send there, which only the phone can change.
func TestAPlaceADeviceDoesNotSendToIsSaidSo(t *testing.T) {
	x := newWhyLab(t)
	note := func(at time.Time, sends ...string) {
		t.Helper()
		var networks []netip.Prefix
		for _, s := range sends {
			networks = append(networks, netip.MustParsePrefix(s))
		}
		if err := x.db.Update(func(tx *bolt.Tx) error { _, err := ceilings.Note(tx, x.ceiling, networks, at); return err }); err != nil {
			t.Fatal(err)
		}
		x.serve()
	}
	lines := func(when, printer string) {
		t.Helper()
		want := []string{"i-printer|Printer|" + printer, "i-doc|Wiki|wiki." + name + "|-|Ask the app: Wiki|-"}
		if got := x.placeLines(x.asked()); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", when, got, want)
		}
	}
	const through = "Direct: the gate lets it through, and cannot see whether it answers|on:Let through|-|-"
	lines("before the gate knows anything", through)
	note(x.now.Add(-time.Hour), "10.77.0.0/24", "10.30.0.0/16")
	lines("no device sends there", `The gate lets it through, but this phone may not send there. In its WireGuard app, add 10.20.1.60 to "Allowed IPs"|warn:May not send there|-|-`)
	note(x.now.Add(time.Second), "10.77.0.0/24", "10.20.0.0/16")
	lines("the network came after the phone",
		`The gate lets it through, but this phone was added before 10.20.0.0/16 was, so it may not send there. In its WireGuard app, add that to "Allowed IPs", or remove the phone and add it again|warn:May not send there|-|-`)
	// A phone added since then sends there.
	if err := x.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(store.Meta).Put([]byte("ceiling"), []byte(`{"last":"borte-ceiling v1\n","ways":[{"network":"10.20.0.0/16","since":`+strconv.FormatInt(x.phone.Found, 10)+`}]}`))
	}); err != nil {
		t.Fatal(err)
	}
	lines("a phone added with it", through)
	// What cannot be read says nothing against any device.
	if err := x.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("ceiling"), []byte("{")) }); err != nil {
		t.Fatal(err)
	}
	lines("damaged", through)
}

func (x *whyLab) ask(place string) *httptest.ResponseRecorder {
	x.t.Helper()
	return x.change(x.token, x.csrf, "/api/places/ask", `{"id":"`+place+`"}`)
}

// TestAnAdminHasBorteAskAnApp: an app is asked when an admin presses its
// button, once, at the place's own address and under its own name, and the
// page says for ten minutes how it answered. The question changes nothing
// and is no record.
func TestAnAdminHasBorteAskAnApp(t *testing.T) {
	x := newWhyLab(t)
	x.opensMonitoring()
	wiki, monitoring := x.placeID("Wiki"), x.placeID("Monitoring")
	line := func(place string) string {
		t.Helper()
		for _, l := range x.placeLines(x.asked()) {
			if strings.Contains(l, "|"+place+"|") {
				return l
			}
		}
		t.Fatalf("%s is not listed", place)
		return ""
	}
	shown := x.apps.shows
	for _, tc := range []struct {
		name, id, place string
		err             error
		cert            appcert.Cert // what the app shows when err is nil
		want            string
	}{
		{"a plain app that answers", wiki, "Wiki", appcert.ErrNotHTTPS, appcert.Cert{}, "i-doc|Wiki|wiki." + name + ", asked at <soon 0s>|on:It answers|Ask again: Wiki|-"},
		{"a plain app that is off", wiki, "Wiki", appcert.ErrNoAnswer, appcert.Cert{}, "i-doc|Wiki|Nothing answered at http://10.20.1.81 at <soon 0s>. Is the app running?|warn:No answer|Ask again: Wiki|-"},
		{"an app that speaks HTTPS now", wiki, "Wiki", nil, ownCert, "i-doc|Wiki|What answers at http://10.20.1.81 speaks HTTPS. Remove the place, and add it again with https://.|warn:It speaks HTTPS|Ask again: Wiki|-"},
		{"an https app that answers", monitoring, "Monitoring", nil, ownCert, "i-chart|Monitoring|monitoring." + name + ", asked at <soon 0s>|on:It answers|Ask again: Monitoring|-"},
		{"an https app that is off", monitoring, "Monitoring", appcert.ErrNoAnswer, appcert.Cert{}, "i-chart|Monitoring|Nothing answered at https://10.20.1.95 at <soon 0s>. Is the app running?|warn:No answer|Ask again: Monitoring|-"},
		{"an https app that speaks none", monitoring, "Monitoring", appcert.ErrNotHTTPS, appcert.Cert{}, "i-chart|Monitoring|What answered at https://10.20.1.95 at <soon 0s> does not speak HTTPS as browsers do today.|warn:No HTTPS|Ask again: Monitoring|-"},
		{"an https app with another certificate", monitoring, "Monitoring", nil, renewed, "i-chart|Monitoring|Its app shows another certificate than the one you trust, so Borte may stop opening it.|warn:Another certificate|Ask again: Monitoring|-"},
	} {
		x.apps.err, x.apps.asked = tc.err, nil
		shown["10.20.1.81:80"], shown["10.20.1.95:443"] = tc.cert, tc.cert
		x.netd.took()
		before, records := x.objects(), len(x.all())
		if w := x.ask(tc.id); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "{}" {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body)
		}
		x.untouched(tc.name, before, records)
		if len(x.all()) != records {
			t.Errorf("%s: a question to an app is a record", tc.name)
		}
		where := looked{netip.MustParseAddrPort("10.20.1.81:80"), "wiki." + name}
		if tc.id == monitoring {
			where = looked{netip.MustParseAddrPort("10.20.1.95:443"), "monitoring." + name}
		}
		if len(x.apps.asked) != 1 || x.apps.asked[0] != where {
			t.Errorf("%s: Borte looked at %v", tc.name, x.apps.asked)
		}
		if got := line(tc.place); got != tc.want {
			t.Errorf("%s:\n%s\nwant:\n%s", tc.name, got, tc.want)
		}
	}
	// Opening the page asks no app, and what one said is not said for ever.
	x.apps.asked = nil
	at := x.now
	x.now = at.Add(appSaidFor - time.Second)
	x.remembers(why.Signs{Since: at, Read: x.now, Heard: x.now, Asked: x.now})
	x.peers[0].Handshake, x.peers[0].Unlocked = x.now.Unix(), x.now.Add(time.Hour).Unix()
	if got := line("Monitoring"); !strings.Contains(got, "|warn:Another certificate|") {
		t.Errorf("just before ten minutes: %s", got)
	}
	x.now = at.Add(appSaidFor)
	if got := line("Monitoring"); !strings.HasSuffix(got, "|-|Ask the app: Monitoring|-") {
		t.Errorf("after ten minutes: %s", got)
	}
	if len(x.apps.asked) != 0 {
		t.Errorf("the page alone asked %v", x.apps.asked)
	}
}

// TestOnlyAPlaceBorteOpensIsAsked: a question names one place Borte opens
// by its ID and nothing else. Any other is refused before Borte connects
// anywhere, and so is one to a place the ceiling covers no more.
func TestOnlyAPlaceBorteOpensIsAsked(t *testing.T) {
	x := newWhyLab(t)
	wiki := x.placeID("Wiki")
	before, records := x.objects(), len(x.all())
	for body, want := range map[string]struct {
		code int
		say  string
	}{
		`{"id":"` + x.placeID("Printer") + `"}`:           {http.StatusConflict, sayNotOpened},
		`{"id":"` + x.phone.ID + `"}`:                     {http.StatusNotFound, sayGone},
		`{"id":""}`:                                       {http.StatusNotFound, sayGone},
		`{"id":"10.20.1.95:443"}`:                         {http.StatusNotFound, sayGone},
		`{"id":"` + wiki + `","app":"http://10.20.1.95"}`: {http.StatusBadRequest, sayRead},
		`{"id":["` + wiki + `"]}`:                         {http.StatusBadRequest, sayRead},
		`{}`:                                              {http.StatusNotFound, sayGone},
		`{"id":"` + wiki:                                  {http.StatusBadRequest, sayRead},
		``:                                                {http.StatusBadRequest, sayRead},
	} {
		if w := x.change(x.token, x.csrf, "/api/places/ask", body); w.Code != want.code || said(t, w).Say != want.say {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	x.under("allow 10.20.1.60/32 tcp 631")
	if w := x.ask(wiki); w.Code != http.StatusForbidden || !strings.HasPrefix(said(t, w).Say, "Outside the ceiling:") {
		t.Errorf("outside the ceiling: %d %s", w.Code, w.Body)
	}
	x.look = nil
	x.under("allow 10.20.0.0/16 tcp 80,631")
	if w := x.ask(wiki); w.Code != http.StatusBadRequest || said(t, w).Say != sayRead {
		t.Errorf("with nothing to ask with: %d %s", w.Code, w.Body)
	}
	if len(x.apps.asked) != 0 {
		t.Errorf("Borte connected: %v", x.apps.asked)
	}
	x.untouched("refused questions", before, records)
}

// TestAQuestionBorteCouldNotAskSaysNothingOfTheApp: another look runs, or
// borte-proxy fails: the admin is told, and the page says nothing new of the
// app.
func TestAQuestionBorteCouldNotAskSaysNothingOfTheApp(t *testing.T) {
	x := newWhyLab(t)
	wiki := x.placeID("Wiki")
	for name, look := range map[string]func(context.Context, netip.AddrPort, string) (appcert.Cert, error){
		"borte-proxy fails": func(context.Context, netip.AddrPort, string) (appcert.Cert, error) {
			return appcert.Cert{}, errors.New("it went away")
		},
		"borte-proxy says something": func(context.Context, netip.AddrPort, string) (appcert.Cert, error) {
			return appcert.Cert{Name: "no name"}, nil
		},
	} {
		x.look = look
		x.serve()
		x.logs.Reset()
		if w := x.ask(wiki); w.Code != http.StatusInternalServerError || said(t, w).Say != sayFailed || !strings.Contains(x.logs.String(), "asking an app") {
			t.Errorf("%s: %d %s; logged %q", name, w.Code, w.Body, x.logs)
		}
		if got := x.placeLines(x.asked())[1]; got != "i-doc|Wiki|wiki."+"gate.example.org"+"|-|Ask the app: Wiki|-" {
			t.Errorf("%s: %s", name, got)
		}
	}
	// One look at a time: another is refused once it waited its turn.
	began, end := make(chan struct{}), make(chan struct{})
	x.look = func(context.Context, netip.AddrPort, string) (appcert.Cert, error) {
		close(began)
		<-end
		return appcert.Cert{}, appcert.ErrNotHTTPS
	}
	x.serve()
	first := make(chan int)
	go func() { first <- x.ask(wiki).Code }()
	<-began
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	w := x.do(call{method: "POST", path: "/api/places/ask", from: leylaAt, cookie: x.token, body: `{"id":"` + wiki + `"}`,
		header: map[string]string{CSRFHeader: x.csrf}, edit: func(r *http.Request) { *r = *r.WithContext(ctx) }})
	if w.Code != http.StatusTooManyRequests || said(t, w).Say != "Borte is asking another app. Try again in a moment." {
		t.Errorf("beside another look: %d %s", w.Code, w.Body)
	}
	close(end)
	if code := <-first; code != http.StatusOK {
		t.Errorf("the first look: %d", code)
	}
}

// TestThePageIsOfOneDeviceAlone: any other name than that of a device
// Borte keeps leads back to the devices, as does a device removed while its
// page is open.
func TestThePageIsOfOneDeviceAlone(t *testing.T) {
	x := newWhyLab(t)
	for _, q := range []string{"", "?device=", "?device=" + x.aysel.ID, "?device=" + strings.Repeat("a", 5000), "?device=%00", "?device=" + x.phone.ID + "x", "?id=" + x.phone.ID} {
		if w := x.do(call{method: "GET", path: whyPath + q, from: leylaAt, cookie: x.token}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/devices" {
			t.Errorf("%.40s: %d to %q", q, w.Code, w.Header().Get("Location"))
		}
	}
	x.makes("/api/devices/revoke", `{"id":"`+x.phone.ID+`"}`)
	if w := x.check(x.token, x.path(), leylaAt); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/devices" {
		t.Errorf("a check of a device that is gone: %d to %q", w.Code, w.Header().Get("Location"))
	}
}

// TestThePageWatchesItsDevice: each time the page is drawn or checked, the
// devices are read anew first. It says that it watches, and its state
// changes with what the device does, but not because a device at work asks
// for names again, or because time passes.
func TestThePageWatchesItsDevice(t *testing.T) {
	x := newWhyLab(t)
	x.fresh = 0
	page := x.page(x.token, x.path())
	holds(t, page, `<p class="watch" data-watch>`)
	state := stateIn(t, page)
	if got := stateSaid(t, x.check(x.token, x.path(), leylaAt)); got != state || x.fresh != 2 {
		t.Fatalf("drawn with %s, checked as %s; read anew %d times", state, got, x.fresh)
	}
	if strings.Contains(string(ticking.ReplaceAll([]byte(page), nil)), "data-ticks") {
		t.Error("a part that ticks holds more than text, so the state keeps it")
	}
	// A minute later it asked for another name.
	x.now = x.now.Add(time.Minute)
	x.remembers(why.Signs{Since: x.now.Add(-24 * time.Hour), Read: x.now, Heard: x.now, Asked: x.now.Add(-time.Second)})
	if got := stateSaid(t, x.check(x.token, x.path(), leylaAt)); got != state {
		t.Error("a device that asks for names all day loads the page anew each time")
	}
	// It fell silent, and how long ago ticks.
	x.now = x.now.Add(time.Hour)
	x.token, x.csrf = x.signIn("Leyla Aliyeva", leylaAt)
	silent := why.Signs{Since: x.now.Add(-24 * time.Hour), Read: x.now, Heard: x.now.Add(-time.Hour)}
	x.remembers(silent)
	off := stateSaid(t, x.check(x.token, x.path(), leylaAt))
	if off == state {
		t.Error("a device that fell silent leaves the page as it was")
	}
	holds(t, x.page(x.token, x.path()), "This one was last heard <span data-ticks>1 hour ago</span>.")
	x.now = x.now.Add(5 * time.Minute)
	silent.Read = x.now
	x.remembers(silent)
	if got := stateSaid(t, x.check(x.token, x.path(), leylaAt)); got != off {
		t.Error("a silent device loads the page anew as time passes")
	}
	// Whoever is not signed in has nothing read.
	x.fresh = 0
	for _, token := range []string{"", strings.Repeat("A", 43)} {
		if w := x.check(token, x.path(), leylaAt); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" {
			t.Errorf("without a session: %d", w.Code)
		}
	}
	if x.fresh != 0 {
		t.Error("the devices are read anew for whoever asks")
	}
}

// TestWatchingADeviceIsNoClick: a page left open on a device checks every
// five seconds, and its admin's session still ends.
func TestWatchingADeviceIsNoClick(t *testing.T) {
	x := newWhyLab(t)
	start := x.now
	for x.now = start.Add(5 * time.Second); x.now.Before(start.Add(session.Idle)); x.now = x.now.Add(5 * time.Second) {
		stateSaid(t, x.check(x.token, x.path(), leylaAt))
	}
	x.now = start.Add(session.Idle)
	if w := x.check(x.token, x.path(), leylaAt); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" {
		t.Fatalf("a check once idle: %d %q", w.Code, w.Header().Get("Location"))
	}
}
