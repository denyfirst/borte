package pages

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// addsWeb adds the web places typed, by their names in the browser, each
// from an HTTPS app of its own at 10.20.6.x, and opens them to Rauf with a
// code for an hour, in a group of their own beside Ops.
func (u *unlockLab) addsWeb(typed map[string]string) map[string]string {
	u.t.Helper()
	ids := map[string]string{}
	if err := u.db.Update(func(tx *bolt.Tx) error {
		g := people.Opening{Name: "Web", AlwaysOpen: []string{}, Window: time.Hour}
		at := netip.MustParseAddr("10.20.6.9")
		for label, placeName := range typed {
			p, err := places.AddWeb(tx, u.ceiling, placeName, places.Web{Label: label, App: places.App{At: netip.AddrPortFrom(at, 443), TLS: true},
				Cert: ownCert, Trusted: u.now.Unix()}, "i-doc", u.now)
			if err != nil {
				return err
			}
			ids[label], at = p.ID, at.Next()
			g.Places = append(g.Places, p.ID)
		}
		web, err := people.AddGroup(tx, g, u.now)
		if err != nil {
			return err
		}
		_, _, err = people.Change(tx, u.rauf.ID, people.Details{Name: "Rauf", Groups: append([]string{web.ID}, u.rauf.Groups...)}, u.now)
		return err
	}); err != nil {
		u.t.Fatal(err)
	}
	return ids
}

// onlyWeb leaves Rauf the group of the web places alone.
func (u *unlockLab) onlyWeb() {
	u.t.Helper()
	if err := u.db.Update(func(tx *bolt.Tx) error {
		groups, err := people.ListGroups(tx)
		if err != nil {
			return err
		}
		for _, g := range groups {
			if g.Name == "Web" {
				_, _, err = people.Change(tx, u.rauf.ID, people.Details{Name: "Rauf", Groups: []string{g.ID}}, u.now)
				return err
			}
		}
		return errors.New("no group of web places")
	}); err != nil {
		u.t.Fatal(err)
	}
}

// webLink is a web place's chip on an unlocked device's page.
func webLink(label, placeName string) string {
	host := label + "." + name
	return `<a class="chip ok" href="https://` + host + `" title="Opens ` + host + `"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-doc"/></svg>` +
		placeName + `<svg class="icon chip-go" aria-hidden="true"><use href="/assets/icons.svg#i-chevron"/></svg></a>`
}

// TestOnlyAnUnlockedDevicesPageLinksItsWebPlaces: while Rauf's phone is
// locked its page names his web places and says no address of theirs, also
// after a wrong code and while five of them keep it closed. Once his code
// opens the phone, each web place of his is a link to its name in the
// browser, a stopped one too, and a place devices connect to stays as it
// was. A web place no group of his opens is not named, no page says an
// app's address, and Nigar's phone, open as well, links nothing. The links
// go with the window, whether it ends or an admin locks the phone.
func TestOnlyAnUnlockedDevicesPageLinksItsWebPlaces(t *testing.T) {
	u := newUnlockLab(t)
	ids := u.addsWeb(map[string]string{"wiki": "Wiki", "git-web": "<i>Code</i>"})
	if err := u.db.Update(func(tx *bolt.Tx) error {
		_, err := places.AddWeb(tx, u.ceiling, "Payroll", places.Web{Label: "payroll", App: places.App{At: netip.MustParseAddrPort("10.20.6.99:80")}}, "i-database", u.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	const linked = `<a class="chip`
	locked := func(when string) {
		t.Helper()
		page := u.page(hisAt)
		shows(t, when, page, ">Wiki</span>", ">&lt;i&gt;Code&lt;/i&gt;</span>", ">Git</span>")
		showsNot(t, when, page, linked, "https://", "wiki.", "git-web", "chip-go", "10.20.6.", "Payroll")
	}
	locked("the locked page")
	if w := u.unlock(hisAt, u.wrongOf(u.rauf)); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "wiki") {
		t.Fatalf("a wrong code: %d %s", w.Code, w.Body)
	}
	locked("after a wrong code")

	if w := u.unlock(hisAt, u.codeOf(u.rauf)); w.Code != http.StatusOK || said(t, w).Next != "/" {
		t.Fatalf("the right code: %d %s", w.Code, w.Body)
	}
	open := func(when string) {
		t.Helper()
		page := u.page(hisAt)
		shows(t, when, page, "<h1>Open until ", webLink("wiki", "Wiki"), webLink("git-web", "&lt;i&gt;Code&lt;/i&gt;"),
			`<span class="chip ok"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-terminal"/></svg>Git</span>`,
			`<span class="chip"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-printer"/></svg>Printer</span>`)
		showsNot(t, when, page, "10.20.6.", "Payroll", "payroll", "<i>Code")
		if n, all := strings.Count(page, linked), strings.Count(page, "https://"); n != 2 || all != 2 {
			t.Fatalf("%s: %d links and %d addresses, want the two web places:\n%s", when, n, all, page)
		}
	}
	open("the open page")

	// Stopped, its certificate changed, the place is still linked, for
	// borte-proxy's page says why it does not open.
	if err := StopPlace(u.db, ids["wiki"], appcert.Cert{Name: "wiki.example.com"}, u.now); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(u.places(), func(p places.Place) bool { return p.ID == ids["wiki"] && p.Web.Stopped != 0 }) {
		t.Fatal("the place is not stopped")
	}
	open("with a stopped place")

	if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != http.StatusOK {
		t.Fatalf("Nigar's code: %d %s", w.Code, w.Body)
	}
	page := u.page(phoneAt)
	shows(t, "Nigar's open page", page, "<h1>Open until ", ">Git</span>")
	showsNot(t, "Nigar's open page", page, linked, "https://", "Wiki")

	// The second before the window ends, and the second it does.
	began := u.now
	u.now = began.Add(time.Hour - time.Second)
	open("a second before the end")
	u.now = began.Add(time.Hour)
	locked("once the window ended")
	u.now = began
	open("the clock back")
	u.lockAll()
	locked("locked by an admin")

	for range 5 {
		u.unlock(hisAt, u.wrongOf(u.rauf))
	}
	page = u.page(hisAt)
	shows(t, "after five wrong codes", page, "<h1>Try again at ")
	showsNot(t, "after five wrong codes", page, linked, "https://", "wiki.", "git-web")
}

// TestNoAddressComesBackThroughAParameter: whatever a link to the unlock
// page carries, the page drawn is the same, byte for byte, locked and open,
// and the right code leads to the page's own root. A code sent with an
// address beside it is refused unread, so nothing on the way back from a
// web place's "Locked" page can send a browser elsewhere.
func TestNoAddressComesBackThroughAParameter(t *testing.T) {
	u := newUnlockLab(t)
	u.addsWeb(map[string]string{"wiki": "Wiki"})
	const evil = "https://wiki.evil.example/"
	var asked []string
	for _, k := range []string{"next", "to", "url", "return", "place", "wiki", "go"} {
		asked = append(asked, "/?"+k+"="+url.QueryEscape(evil), "/?"+k+"=//evil.example", "/?"+k+"=wiki")
	}
	asked = append(asked, "/?"+evil, "/?wiki."+name, "/?%zz", "/?;")
	same := func(state string) {
		t.Helper()
		plain := u.page(hisAt)
		for _, path := range asked {
			w := u.on(call{method: "GET", path: path, from: hisAt, header: map[string]string{"Referer": evil}})
			if w.Code != http.StatusOK || w.Body.String() != plain || w.Header().Get("Location") != "" {
				t.Errorf("%s, %s: %d, or another page than %q", state, path, w.Code, "/")
			}
		}
	}
	same("locked")
	body := func(rest string) string { return `{"code":"` + u.codeOf(u.rauf) + `"` + rest + `}` }
	for _, rest := range []string{`,"next":"` + evil + `"`, `,"to":"wiki"`, `,"next":""`} {
		if w := u.on(call{method: "POST", path: "/api/unlock", from: hisAt, body: body(rest)}); w.Code != http.StatusBadRequest || said(t, w).Say != sayRead {
			t.Errorf("%s beside the code: %d %s", rest, w.Code, w.Body)
		}
	}
	if len(u.unlocks()) != 0 || u.codeState(u.rauf).Failures != 0 {
		t.Fatal("a code with an address beside it was tried")
	}
	w := u.on(call{method: "POST", path: "/api/unlock?next=" + url.QueryEscape(evil), from: hisAt, body: body(""), header: map[string]string{"Referer": evil}})
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"next":"/"}` {
		t.Fatalf("the right code, sent with a parameter: %d %s", w.Code, w.Body)
	}
	shows(t, "the open page", u.page(hisAt), webLink("wiki", "Wiki"))
	same("open")
}

// TestBrowserAnUnlockedPageOpensItsWebPlaces: on a phone and on a laptop,
// Rauf's locked page has nothing to press on his places. Once his code
// opens it, pressing a web place's chip takes the browser to the place's
// name, also three pixels past the chip's edge, where a finger lands;
// going back finds the page open, and the links go once an admin locks the
// device. Places with the longest names a place may have, of many words and
// of one, stay inside the card, locked and open, and the page never scrolls
// sideways.
func TestBrowserAnUnlockedPageOpensItsWebPlaces(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{phoneScreen, laptopScreen} {
		u := newUnlockLab(t)
		long := "The wiki of the whole company, with the minutes of every meeting"
		word := "the_wiki_of_the_whole_company_with_the_minutes_of_every_meeting_"
		u.addsWeb(map[string]string{"wiki": "Wiki", "minutes": long, "one": word})
		b := browse(t, u.lab, u.unlockPagesAt)
		b.at(func() { b.as = hisAt })
		p := b.open(br, t, b.device, s, false)
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		fits := func(when string) {
			t.Helper()
			if got := read(`(() => {
				const box = document.querySelector(".unlock-places").getBoundingClientRect();
				const all = [...document.querySelectorAll(".unlock-places .chip")];
				const out = all.filter((c) => {
					const r = c.getBoundingClientRect();
					return r.left < box.left - 0.5 || r.right > box.right + 0.5 || c.scrollWidth > c.clientWidth + 4;
				}).map((c) => c.textContent);
				return JSON.stringify({ all: all.length, out, sideways: document.documentElement.scrollWidth - document.documentElement.clientWidth });
			})()`); got != `{"all":6,"out":[],"sideways":0}` {
				t.Errorf("%dpx, %s: past the card: %s", s.width, when, got)
			}
		}
		p.visit("/")
		fits("locked")
		if got := read(`document.querySelectorAll(".unlock-places a").length + " " + document.body.innerHTML.includes("wiki.")`); got != "0 false" {
			t.Fatalf("%dpx: locked, the page has links, or a web place's address: %s", s.width, got)
		}
		var code string
		b.at(func() { code = u.codeOf(u.rauf) })
		p.typeCode("", code)
		p.waitFor(openUntil, "the device to open")

		// What a person sees and what a finger meets.
		if got := read(`[...document.querySelectorAll(".unlock-places a")].map((a) => a.textContent + " " + a.href).join("\n")`); got != long+" https://minutes."+browserHost+"/\n"+word+" https://one."+browserHost+"/\nWiki https://wiki."+browserHost+"/" {
			t.Fatalf("%dpx: the links:\n%s", s.width, got)
		}
		fits("open")
		const wiki = `.unlock-places a[href^="https://wiki."]`
		if got := read(`(() => {
			const a = document.querySelector('` + wiki + `');
			a.scrollIntoView({ block: "center", behavior: "instant" });
			const r = a.getBoundingClientRect();
			const on = (x, y) => document.elementFromPoint(x, y)?.closest("a") === a;
			const x = r.left + r.width / 2, y = r.top + r.height / 2;
			return [on(x, r.top - 2.5), on(x, r.bottom + 2.5), on(r.left - 2.5, y), on(r.right + 2.5, y), on(x, r.top - 4), on(x, r.bottom + 4)].join(" ");
		})()`); got != "true true true true false false" {
			t.Errorf("%dpx: around the chip a finger meets the link: %s", s.width, got)
		}

		// Nothing answers at the place's name here: the browser goes there
		// all the same, and its history says where it went.
		p.click(wiki)
		p.went("https://wiki." + browserHost + "/")
		p.back()
		p.at("/")
		p.waitFor(openUntil, "the page to be open on coming back")
		p.mark()
		b.at(func() { u.lockAll() })
		p.lookNow()
		p.reloaded(5*time.Second, "the device locked")
		if got := read(`document.querySelector("h1").textContent + " " + document.querySelectorAll(".unlock-places a").length`); got != "Unlock your places 0" {
			t.Fatalf("%dpx: locked again: %s", s.width, got)
		}
		p.calm()
	}
}

// tabHistory is where a tab has been, oldest first, and where it is now.
type tabHistory struct {
	Current int `json:"currentIndex"`
	Entries []struct {
		ID  int    `json:"id"`
		URL string `json:"url"`
	} `json:"entries"`
}

// went waits until the tab shows address, whether or not anything there
// answered.
func (p *tab) went(address string) {
	p.t.Helper()
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		// Between two sites the tab may have no page to ask.
		var h tabHistory
		err := p.b.call(p.session, "Page.getNavigationHistory", nil, &h)
		if err == nil && h.Current < len(h.Entries) && h.Entries[h.Current].URL == address {
			return
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("the browser did not go to %s: %+v %v", address, h, err)
		}
	}
}

// back goes to the page before, as the browser's Back does.
func (p *tab) back() {
	p.t.Helper()
	var h tabHistory
	p.do("Page.getNavigationHistory", nil, &h)
	if h.Current < 1 || h.Current >= len(h.Entries) {
		p.t.Fatalf("no page to go back to: %+v", h)
	}
	p.do("Page.navigateToHistoryEntry", map[string]any{"entryId": h.Entries[h.Current-1].ID}, nil)
}
