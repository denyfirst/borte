package pages

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// askedWeb says what borte-netd was asked about web places since the last
// call, one a line, and fails if it was asked anything else.
func (l *lab) askedWeb() string {
	l.t.Helper()
	var out []string
	for _, r := range l.netd.took() {
		switch r.Verb {
		case netwire.AddWebPlace:
			out = append(out, fmt.Sprintf("web place %08x at %s", r.Place, r.Backend))
		case netwire.RemoveWebPlace:
			out = append(out, fmt.Sprintf("no web place %08x", r.Place))
		case netwire.GrantWebPlace:
			out = append(out, fmt.Sprintf("open %08x to %s until %d", r.Place, r.Addr, r.Until))
		case netwire.RevokeWebPlace:
			out = append(out, fmt.Sprintf("close %08x to %s", r.Place, r.Addr))
		default:
			l.t.Errorf("borte-netd was asked verb %d", r.Verb)
		}
	}
	return strings.Join(out, "\n")
}

// wikiLab is webLab with newWorld's group and people, Rauf on his laptop,
// and the web place Wiki, which no group opens yet.
func wikiLab(t *testing.T) (*lab, world, string) {
	t.Helper()
	l, _ := webLab(t)
	w := newWorld(l)
	l.keeps(w.token, w.csrf, "/api/places", wikiBody)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.netd.took()
	return l, w, l.placeID("Wiki")
}

// The group dialog offers a web place by its name in the browser, never by
// its app's address, and never as always open. What is chosen reaches
// borte-netd as the place and its app, not as a grant; the group's card,
// the audit log and "Who can reach what" say it needs a code.
func TestAGroupOpensAWebPlaceBehindACode(t *testing.T) {
	l, w, wiki := wikiLab(t)
	n := fmt.Sprintf("%08x", places.Number(wiki))
	page := l.page(w.token, "/people")
	holds(t, page,
		`<input type="checkbox" name="places" value="`+wiki+`" data-name="Wiki"><span class="place-icon"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-doc"/></svg></span><span class="pick-text"><span class="pick-name">Wiki</span><span class="pick-sub">`+strings.ReplaceAll("wiki."+name, ".", ".<wbr>")+`</span></span>`,
		`<input type="checkbox" name="open" value="`+w.git+`" data-name="Git">`, `<input type="checkbox" name="open" value="`+w.files+`" data-name="Files">`,
		"A new place needs one, and a place Borte opens always does.")
	if strings.Contains(page, `name="open" value="`+wiki+`"`) {
		t.Error("the dialog offers to keep a web place always open")
	}
	if strings.Contains(page, "10.20.1.81") {
		t.Error("the People page names a web place's app")
	}
	group := func(open ...string) string {
		return `{"id":"` + w.eng.ID + `","name":"Engineering","places":` + strs(w.git, wiki) + `,"open":` + strs(open...) + `,"window":"4","people":` + strs(w.rauf.ID) + `}`
	}
	l.keeps(w.token, w.csrf, "/api/groups/change", group(w.git))
	var opened, rest []string
	for _, r := range l.netd.took() {
		switch r.Verb {
		case netwire.AddWebPlace, netwire.GrantWebPlace:
			opened = append(opened, fmt.Sprintf("%d %08x %v %v", r.Verb, r.Place, r.Backend, r.Addr))
		case netwire.Grant, netwire.RevokeGrant:
			rest = append(rest, r.Network.String())
		default:
			t.Errorf("borte-netd was asked verb %d", r.Verb)
		}
	}
	if want := []string{fmt.Sprintf("%d %s 10.20.1.81:80 invalid IP", netwire.AddWebPlace, n), fmt.Sprintf("%d %s invalid AddrPort 10.77.0.40", netwire.GrantWebPlace, n)}; strings.Join(opened, "\n") != strings.Join(want, "\n") {
		t.Errorf("borte-netd was asked\n%s\nnot\n%s", strings.Join(opened, "\n"), strings.Join(want, "\n"))
	}
	if strings.Join(rest, " ") != "10.20.1.0/24 10.20.1.0/24" {
		t.Errorf("grants of %v", rest)
	}
	if rec := lastAudit(t, l); rec.Action != "group-change" || rec.Outcome != audit.Done ||
		rec.Say != "Leyla Aliyeva changed the group Engineering, now opening Wiki with a code, 4 hours at a time, and Git always, with Rauf in it." {
		t.Errorf("%+v", rec)
	}
	holds(t, groupCardOf(t, l.page(w.token, "/people"), "Engineering"), `data-open="`+w.git+`" data-window="4"`, `#i-doc"/></svg>Wiki</span>`, `Each unlock lasts 4 hours</p>`)
	holds(t, l.page(w.token, "/"), `data-locked="`+wiki+`"`, `data-say="Rauf reaches Wiki with a code, 4 hours at a time, and Git always, from 1 device, with no end date."`)
	holds(t, l.page(w.token, "/places"), `#i-people"/></svg>Engineering</span>`)

	// Removed, the place is taken back from everyone and its app forgotten.
	l.keeps(w.token, w.csrf, "/api/places/remove", `{"id":"`+wiki+`"}`)
	if got := l.askedWeb(); got != "no web place "+n {
		t.Errorf("after the place went, borte-netd was asked %q", got)
	}
}

// A web place always open, in a new group or an old one, is refused as no
// dialog asks for it, and nothing changes. Where the gate has no web place
// the dialog does not speak of them.
func TestAGroupKeepsNoWebPlaceAlwaysOpen(t *testing.T) {
	l, w, wiki := wikiLab(t)
	for _, open := range []string{strs(wiki), strs(w.git, wiki)} {
		rest := `"name":"Ops","places":` + strs(w.git, wiki) + `,"open":` + open + `,"window":"10"}`
		for path, body := range map[string]string{"/api/groups": `{` + rest, "/api/groups/change": `{"id":"` + w.eng.ID + `",` + rest} {
			before, records := l.objects(), len(l.all())
			if res := l.change(w.token, w.csrf, path, body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
				t.Fatalf("%s %s: %d %s", path, body, res.Code, res.Body)
			}
			l.untouched(path+" "+body, before, records)
		}
	}
	if got := l.askedWeb(); got != "" {
		t.Fatalf("borte-netd was asked %s", got)
	}
	plain := newLab(t)
	holds(t, plain.page(newWorld(plain).token, "/people"), "Tick only what is safe to reach without a code. A new place needs one.</p>")
}

// Opening a web place to someone widens what they reach, so it waits for a
// fresh code; taking it from them never waits.
func TestOpeningAWebPlaceNeedsAFreshCode(t *testing.T) {
	l, w, wiki := wikiLab(t)
	w = l.stale(w)
	group := func(ids ...string) string {
		return `{"id":"` + w.eng.ID + `","name":"Engineering","places":` + strs(ids...) + `,"open":[],"window":"10","people":` + strs(w.rauf.ID) + `}`
	}
	l.refusedFresh(w, "/api/groups/change", group(w.git, wiki), "This change widens what Rauf reaches, so it needs a fresh check. Your last check was 11 minutes ago, and Borte asks again after ten.")
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	l.netd.took()
	l.keeps(w.token, w.csrf, "/api/groups/change", group(w.git, wiki))
	n := fmt.Sprintf("%08x", places.Number(wiki))
	if got := l.askedWeb(); got != "web place "+n+" at 10.20.1.81:80\nopen "+n+" to 10.77.0.40 until 0" {
		t.Fatalf("borte-netd was asked\n%s", got)
	}
	w = l.stale(w)
	l.keeps(w.token, w.csrf, "/api/groups/change", group(w.git))
	if got := l.askedWeb(); got != "no web place "+n {
		t.Fatalf("borte-netd was asked\n%s", got)
	}
}

// A person's unlock page names a web place among those their code opens,
// and tells the device neither its app's address nor its port.
func TestTheUnlockPageNamesAWebPlaceButNotItsApp(t *testing.T) {
	u := newUnlockLab(t)
	if err := u.db.Update(func(tx *bolt.Tx) error {
		p, err := places.AddWeb(tx, u.ceiling, "Payroll", places.Web{Label: "payroll", App: places.App{At: netip.MustParseAddrPort("10.20.6.9:443"), TLS: true}, Cert: ownCert, Trusted: u.now.Unix()}, "i-database", u.now)
		if err != nil {
			return err
		}
		g, err := people.AddGroup(tx, people.Opening{Name: "Payroll", Places: []string{p.ID}, AlwaysOpen: []string{}, Window: time.Hour}, u.now)
		if err != nil {
			return err
		}
		_, _, err = people.Change(tx, u.rauf.ID, people.Details{Name: "Rauf", Groups: []string{g.ID}}, u.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page := u.page(hisAt)
	shows(t, "a web place", page, `<span class="tunnel-name">1 place</span>`, `<span class="tunnel-addr">needs your code</span>`, "Payroll</span>", "for 1 hour")
	showsNot(t, "a web place", page, "10.20.6.9", "443", "Always open", ownCert.ID())
}
