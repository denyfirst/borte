package pages

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/places"
)

// granted says what borte-netd was asked to grant since the last call, and
// whether each grant needs an unlock, one a line.
func (l *lab) granted() string {
	var out []string
	for _, r := range l.netd.took() {
		if r.Verb != netwire.Grant {
			continue
		}
		how := "open"
		if r.NeedsUnlock {
			how = "behind a code"
		}
		out = append(out, fmt.Sprintf("%s %s %s", r.Addr, places.Where{Proto: r.Proto, Network: r.Network, Ports: r.Ports}.Typed(), how))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// groupCardOf is the People page's card of the group called name.
func groupCardOf(t *testing.T, page, name string) string {
	t.Helper()
	at := strings.Index(page, `data-name="`+name+`" data-places=`)
	if at < 0 {
		t.Fatalf("no card for %s", name)
	}
	end := strings.Index(page[at:], "</article>")
	return page[at : at+end]
}

// TestAGroupChoosesHowLongAnUnlockLastsAndWhatStaysOpen: the group dialog
// offers the four windows ADR 0010 allows, 10 hours first, and keeps
// always open only places the group opens. What is chosen reaches
// borte-netd: a place kept always open is granted open, any other behind
// the code. The group's card and the audit log say how long each unlock
// lasts while a place needs a code, and mark each place kept always open;
// "Who can reach what" puts a lock on each place behind the person's code
// and says it in its sentence.
func TestAGroupChoosesHowLongAnUnlockLastsAndWhatStaysOpen(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	if got := l.granted(); got != "10.77.0.40 10.20.1.0/24:22 behind a code" {
		t.Fatalf("granted:\n%s", got)
	}
	page := l.page(w.token, "/people")
	holds(t, page, `<legend>Each unlock lasts</legend>`,
		`<div class="window-pick" data-default="10"><label><input type="radio" name="window" value="1">1 hour</label><label><input type="radio" name="window" value="4">4 hours</label><label><input type="radio" name="window" value="10">10 hours</label><label><input type="radio" name="window" value="24">24 hours</label></div>`,
		`<fieldset data-open-set hidden>`, `<legend>Always open, no code</legend>`,
		`<label class="tag" hidden><input type="checkbox" name="open" value="`+w.git+`" data-name="Git">`,
		`<label class="tag" hidden><input type="checkbox" name="open" value="`+w.files+`" data-name="Files">`)
	card := groupCardOf(t, page, "Engineering")
	holds(t, card, `data-open="" data-window="10"`, `<p class="group-window"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-clock"/></svg>Each unlock lasts 10 hours</p>`)
	if strings.Contains(card, "i-unlock") {
		t.Fatal("a place that needs a code is marked always open")
	}

	// Files always open, Git behind the code for 4 hours.
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, w.files)+`,"open":`+strs(w.files)+`,"window":"4","people":`+strs(w.rauf.ID)+`}`)
	if got := l.granted(); got != "10.77.0.40 10.20.2.5:445 open" {
		t.Fatalf("granted:\n%s", got)
	}
	if rec := lastAudit(t, l); rec.Action != "group-change" ||
		rec.Say != "Leyla Aliyeva changed the group Engineering, now opening Git with a code, 4 hours at a time, and Files always, with Rauf in it." {
		t.Fatalf("%+v", rec)
	}
	card = groupCardOf(t, l.page(w.token, "/people"), "Engineering")
	holds(t, card, `data-open="`+w.files+`" data-window="4"`,
		`<use href="/assets/icons.svg#i-terminal"/></svg>Git</span>`,
		`Files<svg class="icon chip-end" aria-hidden="true"><use href="/assets/icons.svg#i-unlock"/></svg><span class="visually-hidden">, always open</span></span>`,
		`Each unlock lasts 4 hours</p>`)
	reach := l.page(w.token, "/")
	holds(t, reach, `data-reaches="`+strings.Join(slices.Sorted(slices.Values([]string{w.git, w.files})), " ")+`" data-locked="`+w.git+`"`,
		`data-say="Rauf reaches Git with a code, 4 hours at a time, and Files always, from 1 device, with no end date."`)
	for id, locked := range map[string]bool{w.git: true, w.files: false} {
		at := strings.Index(reach, `data-place="`+id+`"`)
		mark := `<span class="kind-mark" title="Needs a code" data-lock>`
		if !locked {
			mark = `<span class="kind-mark" title="Needs a code" data-lock hidden>`
		}
		if at < 0 || !strings.Contains(reach[at:at+600], mark) {
			t.Fatalf("place %s: want %s", id, mark)
		}
	}

	// Both always open: nothing needs a code, so no window is said.
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, w.files)+`,"open":`+strs(w.git, w.files)+`,"window":"4","people":`+strs(w.rauf.ID)+`}`)
	if got := l.granted(); got != "10.77.0.40 10.20.1.0/24:22 open" {
		t.Fatalf("granted:\n%s", got)
	}
	if card := groupCardOf(t, l.page(w.token, "/people"), "Engineering"); strings.Contains(card, "Each unlock lasts") {
		t.Fatal("a group whose places are all always open says a window")
	}
	holds(t, l.page(w.token, "/"), `data-locked=""`, `data-say="Rauf reaches Files and Git always, from 1 device, with no end date."`)
	if rec := lastAudit(t, l); rec.Say != "Leyla Aliyeva changed the group Engineering, now opening Files and Git always, with Rauf in it." {
		t.Fatalf("%+v", rec)
	}
	// A group that opens nothing says no window either.
	l.keeps(w.token, w.csrf, "/api/groups", `{"name":"Front desk","window":"1"}`)
	if card := groupCardOf(t, l.page(w.token, "/people"), "Front desk"); strings.Contains(card, "Each unlock lasts") || !strings.Contains(card, `data-window="1"`) {
		t.Fatalf("Front desk's card: %s", card)
	}
}

// TestKeepingAPlaceOpenOrAnUnlockLongerNeedsAFreshCode: making a place
// that needed a code always open, or making each unlock last longer,
// widens what a device reaches, so it waits for a fresh code, records
// nothing and asks borte-netd nothing. Needing a code again, or a shorter
// window, narrows and never waits.
func TestKeepingAPlaceOpenOrAnUnlockLongerNeedsAFreshCode(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.asked()
	w = l.stale(w)
	ask := "This change widens what Rauf reaches, so it needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten."
	group := func(open []string, window string) string {
		return `{"id":"` + w.eng.ID + `","name":"Engineering","places":` + strs(w.git) + `,"open":` + strs(open...) + `,"window":"` + window + `","people":` + strs(w.rauf.ID) + `}`
	}
	l.refusedFresh(w, "/api/groups/change", group([]string{w.git}, "10"), ask)
	l.refusedFresh(w, "/api/groups/change", group(nil, "24"), ask)
	if g := l.groups()[0]; len(g.AlwaysOpen) != 0 || g.Window != 10*time.Hour {
		t.Fatalf("a change held back for a code was kept: %+v", g)
	}
	// Shorter never waits; back to longer does.
	l.keeps(w.token, w.csrf, "/api/groups/change", group(nil, "1"))
	l.refusedFresh(w, "/api/groups/change", group(nil, "4"), ask)
	// So does joining a group that keeps a place he reaches always open.
	l.keeps(w.token, w.csrf, "/api/groups", `{"name":"Lobby","places":`+strs(w.git)+`,"open":`+strs(w.git)+`,"window":"10"}`)
	lobby := l.groups()[1]
	if lobby.Name != "Lobby" {
		lobby = l.groups()[0]
	}
	l.refusedFresh(w, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf","groups":`+strs(w.eng.ID, lobby.ID)+`}`, ask)
	// With a code, it is kept; needing the code again then never waits.
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	l.keeps(w.token, w.csrf, "/api/groups/change", group([]string{w.git}, "24"))
	if got := l.granted(); got != "10.77.0.40 10.20.1.0/24:22 open" {
		t.Fatalf("granted:\n%s", got)
	}
	w = l.stale(w)
	l.keeps(w.token, w.csrf, "/api/groups/change", group(nil, "24"))
	if got := l.granted(); got != "10.77.0.40 10.20.1.0/24:22 behind a code" {
		t.Fatalf("granted:\n%s", got)
	}
	l.keeps(w.token, w.csrf, "/api/groups/change", group(nil, "1"))
}

// TestAGroupsWindowAndOpenPlacesRefuseWhatIsNotOne: a window ADR 0010 does
// not offer, none, or one not written as the dialog writes it, and an open
// place the group does not open, are refused unread: nothing changes and
// nothing is recorded.
func TestAGroupsWindowAndOpenPlacesRefuseWhatIsNotOne(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.asked()
	unknown := strings.Repeat("ab", 16)
	for _, path := range []string{"/api/groups", "/api/groups/change"} {
		id := ""
		if path == "/api/groups/change" {
			id = `"id":"` + w.eng.ID + `",`
		}
		for _, rest := range []string{
			`"places":` + strs(w.git),
			`"places":` + strs(w.git) + `,"window":""`,
			`"places":` + strs(w.git) + `,"window":"0"`,
			`"places":` + strs(w.git) + `,"window":"2"`,
			`"places":` + strs(w.git) + `,"window":"48"`,
			`"places":` + strs(w.git) + `,"window":"10h"`,
			`"places":` + strs(w.git) + `,"window":" 10"`,
			`"places":` + strs(w.git) + `,"window":"010"`,
			`"places":` + strs(w.git) + `,"window":"１０"`,
			`"places":` + strs(w.git) + `,"window":10`,
			`"places":` + strs(w.git) + `,"window":["10"]`,
			`"places":` + strs(w.git) + `,"window":"10","window":"10"`,
			`"places":` + strs(w.git) + `,"window":"10","open":"` + w.git + `"`,
			`"places":` + strs(w.git) + `,"window":"10","open":` + strs(w.files),
			`"places":` + strs(w.git) + `,"window":"10","open":` + strs(unknown),
			`"places":` + strs(w.git) + `,"window":"10","open":` + strs(w.git, w.git),
			`"places":` + strs(w.git) + `,"window":"10","open":[""]`,
			`"places":` + strs(w.git) + `,"window":"10","open":[],"open":[]`,
			`"places":` + strs(w.git) + `,"window":"10","Open":` + strs(w.git),
			`"places":[],"window":"10","open":` + strs(w.git),
		} {
			body := `{` + id + `"name":"Ops",` + rest + `}`
			before, records := l.objects(), len(l.all())
			if res := l.change(w.token, w.csrf, path, body); res.Code != http.StatusBadRequest || said(t, res).Say != sayRead {
				t.Fatalf("%s %s: %d %s", path, body, res.Code, res.Body)
			}
			l.untouched(path+" "+body, before, records)
		}
	}
	if got := l.asked(); got != "" {
		t.Fatalf("borte-netd was asked:\n%s", got)
	}
}
