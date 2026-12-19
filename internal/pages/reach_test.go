package pages

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
)

// says are the sentences the page holds for its people, in its order.
func says(page string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`data-say="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		out = append(out, m[1])
	}
	return out
}

// whoOf is the button of the person with that name as the page writes it.
func whoOf(t *testing.T, page, name string) string {
	t.Helper()
	at := strings.Index(page, `<span class="who-name">`+name+`</span>`)
	if at < 0 {
		t.Fatalf("no button for %s", name)
	}
	at = strings.LastIndex(page[:at], "<button")
	end := strings.Index(page[at:], "</button>")
	return page[at : at+end]
}

// placeOf is the place with that ID as the page writes it.
func placeOf(t *testing.T, page, id string) string {
	t.Helper()
	at := strings.Index(page, `data-place="`+id+`"`)
	if at < 0 {
		t.Fatalf("no place %s", id)
	}
	at = strings.LastIndex(page[:at], "<div")
	end := strings.Index(page[at:], "</div>")
	return page[at : at+end]
}

func TestWhoCanReachWhatDrawsEachPersonThroughTheDoor(t *testing.T) {
	l := newLab(t)
	if w := l.do(call{method: "GET", path: "/", from: leylaAt}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" {
		t.Fatalf("without a session: %d %q", w.Code, w.Header().Get("Location"))
	}
	w := newWorld(l)
	for _, c := range [][2]string{{w.laptop.ID, "Laptop"}, {w.phone.ID, "Phone"}} {
		if r := l.assign(w, c[0], w.rauf.ID, c[1]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	// Aysel is in two groups that open nothing, said by name. The group
	// whose ID comes first is named last, so an order by ID shows.
	for _, name := range []string{"One", "Two"} {
		l.keeps(w.token, w.csrf, "/api/groups", `{"window":"10","name":"`+name+`"}`)
	}
	var two []string
	for _, g := range l.groups() {
		if g.Name == "One" || g.Name == "Two" {
			two = append(two, g.ID)
		}
	}
	slices.Sort(two)
	for i, name := range []string{"Visitors", "Audit"} {
		l.keeps(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+two[i]+`","name":"`+name+`"}`)
	}
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.aysel.ID+`","name":"Aysel","groups":`+strs(two...)+`}`)
	page := l.page(w.token, "/")
	holds(t, page, "<h1>Who can reach what</h1>",
		// Under the title, how many of each, each a way to its page, and
		// how many devices are connected now as a mark.
		`<p class="tally"><a href="/people"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-people"/></svg>2 people</a><a href="/devices"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-devices"/></svg>3 devices<span class="state on">1 on</span></a><a href="/places"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-places"/></svg>2 places</a></p>`,
		`<a href="/" data-tip="Who can reach what" aria-current="page"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-reach"/></svg><span class="rail-label">Who can reach what</span></a>`,
		`<a href="/gate" data-tip="The gate">`, `<span class="port" title="The one port the internet sees"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-globe"/></svg>UDP 51820</span>`,
		`aria-pressed="true" data-reaches="`+w.git+`" data-locked="`+w.git+`" data-until="" data-say="Rauf reaches Git with a code, 10 hours at a time, from 2 devices, with no end date."`,
		`<span class="who-sub">Engineering · 2 devices</span>`, `<span class="state on">On</span>`,
		`aria-pressed="false" data-reaches="" data-locked="" data-until="" data-say="Aysel holds no device yet, so they reach nothing."`,
		`<span class="who-sub">Audit, Visitors · No device</span>`, `<span class="state off">Off</span>`,
		`<span>Rauf reaches Git with a code, 10 hours at a time, from 2 devices, with no end date.</span>`)
	holds(t, whoOf(t, page, "Rauf"), `<span class="state on">On</span>`)
	holds(t, whoOf(t, page, "Aysel"), `<span class="state off">Off</span>`)
	// Rauf is connected, so he comes before Aysel.
	if got := says(page); len(got) != 2 || !strings.HasPrefix(got[0], "Rauf") {
		t.Fatalf("%q", got)
	}
	// The page draws Rauf first: Git is reached, with no end; Files is not.
	holds(t, placeOf(t, page, w.git), `class="place is-reached"`, `<span class="until no-end">No end</span>`)
	if p := placeOf(t, page, w.files); strings.Contains(p, "is-reached") || !strings.Contains(p, `<span class="not">Not reached</span>`) {
		t.Fatal(p)
	}
	if strings.Contains(page, `class="faint more"`) {
		t.Fatal("a link to more people, with everyone shown")
	}
	// The gate's page is at its own address, its menu entry current there.
	holds(t, l.page(w.token, "/gate"), `<a href="/gate" data-tip="The gate" aria-current="page">`, "<h2>Admins</h2>",
		`<a href="/" data-tip="Who can reach what"><svg`)
	// With no one and nothing yet, the page says what to do.
	l2 := newLab(t)
	token, _ := l2.signIn("Leyla Aliyeva", leylaAt)
	holds(t, l2.page(token, "/"), `0 people</a>`, `0 devices</a>`, `0 places</a>`, "No one yet.", "No place yet.",
		"Add a person, open a place to their group and give them a device: this page then draws what they reach.")
	// The door's port is the one the settings give, and none it cannot read.
	l2.enrolment.Endpoint = "gate.example.org:443"
	l2.serve()
	holds(t, l2.page(token, "/"), `#i-globe"/></svg>UDP 443</span>`)
	l2.enrolment.Endpoint = "gate.example.org"
	l2.serve()
	holds(t, l2.page(token, "/"), `#i-globe"/></svg>UDP</span>`)
}

func TestWhoCanReachWhatSaysWhySomeoneReachesNothing(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.keeps(w.token, w.csrf, "/api/groups", `{"window":"10","name":"Empty"}`)
	var empty string
	for _, g := range l.groups() {
		if g.Name == "Empty" {
			empty = g.ID
		}
	}
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Murad","groups":`+strs(empty)+`}`)
	var murad string
	for _, p := range l.everyone() {
		if p.Name == "Murad" {
			murad = p.ID
		}
	}
	for _, c := range [][3]string{{w.other.ID, w.aysel.ID, "Tablet"}, {w.phone.ID, murad, "Phone"}} {
		if r := l.assign(w, c[0], c[1], c[2]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	holds(t, l.page(w.token, "/"), `data-say="Aysel is in no group yet, so they reach nothing."`, `<span class="who-sub">No group · 1 device</span>`,
		`data-say="Murad&#39;s groups open no place yet, so they reach nothing."`, `data-say="Rauf holds no device yet, so they reach nothing."`)

	// Root narrows the ceiling: Git is outside it, so Rauf reaches nothing.
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	var err error
	if l.ceiling, err = ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 445\n")); err != nil {
		t.Fatal(err)
	}
	l.serve()
	page := l.page(w.token, "/")
	holds(t, page, `data-reaches="" data-locked="" data-until="" data-say="Rauf reaches nothing: the gate lets none of the places their groups open through."`)
	holds(t, placeOf(t, page, w.git), `<span class="not">Outside the ceiling</span>`)
	holds(t, placeOf(t, page, w.files), `<span class="not">Not reached</span>`)
	if l.ceiling, err = ceiling.Parse([]byte(labCeiling)); err != nil {
		t.Fatal(err)
	}
	l.serve()

	// The laptop ends in an hour; then every device Rauf holds has ended.
	end := l.now.Add(time.Hour)
	if code, r := l.ending(w, w.laptop.ID, unix(end.Unix())); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	holds(t, l.page(w.token, "/"), `data-reaches="`+w.git+`" data-locked="`+w.git+`" data-until="`+unix(end.Unix())+`" data-say="Rauf reaches Git with a code, 10 hours at a time, from 1 device"`)
	l.now = end
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	holds(t, l.page(w.token, "/"), `data-say="Every device Rauf holds has ended, so they reach nothing."`)

	// Past Rauf's own end, his access has ended.
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf","groups":`+strs(w.eng.ID)+`,"until":"`+unix(l.now.Add(time.Hour).Unix())+`"}`)
	l.now = l.now.Add(time.Hour)
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	page = l.page(w.token, "/")
	holds(t, page, `data-say="Rauf&#39;s access has ended, so they reach nothing."`)
	if !strings.Contains(page[strings.Index(page, `data-say="Rauf`):], `<span class="state off">Ended</span>`) {
		t.Fatal("Rauf's state does not say his access ended")
	}
}

func TestWhoCanReachWhatSaysWhenSomeonesReachEnds(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	for _, c := range [][2]string{{w.laptop.ID, "Laptop"}, {w.other.ID, "Tablet"}} {
		if r := l.assign(w, c[0], w.rauf.ID, c[1]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	// The tablet ends in an hour; the laptop has no end, so neither does
	// what Rauf reaches.
	if code, r := l.ending(w, w.other.ID, unix(l.now.Add(time.Hour).Unix())); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	holds(t, l.page(w.token, "/"), `data-until="" data-say="Rauf reaches Git with a code, 10 hours at a time, from 2 devices, with no end date."`)
	// Rauf's access ends in thirty days: then the last of his reach does.
	far := l.now.Add(30 * 24 * time.Hour)
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf","groups":`+strs(w.eng.ID)+`,"until":"`+unix(far.Unix())+`"}`)
	page := l.page(w.token, "/")
	holds(t, page, `aria-pressed="true" data-reaches="`+w.git+`" data-locked="`+w.git+`" data-until="`+unix(far.Unix())+`" data-say="Rauf reaches Git with a code, 10 hours at a time, from 2 devices"`,
		`<span>Rauf reaches Git with a code, 10 hours at a time, from 2 devices, until `+when(far)+`.</span>`)
	// So far off, his state does not say it.
	holds(t, whoOf(t, page, "Rauf"), `<span class="state off">Off</span>`)
	holds(t, placeOf(t, page, w.git), `<span class="until">Until `+when(far)+`</span>`)
	// A day before it, his state says so.
	l.now = far.Add(-24 * time.Hour)
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	holds(t, l.page(w.token, "/"), `<span class="state warn">Ends <time datetime="`+far.UTC().Format(time.RFC3339)+`" data-local="day">`)
}

func TestWhoCanReachWhatShowsThoseConnectedFirstAndAtMostEight(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	for i := 1; i <= 6; i++ {
		l.keeps(w.token, w.csrf, "/api/people", fmt.Sprintf(`{"name":"Ann %02d"}`, i))
	}
	// Eight people are all shown, with no link to more.
	page := l.page(w.token, "/")
	if n := strings.Count(page, `<button class="who"`); n != 8 || strings.Contains(page, `class="faint more"`) {
		t.Fatalf("%d people shown of 8", n)
	}
	for i := 7; i <= 9; i++ {
		l.keeps(w.token, w.csrf, "/api/people", fmt.Sprintf(`{"name":"Ann %02d"}`, i))
	}
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Zed","groups":`+strs(w.eng.ID)+`}`)
	var zed string
	for _, p := range l.everyone() {
		if p.Name == "Zed" {
			zed = p.ID
		}
	}
	// Zed's phone is connected; Rauf reaches Git but is not.
	for _, c := range [][3]string{{w.phone.ID, zed, "Phone"}, {w.laptop.ID, w.rauf.ID, "Laptop"}} {
		if r := l.assign(w, c[0], c[1], c[2]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	page = l.page(w.token, "/")
	got := says(page)
	want := []string{"Zed reaches Git", "Rauf reaches Git", "Ann 01 ", "Ann 02 ", "Ann 03 ", "Ann 04 ", "Ann 05 ", "Ann 06 "}
	if len(got) != len(want) || strings.Count(page, `<button class="who"`) != len(want) {
		t.Fatalf("%d people shown: %q", len(got), got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("%d: %q, not %q", i, got[i], want[i])
		}
	}
	holds(t, page, ">12 people</a>", `<a class="faint more" href="/people">4 more people</a>`)
	// One more person makes five more.
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Ann 10"}`)
	holds(t, l.page(w.token, "/"), `>5 more people</a>`)
}

func TestWhoCanReachWhatEscapesWhatPeopleAndPlacesAreCalled(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/places", `{"name":"<i>\"'&","where":"10.20.1.5:22","icon":"i-places","how":"direct"}`)
	place := l.places()[0].ID
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"<b>\"'&","places":`+strs(place)+`}`)
	l.keeps(token, csrf, "/api/people", `{"name":"<img src=x>\"'&","groups":`+strs(l.groups()[0].ID)+`}`)
	l.enrol(device(40, 0))
	b, _ := json.Marshal(map[string]string{"id": l.devices()[0].ID, "person": l.everyone()[0].ID, "name": "Laptop"})
	l.keeps(token, csrf, "/api/devices/assign", string(b))
	page := l.page(token, "/")
	for _, raw := range []string{"<img src=x>", `<b>"'&`, `<i>"'&`} {
		if strings.Contains(page, raw) {
			t.Fatalf("%q was not escaped:\n%s", raw, page)
		}
	}
	// The person's name: their button, its sentence, and the sentence
	// under the door. The place's: its row, and the two sentences. The
	// group's: the person's second line.
	if n, m, g := strings.Count(page, "&lt;img src=x&gt;&#34;&#39;&amp;"), strings.Count(page, "&lt;i&gt;&#34;&#39;&amp;"),
		strings.Count(page, "&lt;b&gt;&#34;&#39;&amp;"); n != 3 || m != 3 || g != 1 {
		t.Fatalf("escaped %d, %d and %d times:\n%s", n, m, g, page)
	}
}

// However many places a person reaches, the sentence stays short; the page
// still draws a line to each.
func TestWhoCanReachWhatSaysManyPlacesInOneShortSentence(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	for i := 1; i <= 40; i++ {
		l.keeps(token, csrf, "/api/places", fmt.Sprintf(`{"name":"Build server in the Bakı office, third floor, rack %02d","where":"10.20.3.%d:22","icon":"i-places","how":"direct"}`, i, i))
	}
	var ids []string
	for _, p := range l.places() {
		ids = append(ids, p.ID)
	}
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Ops","places":`+strs(ids...)+`}`)
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf","groups":`+strs(l.groups()[0].ID)+`}`)
	l.enrol(device(40, 0))
	l.keeps(token, csrf, "/api/devices/assign", `{"id":"`+l.devices()[0].ID+`","person":"`+l.everyone()[0].ID+`","name":"Laptop"}`)
	page := l.page(token, "/")
	got := says(page)
	// The places are said by name: the first few of forty.
	if len(got) != 1 || len(got[0]) > 400 || !strings.Contains(got[0], " more with a code, 10 hours at a time, from 1 device, with no end date.") ||
		!strings.HasPrefix(got[0], "Rauf reaches Build server in the Bakı office, third floor, rack 01, Build server in the Bakı office, third floor, rack 02, ") {
		t.Fatalf("%d bytes: %q", len(got[0]), got)
	}
	if n := strings.Count(page, `class="place is-reached"`); n != 40 {
		t.Fatalf("%d places reached", n)
	}
}
