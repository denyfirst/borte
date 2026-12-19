package pages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// ghost is an ID as Borte writes one that names nothing in the lab.
const ghost = "0123456789abcdef0123456789abcdef"

func (l *lab) everyone() []people.Person {
	l.t.Helper()
	var all []people.Person
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = people.List(tx)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return all
}

func (l *lab) groups() []people.Group {
	l.t.Helper()
	var all []people.Group
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = people.ListGroups(tx)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return all
}

// keeps sends a change the pages must keep.
func (l *lab) keeps(token, csrf, path, body string) {
	l.t.Helper()
	w := l.change(token, csrf, path, body)
	if w.Code != http.StatusOK || said(l.t, w).Next == "" {
		l.t.Fatalf("%s %s: %d %s", path, body, w.Code, w.Body)
	}
}

// page is a page as Leyla's browser gets it.
func (l *lab) page(token, path string) string {
	l.t.Helper()
	w := l.do(call{method: "GET", path: path, from: leylaAt, cookie: token})
	if w.Code != http.StatusOK {
		l.t.Fatalf("GET %s: %d", path, w.Code)
	}
	return w.Body.String()
}

// strs is a JSON list of strings.
func strs(all ...string) string {
	b, err := json.Marshal(append([]string{}, all...))
	if err != nil {
		panic(err)
	}
	return string(b)
}

func unix(n int64) string { return strconv.FormatInt(n, 10) }

// holds fails the test unless the page holds each of want.
func holds(t *testing.T, page string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(page, s) {
			t.Fatalf("the page lacks %q:\n%s", s, page)
		}
	}
}

func TestThePeoplePageListsPeopleAndGroups(t *testing.T) {
	l := newLab(t)
	if w := l.do(call{method: "GET", path: "/people", from: leylaAt}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" {
		t.Fatalf("without a session: %d %q", w.Code, w.Header().Get("Location"))
	}
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.page(token, "/people")
	holds(t, page, "No one yet. Add the first person", "No groups yet. A group opens places", "No places yet. Add them on the",
		`aria-current="page"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-people"/></svg><span class="rail-label">People</span><span class="count">0</span>`,
		`<meta name="borte-csrf" content="`+csrf+`">`, `data-open-person>`, `data-open-group>`)
	l.keeps(token, csrf, "/api/places", `{"name":"Servers","where":"10.20.2.0/24:22","icon":"i-places","how":"direct"}`)
	l.keeps(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`)
	all := l.places()
	files, servers := all[0], all[1]
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Engineering","places":`+strs(servers.ID, files.ID)+`,"people":[]}`)
	eng := l.groups()[0]
	end := l.now.Add(24 * time.Hour).Unix()
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf Məmmədov","email":"rauf@example.org","groups":`+strs(eng.ID)+`,"until":""}`)
	l.keeps(token, csrf, "/api/people", `{"name":"Aysel","email":"","groups":[],"until":"`+unix(end)+`"}`)
	everyone := l.everyone()
	aysel, rauf := everyone[0], everyone[1]
	ends := time.Unix(end, 0).UTC()
	shown := `<time datetime="` + ends.Format(time.RFC3339) + `" data-local="short">` + ends.Format("2 Jan 2006, 15:04 UTC") + `</time>`
	page = l.page(token, "/people")
	holds(t, page,
		`<span class="rail-label">People</span><span class="count">2</span>`,
		`<span class="cell-title">Rauf Məmmədov</span><span class="cell-sub">rauf@example.org</span>`,
		`<div class="chips"><span class="chip"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-people"/></svg>Engineering</span></div>`,
		`<span class="cell-title">Aysel</span></div>`,
		`<span class="chip none">No group</span>`,
		`<span class="until no-end">No end</span>`,
		`<span class="until"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-clock"/></svg>`+shown+`</span>`,
		`data-person="`+rauf.ID+`" data-name="Rauf Məmmədov" data-email="rauf@example.org" data-groups="`+eng.ID+`" data-devices="0" data-until="" aria-label="Change Rauf Məmmədov"`,
		`data-person="`+aysel.ID+`" data-name="Aysel" data-email="" data-groups="" data-devices="0" data-until="`+unix(end)+`" aria-label="Change Aysel"`,
		`<h3><button class="group-open" type="button" data-group="`+eng.ID+`" data-name="Engineering"`,
		`<div class="stack"><span class="face small" data-tint="`+strconv.Itoa(tint(rauf.ID))+`">RM</span></div>`,
		`"/></svg>File server</span><span class="chip">`, `"/></svg>Servers</span></div>`,
		`data-group="`+eng.ID+`" data-name="Engineering" data-places="`+strings.Join(eng.Places, " ")+`" data-open="" data-window="10" data-people="`+rauf.ID+`" aria-label="Change Engineering">Engineering</button></h3>`,
		`<input type="checkbox" name="groups" value="`+eng.ID+`" data-opens="File server`+"\n"+`Servers">`,
		`<input type="checkbox" name="places" value="`+files.ID+`" data-name="File server">`,
		// Its ports go together, so on a narrow screen they wrap whole.
		`<span class="pick-name">File server</span><span class="pick-sub">10.20.1.20 · <span class="service">TCP 445</span></span>`,
		`<input type="checkbox" name="people" value="`+rauf.ID+`" data-name="Rauf Məmmədov">`,
		`<span class="pick-name">Rauf Məmmədov</span><span class="pick-sub">Engineering</span>`,
		`<span class="pick-name">Aysel</span><span class="pick-sub">No group yet</span>`,
	)
	for _, not := range []string{"No one yet.", "No groups yet.", "No places yet.", "Ended", "disabled"} {
		if strings.Contains(page, not) {
			t.Fatalf("the page says %q:\n%s", not, page)
		}
	}
	holds(t, l.page(token, "/"), `<span class="rail-label">People</span><span class="count">2</span>`)
	// From the minute Aysel's access ends, her row says it has.
	l.now = time.Unix(end, 0)
	token, _ = l.signIn("Leyla Aliyeva", leylaAt)
	holds(t, l.page(token, "/people"), `<span class="until ended"><time datetime="`+ends.Format(time.RFC3339)+`" data-local="ended" title="Ended `+ends.Format("2 Jan 2006, 15:04 UTC")+`">Ended</time></span>`)
}

func TestAGroupCardShowsFourFacesAndCountsTheRest(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Support"}`)
	support := l.groups()[0]
	for _, name := range []string{"Aysel", "Elvin", "Kamran", "Leyla", "Nigar", "Rauf"} {
		l.keeps(token, csrf, "/api/people", `{"name":"`+name+`","groups":`+strs(support.ID)+`}`)
	}
	page := l.page(token, "/people")
	_, card, _ := strings.Cut(page, `<div class="stack">`)
	card, _, _ = strings.Cut(card, `</div>`)
	if n := strings.Count(card, `class="face small"`); n != 4 || !strings.HasSuffix(card, `<span class="more-faces">+2</span>`) {
		t.Fatalf("%d faces in %s", n, card)
	}
}

func TestAnAdminAddsAPersonAndChangesThem(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Sales"}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Engineering"}`)
	gs := l.groups()
	eng, sales := gs[0], gs[1]
	end := l.now.Add(30 * 24 * time.Hour).Unix()
	w := l.change(token, csrf, "/api/people", `{"until":"`+unix(end)+`","groups":`+strs(sales.ID, eng.ID)+`,"email":" rauf@example.org ","name":"  Rauf Məmmədov "}`)
	if w.Code != http.StatusOK || said(t, w).Next != "/people" {
		t.Fatal(w.Code, w.Body)
	}
	all := l.everyone()
	p := all[0]
	if len(all) != 1 || p.Name != "Rauf Məmmədov" || p.Email != "rauf@example.org" || !slices.Equal(p.Groups, slices.Sorted(slices.Values([]string{eng.ID, sales.ID}))) ||
		p.Until != end || p.Added != l.now.Unix() {
		t.Fatalf("%+v", all)
	}
	rec := lastAudit(t, l)
	if rec.Action != "person-add" || rec.Outcome != audit.Done || rec.Actor != "Leyla Aliyeva" || rec.Device != leylaAt ||
		rec.Say != "Leyla Aliyeva added Rauf Məmmədov, in Engineering and Sales, until "+clock(time.Unix(end, 0))+"." {
		t.Fatalf("%+v", rec)
	}
	// A change replaces all that was chosen and keeps who it is.
	l.keeps(token, csrf, "/api/people/change", `{"id":"`+p.ID+`","name":"Rauf M.","email":"","groups":`+strs(eng.ID)+`,"until":""}`)
	if q := l.everyone()[0]; q.ID != p.ID || q.Name != "Rauf M." || q.Email != "" || !slices.Equal(q.Groups, []string{eng.ID}) || q.Until != 0 || q.Added != p.Added {
		t.Fatalf("%+v", q)
	}
	if rec := lastAudit(t, l); rec.Action != "person-change" || rec.Outcome != audit.Done || rec.Say != "Leyla Aliyeva changed Rauf Məmmədov, now Rauf M.: in Engineering, with no end." {
		t.Fatalf("%+v", rec)
	}
	l.keeps(token, csrf, "/api/people/change", `{"id":"`+p.ID+`","name":"Rauf M."}`)
	if rec := lastAudit(t, l); rec.Say != "Leyla Aliyeva changed Rauf M.: in no group, with no end." {
		t.Fatalf("%+v", rec)
	}
	// An end that has passed may stay as it was; no other past end is taken.
	soon := l.now.Add(time.Hour).Unix()
	l.keeps(token, csrf, "/api/people/change", `{"id":"`+p.ID+`","name":"Rauf M.","until":"`+unix(soon)+`"}`)
	l.now = l.now.Add(2 * time.Hour)
	token, csrf = l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/people/change", `{"id":"`+p.ID+`","name":"Rauf","until":"`+unix(soon)+`"}`)
	if q := l.everyone()[0]; q.Name != "Rauf" || q.Until != soon {
		t.Fatalf("%+v", q)
	}
	records := len(l.audit())
	w = l.change(token, csrf, "/api/people/change", `{"id":"`+p.ID+`","name":"Rauf","until":"`+unix(soon-1)+`"}`)
	if r := said(t, w); w.Code != http.StatusBadRequest || r.Field != "until" || r.Say != sayUntil || len(l.audit()) != records {
		t.Fatalf("another past end: %d %+v", w.Code, r)
	}
}

func TestAddingAPersonRefusesWhatCannotBeOne(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Engineering"}`)
	eng := l.groups()[0].ID
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf"}`)
	now := l.now.Unix()
	var tooMany []string
	for i := range people.MaxGroups + 1 {
		tooMany = append(tooMany, fmt.Sprintf("%032x", i))
	}
	records := len(l.audit())
	for _, tc := range []struct {
		body, field, say string
		status           int
		audited          string // the audit record's sentence, if one is kept
	}{
		{`{"name":"RAUF","email":"","groups":[],"until":""}`, "name", sayPersonTaken, http.StatusConflict, "Leyla Aliyeva could not add RAUF: someone has that name already."},
		{`{"name":"Aysel","groups":["` + ghost + `"]}`, "", sayChoiceGone, http.StatusConflict, "Leyla Aliyeva could not add Aysel: something chosen was gone."},
		{`{"name":"Aysel","groups":["` + eng + `","` + ghost + `"]}`, "", sayChoiceGone, http.StatusConflict, "Leyla Aliyeva could not add Aysel: something chosen was gone."},
		{`{"name":""}`, "name", sayName, http.StatusBadRequest, ""},
		{`{"name":"   "}`, "name", sayName, http.StatusBadRequest, ""},
		{`{"name":"Code 123456"}`, "name", sayName, http.StatusBadRequest, ""},
		{`{"name":"Aysel\` + `u202e"}`, "name", sayName, http.StatusBadRequest, ""},
		{`{"name":"` + strings.Repeat("ə", 33) + `"}`, "name", sayName, http.StatusBadRequest, ""},
		{`{"name":"Aysel","email":"aysel"}`, "email", sayEmail, http.StatusBadRequest, ""},
		{`{"name":"Aysel","email":"aysel@example..org"}`, "email", sayEmail, http.StatusBadRequest, ""},
		{`{"name":"Aysel","email":"\"aysel\"@example.org"}`, "email", sayEmail, http.StatusBadRequest, ""},
		{`{"name":"Aysel","email":"aysel@exa mple.org"}`, "email", sayEmail, http.StatusBadRequest, ""},
		{`{"name":"Aysel","email":"aysel@example.org,leyla@example.org"}`, "email", sayEmail, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"` + unix(now) + `"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"` + unix(now-60) + `"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"` + unix(l.now.Add(people.MaxAhead).Unix()+1) + `"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"0"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"-1"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"+` + unix(now+60) + `"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"0` + unix(now+60) + `"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":" ` + unix(now+60) + `"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"` + unix(now+60) + `.5"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"1.8e9"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":"1234567890123"}`, "until", sayUntil, http.StatusBadRequest, ""},
		{`{"name":"Aysel","until":` + unix(now+60) + `}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":"` + eng + `"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":[1]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":[null]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":null}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":[["` + eng + `"]]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":["` + eng + `","` + eng + `"]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":["` + strings.ToUpper(eng) + `"]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":["../` + eng + `"]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":` + strs(tooMany...) + `}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":["` + strings.Repeat("a", maxListJSON) + `"]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","id":"` + eng + `"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","name":"Leyla"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","groups":[],"groups":[]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"Name":"Aysel"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","people":[]}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel\n"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel","email":"` + strings.Repeat("a", 300) + `"}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel",}`, "", sayRead, http.StatusBadRequest, ""},
		{`{"name":"Aysel"} {}`, "", sayRead, http.StatusBadRequest, ""},
		{`["Aysel"]`, "", sayRead, http.StatusBadRequest, ""},
	} {
		w := l.change(token, csrf, "/api/people", tc.body)
		r := said(t, w)
		if w.Code != tc.status || r.Field != tc.field || r.Say != tc.say || r.Next != "" {
			t.Fatalf("%.200s: %d %+v", tc.body, w.Code, r)
		}
		if tc.audited != "" {
			records++
			if rec := lastAudit(t, l); rec.Action != "person-add" || rec.Outcome != audit.Refused || rec.Say != tc.audited {
				t.Fatalf("%s: %+v", tc.body, rec)
			}
		}
		if n := len(l.audit()); n != records {
			t.Fatalf("%.200s: %d audit records, want %d", tc.body, n, records)
		}
	}
	if all := l.everyone(); len(all) != 1 || all[0].Name != "Rauf" {
		t.Fatalf("a refused person was kept: %+v", all)
	}
}

func TestThePagesKeepAtMost1024PeopleAnd128Groups(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	if err := l.db.Update(func(tx *bolt.Tx) error {
		for i := range people.MaxPeople - 1 {
			if _, err := people.Add(tx, people.Details{Name: fmt.Sprintf("Person %04d", i)}, l.now); err != nil {
				return err
			}
		}
		for i := range people.MaxGroups - 1 {
			if _, err := people.AddGroup(tx, people.Opening{Window: people.DefaultWindow, Name: fmt.Sprintf("Group %03d", i)}, l.now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	holds(t, l.page(token, "/people"), `data-open-person>`, `data-open-group>`)
	l.keeps(token, csrf, "/api/people", `{"name":"Aysel"}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Ops"}`)
	holds(t, l.page(token, "/people"), `data-open-person disabled>`, `data-open-group disabled>`, `<span class="rail-label">People</span><span class="count">1024</span>`)
	for _, tc := range []struct{ path, body, say, audited string }{
		{"/api/people", `{"name":"Kamran"}`, sayPeopleFull, "Leyla Aliyeva could not add Kamran: Borte keeps at most 1,024 people."},
		{"/api/groups", `{"window":"10","name":"Sales"}`, sayGroupsFull, "Leyla Aliyeva could not make the group Sales: Borte keeps at most 128 groups."},
	} {
		w := l.change(token, csrf, tc.path, tc.body)
		if r := said(t, w); w.Code != http.StatusConflict || r.Say != tc.say || r.Field != "" {
			t.Fatalf("%s: %d %+v", tc.path, w.Code, r)
		}
		if rec := lastAudit(t, l); rec.Outcome != audit.Refused || rec.Say != tc.audited {
			t.Fatalf("%+v", rec)
		}
	}
	if len(l.everyone()) != people.MaxPeople || len(l.groups()) != people.MaxGroups {
		t.Fatal("one too many was kept")
	}
}

func TestChangingOrRemovingAPersonNeedsThemThere(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf"}`)
	l.keeps(token, csrf, "/api/people", `{"name":"Aysel"}`)
	all := l.everyone()
	aysel, rauf := all[0], all[1]
	records := len(l.audit())
	for _, id := range []string{ghost, strings.ToUpper(rauf.ID), rauf.ID + "0", rauf.ID[:31], "../" + rauf.ID} {
		for path, body := range map[string]string{
			"/api/people/change": `{"id":"` + id + `","name":"Rauf M."}`,
			"/api/people/remove": `{"id":"` + id + `"}`,
		} {
			if w := l.change(token, csrf, path, body); w.Code != http.StatusNotFound || said(t, w).Say != sayPersonGone {
				t.Fatalf("%s %q: %d %s", path, id, w.Code, w.Body)
			}
		}
	}
	for path, body := range map[string]string{
		"/api/people/change": `{"id":"","name":"Rauf M."}`,
		"/api/people/remove": `{"id":"` + rauf.ID + `","name":"Rauf"}`,
	} {
		if w := l.change(token, csrf, path, body); w.Code != http.StatusBadRequest || said(t, w).Say != sayRead {
			t.Fatalf("%s %s: %d %s", path, body, w.Code, w.Body)
		}
	}
	for _, body := range []string{`{"name":"Rauf M."}`, `{"ID":"` + rauf.ID + `","name":"Rauf M."}`, `{"id":1,"name":"Rauf M."}`} {
		if w := l.change(token, csrf, "/api/people/change", body); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, w.Code)
		}
	}
	if len(l.audit()) != records {
		t.Fatal("a change that named no one was recorded")
	}
	// Another's name is refused, and the refusal is recorded.
	w := l.change(token, csrf, "/api/people/change", `{"id":"`+rauf.ID+`","name":"aysel"}`)
	if r := said(t, w); w.Code != http.StatusConflict || r.Field != "name" || r.Say != sayPersonTaken {
		t.Fatalf("%d %+v", w.Code, r)
	}
	if rec := lastAudit(t, l); rec.Action != "person-change" || rec.Outcome != audit.Refused || rec.Say != "Leyla Aliyeva could not change Rauf: someone has that name already." {
		t.Fatalf("%+v", rec)
	}
	l.keeps(token, csrf, "/api/people/remove", `{"id":"`+rauf.ID+`"}`)
	if left := l.everyone(); len(left) != 1 || left[0].ID != aysel.ID {
		t.Fatalf("%+v", left)
	}
	if rec := lastAudit(t, l); rec.Action != "person-remove" || rec.Outcome != audit.Done || rec.Say != "Leyla Aliyeva removed Rauf." {
		t.Fatalf("%+v", rec)
	}
	if w := l.change(token, csrf, "/api/people/remove", `{"id":"`+rauf.ID+`"}`); w.Code != http.StatusNotFound {
		t.Fatalf("removed twice: %d", w.Code)
	}
}

func TestAnAdminMakesAGroupAndChangesIt(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/places", `{"name":"Servers","where":"10.20.2.0/24:22","icon":"i-places","how":"direct"}`)
	l.keeps(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`)
	ps := l.places()
	files, servers := ps[0], ps[1]
	for _, name := range []string{"Rauf", "Nərmin", "Aysel"} {
		l.keeps(token, csrf, "/api/people", `{"name":"`+name+`"}`)
	}
	all := l.everyone()
	aysel, narmin, rauf := all[0], all[1], all[2]
	w := l.change(token, csrf, "/api/groups", `{"window":"10","people":`+strs(rauf.ID, aysel.ID)+`,"places":`+strs(servers.ID, files.ID)+`,"name":"  Ops "}`)
	if w.Code != http.StatusOK || said(t, w).Next != "/people" {
		t.Fatal(w.Code, w.Body)
	}
	g := l.groups()[0]
	if g.Name != "Ops" || !slices.Equal(g.Places, slices.Sorted(slices.Values([]string{files.ID, servers.ID}))) || g.Added != l.now.Unix() ||
		g.Window != people.DefaultWindow || g.AlwaysOpen == nil || len(g.AlwaysOpen) != 0 {
		t.Fatalf("%+v", g)
	}
	in := func(want ...bool) {
		t.Helper()
		for i, p := range l.everyone() {
			if p.In(g.ID) != want[i] {
				t.Fatalf("%s in the group: %v", p.Name, !want[i])
			}
		}
	}
	in(true, false, true)
	rec := lastAudit(t, l)
	if rec.Action != "group-add" || rec.Outcome != audit.Done || rec.Actor != "Leyla Aliyeva" || rec.Device != leylaAt ||
		rec.Say != "Leyla Aliyeva made the group Ops, opening File server and Servers with a code, 10 hours at a time, with Aysel and Rauf in it." {
		t.Fatalf("%+v", rec)
	}
	// A change replaces the name, the places, those it keeps always open,
	// how long each unlock lasts, and the people; the group stays.
	l.keeps(token, csrf, "/api/groups/change", `{"id":"`+g.ID+`","name":"Operations","places":`+strs(files.ID)+`,"open":`+strs(files.ID)+`,"window":"4","people":`+strs(narmin.ID, aysel.ID)+`}`)
	if h := l.groups()[0]; h.ID != g.ID || h.Name != "Operations" || !slices.Equal(h.Places, []string{files.ID}) || h.Added != g.Added ||
		h.Window != 4*time.Hour || !slices.Equal(h.AlwaysOpen, []string{files.ID}) {
		t.Fatalf("%+v", h)
	}
	in(true, true, false)
	if rec := lastAudit(t, l); rec.Action != "group-change" || rec.Outcome != audit.Done ||
		rec.Say != "Leyla Aliyeva changed the group Ops, now Operations, opening File server always, with Aysel and Nərmin in it." {
		t.Fatalf("%+v", rec)
	}
	// A place not sent as open needs a code, for the window sent.
	l.keeps(token, csrf, "/api/groups/change", `{"id":"`+g.ID+`","name":"Operations","places":`+strs(files.ID, servers.ID)+`,"open":`+strs(files.ID)+`,"window":"24","people":`+strs(narmin.ID, aysel.ID)+`}`)
	if h := l.groups()[0]; len(h.Places) != 2 || !slices.Equal(h.AlwaysOpen, []string{files.ID}) || h.KeepsOpen(servers.ID) || h.Window != 24*time.Hour {
		t.Fatalf("%+v", h)
	}
	if rec := lastAudit(t, l); rec.Say != "Leyla Aliyeva changed the group Operations, now opening Servers with a code, 24 hours at a time, and File server always, with Aysel and Nərmin in it." {
		t.Fatalf("%+v", rec)
	}
	// Leaving "open" out leaves nothing always open.
	l.keeps(token, csrf, "/api/groups/change", `{"id":"`+g.ID+`","name":"Operations","places":`+strs(files.ID, servers.ID)+`,"window":"24","people":`+strs(narmin.ID, aysel.ID)+`}`)
	if h := l.groups()[0]; len(h.AlwaysOpen) != 0 || h.Window != 24*time.Hour {
		t.Fatalf("%+v", h)
	}
	l.keeps(token, csrf, "/api/groups/change", `{"window":"10","id":"`+g.ID+`","name":"Operations"}`)
	in(false, false, false)
	if rec := lastAudit(t, l); rec.Say != "Leyla Aliyeva changed the group Operations, now opening nothing, with no one in it." {
		t.Fatalf("%+v", rec)
	}
}

func TestMakingAGroupRefusesWhatCannotBeOne(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`)
	files := l.places()[0].ID
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf"}`)
	rauf := l.everyone()[0].ID
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Sales"}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Ops","places":`+strs(files)+`,"people":`+strs(rauf)+`}`)
	ops := l.groups()[0]
	var places257, people1025 []string
	for i := range people.MaxPeople + 1 {
		if i <= places.MaxPlaces {
			places257 = append(places257, fmt.Sprintf("%032x", i))
		}
		people1025 = append(people1025, fmt.Sprintf("%032x", i))
	}
	records := len(l.audit())
	for _, tc := range []struct {
		path, body, field, say string
		status                 int
		audited                string
	}{
		{"/api/groups", `{"window":"10","name":"OPS"}`, "name", sayGroupTaken, http.StatusConflict, "Leyla Aliyeva could not make the group OPS: a group has that name already."},
		{"/api/groups", `{"window":"10","name":"Admins","places":["` + ghost + `"]}`, "", sayChoiceGone, http.StatusConflict, "Leyla Aliyeva could not make the group Admins: something chosen was gone."},
		{"/api/groups", `{"window":"10","name":"Admins","people":["` + ghost + `"]}`, "", sayChoiceGone, http.StatusConflict, "Leyla Aliyeva could not make the group Admins: something chosen was gone."},
		{"/api/groups", `{"window":"10","name":"Admins","people":["` + files + `"]}`, "", sayChoiceGone, http.StatusConflict, "Leyla Aliyeva could not make the group Admins: something chosen was gone."},
		{"/api/groups", `{"window":"10","name":"Admins","places":["` + rauf + `"]}`, "", sayChoiceGone, http.StatusConflict, "Leyla Aliyeva could not make the group Admins: something chosen was gone."},
		{"/api/groups/change", `{"window":"10","id":"` + ops.ID + `","name":"sales"}`, "name", sayGroupTaken, http.StatusConflict, "Leyla Aliyeva could not change the group Ops: a group has that name already."},
		{"/api/groups/change", `{"window":"10","id":"` + ops.ID + `","name":"Ops","people":["` + ghost + `"]}`, "", sayChoiceGone, http.StatusConflict, "Leyla Aliyeva could not change the group Ops: something chosen was gone."},
		{"/api/groups/change", `{"window":"10","id":"` + ghost + `","name":"Ops"}`, "", sayGroupGone, http.StatusNotFound, ""},
		{"/api/groups/change", `{"window":"10","id":"` + ops.ID[:31] + `","name":"Ops"}`, "", sayGroupGone, http.StatusNotFound, ""},
		{"/api/groups/change", `{"window":"10","id":"` + ops.ID + `","name":""}`, "name", sayName, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":""}`, "name", sayName, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Code 123456"}`, "name", sayName, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"` + strings.Repeat("ə", 33) + `"}`, "name", sayName, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","places":"` + files + `"}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","people":[1]}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","places":["` + files + `","` + files + `"]}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","places":` + strs(places257...) + `}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","people":` + strs(people1025...) + `}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","groups":[]}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","until":""}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","id":"` + ops.ID + `"}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups/change", `{"window":"10","name":"Admins"}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups/change", `{"window":"10","id":"","name":"Admins"}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins","name":"Ops"}`, "", sayRead, http.StatusBadRequest, ""},
		{"/api/groups", `{"window":"10","name":"Admins"}[]`, "", sayRead, http.StatusBadRequest, ""},
	} {
		w := l.change(token, csrf, tc.path, tc.body)
		r := said(t, w)
		if w.Code != tc.status || r.Field != tc.field || r.Say != tc.say || r.Next != "" {
			t.Fatalf("%s %.200s: %d %+v", tc.path, tc.body, w.Code, r)
		}
		if tc.audited != "" {
			records++
			if rec := lastAudit(t, l); rec.Outcome != audit.Refused || rec.Say != tc.audited {
				t.Fatalf("%s: %+v", tc.body, rec)
			}
		}
		if n := len(l.audit()); n != records {
			t.Fatalf("%s %.200s: %d audit records, want %d", tc.path, tc.body, n, records)
		}
	}
	if gs := l.groups(); len(gs) != 2 || gs[0].Name != "Ops" || !slices.Equal(gs[0].Places, []string{files}) || !l.everyone()[0].In(ops.ID) {
		t.Fatalf("a refused change was kept: %+v", gs)
	}
}

func TestRemovingAGroupTakesEveryoneOutOfIt(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf"}`)
	l.keeps(token, csrf, "/api/people", `{"name":"Aysel"}`)
	all := l.everyone()
	aysel, rauf := all[0], all[1]
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Ops","people":`+strs(aysel.ID, rauf.ID)+`}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Sales","people":`+strs(rauf.ID)+`}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Empty"}`)
	gs := l.groups()
	empty, ops, sales := gs[0], gs[1], gs[2]
	if w := l.change(token, csrf, "/api/groups/remove", `{"id":"`+ops.ID+`","name":"Ops"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("an extra key: %d", w.Code)
	}
	for _, tc := range []struct{ id, say string }{
		{ops.ID, "Leyla Aliyeva removed the group Ops, which had 2 people in it."},
		{sales.ID, "Leyla Aliyeva removed the group Sales, which had 1 person in it."},
		{empty.ID, "Leyla Aliyeva removed the group Empty."},
	} {
		l.keeps(token, csrf, "/api/groups/remove", `{"id":"`+tc.id+`"}`)
		if rec := lastAudit(t, l); rec.Action != "group-remove" || rec.Outcome != audit.Done || rec.Say != tc.say {
			t.Fatalf("%+v", rec)
		}
		for _, p := range l.everyone() {
			if p.In(tc.id) {
				t.Fatalf("%s is still in it", p.Name)
			}
		}
	}
	if len(l.groups()) != 0 {
		t.Fatal("a group is left")
	}
	if w := l.change(token, csrf, "/api/groups/remove", `{"id":"`+ops.ID+`"}`); w.Code != http.StatusNotFound || said(t, w).Say != sayGroupGone {
		t.Fatalf("removed twice: %d", w.Code)
	}
	if left := l.everyone(); len(left) != 2 || len(left[0].Groups)+len(left[1].Groups) != 0 {
		t.Fatalf("%+v", left)
	}
}

// No group keeps opening a place that is gone, and the audit log says
// which groups opened it.
func TestRemovingAPlaceTakesItOutOfItsGroups(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/places", `{"name":"Servers","where":"10.20.2.0/24:22","icon":"i-places","how":"direct"}`)
	l.keeps(token, csrf, "/api/places", `{"name":"File server","where":"10.20.1.20:445","icon":"i-places","how":"direct"}`)
	ps := l.places()
	files, servers := ps[0], ps[1]
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Ops","places":`+strs(files.ID, servers.ID)+`}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Sales","places":`+strs(servers.ID)+`}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Engineering","places":`+strs(files.ID)+`}`)
	l.keeps(token, csrf, "/api/places/remove", `{"id":"`+files.ID+`"}`)
	if rec := lastAudit(t, l); rec.Say != "Leyla Aliyeva removed the place File server, at 10.20.1.20 · TCP 445. It left Engineering and Ops." {
		t.Fatalf("%+v", rec)
	}
	gs := l.groups()
	if len(gs[0].Places) != 0 || !slices.Equal(gs[1].Places, []string{servers.ID}) || !slices.Equal(gs[2].Places, []string{servers.ID}) {
		t.Fatalf("%+v", gs)
	}
	l.keeps(token, csrf, "/api/places/remove", `{"id":"`+servers.ID+`"}`)
	if rec := lastAudit(t, l); rec.Say != "Leyla Aliyeva removed the place Servers, at 10.20.2.0/24 · TCP 22. It left Ops and Sales." {
		t.Fatalf("%+v", rec)
	}
	for _, g := range l.groups() {
		if len(g.Places) != 0 {
			t.Fatalf("%+v", g)
		}
	}
	holds(t, l.page(token, "/people"), `<span class="chip none">No place yet</span>`)
}

func TestPeopleChangesNeedASessionAndItsCSRFToken(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf"}`)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"Ops"}`)
	rauf, ops := l.everyone()[0], l.groups()[0]
	// Each body is one the change would take: only what is missing refuses it.
	bodies := map[string]string{
		"/api/people":        `{"name":"Aysel"}`,
		"/api/people/change": `{"id":"` + rauf.ID + `","name":"Rauf M."}`,
		"/api/people/remove": `{"id":"` + rauf.ID + `"}`,
		"/api/groups":        `{"name":"Sales","window":"1"}`,
		"/api/groups/change": `{"id":"` + ops.ID + `","name":"Operations","window":"1"}`,
		"/api/groups/remove": `{"id":"` + ops.ID + `"}`,
	}
	for path, body := range bodies {
		for _, label := range []string{"no session", "no CSRF token", "another's token", "another origin", "same-site", "a form", "another device"} {
			c := call{method: "POST", path: path, body: body, from: leylaAt, cookie: token, header: map[string]string{CSRFHeader: csrf}}
			switch label {
			case "no session":
				c.cookie = ""
			case "no CSRF token":
				c.header = nil
			case "another's token":
				c.header[CSRFHeader] = strings.Repeat("A", 43)
			case "another origin":
				c.header["Origin"] = "https://evil.example"
			case "same-site":
				c.header["Sec-Fetch-Site"] = "same-site"
			case "a form":
				c.header["Content-Type"] = "application/x-www-form-urlencoded"
			case "another device":
				c.from = kamalAt
			}
			if w := l.do(c); w.Code < 400 || w.Code >= 500 {
				t.Fatalf("%s %s: %d", label, path, w.Code)
			}
			if label == "another device" {
				l.now = l.now.Add(factor.Step * time.Second)
				token, csrf = l.signIn("Leyla Aliyeva", leylaAt)
			}
		}
		if w := l.do(call{method: "GET", path: path, from: leylaAt, cookie: token}); w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
	}
	if all, gs := l.everyone(), l.groups(); len(all) != 1 || all[0].Name != "Rauf" || len(gs) != 1 || gs[0].Name != "Ops" {
		t.Fatalf("%+v %+v", all, gs)
	}
}

func TestThePeoplePageEscapesWhatPeopleAndGroupsAreCalled(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(token, csrf, "/api/groups", `{"window":"10","name":"<b>\"'&"}`)
	g := l.groups()[0]
	l.keeps(token, csrf, "/api/people", `{"name":"<img src=x>\"'&","groups":["`+g.ID+`"]}`)
	page := l.page(token, "/people")
	if strings.Contains(page, "<img src=x>") || strings.Contains(page, `<b>"'&`) {
		t.Fatalf("a name was not escaped:\n%s", page)
	}
	// The person's name: in the row, the row's button twice, and the pick twice.
	// The group's: the person's chip, the card's button three times, the
	// tag and the pick's second line.
	if n, m := strings.Count(page, "&lt;img src=x&gt;&#34;&#39;&amp;"), strings.Count(page, "&lt;b&gt;&#34;&#39;&amp;"); n != 5 || m != 6 {
		t.Fatalf("escaped %d and %d times:\n%s", n, m, page)
	}
}

// Every audit sentence about people and groups fits the audit log, however
// long the names and however many there are.
func TestPeopleAuditSentencesFitTheLog(t *testing.T) {
	l := newLab(t)
	long := strings.Repeat("Ə", 31) + " A"
	l.add(long, otherAt, 3)
	token, csrf := l.signIn(long, otherAt)
	send := func(path, body string) {
		t.Helper()
		w := l.do(call{method: "POST", path: path, from: otherAt, cookie: token, body: body, header: map[string]string{CSRFHeader: csrf}})
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		rec := lastAudit(t, l)
		if rec.Outcome != audit.Done || len(rec.Say) > audit.MaxSay || !strings.Contains(rec.Say, " more") {
			t.Fatalf("%s: %d bytes, %+v", path, len(rec.Say), rec)
		}
	}
	name := func(kind string, i int) string {
		s := fmt.Sprintf("%s %03d ", kind, i)
		return s + strings.Repeat("ş", (64-len(s))/2)
	}
	var placeIDs, groupIDs, personIDs []string
	if err := l.db.Update(func(tx *bolt.Tx) error {
		for i := range 40 {
			w, err := places.ParseWhere(fmt.Sprintf("10.20.%d.1:22", i))
			if err != nil {
				return err
			}
			p, err := places.Add(tx, l.ceiling, name("Place", i), w, places.Guess(w), l.now)
			if err != nil {
				return err
			}
			placeIDs = append(placeIDs, p.ID)
		}
		for i := range people.MaxGroups - 1 {
			g, err := people.AddGroup(tx, people.Opening{Window: people.DefaultWindow, Name: name("Group", i), Places: placeIDs}, l.now)
			if err != nil {
				return err
			}
			groupIDs = append(groupIDs, g.ID)
		}
		for i := range 30 {
			p, err := people.Add(tx, people.Details{Name: name("Person", i), Groups: groupIDs}, l.now)
			if err != nil {
				return err
			}
			personIDs = append(personIDs, p.ID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	end := unix(l.now.Add(people.MaxAhead).Unix())
	send("/api/people", `{"name":"`+name("Person", 900)+`","groups":`+strs(groupIDs...)+`,"until":"`+end+`"}`)
	send("/api/people/change", `{"id":"`+personIDs[0]+`","name":"`+name("Person", 901)+`","groups":`+strs(groupIDs...)+`,"until":"`+end+`"}`)
	send("/api/groups", `{"window":"10","name":"`+name("Group", 900)+`","places":`+strs(placeIDs...)+`,"people":`+strs(personIDs...)+`}`)
	send("/api/groups/change", `{"window":"10","id":"`+groupIDs[0]+`","name":"`+name("Group", 901)+`","places":`+strs(placeIDs...)+`,"people":`+strs(personIDs...)+`}`)
	send("/api/places/remove", `{"id":"`+placeIDs[0]+`"}`)
}

func TestListSaysNamesAsASentenceWithinItsBudget(t *testing.T) {
	four := []string{"Alpha", "Beta", "Gamma", "Delta"}
	for _, tc := range []struct {
		all    []string
		budget int
		want   string
	}{
		{nil, 100, ""},
		{four[:1], 100, "Alpha"},
		{four[:2], 100, "Alpha and Beta"},
		{four, 100, "Alpha, Beta, Gamma and Delta"},
		{four, 28, "Alpha, Beta, Gamma and Delta"},
		{four, 27, "Alpha, Beta and 2 more"},
		{four, 21, "Alpha and 3 more"},
		{four, 15, "4 more"},
	} {
		if got := list(tc.all, tc.budget); got != tc.want {
			t.Errorf("list(%q, %d) = %q, want %q", tc.all, tc.budget, got, tc.want)
		}
	}
	for budget := len("Alpha and 3 more"); budget < 40; budget++ {
		if got := list(four, budget); len(got) > budget {
			t.Errorf("budget %d: %q", budget, got)
		}
	}
}

// The API's reader takes lists as the standard decoder reads them: one
// object whose keys are allowed and once, each text a string and each list
// strings only, within its bound.
func FuzzAdminAPILists(f *testing.F) {
	for _, s := range []string{`{"name":"Ops","places":["a","b"]}`, `{"groups":[]}`, `{"groups":null}`, `{"groups":[null]}`,
		`{"groups":["a"],"groups":["b"]}`, `{"groups":[["a"]]}`, `{"groups":["a",]}`, `{"name":["Ops"]}`, `{"places":"a"}`,
		`{"id":"x","name":"y","groups":["\u00e9"]}`, `{"groups":[1]}`, `{"groups":["a"]}[]`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		r := httptest.NewRequest("POST", "/", bytes.NewReader(body))
		got, ok := read(r, maxListJSON, []string{"name", "id"}, []string{"groups", "places"})
		if !ok {
			return
		}
		if len(body) > maxListJSON {
			t.Fatalf("took %d bytes", len(body))
		}
		var std map[string]json.RawMessage
		if err := json.Unmarshal(body, &std); err != nil || len(std) != len(got.text)+len(got.lists) {
			t.Fatalf("the standard decoder reads %q otherwise: %v", body, err)
		}
		for k, raw := range std {
			switch k {
			case "name", "id":
				var s string
				if err := json.Unmarshal(raw, &s); err != nil || got.text[k] != s {
					t.Fatalf("%q: %q, the standard decoder %q (%v)", k, got.text[k], s, err)
				}
			case "groups", "places":
				var l []string
				if err := json.Unmarshal(raw, &l); err != nil || l == nil || !slices.Equal(l, got.lists[k]) {
					t.Fatalf("%q: %q, the standard decoder %q (%v)", k, got.lists[k], l, err)
				}
			default:
				t.Fatalf("took the key %q", k)
			}
		}
	})
}
