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

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// device is one borte-netd holds: key byte k at 10.77.0.k, last seen at
// handshake (0 for never).
func device(k byte, handshake int64) netwire.PeerInfo {
	var key [32]byte
	key[0], key[31] = k, 2
	return netwire.PeerInfo{Key: key, Addr: netip.AddrFrom4([4]byte{10, 77, 0, k}), Handshake: handshake}
}

// enrol is borte-netd holding peers, read whole and adopted.
func (l *lab) enrol(peers ...netwire.PeerInfo) {
	l.t.Helper()
	l.peers = peers
	if err := l.syncer.Adopt(peers, l.syncer.Mark()); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) devices() []people.Device {
	l.t.Helper()
	var all []people.Device
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = people.Devices(tx)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return all
}

// asked says what borte-netd was asked since the last call, one request
// a line.
func (l *lab) asked() string {
	var out []string
	for _, r := range l.netd.took() {
		w := places.Where{Proto: r.Proto, Network: r.Network, Ports: r.Ports}
		switch r.Verb {
		case netwire.Grant:
			out = append(out, fmt.Sprintf("grant %s %s until %d", r.Addr, w.Typed(), r.Until))
		case netwire.RevokeGrant:
			out = append(out, fmt.Sprintf("revoke %s %s", r.Addr, strings.TrimSuffix(w.Typed(), ":")))
		default:
			out = append(out, fmt.Sprintf("verb %d", r.Verb))
		}
	}
	return strings.Join(out, "\n")
}

// world is Leyla signed in, Git and Files as places, an Engineering group
// that opens Git, Rauf in it and Aysel in no group.
type world struct {
	token, csrf  string
	git, files   string
	eng          people.Group
	rauf, aysel  people.Person
	laptop       people.Device
	phone, other people.Device
}

func newWorld(l *lab) world {
	l.t.Helper()
	var w world
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	l.keeps(w.token, w.csrf, "/api/places", `{"name":"Git","where":"10.20.1.0/24:22","icon":"i-git","how":"direct"}`)
	l.keeps(w.token, w.csrf, "/api/places", `{"name":"Files","where":"10.20.2.5:445","icon":"i-places","how":"direct"}`)
	for _, p := range l.places() {
		if p.Name == "Git" {
			w.git = p.ID
		} else {
			w.files = p.ID
		}
	}
	l.keeps(w.token, w.csrf, "/api/groups", `{"window":"10","name":"Engineering","places":`+strs(w.git)+`}`)
	w.eng = l.groups()[0]
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Rauf","groups":`+strs(w.eng.ID)+`}`)
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Aysel"}`)
	for _, p := range l.everyone() {
		if p.Name == "Rauf" {
			w.rauf = p
		} else {
			w.aysel = p
		}
	}
	l.enrol(device(40, 0), device(41, l.now.Unix()-30), device(42, l.now.Add(-3*time.Hour).Unix()))
	all := l.devices()
	w.laptop, w.phone, w.other = all[0], all[1], all[2]
	return w
}

func (l *lab) assign(w world, id, person, name string) *http.Response {
	l.t.Helper()
	return l.change(w.token, w.csrf, "/api/devices/assign", `{"id":"`+id+`","person":"`+person+`","name":"`+name+`"}`).Result()
}

func TestThePeoplePageShowsTheDevicesNoOneHoldsYet(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.page(token, "/people")
	if strings.Contains(page, "no person yet") || strings.Contains(page, `data-dialog="assign"`) || strings.Contains(page, "borte-netd has not taken") {
		t.Fatal("a page with no devices speaks of them")
	}
	// The dialog has no one to give a device to yet, and says so.
	l.enrol(device(40, 0))
	page = l.page(token, "/people")
	holds(t, page, "<strong>1 device has no person yet.</strong> It reaches nothing until you assign it.", "Assign it</button>", "Give a device a person",
		"No one to give it to yet. Add a person first", `name="person" required disabled`, `type="submit" disabled`)
	// Leyla's own admin device is said as hers; the others by when they
	// were last seen.
	leyla := l.record("Leyla Aliyeva")
	mine := netwire.PeerInfo{Key: leyla.DeviceKey, Addr: leyla.Device, Handshake: l.now.Unix() - 20}
	l.enrol(device(40, 0), device(41, l.now.Add(-26*time.Hour).Unix()), device(42, l.now.Add(-5*time.Minute).Unix()), mine)
	l.keeps(token, csrf, "/api/people", `{"name":"Rauf"}`)
	rauf := l.everyone()[0]
	page = l.page(token, "/people")
	all := l.devices()
	// Leyla's own admin device opens these pages with no person, so the
	// banner counts the other three; the dialog still offers all four.
	holds(t, page, "<strong>3 devices have no person yet.</strong> They reach nothing until you assign them.", "Assign them</button>", "Give 4 devices a person",
		"it reaches no place. An admin's own device opens these pages without one; a person only adds their places.",
		`data-device="`+all[0].ID+`"`, `<span class="cell-title">10.77.0.10</span><span class="cell-sub">Leyla Aliyeva&#39;s admin device · connected now</span>`,
		`<span class="cell-title">10.77.0.40</span><span class="cell-sub">Enrolled in the terminal · never connected</span>`,
		`<span class="cell-sub">Enrolled in the terminal · last seen <span data-ticks>1 day ago</span></span>`,
		`<span class="cell-sub">Enrolled in the terminal · last seen <span data-ticks>5 minutes ago</span></span>`,
		`<option value="`+rauf.ID+`">Rauf</option>`, `data-fresh-until="`+unix(l.now.Add(10*time.Minute).Unix())+`"`)
	if strings.Contains(page, "No one to give") || strings.Contains(page, `type="submit" disabled`) {
		t.Fatal("the dialog says there is no one, with Rauf there")
	}
	// Each row's fields are named for its own device.
	if n := strings.Count(page, `<div class="assign-row" data-device="`); n != 4 {
		t.Fatalf("%d rows", n)
	}
	// Each offers to remove a device no one knows.
	if n := strings.Count(page, `<button class="remove-instead" type="button" data-remove-device>Nobody knows it? Remove it instead</button>`); n != 4 {
		t.Fatalf("%d offers to remove", n)
	}
}

// TestAnAdminsOwnDeviceWithNoPersonIsNoWarning: an admin's own device opens
// the admin pages with no person, so the People page does not warn of it,
// yet still offers to give it one when the Devices page links there.
func TestAnAdminsOwnDeviceWithNoPersonIsNoWarning(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	leyla := l.record("Leyla Aliyeva")
	mine := netwire.PeerInfo{Key: leyla.DeviceKey, Addr: leyla.Device, Handshake: l.now.Unix() - 20}
	l.enrol(mine)
	page := l.page(token, "/people")
	if strings.Contains(page, "no person yet") || strings.Contains(page, "data-open-assign") {
		t.Fatalf("an admin's own device is a warning:\n%s", page)
	}
	holds(t, page, `data-dialog="assign"`, "Give a device a person",
		"Until each has a person, it reaches no place. An admin's own device opens these pages without one; a person only adds their places.",
		`<span class="kind admin"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-devices"/></svg><span class="kind-mark">`,
		`<span class="cell-title">10.77.0.10</span><span class="cell-sub">Leyla Aliyeva&#39;s admin device · connected now</span>`)
	devices := l.page(token, "/devices")
	holds(t, devices, `<span class="chip none" title="It opens these pages; it reaches no place until it has a person.">Nothing`, `href="/people#assign"`)
	// A device from the terminal beside it is the only one counted, and
	// only it is said to reach nothing at all.
	l.enrol(mine, device(40, 0))
	page = l.page(token, "/people")
	holds(t, page, "<strong>1 device has no person yet.</strong> It reaches nothing until you assign it.", "Assign it</button>", "Give 2 devices a person")
	if n := strings.Count(page, `<span class="kind admin">`); n != 1 {
		t.Fatalf("%d rows marked as an admin's", n)
	}
	holds(t, l.page(token, "/devices"), `<span class="chip none" title="Reaches nothing until it has a person.">Nothing`)
}

func TestAnAdminGivesADeviceToAPersonAndItReachesTheirPlaces(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if got := l.asked(); got != "" {
		t.Fatalf("borte-netd was asked before any device had a person:\n%s", got)
	}
	r := l.assign(w, w.laptop.ID, w.rauf.ID, "Rauf's laptop")
	if r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	if d := l.devices()[0]; d.Person != w.rauf.ID || d.Name != "Rauf's laptop" {
		t.Fatalf("%+v", d)
	}
	if rec := lastAudit(t, l); rec.Action != "device-assign" || rec.Outcome != audit.Done || rec.Actor != "Leyla Aliyeva" || rec.Device != leylaAt ||
		rec.Say != "Leyla Aliyeva gave the device 10.77.0.40 to Rauf, as Rauf's laptop." {
		t.Fatalf("%+v", rec)
	}
	// The change reaches borte-netd before the answer does.
	if got := l.asked(); got != "grant 10.77.0.40 10.20.1.0/24:22 until 0" {
		t.Fatal(got)
	}
	// A device someone holds is not given again: a page loaded before Rauf
	// was given it must not move it to Aysel.
	records := len(l.audit())
	res := l.change(w.token, w.csrf, "/api/devices/assign", `{"id":"`+w.laptop.ID+`","person":"`+w.aysel.ID+`","name":"Tablet"}`)
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayDeviceHeld || r.Field != "" || r.Fresh {
		t.Fatalf("%d %+v", res.Code, r)
	}
	if rec := lastAudit(t, l); len(l.audit()) != records+1 || rec.Outcome != audit.Refused ||
		rec.Say != "Leyla Aliyeva could not give the device 10.77.0.40 to someone: someone holds it already." {
		t.Fatalf("%+v", rec)
	}
	if d := l.devices()[0]; d.Person != w.rauf.ID || d.Name != "Rauf's laptop" || l.asked() != "" {
		t.Fatalf("the refusal moved it: %+v", d)
	}
	// Rauf's row counts his devices and those connected now.
	l.assign(w, w.phone.ID, w.rauf.ID, "Phone")
	l.assign(w, w.other.ID, w.aysel.ID, "Laptop")
	page := l.page(w.token, "/people")
	holds(t, page, `<span class="state on">2 devices, 1 on</span>`, `<span class="state off">1 device</span>`,
		`data-person="`+w.rauf.ID+`" data-name="Rauf" data-email="" data-groups="`+w.eng.ID+`" data-devices="2"`)
	if strings.Contains(page, "no person yet") || strings.Contains(page, `data-dialog="assign"`) {
		t.Fatal("the page still asks for devices that have a person")
	}
	l.asked()
	// A person removed leaves their devices with no one, reaching nothing.
	l.keeps(w.token, w.csrf, "/api/people/remove", `{"id":"`+w.rauf.ID+`"}`)
	if rec := lastAudit(t, l); !strings.HasSuffix(rec.Say, " Their 2 devices reach nothing until someone else holds them.") {
		t.Fatal(rec.Say)
	}
	if got := l.asked(); got != "revoke 10.77.0.40 10.20.1.0/24\nrevoke 10.77.0.41 10.20.1.0/24" {
		t.Fatal(got)
	}
	holds(t, l.page(w.token, "/people"), "<strong>2 devices have no person yet.</strong>")
}

func TestAssigningRefusesWhatCannotBeGiven(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.assign(w, w.phone.ID, w.rauf.ID, "Phone")
	l.asked()
	records := len(l.audit())
	for _, c := range []struct {
		body   string
		status int
		say    string
		field  string
		kept   bool // the refusal is in the audit log
	}{
		{`{}`, http.StatusNotFound, sayDeviceGone, "", false},
		{`not JSON`, http.StatusBadRequest, sayRead, "", false},
		{`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `"}`, http.StatusBadRequest, sayDeviceName, "name", false},
		{`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `","name":"Laptop","more":"x"}`, http.StatusBadRequest, sayRead, "", false},
		{`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `","name":"Laptop","name":"Phone"}`, http.StatusBadRequest, sayRead, "", false},
		{`{"id":"` + w.laptop.ID + `","person":["` + w.rauf.ID + `"],"name":"Laptop"}`, http.StatusBadRequest, sayRead, "", false},
		{`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `","name":""}`, http.StatusBadRequest, sayDeviceName, "name", false},
		{`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `","name":"` + strings.Repeat("x", 65) + `"}`, http.StatusBadRequest, sayDeviceName, "name", false},
		{`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `","name":"a\u202eb"}`, http.StatusBadRequest, sayDeviceName, "name", false},
		{`{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `","name":"PHONE"}`, http.StatusConflict, sayDeviceTaken, "name", true},
		{`{"id":"` + w.laptop.ID + `","person":"` + ghost + `","name":"Laptop"}`, http.StatusConflict, sayWhoseGone, "person", true},
		{`{"id":"` + w.laptop.ID + `","person":"x","name":"Laptop"}`, http.StatusConflict, sayWhoseGone, "person", true},
		{`{"id":"` + ghost + `","person":"` + w.rauf.ID + `","name":"Laptop"}`, http.StatusNotFound, sayDeviceGone, "", false},
		{`{"id":"","person":"` + w.rauf.ID + `","name":"Laptop"}`, http.StatusNotFound, sayDeviceGone, "", false},
	} {
		res := l.change(w.token, w.csrf, "/api/devices/assign", c.body)
		r := said(t, res)
		if res.Code != c.status || r.Say != c.say || r.Field != c.field || r.Next != "" || r.Fresh {
			t.Fatalf("%s: %d %+v", c.body, res.Code, r)
		}
		if c.kept {
			records++
			if rec := lastAudit(t, l); rec.Action != "device-assign" || rec.Outcome != audit.Refused || !strings.HasPrefix(rec.Say, "Leyla Aliyeva could not give the device 10.77.0.40 to someone: ") {
				t.Fatalf("%s: %+v", c.body, rec)
			}
		}
		if n := len(l.audit()); n != records {
			t.Fatalf("%s: %d records, want %d", c.body, n, records)
		}
	}
	// Without the session's CSRF token, from another origin, or without a
	// session, nothing is read.
	body := `{"id":"` + w.laptop.ID + `","person":"` + w.rauf.ID + `","name":"Laptop"}`
	for name, c := range map[string]call{
		"no CSRF token":  {method: "POST", path: "/api/devices/assign", from: leylaAt, cookie: w.token, body: body},
		"another origin": {method: "POST", path: "/api/devices/assign", from: leylaAt, cookie: w.token, body: body, header: map[string]string{CSRFHeader: w.csrf, "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}},
		"no session":     {method: "POST", path: "/api/devices/assign", from: leylaAt, body: body, header: map[string]string{CSRFHeader: w.csrf}},
	} {
		if res := l.do(c); res.Code != http.StatusForbidden && res.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", name, res.Code)
		}
	}
	if res := l.do(call{method: "GET", path: "/api/devices/assign", from: leylaAt, cookie: w.token}); res.Code == http.StatusOK {
		t.Fatal("GET was taken")
	}
	if n := len(l.audit()); n != records {
		t.Fatalf("%d records, want %d", n, records)
	}
	if l.devices()[0].Assigned() {
		t.Fatal("a refusal assigned the laptop")
	}
	if got := l.asked(); got != "" {
		t.Fatalf("a refusal reached borte-netd:\n%s", got)
	}
}

// stale makes Leyla's last code eleven minutes old, past what counts.
func (l *lab) stale(w world) world {
	l.t.Helper()
	l.now = l.now.Add(11 * time.Minute)
	if s, err := l.sessions.Find(w.token, leylaAt, l.now); err != nil || s.IsFresh(l.now) {
		l.t.Fatalf("eleven minutes on: %v", err)
	}
	return w
}

// refusedFresh checks a change was held back for a fresh code: nothing
// kept, nothing recorded, nothing sent.
func (l *lab) refusedFresh(w world, path, body, say string) {
	l.t.Helper()
	records := len(l.audit())
	res := l.change(w.token, w.csrf, path, body)
	if r := said(l.t, res); res.Code != http.StatusForbidden || !r.Fresh || r.Say != say || r.Next != "" {
		l.t.Fatalf("%s %s: %d %+v", path, body, res.Code, r)
	}
	if len(l.audit()) != records {
		l.t.Fatalf("%s: the refusal was recorded", path)
	}
	if got := l.asked(); got != "" {
		l.t.Fatalf("%s: borte-netd was asked:\n%s", path, got)
	}
}

func TestAChangeThatWidensWhatADeviceReachesNeedsAFreshCode(t *testing.T) {
	l := newLab(t)
	w := l.stale(newWorld(l))
	ask := func(who string) string {
		return "This change widens what " + who + " reaches, so it needs a fresh check. Your last check was 11 minutes ago, and Borte asks again after ten."
	}
	// Until Rauf holds a device, nothing about him widens a device's reach.
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, w.files)+`,"people":`+strs(w.rauf.ID)+`}`)
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git)+`,"people":`+strs(w.rauf.ID)+`}`)
	// Giving him a device widens it.
	l.refusedFresh(w, "/api/devices/assign", `{"id":"`+w.laptop.ID+`","person":"`+w.rauf.ID+`","name":"Laptop"}`, ask("Rauf"))
	if l.devices()[0].Assigned() {
		t.Fatal("a change held back for a code was kept")
	}
	// Giving one to Aysel, who reaches nothing, does not.
	if r := l.assign(w, w.other.ID, w.aysel.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	// Nor does a later end for her, while her device reaches nothing.
	later := l.now.Add(24 * time.Hour).Unix()
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.aysel.ID+`","name":"Aysel","until":"`+unix(later)+`"}`)
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.aysel.ID+`","name":"Aysel","until":"`+unix(later+60)+`"}`)
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.aysel.ID+`","name":"Aysel","until":""}`)
	// A code, then the same change again.
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	if got := l.asked(); got != "grant 10.77.0.40 10.20.1.0/24:22 until 0" {
		t.Fatal(got)
	}
	// A second device of his: what is asked names him once.
	if r := l.assign(w, w.phone.ID, w.rauf.ID, "Phone"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.asked()
	w = l.stale(w)
	// A new place for a group Rauf is in widens his device's reach.
	l.refusedFresh(w, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, w.files)+`,"people":`+strs(w.rauf.ID)+`}`, ask("Rauf"))
	// So does Aysel joining it, now she holds a device.
	l.refusedFresh(w, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git)+`,"people":`+strs(w.rauf.ID, w.aysel.ID)+`}`, ask("Aysel"))
	l.refusedFresh(w, "/api/people/change", `{"id":"`+w.aysel.ID+`","name":"Aysel","groups":`+strs(w.eng.ID)+`}`, ask("Aysel"))
	l.refusedFresh(w, "/api/groups", `{"window":"10","name":"Files","places":`+strs(w.files)+`,"people":`+strs(w.aysel.ID)+`}`, ask("Aysel"))
	// An end, then a later one: the first narrows, the second widens.
	end := l.now.Add(24 * time.Hour).Unix()
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf","groups":`+strs(w.eng.ID)+`,"until":"`+unix(end)+`"}`)
	if got := l.asked(); got != fmt.Sprintf("grant 10.77.0.40 10.20.1.0/24:22 until %d\ngrant 10.77.0.41 10.20.1.0/24:22 until %d", end, end) {
		t.Fatal(got)
	}
	l.refusedFresh(w, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf","groups":`+strs(w.eng.ID)+`,"until":"`+unix(end+60)+`"}`, ask("Rauf"))
	l.refusedFresh(w, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf","groups":`+strs(w.eng.ID)+`,"until":""}`, ask("Rauf"))
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf M.","groups":`+strs(w.eng.ID)+`,"until":"`+unix(end-60)+`"}`)
	// Narrowing never waits for a code: a place out of the group, Rauf out
	// of it, and the group gone.
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":[],"people":`+strs(w.rauf.ID)+`}`)
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git)+`,"people":[]}`)
	l.keeps(w.token, w.csrf, "/api/groups/remove", `{"id":"`+w.eng.ID+`"}`)
	// Adding someone new never asks: they hold no device yet.
	l.keeps(w.token, w.csrf, "/api/groups", `{"window":"10","name":"Everyone","places":`+strs(w.git, w.files)+`}`)
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Murad","groups":`+strs(l.groups()[0].ID)+`}`)
}

func TestARecoverySignInAsksForAFreshCodeAtOnce(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	// Leyla signs in again with a recovery code.
	res := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"recovery":"` + l.codes["Leyla Aliyeva"][2] + `"}`})
	if res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	for _, c := range res.Result().Cookies() {
		if c.Name == SessionCookie {
			w.token = c.Value
		}
	}
	page := l.page(w.token, "/people")
	w.csrf = regexp.MustCompile(`<meta name="borte-csrf" content="([^"]+)">`).FindStringSubmatch(page)[1]
	holds(t, page, `data-fresh-until="0"`)
	l.refusedFresh(w, "/api/devices/assign", `{"id":"`+w.laptop.ID+`","person":"`+w.rauf.ID+`","name":"Laptop"}`,
		"This change widens what Rauf reaches, so it needs a fresh check. You signed in with a recovery code, which does not count.")
	l.now = l.now.Add(factor.Step * time.Second)
	// A recovery code is not a fresh code.
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"recovery":"`+l.codes["Leyla Aliyeva"][3]+`"}`); res.Code != http.StatusBadRequest {
		t.Fatal(res.Code)
	}
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	holds(t, l.page(w.token, "/people"), `data-fresh-until="`+unix(l.now.Add(10*time.Minute).Unix())+`"`)
}

func TestAChangeThatOpensMorePortsThanAGrantTakesIsRefused(t *testing.T) {
	l := newLab(t)
	var err error
	if l.ceiling, err = ceiling.Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 1-65535\n")); err != nil {
		t.Fatal(err)
	}
	l.serve()
	w := newWorld(l)
	odd := func(first, n int) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprint(first+2*i))
		}
		return strings.Join(out, ",")
	}
	l.keeps(w.token, w.csrf, "/api/places", `{"name":"Low","where":"10.20.9.0/24:`+odd(1, 40)+`","icon":"i-places","how":"direct"}`)
	l.keeps(w.token, w.csrf, "/api/places", `{"name":"High","where":"10.20.9.0/24:`+odd(81, 25)+`","icon":"i-places","how":"direct"}`)
	var low, high string
	for _, p := range l.places() {
		switch p.Name {
		case "Low":
			low = p.ID
		case "High":
			high = p.ID
		}
	}
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, low)+`,"people":`+strs(w.rauf.ID)+`}`)
	l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop")
	l.asked()
	records := len(l.audit())
	res := l.change(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, low, high)+`,"people":`+strs(w.rauf.ID)+`}`)
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayPorts || r.Fresh {
		t.Fatalf("%d %+v", res.Code, r)
	}
	if len(l.audit()) != records || len(l.groups()[0].Places) != 2 || l.asked() != "" {
		t.Fatal("a refused change was kept")
	}
	// Without a device, the same group is no trouble.
	l.keeps(w.token, w.csrf, "/api/people/remove", `{"id":"`+w.rauf.ID+`"}`)
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"window":"10","id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git, low, high)+`,"people":[]}`)
}

func TestThePeoplePageSaysWhatBorteNetdHasNotTakenYet(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.status = netwire.Refused
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	holds(t, l.page(w.token, "/people"), "<strong>borte-netd has not taken the latest change for 1 device yet.</strong>")
	// borte-netd away altogether: the change is kept all the same.
	l.netd.down = true
	if r := l.assign(w, w.phone.ID, w.rauf.ID, "Phone"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	holds(t, l.page(w.token, "/people"), "<strong>borte-netd has not taken the latest change for 2 devices yet.</strong>")
	// Back, and the next change sends all that waits.
	l.netd.down, l.netd.status = false, netwire.OK
	l.asked()
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Murad"}`)
	if got := l.asked(); got != "grant 10.77.0.40 10.20.1.0/24:22 until 0\ngrant 10.77.0.41 10.20.1.0/24:22 until 0" {
		t.Fatal(got)
	}
	if strings.Contains(l.page(w.token, "/people"), "borte-netd has not taken") {
		t.Fatal("the page still waits")
	}
}

func TestRemovingAPlaceTakesItBackFromEveryDevice(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop")
	l.asked()
	l.keeps(w.token, w.csrf, "/api/places/remove", `{"id":"`+w.git+`"}`)
	if got := l.asked(); got != "revoke 10.77.0.40 10.20.1.0/24" {
		t.Fatal(got)
	}
}

// A name may end with its own full stop, as "Nərmin Ə." does; the audit
// sentence that ends with it is not given a second.
func TestAnAuditSentenceEndsWithOneFullStop(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Rauf M."}`)
	l.keeps(w.token, w.csrf, "/api/groups", `{"window":"10","name":"Eng.","places":`+strs(w.files)+`}`)
	var rauf, eng string
	for _, p := range l.everyone() {
		if p.Name == "Rauf M." {
			rauf = p.ID
		}
	}
	for _, g := range l.groups() {
		if g.Name == "Eng." {
			eng = g.ID
		}
	}
	for _, c := range []struct{ path, body, say string }{
		{"/api/devices/assign", `{"id":"` + w.laptop.ID + `","person":"` + rauf + `","name":"Tab."}`, "Leyla Aliyeva gave the device 10.77.0.40 to Rauf M., as Tab."},
		{"/api/people/remove", `{"id":"` + rauf + `"}`, "Leyla Aliyeva removed Rauf M. Their device reaches nothing until someone else holds it."},
		{"/api/places/remove", `{"id":"` + w.files + `"}`, "Leyla Aliyeva removed the place Files, at 10.20.2.5 · TCP 445. It left Eng."},
		{"/api/groups/remove", `{"id":"` + eng + `"}`, "Leyla Aliyeva removed the group Eng."},
	} {
		l.keeps(w.token, w.csrf, c.path, c.body)
		if rec := lastAudit(t, l); rec.Say != c.say {
			t.Errorf("%s: %q", c.path, rec.Say)
		}
	}
	if stop("Done.") != "Done." || stop("Done") != "Done." {
		t.Fatal("stop")
	}
}
