package pages

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
)

// row is the list row of the device with that ID, as the page writes it.
func row(t *testing.T, page, id string) string {
	t.Helper()
	at := strings.Index(page, `data-row="`+id+`"`)
	if at < 0 {
		t.Fatalf("no row for %s", id)
	}
	end := strings.Index(page[at:], `data-row-say`)
	return page[at : at+end]
}

// titled is a device's name in its row, which leads to the page that says why
// it does not connect, and the words only a screen reader says after it.
func titled(id, name string, hidden ...string) string {
	s := `<span class="cell-title"><a href="/devices/check?device=` + id + `" title="How far it gets to its places">` + name + `</a>`
	for _, h := range hidden {
		s += `<span class="visually-hidden">` + h + `</span>`
	}
	return s + `</span>`
}

// asksWhy is "Why?" beside the state of a device whose tunnel is off.
func asksWhy(id, title string) string {
	return `<a class="why" href="/devices/check?device=` + id + `">Why?<span class="visually-hidden"> ` + title + `</span></a>`
}

// under is the list under the heading with that ID, up to its end.
func under(t *testing.T, page, id string) string {
	t.Helper()
	at := strings.Index(page, `aria-labelledby="`+id+`"`)
	if at < 0 {
		t.Fatalf("no list headed %s", id)
	}
	return page[at : at+strings.Index(page[at:], "</section>")]
}

func TestTheDevicesPageShowsEachDevicesStateAsMarks(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.peers[1].Endpoint = netip.MustParseAddrPort("[::ffff:203.0.113.9]:51000")
	for _, c := range [][3]string{{w.laptop.ID, w.rauf.ID, "Laptop"}, {w.phone.ID, w.rauf.ID, "Rauf's phone"}} {
		if r := l.assign(w, c[0], c[1], c[2]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	page := l.page(w.token, "/devices")
	// Each row says its tunnel's state as a mark, lit while it is on and
	// saying when it was last seen while it is off, the places it reaches
	// as chips, and nothing as a chip that says why.
	holds(t, row(t, page, w.laptop.ID), "#i-laptop", titled(w.laptop.ID, "Laptop"), `<span class="state off">Never connected</span>`+asksWhy(w.laptop.ID, "Laptop")+`<span class="lockstate">`,
		`"/></svg>Git</span>`, `<span class="cell-sub">Rauf</span>`, `<span class="until no-end">No end</span>`, ">Lost device<")
	holds(t, row(t, page, w.phone.ID), "#i-phone", "Rauf&#39;s phone",
		`<span class="kind live"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-phone"/></svg></span>`,
		`<span class="state on">Tunnel on</span><span class="from" title="Connects from 203.0.113.9">203.0.113.9</span>`)
	holds(t, row(t, page, w.other.ID), "#i-devices", titled(w.other.ID, "Unnamed device"),
		`<span class="addr">10.77.0.42</span><span class="state off">Tunnel off</span><span class="when" data-ticks>last seen 3 h ago</span>`,
		`<span class="chip none" title="Reaches nothing until it has a person.">Nothing`, `href="/people#assign"`, ">Remove<")
	for _, id := range []string{w.laptop.ID, w.phone.ID, w.other.ID} {
		if r := row(t, page, id); strings.Contains(r, "kind admin") || strings.Contains(r, "an admin's device") {
			t.Fatalf("a device no admin holds is marked as an admin's:\n%s", r)
		}
	}
	// A device with a person is named by it, not by its address; one that
	// reaches a place shows no "Nothing" beside it.
	for _, id := range []string{w.laptop.ID, w.phone.ID} {
		if r := row(t, page, id); strings.Contains(r, `class="addr"`) || strings.Contains(r, "chip none") {
			t.Fatalf("a device with a person and a place shows its address or Nothing:\n%s", r)
		}
	}
	holds(t, page, `>All <span class="count">3</span>`, `<span class="state on" aria-hidden="true"></span>Tunnel on <span class="count">1</span>`, `>No person <span class="count">1</span>`)
	// No admin holds a device yet, so the page has one list, the people's,
	// and no Admin tab: the admins' devices have a list of their own.
	holds(t, page, `<h2 id="people-devices"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-people"/></svg>People's devices <span class="count">3</span></h2>`)
	if strings.Contains(page, `id="admin-devices"`) || strings.Contains(page, "show=admin") || strings.Contains(page, "</svg>Admin <") {
		t.Fatal("the page shows a list of admin devices with none in it, or an Admin tab")
	}
	// The menu counts them too.
	holds(t, page, `href="/devices"`, "Devices")
	// Murad is in a group that opens nothing.
	l.keeps(w.token, w.csrf, "/api/groups", `{"window":"10","name":"Empty"}`)
	var empty string
	for _, g := range l.groups() {
		if g.Name == "Empty" {
			empty = g.ID
		}
	}
	l.keeps(w.token, w.csrf, "/api/people", `{"name":"Murad","groups":`+strs(empty)+`}`)
	page = l.page(w.token, "/devices")
	// The dialog offers each person, and says who reaches a place now.
	holds(t, page, `data-name="Rauf" data-devices="2" data-reaches>Rauf</option>`, `data-name="Aysel" data-devices="0">Aysel</option>`,
		`data-name="Murad" data-devices="0">Murad</option>`)
	// Each tab shows its devices alone; a tab Borte does not have, Admin
	// included, shows all.
	for show, want := range map[string][]string{
		"on":         {w.phone.ID},
		"unassigned": {w.other.ID},
		"admin":      {w.laptop.ID, w.phone.ID, w.other.ID},
		"nonsense":   {w.laptop.ID, w.phone.ID, w.other.ID},
	} {
		page := l.page(w.token, "/devices?show="+show)
		if got := strings.Count(page, `data-row="`); got != len(want) {
			t.Fatalf("%s: %d rows", show, got)
		}
		for _, id := range want {
			row(t, page, id)
		}
	}
	// A tab that leaves no device says so.
	l.peers[1].Handshake = l.now.Add(-time.Hour).Unix()
	holds(t, l.page(w.token, "/devices?show=on"), "None of the 3 devices is here.")
	l.peers[1].Handshake = l.now.Unix() - 30
	// The device the session is on says so, and offers no revocation.
	own, kamals := l.adminDevices()
	page = l.page(w.token, "/devices")
	holds(t, row(t, page, own), `<span class="kind admin" title="An admin's device: it reaches these pages">`, "#i-shield",
		titled(own, "Leyla Aliyeva&#39;s admin device"), `"/></svg>This device</span>`)
	// An admin's device with no person is called by its admin, so the name
	// already says what the hidden words would.
	holds(t, row(t, page, kamals), titled(kamals, "Kamal&#39;s admin device"), `<span class="addr">10.77.0.11</span>`,
		`data-name="Kamal&#39;s admin device · 10.77.0.11"`)
	for _, id := range []string{own, kamals} {
		if r := row(t, page, id); strings.Contains(r, "Unnamed device") || strings.Contains(r, `<span class="visually-hidden">, an admin's device</span>`) {
			t.Fatalf("an admin's device is unnamed, or named twice:\n%s", r)
		}
	}
	if strings.Contains(row(t, page, own), "data-revoke") {
		t.Fatal("the device the session is on offers to revoke itself")
	}
	// The admins' devices come first, in a list of their own.
	admin, theirs := under(t, page, "admin-devices"), under(t, page, "people-devices")
	if strings.Index(page, `id="admin-devices"`) > strings.Index(page, `id="people-devices"`) {
		t.Fatal("the people's devices come before the admins'")
	}
	holds(t, page, `<section class="section device-group admins" aria-labelledby="admin-devices">`)
	holds(t, admin, `<h2 id="admin-devices"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-shield"/></svg>Admin devices <span class="count">2</span></h2><p class="section-say">They open these pages.</p>`,
		`data-row="`+own+`"`, `data-row="`+kamals+`"`)
	holds(t, theirs, `People's devices <span class="count">3</span>`, `<p class="section-say">They reach what their person's groups open.</p>`,
		`data-row="`+w.laptop.ID+`"`, `data-row="`+w.phone.ID+`"`, `data-row="`+w.other.ID+`"`)
	if strings.Count(admin, "data-row=") != 2 || strings.Contains(theirs, "kind admin") {
		t.Fatalf("a device is in the wrong list:\n%s\n%s", admin, theirs)
	}
	// A tab narrows both lists: the devices with no person are two admins'
	// and one other.
	page = l.page(w.token, "/devices?show=unassigned")
	if admin, theirs := under(t, page, "admin-devices"), under(t, page, "people-devices"); strings.Count(admin, "data-row=") != 2 || strings.Count(theirs, "data-row=") != 1 ||
		!strings.Contains(theirs, `data-row="`+w.other.ID+`"`) || !strings.Contains(theirs, `<span class="count">1</span></h2>`) {
		t.Fatalf("the No person tab does not narrow both lists:\n%s\n%s", admin, theirs)
	}
	// One that leaves a list empty shows no heading for it.
	if page := l.page(w.token, "/devices?show=on"); strings.Contains(page, `id="admin-devices"`) || strings.Count(page, "data-row=") != 1 {
		t.Fatal("the Tunnel on tab shows the admins' list with none of them on")
	}
	// borte-netd's admin set counts too, for a device Borte keeps no admin of.
	l.enrol(append(l.peers, netwire.PeerInfo{Key: [32]byte{7, 7}, Addr: netip.MustParseAddr("10.77.0.77"), Admin: true})...)
	page = l.page(w.token, "/devices")
	holds(t, under(t, page, "admin-devices"), `Admin devices <span class="count">3</span>`, `<span class="addr">10.77.0.77</span>`)
	// Borte names no admin for it, so it stays unnamed, and says it is an
	// admin's device in words a screen reader reads.
	found := false
	for _, d := range l.devices() {
		if d.Addr == netip.MustParseAddr("10.77.0.77") {
			found = true
			holds(t, row(t, page, d.ID), titled(d.ID, "Unnamed device", ", an admin's device"))
		}
	}
	if !found {
		t.Fatal("the device in borte-netd's admin set is not listed")
	}
	// Given a person, an admin's device goes by the name it was given.
	if r := l.assign(w, kamals, w.rauf.ID, "Work laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	holds(t, row(t, l.page(w.token, "/devices"), kamals), titled(kamals, "Work laptop", ", an admin's device"),
		`data-name="Work laptop"`)
}

// TestRemovingADeviceAsksFirst: removing a device cannot be undone, so no
// button removes one at once. On the Devices page each row's button opens
// one dialog that says what follows, and names the person who keeps their
// other devices. In the dialog that gives devices a person, "Remove it
// instead" asks in its row first.
func TestRemovingADeviceAsksFirst(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	page := l.page(w.token, "/devices")
	holds(t, row(t, page, w.laptop.ID), `data-revoke="`+w.laptop.ID+`" data-name="Laptop" data-person-name="Rauf" data-admin="">Lost device</button>`)
	holds(t, row(t, page, w.other.ID), `data-revoke="`+w.other.ID+`" data-name="Unnamed device · 10.77.0.42" data-person-name="" data-admin="">Remove</button>`)
	if n := strings.Count(page, `data-dialog="remove-device"`); n != 1 {
		t.Fatalf("%d dialogs that ask before removing a device, want one", n)
	}
	holds(t, page, `<div class="scrim" data-dialog="remove-device" hidden>`, `<h2 id="remove-device-title">Remove <span data-name></span>?</h2>`,
		"It leaves the tunnel at once and its open connections are cut. To come back, it must be added again with a new code.",
		`<p data-theirs hidden><span data-whose></span> keeps their other devices.</p>`,
		`<p data-admin-text hidden>It is an admin's device: the admin pages no longer open on it.</p>`,
		`<button class="btn secondary" type="button" data-cancel>Keep</button>`,
		`<button class="btn danger" type="button" data-confirm>Remove device</button>`)

	people := l.page(w.token, "/people")
	holds(t, people, `<button class="remove-instead" type="button" data-remove-device>Nobody knows it? Remove it instead</button>`,
		`<div class="remove-ask" data-remove-ask role="group" aria-label="Remove 10.77.0.42?" hidden>`,
		`<button class="btn secondary small" type="button" data-remove-keep>Keep</button>`,
		`<button class="btn danger small" type="button" data-remove-yes>Remove device</button>`)
}

func TestADeviceRowShowsTwoPlacesAndCountsTheRest(t *testing.T) {
	two := []placeChip{{Name: "Wiki", Icon: "i-globe"}, {Name: "git", Icon: "i-terminal"}}
	if shown, more, rest := chipsOf(two); !slices.Equal(shown, []placeChip{{Name: "git", Icon: "i-terminal"}, {Name: "Wiki", Icon: "i-globe"}}) || more != 0 || rest != "" {
		t.Fatalf("%v %d %q", shown, more, rest)
	}
	four := []placeChip{{Name: "Wiki", Icon: "i-globe"}, {Name: "git", Icon: "i-terminal"}, {Name: "DNS", Icon: "i-grid"}, {Name: "files", Icon: "i-folder"}}
	shown, more, rest := chipsOf(four)
	if !slices.Equal(shown, []placeChip{{Name: "DNS", Icon: "i-grid"}, {Name: "files", Icon: "i-folder"}}) || more != 2 || rest != "git and Wiki" {
		t.Fatalf("%v %d %q", shown, more, rest)
	}
}

func TestAPersonsDevicesAreCountedWithThoseOn(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	on, off := people.Device{Key: [32]byte{1}}, people.Device{Key: [32]byte{2}}
	seen := map[[32]byte]netwire.PeerInfo{on.Key: {Handshake: now.Unix() - 10}, off.Key: {Handshake: now.Unix() - 3600}}
	for _, c := range []struct {
		held []people.Device
		say  string
		lit  bool
	}{
		{nil, "No device", false},
		{[]people.Device{on}, "1 device, on", true},
		{[]people.Device{off}, "1 device", false},
		{[]people.Device{off, off}, "2 devices", false},
		{[]people.Device{on, off}, "2 devices, 1 on", true},
	} {
		if say, lit := heldSays(c.held, seen, now); say != c.say || lit != c.lit {
			t.Errorf("%d held: %q %v, want %q %v", len(c.held), say, lit, c.say, c.lit)
		}
	}
}

func TestADeviceRowSaysHowLongAgoInShort(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for d, want := range map[time.Duration]string{
		0: "now", 59 * time.Second: "now", time.Minute: "1 min ago", 59 * time.Minute: "59 min ago",
		time.Hour: "1 h ago", 23 * time.Hour: "23 h ago", 24 * time.Hour: "1 day ago", 72 * time.Hour: "3 days ago",
	} {
		if got := lately(now.Add(-d), now); got != want {
			t.Errorf("%s ago says %q, want %q", d, got, want)
		}
	}
}

func TestTheDevicesPageSaysWhenEachDeviceEnds(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	end := l.now.Add(24 * time.Hour).Unix()
	l.keeps(w.token, w.csrf, "/api/people/change", `{"id":"`+w.rauf.ID+`","name":"Rauf","groups":`+strs(w.eng.ID)+`,"until":"`+unix(end)+`"}`)
	for _, c := range [][2]string{{w.laptop.ID, "Laptop"}, {w.phone.ID, "Phone"}} {
		if r := l.assign(w, c[0], w.rauf.ID, c[1]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	// The phone ends an hour from now, before Rauf does.
	soon := l.now.Add(time.Hour).Unix()
	if code, r := l.ending(w, w.phone.ID, unix(soon)); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	page := l.page(w.token, "/devices")
	// The laptop's end is Rauf's, and says so; the phone's is its own.
	holds(t, row(t, page, w.laptop.ID), `data-own=""`, `data-theirs="`+unix(end)+`"`, `datetime="`+time.Unix(end, 0).UTC().Format(time.RFC3339)+`"`,
		`<span class="until" title="When Rauf's access ends">`)
	phone := row(t, page, w.phone.ID)
	holds(t, phone, `data-own="`+unix(soon)+`"`, `datetime="`+time.Unix(soon, 0).UTC().Format(time.RFC3339)+`"`)
	if strings.Contains(phone, "access ends") {
		t.Fatal("a device that ends before its person says it ends with them")
	}
	holds(t, page, `<span>Person</span><span>Ends</span>`)
	// Past its end, a device says so and reaches nothing.
	l.now = time.Unix(soon, 0)
	if _, err := l.sessions.Find(w.token, leylaAt, l.now); err != nil {
		w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	}
	page = l.page(w.token, "/devices")
	holds(t, row(t, page, w.phone.ID), `<span class="until ended">`, `<span class="chip none" title="Its own end has passed, so it reaches nothing.">Nothing`)
	if strings.Contains(row(t, page, w.phone.ID), `<span class="chip">`) {
		t.Fatal("a device past its end reaches a place")
	}
	holds(t, row(t, page, w.laptop.ID), `<span class="chip">`)
	l.now = time.Unix(end, 0)
	w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	page = l.page(w.token, "/devices")
	holds(t, row(t, page, w.laptop.ID), "Rauf&#39;s access has ended, so it reaches nothing.", `<span class="until ended">`)
	// Past his end, a new device of his would reach nothing: no code asked.
	holds(t, page, `data-name="Rauf" data-devices="2">Rauf</option>`)
}

func TestTheDevicesPageWithNoDevices(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	page := l.page(token, "/devices")
	holds(t, page, "No devices yet. Add one here for a person, or root enrols one in the terminal.",
		"No one to give a device to yet.", `<select class="input" id="add-person" name="person" required disabled`, "data-open-add>")
	if strings.Contains(page, "data-row=") || strings.Contains(page, "as many as it keeps") {
		t.Fatal("a row with no device, or a full Borte with none")
	}
}

func TestTheDevicesPageEscapesWhatDevicesAreCalled(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	b, _ := json.Marshal(map[string]string{"id": w.laptop.ID, "person": w.aysel.ID, "name": `<img src=x>"'&`})
	l.keeps(w.token, w.csrf, "/api/devices/assign", string(b))
	page := l.page(w.token, "/devices")
	if strings.Contains(page, "<img src=x>") || !strings.Contains(page, "&lt;img src=x&gt;&#34;&#39;&amp;") {
		t.Fatalf("the name was not escaped:\n%s", row(t, page, w.laptop.ID))
	}
}

func TestTheDevicesPageSaysWhenBorteHoldsAsManyDevicesAsItMay(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	all := make([]netwire.PeerInfo, 0, people.MaxDevices)
	for i := range people.MaxDevices {
		var key [32]byte
		key[0], key[1], key[31] = byte(i>>8), byte(i), 3
		all = append(all, netwire.PeerInfo{Key: key, Addr: netip.AddrFrom4([4]byte{10, 78, byte(i >> 8), byte(i)})})
	}
	l.enrol(all...)
	page := l.page(token, "/devices")
	holds(t, page, "data-open-add disabled>", `<div class="banner warn" role="status">`,
		"<strong>Borte holds 4,096 devices, as many as it keeps.</strong> Revoke or remove one to add another.")
}

// A restart of borte-netd or of the host starts the kernel's count again,
// and every device reports no handshake until it shakes hands anew. A
// device that was seen before still reads as last seen then, on the
// Devices page and in the dialog that assigns it; one never seen still
// reads as never connected, and no tunnel reads as on.
func TestADevicesLastContactOutlivesARestart(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	for i := range l.peers {
		l.peers[i].Handshake = 0
	}
	l.enrol(l.peers...)
	page := l.page(w.token, "/devices")
	holds(t, row(t, page, w.laptop.ID), `<span class="state off">Never connected</span>`)
	holds(t, row(t, page, w.phone.ID), `<span class="state off">Tunnel off</span><span class="when" data-ticks>last seen now</span>`)
	holds(t, row(t, page, w.other.ID), `<span class="state off">Tunnel off</span><span class="when" data-ticks>last seen 3 h ago</span>`)
	holds(t, page, `</span>Tunnel on <span class="count">0</span>`)
	page = l.page(w.token, "/people")
	holds(t, page, `<span class="cell-title">10.77.0.40</span><span class="cell-sub">Enrolled in the terminal · never connected</span>`,
		`<span class="cell-title">10.77.0.42</span><span class="cell-sub">Enrolled in the terminal · last seen <span data-ticks>3 hours ago</span></span>`)
	// Once the device shakes hands again, the kernel's word is the newer.
	l.peers[2].Handshake = l.now.Unix() - 10*60
	holds(t, row(t, l.page(w.token, "/devices"), w.other.ID), `<span class="state off">Tunnel off</span><span class="when" data-ticks>last seen 10 min ago</span>`)
}
