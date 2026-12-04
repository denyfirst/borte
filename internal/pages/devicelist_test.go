package pages

import (
	"encoding/json"
	"net/http"
	"net/netip"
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

func TestTheDevicesPageSaysEachDevicesStateInASentence(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.peers[1].Endpoint = netip.MustParseAddrPort("[::ffff:203.0.113.9]:51000")
	for _, c := range [][3]string{{w.laptop.ID, w.rauf.ID, "Laptop"}, {w.phone.ID, w.rauf.ID, "Rauf's phone"}} {
		if r := l.assign(w, c[0], c[1], c[2]); r.StatusCode != http.StatusOK {
			t.Fatal(r.Status)
		}
	}
	page := l.page(w.token, "/devices")
	holds(t, row(t, page, w.laptop.ID), "#i-laptop", "Laptop", `<span class="state off">Never connected.</span>`,
		"Reaches <strong>Git</strong>.", `<span class="cell-sub">Rauf</span>`, `<span class="until no-end">No end</span>`, ">Lost device<")
	holds(t, row(t, page, w.phone.ID), "#i-phone", "Rauf&#39;s phone", `<span class="state on">Connected</span> now, from 203.0.113.9.`)
	holds(t, row(t, page, w.other.ID), "#i-devices", "Unnamed device · 10.77.0.42", `<span class="state off">Not seen</span> for 3 hours.`,
		"Reaches nothing until it has a person.", `href="/people#assign"`, ">Remove<")
	holds(t, page, `>All <span class="count">3</span>`, `>Connected now <span class="count">1</span>`, `>Not assigned <span class="count">1</span>`,
		`>Admin devices <span class="count">0</span>`)
	// The menu counts them too.
	holds(t, page, `href="/devices"`, "Devices")
	// Murad is in a group that opens nothing.
	l.keeps(w.token, w.csrf, "/api/groups", `{"name":"Empty"}`)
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
	// Each tab shows its devices alone; a tab Borte does not have shows all.
	for show, want := range map[string][]string{
		"on":         {w.phone.ID},
		"unassigned": {w.other.ID},
		"admin":      {},
		"nonsense":   {w.laptop.ID, w.phone.ID, w.other.ID},
	} {
		page := l.page(w.token, "/devices?show="+show)
		if got := strings.Count(page, `data-row="`); got != len(want) {
			t.Fatalf("%s: %d rows", show, got)
		}
		for _, id := range want {
			row(t, page, id)
		}
		if show == "admin" {
			holds(t, page, "None of the 3 devices is here.")
		}
	}
	// The device the session is on says so, and offers no revocation.
	own, _ := l.adminDevices()
	page = l.page(w.token, "/devices")
	holds(t, row(t, page, own), "<strong>Admin device</strong>: it reaches this page, and you are on it now.", `<span class="faint">This device</span>`)
	if strings.Contains(row(t, page, own), "data-revoke") {
		t.Fatal("the device the session is on offers to revoke itself")
	}
	holds(t, page, `>Admin devices <span class="count">2</span>`)
	// borte-netd's admin set counts too, for a device Borte keeps no admin of.
	l.enrol(append(l.peers, netwire.PeerInfo{Key: [32]byte{7, 7}, Addr: netip.MustParseAddr("10.77.0.77"), Admin: true})...)
	holds(t, l.page(w.token, "/devices?show=admin"), `>Admin devices <span class="count">3</span>`, "Unnamed device · 10.77.0.77")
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
	holds(t, row(t, page, w.laptop.ID), `data-own=""`, `data-theirs="`+unix(end)+`"`, `datetime="`+time.Unix(end, 0).UTC().Format(time.RFC3339)+`"`)
	holds(t, row(t, page, w.phone.ID), `data-own="`+unix(soon)+`"`, `datetime="`+time.Unix(soon, 0).UTC().Format(time.RFC3339)+`"`)
	// Past its end, a device says so and reaches nothing.
	l.now = time.Unix(soon, 0)
	if _, err := l.sessions.Find(w.token, leylaAt, l.now); err != nil {
		w.token, w.csrf = l.signIn("Leyla Aliyeva", leylaAt)
	}
	page = l.page(w.token, "/devices")
	holds(t, row(t, page, w.phone.ID), `<span class="until ended">`)
	if strings.Contains(row(t, page, w.phone.ID), "Reaches <strong>") {
		t.Fatal("a device past its end reaches a place")
	}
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
		"No one to give a device to yet.", `<select class="input" id="add-person" name="person" required disabled`, "data-open-add>", "Each device holds its own key.")
	if strings.Contains(page, "data-row=") {
		t.Fatal("a row with no device")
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
	holds(t, page, "data-open-add disabled>", "Borte keeps at most 4,096 devices and holds that many now. Revoke or remove one to add another.")
	if strings.Contains(page, "Each device holds its own key.") {
		t.Fatal("a full Borte says nothing of it")
	}
}
