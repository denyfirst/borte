package pages

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/store"
)

// revoking asks the pages to revoke a device.
func (l *lab) revoking(w world, id string) *http.Response {
	l.t.Helper()
	return l.change(w.token, w.csrf, "/api/devices/revoke", `{"id":"`+id+`"}`).Result()
}

// ending asks the pages to give a device its own end, "" for none.
func (l *lab) ending(w world, id, until string) (int, reply) {
	l.t.Helper()
	res := l.change(w.token, w.csrf, "/api/devices/end", `{"id":"`+id+`","until":"`+until+`"}`)
	return res.Code, said(l.t, res)
}

// verbs says what borte-netd was asked since the last call: each verb with
// its device's address, or its key's first byte where it names a key.
func (l *lab) verbs() string {
	var out []string
	for _, r := range l.netd.took() {
		switch r.Verb {
		case netwire.RemovePeer:
			out = append(out, "remove "+string(rune('0'+r.Key[0]%10)))
		case netwire.SetExpiry:
			out = append(out, "expire "+string(rune('0'+r.Key[0]%10))+" "+unix(r.Until))
		case netwire.Grant:
			out = append(out, "grant "+r.Addr.String()+" until "+unix(r.Until))
		case netwire.RevokeGrant:
			out = append(out, "revoke "+r.Addr.String())
		case netwire.RotateServerKey:
			out = append(out, "new server key")
		default:
			out = append(out, "verb")
		}
	}
	return strings.Join(out, "\n")
}

// adminDevices enrols Leyla's and Kamal's devices beside the world's, and
// returns their IDs. Leyla's is in borte-netd's admin set; Kamal's is not
// yet, as in a read before borte-netd loaded the set, so only the admins
// Borte keeps say it is one.
func (l *lab) adminDevices() (leyla, kamal string) {
	l.t.Helper()
	l.enrol(append(l.peers, netwire.PeerInfo{Key: [32]byte{1, 9}, Addr: leylaAt, Admin: true}, netwire.PeerInfo{Key: [32]byte{2, 9}, Addr: kamalAt})...)
	for _, d := range l.devices() {
		switch d.Addr {
		case leylaAt:
			leyla = d.ID
		case kamalAt:
			kamal = d.ID
		}
	}
	return leyla, kamal
}

func TestALostDeviceIsRevokedInOneClick(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.netd.took()
	res := l.change(w.token, w.csrf, "/api/devices/revoke", `{"id":"`+w.laptop.ID+`"}`)
	if r := said(t, res); res.Code != http.StatusOK || r != (reply{}) {
		t.Fatalf("%d %+v", res.Code, r)
	}
	// One request does borte-netd's four steps; what Borte sent the device
	// goes with it.
	if got := l.verbs(); got != "remove 0" {
		t.Fatal(got)
	}
	if _, ok := l.device(w.laptop.ID); ok {
		t.Fatal("a revoked device is kept")
	}
	_ = l.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(store.Grants).Get([]byte(w.laptop.ID)) != nil {
			t.Fatal("what borte-netd took for the revoked device is kept")
		}
		return nil
	})
	if r := l.audit()[0]; r.Action != "device-revoke" || r.Outcome != audit.Done || r.Device != leylaAt ||
		r.Say != "Leyla Aliyeva revoked the device Laptop (10.77.0.40, Rauf's)." {
		t.Fatalf("%+v", r)
	}
	// One no one held is removed, as the audit log says.
	if r := l.revoking(w, w.other.ID); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva removed the device 10.77.0.42, which no one held." {
		t.Fatal(r.Say)
	}
	// One root revoked meanwhile is gone from borte-netd already: Borte
	// lets it go too.
	l.netd.status = netwire.NotFound
	if r := l.revoking(w, w.phone.ID); r.StatusCode != http.StatusOK || len(l.devices()) != 0 {
		t.Fatal(r.Status)
	}
	// Each one revoked leaves the admin-device set at once, by its address
	// and key, whether it was in it or not.
	if got, want := strings.Join(l.revoked, ","), outOfSet(w.laptop, w.other, w.phone); got != want {
		t.Fatalf("taken out of the set: %s; want %s", got, want)
	}
	l.netd.status = netwire.OK
	l.netd.took()
	records := len(l.audit())
	for body, want := range map[string]int{
		`{"id":"` + w.laptop.ID + `"}`:        http.StatusNotFound,
		`{"id":""}`:                           http.StatusNotFound,
		`{"id":"../` + w.laptop.ID + `"}`:     http.StatusNotFound,
		`{}`:                                  http.StatusNotFound,
		`not JSON`:                            http.StatusBadRequest,
		`{"id":"` + w.laptop.ID + `","x":""}`: http.StatusBadRequest,
		`{"id":["` + w.laptop.ID + `"]}`:      http.StatusBadRequest,
	} {
		res := l.change(w.token, w.csrf, "/api/devices/revoke", body)
		r := said(t, res)
		if res.Code != want || want == http.StatusNotFound && r.Say != sayDeviceGone || want == http.StatusBadRequest && r.Say != sayRead {
			t.Fatalf("%s: %d %+v", body, res.Code, r)
		}
	}
	if got := l.verbs(); got != "" || len(l.audit()) != records || len(l.revoked) != 3 {
		t.Fatalf("asked %q, recorded, or took a device out of the set: %v", got, l.revoked)
	}
}

// outOfSet is what the lab records when the pages take those devices out
// of the admin-device set.
func outOfSet(ds ...people.Device) string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Addr.String()+" "+string(rune('0'+d.Key[0]%10)))
	}
	return strings.Join(out, ",")
}

func TestRevokingWhenBorteNetdFailsKeepsTheDevice(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	records := len(l.audit())
	check := func(label string, status int, say string) {
		t.Helper()
		res := l.change(w.token, w.csrf, "/api/devices/revoke", `{"id":"`+w.laptop.ID+`"}`)
		if r := said(t, res); res.Code != status || r.Say != say {
			t.Fatalf("%s: %d %+v", label, res.Code, r)
		}
		if _, ok := l.device(w.laptop.ID); !ok || len(l.audit()) != records || len(l.revoked) != 0 {
			t.Fatalf("%s: the device went, the failure was recorded, or it left the admin-device set", label)
		}
	}
	l.netd.down = true
	check("down", http.StatusServiceUnavailable, sayNetd)
	l.netd.down = false
	for _, s := range []netwire.Status{netwire.Refused, netwire.Invalid, netwire.Failed} {
		l.netd.status = s
		check("refused", http.StatusBadGateway, sayNetdRefused)
	}
}

func TestAnAdminDeviceNeedsAFreshCodeAndCannotRevokeItself(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	kamal, _ := l.signIn("Kamal", kamalAt)
	own, theirs := l.adminDevices()
	l.netd.took()
	// The device the session is on cannot revoke itself, fresh code or not.
	res := l.change(w.token, w.csrf, "/api/devices/revoke", `{"id":"`+own+`"}`)
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayOwnDevice {
		t.Fatalf("%d %+v", res.Code, r)
	}
	// Another admin's device asks for a fresh code first.
	w = l.stale(w)
	ask := "Revoking 10.77.0.11, an admin device, needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten."
	l.refusedFresh(w, "/api/devices/revoke", `{"id":"`+theirs+`"}`, ask)
	// So does one borte-netd counts as an admin device, whoever it is.
	l.enrol(append(l.peers, netwire.PeerInfo{Key: [32]byte{7, 7}, Addr: netip.MustParseAddr("10.77.0.77"), Admin: true})...)
	var flagged string
	for _, d := range l.devices() {
		if d.Addr == netip.MustParseAddr("10.77.0.77") {
			flagged = d.ID
		}
	}
	l.refusedFresh(w, "/api/devices/revoke", `{"id":"`+flagged+`"}`,
		"Revoking 10.77.0.77, an admin device, needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten.")
	if _, ok := l.device(theirs); !ok || len(l.revoked) != 0 {
		t.Fatal("revoked without a code, or out of the admin-device set:", l.revoked)
	}
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if _, err := l.sessions.Find(kamal, kamalAt, l.now); err != nil {
		t.Fatal("Kamal's session ended before:", err)
	}
	for who, in := range map[string]bool{"Leyla Aliyeva": true, "Kamal": true} {
		if inSet(t, l.page(w.token, "/gate"), who) != in {
			t.Fatalf("before: the gate's page says %s's device is in the set: %v", who, !in)
		}
	}
	if r := l.revoking(w, theirs); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	// Kamal's session on it ends at once; Leyla's goes on.
	if _, err := l.sessions.Find(kamal, kamalAt, l.now); err == nil {
		t.Fatal("a session on a revoked device goes on")
	}
	if _, err := l.sessions.Find(w.token, leylaAt, l.now); err != nil {
		t.Fatal(err)
	}
	// It leaves the admin-device set at once, not at the next read of
	// borte-netd's devices: the gate's page says so straight away.
	if got := strings.Join(l.revoked, ","); got != "10.77.0.11 2" {
		t.Fatal(got)
	}
	for who, in := range map[string]bool{"Leyla Aliyeva": true, "Kamal": false} {
		if inSet(t, l.page(w.token, "/gate"), who) != in {
			t.Fatalf("after: the gate's page says %s's device is in the set: %v", who, !in)
		}
	}
	// The audit log says whose admin device it was.
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva removed the device 10.77.0.11 (Kamal's admin device)." {
		t.Fatal(r.Say)
	}
}

// The audit log names an admin device as whose admin device it is, held by
// a person or not; one only borte-netd counts as an admin device is no
// one's.
func TestTheAuditLogSaysWhoseAdminDeviceItIs(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	_, kamal := l.adminDevices()
	end := l.now.Add(time.Hour).Unix()
	if code, r := l.ending(w, kamal, unix(end)); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva set the device 10.77.0.11 (Kamal's admin device) to end at "+clock(time.Unix(end, 0))+"." {
		t.Fatal(r.Say)
	}
	if r := l.assign(w, kamal, w.rauf.ID, "Work laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	if code, r := l.ending(w, kamal, ""); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva took away the end of the device Work laptop (10.77.0.11, Rauf's, Kamal's admin device)." {
		t.Fatal(r.Say)
	}
	if r := l.revoking(w, kamal); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva revoked the device Work laptop (10.77.0.11, Rauf's, Kamal's admin device)." {
		t.Fatal(r.Say)
	}
	l.enrol(append(l.peers, netwire.PeerInfo{Key: [32]byte{7, 7}, Addr: netip.MustParseAddr("10.77.0.77"), Admin: true})...)
	for _, d := range l.devices() {
		if d.Addr == netip.MustParseAddr("10.77.0.77") {
			if r := l.revoking(w, d.ID); r.StatusCode != http.StatusOK {
				t.Fatal(r.Status)
			}
		}
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva removed the device 10.77.0.77, which no one held." {
		t.Fatal(r.Say)
	}
	// A device at an admin's address with another key is not their admin
	// device: the address came back after its day in quarantine. Its end
	// asks for no code, and the log calls it no one's.
	at := netip.MustParseAddr("10.77.0.55")
	l.add("Aysel", at, 3)
	l.enrol(append(l.peers, netwire.PeerInfo{Key: [32]byte{3, 8}, Addr: at})...)
	var taken string
	for _, d := range l.devices() {
		if d.Addr == at {
			taken = d.ID
		}
	}
	w = l.stale(w)
	if code, r := l.ending(w, taken, unix(end)); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva set the device 10.77.0.55 (no one's) to end at "+clock(time.Unix(end, 0))+"." {
		t.Fatal(r.Say)
	}
}

// inSet reports whether the gate's page says the admin's device is in the
// admin-device set.
func inSet(t *testing.T, gate, admin string) bool {
	t.Helper()
	for _, row := range strings.Split(gate, `<div class="list-row">`)[1:] {
		if strings.Contains(row, `<span class="cell-title">`+admin+`</span>`) {
			row, _, _ = strings.Cut(row, `<span class="label">Recovery codes</span>`)
			return !strings.Contains(row, "Not in the admin-device set")
		}
	}
	t.Fatalf("the gate's page has no row for %s", admin)
	return false
}

func TestADeviceTakesAnEndOfItsOwn(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	l.netd.took()
	end := l.now.Add(time.Hour).Unix()
	if code, r := l.ending(w, w.laptop.ID, unix(end)); code != http.StatusOK || r.Next != "/devices" {
		t.Fatalf("%d %+v", code, r)
	}
	// borte-netd holds the end, and what the device reaches ends with it.
	if got := l.verbs(); got != "expire 0 "+unix(end)+"\ngrant 10.77.0.40 until "+unix(end) {
		t.Fatal(got)
	}
	if d, _ := l.device(w.laptop.ID); d.Until != end {
		t.Fatalf("%+v", d)
	}
	if r := l.audit()[0]; r.Action != "device-end" || r.Outcome != audit.Done ||
		r.Say != "Leyla Aliyeva set the device Laptop (10.77.0.40, Rauf's) to end at "+clock(time.Unix(end, 0))+"." {
		t.Fatalf("%+v", r)
	}
	holds(t, l.page(w.token, "/devices"), `data-own="`+unix(end)+`"`)
	// An earlier end narrows, so it needs no fresh code; a later one, or
	// none, widens and does.
	w = l.stale(w)
	l.netd.took()
	end = l.now.Add(30 * time.Minute).Unix()
	if code, r := l.ending(w, w.laptop.ID, unix(end)); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	ask := "This change widens what Rauf reaches, so it needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten."
	l.netd.took()
	l.refusedFresh(w, "/api/devices/end", `{"id":"`+w.laptop.ID+`","until":"`+unix(end+60)+`"}`, ask)
	l.refusedFresh(w, "/api/devices/end", `{"id":"`+w.laptop.ID+`","until":""}`, ask)
	if d, _ := l.device(w.laptop.ID); d.Until != end {
		t.Fatalf("%+v", d)
	}
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if code, r := l.ending(w, w.laptop.ID, ""); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	if got := l.verbs(); got != "expire 0 0\ngrant 10.77.0.40 until 0" {
		t.Fatal(got)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva took away the end of the device Laptop (10.77.0.40, Rauf's)." {
		t.Fatal(r.Say)
	}
	// A device no one holds reaches nothing: its end asks for no code.
	w = l.stale(w)
	if code, r := l.ending(w, w.other.ID, unix(l.now.Add(time.Hour).Unix())); code != http.StatusOK {
		t.Fatalf("%d %+v", code, r)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva set the device 10.77.0.42 (no one's) to end at "+clock(l.now.Add(time.Hour))+"." {
		t.Fatal(r.Say)
	}
}

func TestADevicesEndRefusesWhatCannotBeOne(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	records := len(l.audit())
	now := l.now.Unix()
	for until, want := range map[string]string{
		"abc": sayDeviceUntil, "-5": sayDeviceUntil, "0": sayDeviceUntil, "+100": sayDeviceUntil, "0100": sayDeviceUntil,
		"+" + unix(now+60): sayDeviceUntil, "0" + unix(now+60): sayDeviceUntil,
		"1e9": sayDeviceUntil, "1234567890123": sayDeviceUntil, " " + unix(now+60): sayDeviceUntil, unix(now+60) + ".0": sayDeviceUntil,
		unix(now): sayDeviceUntil, unix(now - 1): sayDeviceUntil, unix(l.now.Add(people.MaxAhead).Unix() + 1): sayDeviceUntil,
		"1\\n2": sayRead,
	} {
		code, r := l.ending(w, w.laptop.ID, until)
		field := "until"
		if want == sayRead {
			field = ""
		}
		if code != http.StatusBadRequest || r.Say != want || r.Field != field {
			t.Fatalf("%q: %d %+v", until, code, r)
		}
	}
	for _, id := range []string{"", strings.Repeat("e", 32), "../" + w.laptop.ID} {
		if code, r := l.ending(w, id, ""); code != http.StatusNotFound || r.Say != sayDeviceGone {
			t.Fatalf("%q: %d %+v", id, code, r)
		}
	}
	if got := l.verbs(); got != "" || len(l.audit()) != records {
		t.Fatalf("asked %q, or recorded", got)
	}
	// What borte-netd refuses is not kept either.
	end := unix(now + 3600)
	for status, want := range map[netwire.Status][2]any{
		netwire.NotFound: {http.StatusNotFound, sayDeviceGone},
		netwire.Invalid:  {http.StatusBadRequest, sayDeviceUntil},
		netwire.Refused:  {http.StatusBadGateway, sayNetdRefused},
		netwire.Failed:   {http.StatusBadGateway, sayNetdRefused},
	} {
		l.netd.status = status
		if code, r := l.ending(w, w.laptop.ID, end); code != want[0] || r.Say != want[1] {
			t.Fatalf("%d: %d %+v", status, code, r)
		}
	}
	l.netd.status, l.netd.down = netwire.OK, true
	if code, r := l.ending(w, w.laptop.ID, end); code != http.StatusServiceUnavailable || r.Say != sayNetd {
		t.Fatalf("down: %d %+v", code, r)
	}
	if d, _ := l.device(w.laptop.ID); d.Until != 0 || len(l.audit()) != records {
		t.Fatalf("a refused end was kept: %+v", d)
	}
	// An admin device's end asks for a fresh code whichever way it moves.
	l.netd.down = false
	_, kamal := l.adminDevices()
	w = l.stale(w)
	l.netd.took()
	l.refusedFresh(w, "/api/devices/end", `{"id":"`+kamal+`","until":"`+unix(l.now.Unix()+60)+`"}`,
		"Changing when 10.77.0.11, an admin device, ends needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten.")
}

func TestDeviceChangesNeedASessionAndItsCSRFToken(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	token, csrf := w.token, w.csrf
	bodies := map[string]string{
		"/api/devices":        `{"person":"` + w.aysel.ID + `","name":"Phone","key":""}`,
		"/api/devices/revoke": `{"id":"` + w.laptop.ID + `"}`,
		"/api/devices/end":    `{"id":"` + w.laptop.ID + `","until":"` + unix(l.now.Unix()+3600) + `"}`,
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
			if res := l.do(c); res.Code < 400 || res.Code >= 500 {
				t.Fatalf("%s %s: %d", label, path, res.Code)
			}
			if label == "another device" {
				l.now = l.now.Add(factor.Step * time.Second)
				token, csrf = l.signIn("Leyla Aliyeva", leylaAt)
			}
		}
		if res := l.do(call{method: "GET", path: path, from: leylaAt, cookie: token}); res.Code != http.StatusMethodNotAllowed && res.Code != http.StatusNotFound {
			t.Fatalf("GET %s: %d", path, res.Code)
		}
	}
	if got := l.verbs(); got != "" || len(l.devices()) != 3 {
		t.Fatalf("asked %q, %d devices", got, len(l.devices()))
	}
	// The page needs a session too.
	if res := l.do(call{method: "GET", path: "/devices", from: leylaAt}); res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/sign-in" {
		t.Fatalf("%d %q", res.Code, res.Header().Get("Location"))
	}
}
