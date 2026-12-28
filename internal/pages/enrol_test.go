package pages

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/qrcode"
	"github.com/denyfirst/borte/internal/wgconf"
)

// fixedKey holds still the key pair the pages make for a device in person,
// so the test can read its code back, and returns it. Each call makes the
// next one.
func fixedKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	was := newKey
	newKey = func() (wgtypes.Key, error) { return k, nil }
	t.Cleanup(func() { newKey = was })
	return k
}

// added reads the answer to a device added: the one answer that carries a
// secret, never stored by the browser.
func added(t *testing.T, w *httptest.ResponseRecorder) enrolled {
	t.Helper()
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d, Cache-Control %q, Content-Type %q: %s", w.Code, w.Header().Get("Cache-Control"), w.Header().Get("Content-Type"), w.Body)
	}
	var e enrolled
	d := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	d.DisallowUnknownFields()
	if err := d.Decode(&e); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return e
}

// code is a configuration's QR code at a level, as the answer carries it.
func code(t *testing.T, conf wgconf.Device, level qrcode.Level) []string {
	t.Helper()
	text, err := conf.Text()
	if err != nil {
		t.Fatal(err)
	}
	m, err := qrcode.Encode([]byte(text), level)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(m))
	for i, row := range m {
		for _, dark := range row {
			if dark {
				out[i] += "1"
			} else {
				out[i] += "0"
			}
		}
	}
	return out
}

// conf is the configuration a device at addr gets in the lab.
func conf(addr string) wgconf.Device {
	return wgconf.Device{Address: netip.MustParseAddr(addr), DNS: labEnrol.DNS, Endpoint: labEnrol.Endpoint, AllowedIPs: labEnrol.AllowedIPs,
		ServerKey: labServerKey}
}

// holdsNoSecret fails the test if the store, the log or an answer holds
// one of the secrets, raw or as the configuration writes it.
func (l *lab) holdsNoSecret(answers []string, secrets ...[32]byte) {
	l.t.Helper()
	var forms [][]byte
	for _, s := range secrets {
		forms = append(forms, bytes.Clone(s[:]), []byte(base64.StdEncoding.EncodeToString(s[:])), []byte(base64.RawStdEncoding.EncodeToString(s[:])),
			[]byte(base64.URLEncoding.EncodeToString(s[:])))
	}
	var walk func(b *bolt.Bucket) error
	walk = func(b *bolt.Bucket) error {
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return walk(b.Bucket(k))
			}
			for _, f := range forms {
				if bytes.Contains(k, f) || bytes.Contains(v, f) {
					l.t.Fatalf("the store keeps a secret under %q", k)
				}
			}
			return nil
		})
	}
	if err := l.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(_ []byte, b *bolt.Bucket) error { return walk(b) })
	}); err != nil {
		l.t.Fatal(err)
	}
	for _, f := range forms {
		if bytes.Contains(l.logs.Bytes(), f) {
			l.t.Fatalf("the log holds a secret:\n%s", l.logs)
		}
		for _, a := range answers {
			if strings.Contains(a, string(f)) {
				l.t.Fatalf("an answer holds a secret:\n%s", a)
			}
		}
	}
}

// adding asks the pages to add a device.
func (l *lab) adding(w world, person, name, key string) *httptest.ResponseRecorder {
	l.t.Helper()
	b, err := json.Marshal(map[string]string{"person": person, "name": name, "key": key})
	if err != nil {
		l.t.Fatal(err)
	}
	return l.change(w.token, w.csrf, "/api/devices", string(b))
}

func (l *lab) device(id string) (people.Device, bool) {
	for _, d := range l.devices() {
		if d.ID == id {
			return d, true
		}
	}
	return people.Device{}, false
}

func TestAnAdminAddsADeviceInPersonAndItsCodeIsShownOnce(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	private := fixedKey(t)
	public := private.PublicKey()
	res := l.adding(w, w.aysel.ID, "Phone", "")
	e := added(t, res)
	want := conf("10.77.0.4")
	want.PrivateKey, want.PSK, want.HasPSK = private, labPSK, true
	if e.Addr != "10.77.0.4" || e.Name != "Phone" || e.Whose != "Aysel" || e.Left != 120 || e.Remote != "" {
		t.Fatalf("%+v", e)
	}
	// The code holds the whole configuration: the device's private key and
	// borte-netd's preshared key, made for it.
	if rows := code(t, want, qrcode.M); strings.Join(e.QR, "\n") != strings.Join(rows, "\n") {
		t.Fatalf("the code is not the device's configuration: %d rows", len(e.QR))
	}
	took := l.netd.took()
	if len(took) != 1 || took[0].Verb != netwire.AddPeer || took[0].Key != public || took[0].Addr != netip.MustParseAddr("10.77.0.4") || !took[0].WithPSK {
		t.Fatalf("borte-netd was asked %+v", took)
	}
	d, ok := l.device(e.ID)
	if !ok || d.Key != public || d.Person != w.aysel.ID || d.Name != "Phone" || d.Until != 0 || d.Found != l.now.Unix() {
		t.Fatalf("%+v", d)
	}
	r := l.audit()[0]
	if r.Action != "device-add" || r.Actor != "Leyla Aliyeva" || r.Device != leylaAt || r.Outcome != audit.Done ||
		r.Say != "Leyla Aliyeva added the device Phone (10.77.0.4) for Aysel, shown once as a QR code." {
		t.Fatalf("%+v", r)
	}
	toldAs(t, r, notice.Device)
	// Neither secret is kept, logged or answered as text.
	page := l.page(w.token, "/devices")
	l.holdsNoSecret([]string{res.Body.String(), page}, private, labPSK)
	holds(t, page, "Phone", "Aysel", `<span class="state off">Never connected</span>`, `<span class="chip none" title="Aysel&#39;s groups open no place yet.">Nothing`)
	// Her next device takes the next address; the same name in any case is
	// refused.
	fixedKey(t)
	if e := added(t, l.adding(w, w.aysel.ID, "Tablet", "")); e.Addr != "10.77.0.5" {
		t.Fatal(e.Addr)
	}
	fixedKey(t)
	res = l.adding(w, w.aysel.ID, "PHONE", "")
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayDeviceTaken || r.Field != "name" {
		t.Fatalf("%d %+v", res.Code, r)
	}
	if r := l.audit()[0]; r.Outcome != audit.Refused || r.Say != "Leyla Aliyeva could not add a device for someone: "+because(people.ErrDeviceTaken) {
		t.Fatalf("%+v", r)
	}
}

func TestAnAdminAddsADeviceByItsPublicKey(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := k.PublicKey()
	// Spaces copied around the key are no part of it.
	res := l.adding(w, w.aysel.ID, "Laptop", " "+public.String()+" ")
	e := added(t, res)
	want, err := conf("10.77.0.4").Remote()
	if err != nil || e.Remote != want || e.QR != nil || e.Left != 0 || e.Addr != "10.77.0.4" || e.Whose != "Aysel" {
		t.Fatalf("%+v %v", e, err)
	}
	took := l.netd.took()
	if len(took) != 1 || took[0].Verb != netwire.AddPeer || took[0].Key != public || took[0].WithPSK {
		t.Fatalf("borte-netd was asked %+v", took)
	}
	if r := l.audit()[0]; r.Say != "Leyla Aliyeva added the device Laptop (10.77.0.4) for Aysel, by its public key." {
		t.Fatal(r.Say)
	}
	// The same key again is one device already.
	res = l.adding(w, w.aysel.ID, "Laptop 2", public.String())
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayKeyKnown || r.Field != "key" {
		t.Fatalf("%d %+v", res.Code, r)
	}
}

// TestANewDeviceIsItsPersonsAtOnce: a person whose device was just added
// finds their places on the gate's page and unlocks them there, before
// borted reads borte-netd's devices again. Revoked, the device is no one's
// there at once, and its key may be enrolled again.
func TestANewDeviceIsItsPersonsAtOnce(t *testing.T) {
	u := newUnlockLab(t)
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := k.PublicKey()
	var w world
	w.token, w.csrf = u.signIn("Leyla Aliyeva", leylaAt)
	for _, way := range []struct{ name, key string }{{"Second phone", ""}, {"Tablet", public.String()}, {"Tablet", public.String()}} {
		held := len(u.enrolled)
		e := added(t, u.adding(w, u.rauf.ID, way.name, way.key))
		d, ok := u.device(e.ID)
		at := netip.MustParseAddr(e.Addr)
		if !ok || d.Addr != at || way.key != "" && d.Key != public || !slices.Equal(u.enrolled[held:], []netwire.PeerInfo{{Addr: at, Key: d.Key}}) {
			t.Fatalf("%s: kept as %+v, said to be added as %+v", way.name, d, u.enrolled[held:])
		}
		if p := u.page(at); !strings.Contains(p, "Unlock your places") || !strings.Contains(p, "Git") {
			t.Fatalf("%s: the new device is no one's on the page:\n%s", way.name, p)
		}
		u.now = u.now.Add(factor.Step * time.Second)
		if res := u.unlock(at, u.codeOf(u.rauf)); res.Code != http.StatusOK {
			t.Fatalf("%s: unlocking it: %d %+v", way.name, res.Code, said(t, res))
		}
		if r := u.revoking(w, e.ID); r.StatusCode != http.StatusOK {
			t.Fatalf("%s: revoking it: %s", way.name, r.Status)
		}
		if p := u.page(at); strings.Contains(p, "Git") || !strings.Contains(p, "This device is inside the tunnel") {
			t.Fatalf("%s: a revoked device is someone's on the page:\n%s", way.name, p)
		}
		if res := u.unlock(at, u.codeOf(u.rauf)); res.Code != http.StatusForbidden || said(t, res).Say != sayNoOnes {
			t.Fatalf("%s: unlocking a revoked device: %d", way.name, res.Code)
		}
	}
}

func TestAddingADeviceRefusesWhatCannotBeOne(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	// A device borte-netd holds that borted has not read yet.
	unread := device(50, 0)
	l.peers = append(l.peers, unread)
	records, kept := len(l.audit()), len(l.devices())
	l.netd.took()
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	one := b64(append([]byte{1}, make([]byte, 31)...))
	held := l.devices()[0].Key
	for _, c := range []struct {
		body, say, field string
		status           int
	}{
		{`not JSON`, sayRead, "", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"","key":""}`, sayRead, "", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","Key":""}`, sayRead, "", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":null}`, sayRead, "", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"","admin":"1"}`, sayRead, "", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Pho\nne","key":""}`, sayRead, "", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + strings.Repeat("A", 65) + `"}`, sayRead, "", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"not a key"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + b64(make([]byte, 32)) + `"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + b64(make([]byte, 31)) + `"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + b64(make([]byte, 33)) + `"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + strings.TrimSuffix(one, "=") + `"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + one[:42] + `B="}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)) + `"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + one[:20] + " " + one[20:] + `"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + one[:20] + `\n` + one[20:] + `"}`, sayDeviceKey, "key", 400},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + b64(held[:]) + `"}`, sayKeyKnown, "key", 409},
		{`{"person":"` + w.aysel.ID + `","name":"Phone","key":"` + b64(unread.Key[:]) + `"}`, sayKeyKnown, "key", 409},
		{`{"person":"` + w.aysel.ID + `","name":"","key":""}`, sayDeviceName, "name", 400},
		{`{"person":"` + w.aysel.ID + `","name":"` + strings.Repeat("a", 65) + `","key":""}`, sayDeviceName, "name", 400},
		{`{"person":"","name":"Phone","key":""}`, sayWhoseGone, "person", 409},
		{`{"person":"` + strings.Repeat("c", 32) + `","name":"Phone","key":""}`, sayWhoseGone, "person", 409},
		{`{"person":"../` + w.aysel.ID + `","name":"Phone","key":""}`, sayWhoseGone, "person", 409},
	} {
		res := l.change(w.token, w.csrf, "/api/devices", c.body)
		if r := said(t, res); res.Code != c.status || r.Say != c.say || r.Field != c.field || r.Next != "" {
			t.Fatalf("%s: %d %+v", c.body, res.Code, r)
		}
	}
	if got := l.netd.took(); len(got) != 0 {
		t.Fatalf("borte-netd was asked %+v", got)
	}
	if len(l.devices()) != kept {
		t.Fatal("a refused device was kept")
	}
	// Each refusal the store made is recorded, and nothing else.
	for _, r := range l.audit()[:len(l.audit())-records] {
		if r.Outcome != audit.Refused || !strings.HasPrefix(r.Say, "Leyla Aliyeva could not add a device for someone: ") {
			t.Fatalf("%+v", r)
		}
	}
}

func TestADeviceForSomeoneWhoReachesPlacesNeedsAFreshCode(t *testing.T) {
	l := newLab(t)
	w := l.stale(newWorld(l))
	l.netd.took()
	ask := "This change widens what Rauf reaches, so it needs a fresh check. Your last check was 11 minutes ago, and Borte asks again after ten."
	l.refusedFresh(w, "/api/devices", `{"person":"`+w.rauf.ID+`","name":"Laptop","key":""}`, ask)
	// Aysel reaches nothing, so her device asks for no code.
	if e := added(t, l.adding(w, w.aysel.ID, "Phone", "")); e.Addr != "10.77.0.4" {
		t.Fatal(e.Addr)
	}
	l.netd.took()
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	e := added(t, l.adding(w, w.rauf.ID, "Laptop", ""))
	took := l.netd.took()
	// Enrolled first, then sent what Rauf reaches.
	if len(took) != 2 || took[0].Verb != netwire.AddPeer || took[1].Verb != netwire.Grant || took[1].Addr != netip.MustParseAddr(e.Addr) ||
		took[1].Network != netip.MustParsePrefix("10.20.1.0/24") || took[1].Until != 0 {
		t.Fatalf("%+v", took)
	}
}

func TestAddingADeviceTriesTheNextAddressBorteNetdHolds(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	private := fixedKey(t)
	// Revoked within the day: borte-netd holds both addresses still. Root
	// enrolled 10.77.0.6 a moment ago; borted has not read it yet.
	l.netd.held = map[netip.Addr]bool{netip.MustParseAddr("10.77.0.4"): true, netip.MustParseAddr("10.77.0.5"): true}
	l.peers = append(l.peers, netwire.PeerInfo{Key: [32]byte{60, 2}, Addr: netip.MustParseAddr("10.77.0.6")})
	e := added(t, l.adding(w, w.aysel.ID, "Phone", ""))
	want := conf("10.77.0.7")
	want.PrivateKey, want.PSK, want.HasPSK = private, labPSK, true
	if e.Addr != "10.77.0.7" || strings.Join(e.QR, "\n") != strings.Join(code(t, want, qrcode.M), "\n") {
		t.Fatalf("%+v", e)
	}
	var tried []string
	for _, r := range l.netd.took() {
		tried = append(tried, r.Addr.String())
	}
	if strings.Join(tried, " ") != "10.77.0.4 10.77.0.5 10.77.0.7" {
		t.Fatal(tried)
	}
	if d, ok := l.device(e.ID); !ok || d.Addr != netip.MustParseAddr("10.77.0.7") || l.audit()[0].Say != "Leyla Aliyeva added the device Phone (10.77.0.7) for Aysel, shown once as a QR code." {
		t.Fatalf("%+v %s", d, l.audit()[0].Say)
	}
	// One address held, the first: the device is kept at the second, where
	// borte-netd enrolled it.
	l.netd.held = map[netip.Addr]bool{netip.MustParseAddr("10.77.0.4"): true}
	e = added(t, l.adding(w, w.aysel.ID, "Laptop", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))
	tried = tried[:0]
	for _, r := range l.netd.took() {
		tried = append(tried, r.Addr.String())
	}
	if d, ok := l.device(e.ID); e.Addr != "10.77.0.5" || !ok || d.Addr != netip.MustParseAddr("10.77.0.5") || strings.Join(tried, " ") != "10.77.0.4 10.77.0.5" {
		t.Fatalf("%+v %+v %v", e, d, tried)
	}
	// Every address it tries is held: it stops after 64, and keeps nothing.
	records, kept := len(l.audit()), len(l.devices())
	for a := netip.MustParseAddr("10.77.0.4"); a.Less(netip.MustParseAddr("10.77.0.255")); a = a.Next() {
		l.netd.held[a] = true
	}
	fixedKey(t)
	res := l.adding(w, w.aysel.ID, "Tablet", "")
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayNoAddress {
		t.Fatalf("%d %+v", res.Code, r)
	}
	if n := len(l.netd.took()); n != maxTries || len(l.audit()) != records || len(l.devices()) != kept {
		t.Fatalf("%d tries, %d records, %d devices", n, len(l.audit()), len(l.devices()))
	}
	// A block with no free address asks borte-netd nothing.
	l.enrolment.Addrs = func(yield func(netip.Addr) bool) { yield(netip.MustParseAddr("10.77.0.40")) }
	fixedKey(t)
	l.serve()
	res = l.adding(w, w.aysel.ID, "Tablet", "")
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayNoAddress || len(l.netd.took()) != 0 {
		t.Fatalf("%d %+v", res.Code, r)
	}
}

func TestWhenBorteNetdFailsNoDeviceIsKept(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	private := fixedKey(t)
	records, kept := len(l.audit()), len(l.devices())
	check := func(label string, status int, say string, verbs ...netwire.Verb) {
		t.Helper()
		for _, key := range []string{"", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
			res := l.adding(w, w.aysel.ID, "Phone", key)
			if r := said(t, res); res.Code != status || r.Say != say {
				t.Fatalf("%s: %d %+v", label, res.Code, r)
			}
			var asked []netwire.Verb
			for _, r := range l.netd.took() {
				asked = append(asked, r.Verb)
			}
			if len(asked) != len(verbs) || len(verbs) > 0 && (asked[0] != verbs[0] || asked[len(asked)-1] != verbs[len(verbs)-1]) {
				t.Fatalf("%s: asked %v", label, asked)
			}
			if len(l.audit()) != records || len(l.devices()) != kept || len(l.enrolled) != 0 {
				t.Fatalf("%s: kept, recorded, or said to be added", label)
			}
			l.holdsNoSecret([]string{res.Body.String()}, private, labPSK)
		}
	}
	l.netd.down = true
	check("down", http.StatusServiceUnavailable, sayNetd)
	l.netd.down = false
	for _, s := range []netwire.Status{netwire.Refused, netwire.NotFound, netwire.Failed} {
		l.netd.status = s
		check("refused", http.StatusBadGateway, sayNetdRefused, netwire.AddPeer)
	}
	l.netd.status = netwire.OK
	// Enrolled, then the configuration could not be written: borte-netd
	// takes the device back.
	l.netd.noKey = true
	check("no server key", http.StatusInternalServerError, sayFailed, netwire.AddPeer, netwire.RemovePeer)
	if !strings.Contains(l.logs.String(), "adding a device") {
		t.Fatalf("the failure was not logged:\n%s", l.logs)
	}
	// And when it cannot, the log says which address.
	l.netd.verbs = map[netwire.Verb]netwire.Status{netwire.RemovePeer: netwire.Failed}
	check("not taken back", http.StatusInternalServerError, sayFailed, netwire.AddPeer, netwire.RemovePeer)
	if !strings.Contains(l.logs.String(), "nor removed again") || !strings.Contains(l.logs.String(), "device=10.77.0.4") {
		t.Fatalf("the device left behind was not logged:\n%s", l.logs)
	}
}

func TestAConfigurationTooLongForACodeIsRefusedBeforeBorteNetdEnrols(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.netd.took()
	// The most networks a configuration routes, each written long.
	long := func(n int) []netip.Prefix {
		out := []netip.Prefix{netip.MustParsePrefix("10.77.0.1/32")}
		for i := range n - 1 {
			out = append(out, netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
				0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, byte(i), 0}), 120))
		}
		return out
	}
	// Past what level M holds, the code is drawn at level L.
	private := fixedKey(t)
	want := conf("10.77.0.4")
	want.PrivateKey, want.PSK, want.HasPSK = private, labPSK, true
	for n := 2; ; n++ {
		want.AllowedIPs = long(n)
		text, err := want.Text()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := qrcode.Encode([]byte(text), qrcode.M); err != nil {
			break
		}
	}
	l.enrolment.AllowedIPs = want.AllowedIPs
	l.serve()
	if e := added(t, l.adding(w, w.aysel.ID, "Laptop", "")); strings.Join(e.QR, "\n") != strings.Join(code(t, want, qrcode.L), "\n") {
		t.Fatalf("%d networks: not the code at level L", len(want.AllowedIPs))
	}
	l.netd.took()
	fixedKey(t)
	l.enrolment.AllowedIPs = long(wgconf.MaxAllowedIPs)
	l.serve()
	res := l.adding(w, w.aysel.ID, "Phone", "")
	if r := said(t, res); res.Code != http.StatusConflict || r.Say != sayTooLong || len(l.netd.took()) != 0 {
		t.Fatalf("%d %+v", res.Code, r)
	}
	// By public key, the owner types it, however long.
	if e := added(t, l.adding(w, w.aysel.ID, "Phone", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")); !strings.Contains(e.Remote, "fd12:3456:789a:bcde:f012:3456:789a:3e00/120") {
		t.Fatal(e.Remote)
	}
}
