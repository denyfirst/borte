package pages

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
)

// TestSigningInUnlocksTheAdminsOwnDevice: an admin's sign-in opens the
// window of the device they signed in on when it is a person's and reaches a
// place that needs a code, named to borte-netd by its key and address, and
// the audit log says so (ADR 0010). A device no one holds, a wrong code, and
// a window borte-netd does not open leave the sign-in as it is.
func TestSigningInUnlocksTheAdminsOwnDevice(t *testing.T) {
	l := newLab(t)
	leyla, _ := l.adminDevices()
	if err := l.db.Update(func(tx *bolt.Tx) error {
		w, err := places.ParseWhere("10.20.1.0/24:22")
		if err != nil {
			return err
		}
		git, err := places.Add(tx, l.ceiling, "Git", w, places.Guess(w), l.now)
		if err != nil {
			return err
		}
		ops, err := people.AddGroup(tx, people.Opening{Name: "Ops", Places: []string{git.ID}, AlwaysOpen: []string{}, Window: 4 * time.Hour}, l.now)
		if err != nil {
			return err
		}
		p, err := people.Add(tx, people.Details{Name: "Leyla", Groups: []string{ops.ID}}, l.now)
		if err != nil {
			return err
		}
		_, _, err = people.Assign(tx, leyla, p.ID, "Laptop")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	l.netd.took()
	signIn := func(body string) int {
		t.Helper()
		return l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: body}).Code
	}
	unlocks := func() []netwire.Request {
		var out []netwire.Request
		for _, r := range l.netd.took() {
			if r.Verb == netwire.Unlock {
				out = append(out, r)
			}
		}
		return out
	}

	// A wrong code opens nothing.
	if code := signIn(`{"code":"` + l.wrong("Leyla Aliyeva") + `"}`); code != http.StatusUnauthorized {
		t.Fatalf("a wrong code: %d", code)
	}
	if got := unlocks(); len(got) != 0 {
		t.Fatalf("a wrong code unlocked %+v", got)
	}

	// The right code opens Ops's four hours on Leyla's own device.
	if code := signIn(`{"code":"` + l.code("Leyla Aliyeva") + `"}`); code != http.StatusOK {
		t.Fatalf("signing in: %d", code)
	}
	got := unlocks()
	if len(got) != 1 || got[0].Key != [32]byte{1, 9} || got[0].Addr != leylaAt || got[0].Until != l.now.Add(4*time.Hour).Unix() {
		t.Fatalf("unlocked %+v", got)
	}
	r := l.audit()
	if r[0].Action != "unlock" || r[0].Actor != "Leyla Aliyeva" || r[0].Device != leylaAt ||
		!strings.HasPrefix(r[0].Say, "Leyla Aliyeva unlocked Laptop (10.77.0.10, Leyla's) by signing in, until ") || r[1].Action != "sign-in" {
		t.Fatalf("audit: %+v", r[:2])
	}

	// A recovery code unlocks too, and says so.
	l.now = l.now.Add(factor.Step * time.Second)
	if code := signIn(`{"recovery":"` + l.codes["Leyla Aliyeva"][0] + `"}`); code != http.StatusOK {
		t.Fatalf("a recovery code: %d", code)
	}
	if got := unlocks(); len(got) != 1 || !strings.Contains(l.audit()[0].Say, "by signing in with a recovery code") {
		t.Fatalf("unlocked %+v, audit %+v", got, l.audit()[0])
	}

	// borte-netd not opening the window leaves the sign-in standing, and
	// records no unlock.
	l.now = l.now.Add(factor.Step * time.Second)
	l.netd.verbs = map[netwire.Verb]netwire.Status{netwire.Unlock: netwire.NotFound}
	records := len(l.audit())
	if code := signIn(`{"code":"` + l.code("Leyla Aliyeva") + `"}`); code != http.StatusOK {
		t.Fatalf("signing in while borte-netd refuses: %d", code)
	}
	if n := len(l.audit()); n != records+1 || l.audit()[0].Action != "sign-in" || !strings.Contains(l.logs.String(), "did not unlock") {
		t.Fatalf("%d records after %d; logged %q", n, records, l.logs.String())
	}
	l.netd.verbs = nil

	// Kamal's device is no one's: signing in there asks borte-netd nothing.
	l.netd.took()
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: kamalAt, body: `{"code":"` + l.code("Kamal") + `"}`}); w.Code != http.StatusOK {
		t.Fatalf("Kamal signing in: %d", w.Code)
	}
	if got := unlocks(); len(got) != 0 {
		t.Fatalf("a device no one holds was unlocked: %+v", got)
	}
}

// TestSigningInUnlocksNoDeviceUnderAnotherKey: a device Borte keeps at the
// admin's address under another key than the admin's device is not the one
// they signed in on, even when it is a person's.
func TestSigningInUnlocksNoDeviceUnderAnotherKey(t *testing.T) {
	l := newLab(t)
	l.enrol(netwire.PeerInfo{Key: [32]byte{1, 8}, Addr: leylaAt})
	if err := l.db.Update(func(tx *bolt.Tx) error {
		w, err := places.ParseWhere("10.20.1.0/24:22")
		if err != nil {
			return err
		}
		git, err := places.Add(tx, l.ceiling, "Git", w, places.Guess(w), l.now)
		if err != nil {
			return err
		}
		ops, err := people.AddGroup(tx, people.Opening{Name: "Ops", Places: []string{git.ID}, AlwaysOpen: []string{}, Window: 4 * time.Hour}, l.now)
		if err != nil {
			return err
		}
		p, err := people.Add(tx, people.Details{Name: "Leyla", Groups: []string{ops.ID}}, l.now)
		if err != nil {
			return err
		}
		all, err := people.Devices(tx)
		if err != nil {
			return err
		}
		if len(all) != 1 || all[0].Key != [32]byte{1, 8} {
			return fmt.Errorf("the lab holds %+v", all)
		}
		_, _, err = people.Assign(tx, all[0].ID, p.ID, "Laptop")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	l.netd.took()
	if w := l.do(call{method: "POST", path: "/api/sign-in", from: leylaAt, body: `{"code":"` + l.code("Leyla Aliyeva") + `"}`}); w.Code != http.StatusOK {
		t.Fatalf("signing in: %d", w.Code)
	}
	for _, r := range l.netd.took() {
		if r.Verb == netwire.Unlock {
			t.Fatalf("a device under another key was unlocked: %+v", r)
		}
	}
	if l.audit()[0].Action != "sign-in" {
		t.Fatalf("%+v", l.audit()[0])
	}
}
