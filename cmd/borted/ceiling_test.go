package main

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/ceilings"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/telling"
)

func ceilingOf(t *testing.T, lines ...string) *ceiling.Ceiling {
	t.Helper()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow " + strings.Join(lines, "\nallow ") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestTheAuditLogSaysThatTheCeilingChanged: at the start after it, once, with
// what came and what went, whoever changed the file.
func TestTheAuditLogSaysThatTheCeilingChanged(t *testing.T) {
	r, _ := newRoot(t)
	records := len(r.audit(t))
	sends := []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}
	for _, tc := range []struct {
		lines []string
		say   string
	}{
		{[]string{"10.20.0.0/16 tcp 22,443", "10.20.0.0/16 udp 53"}, ""}, // the first there is
		{[]string{"10.20.0.0/16 tcp 22,443", "10.20.0.0/16 udp 53"}, ""}, // nor is a start a change
		{[]string{"10.20.0.0/16 udp 53", "10.20.0.0/16 tcp 22,443"}, ""}, // nor is another order
		{[]string{"10.20.0.0/16 tcp 22,443", "10.20.0.0/16 udp 53", "10.30.0.0/24 tcp 443,5432"},
			"Root changed the ceiling on the server: 10.30.0.0/24 TCP 443 and 5432 is in it now."},
		{[]string{"10.20.0.0/16 tcp 22,443", "10.20.3.7/32 tcp 5432", "10.20.0.0/16 udp 53", "10.30.0.0/24 tcp 443,5432", "10.31.0.0/24 tcp 22"},
			"Root changed the ceiling on the server: 10.20.3.7 TCP 5432 and 10.31.0.0/24 TCP 22 are in it now."},
		{[]string{"10.20.0.0/16 tcp 443"},
			"Root changed the ceiling on the server: 10.20.0.0/16 TCP 22, 10.20.3.7 TCP 5432, 10.20.0.0/16 UDP 53, 10.30.0.0/24 TCP 443 and 5432 and 10.31.0.0/24 TCP 22 are not in it any more."},
		{[]string{"10.40.0.0/16 tcp 443"},
			"Root changed the ceiling on the server: 10.40.0.0/16 TCP 443 is in it now, and 10.20.0.0/16 TCP 443 is not in it any more."},
	} {
		if err := noteCeiling(r.db, ceilingOf(t, tc.lines...), sends, rootNow); err != nil {
			t.Fatal(err)
		}
		if tc.say != "" {
			records++
		}
		all := r.audit(t)
		if len(all) != records {
			t.Fatalf("%q: %d records, not %d", tc.lines, len(all), records)
		}
		if tc.say == "" {
			continue
		}
		if got := all[0]; got.Actor != "root" || got.Action != "ceiling" || got.Outcome != audit.Done || got.Say != tc.say || got.Time != rootNow.Unix() {
			t.Errorf("%q: %+v\nwant %s", tc.lines, got, tc.say)
		}
		if k, ok := telling.KindOf(all[0]); !ok || k != notice.Ceiling {
			t.Errorf("%q: the admins are told of kind %d", tc.lines, k)
		}
	}
}

// However much changes at once, the audit log takes the record.
func TestAnyChangeOfTheCeilingFitsTheAuditLog(t *testing.T) {
	r, _ := newRoot(t)
	var ports []string
	for i := range 64 {
		ports = append(ports, strconv.Itoa(60001+3*i)+"-"+strconv.Itoa(60002+3*i))
	}
	many := func(third int) (out []string) {
		for i := range 60 {
			out = append(out, "2001:db8:20:30:40:50:"+strconv.Itoa(third)+":"+strconv.Itoa(i)+"/128 tcp "+strings.Join(ports, ","))
		}
		return out
	}
	for i, lines := range [][]string{{"10.20.0.0/16 tcp 22"}, append(many(1), "10.20.0.0/16 tcp 22"), many(2), {many(3)[0]}} {
		c := ceilingOf(t, lines...)
		if err := noteCeiling(r.db, c, nil, rootNow); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		if i == 0 {
			continue
		}
		say := r.audit(t)[0].Say
		if len(say) > audit.MaxSay || !strings.HasPrefix(say, "Root changed the ceiling on the server: 2001:db8:20:30:40:50:") || !strings.HasSuffix(say, ".") || i < 3 && !strings.Contains(say, " more ") {
			t.Errorf("%d bytes: %s", len(say), say)
		}
	}
}

// What was kept of an earlier ceiling and cannot be read is begun anew, and
// borted's log says so.
func TestADamagedNoteOfTheCeilingStopsNothing(t *testing.T) {
	r, _ := newRoot(t)
	if err := r.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("ceiling"), []byte("{")) }); err != nil {
		t.Fatal(err)
	}
	c := ceilingOf(t, "10.20.0.0/16 tcp 22")
	if err := noteCeiling(r.db, c, nil, rootNow); !errors.Is(err, ceilings.ErrState) {
		t.Fatalf("not said: %v", err)
	}
	if err := noteCeiling(r.db, c, nil, rootNow); err != nil || len(r.audit(t)) != 0 {
		t.Fatalf("not begun anew: %v, %+v", err, r.audit(t))
	}
}

// TestRootIsToldWhatAnotherCeilingLeavesOutside: which places, where they are,
// and how many people reach them now. It changes and records nothing.
func TestRootIsToldWhatAnotherCeilingLeavesOutside(t *testing.T) {
	r, netd := newRoot(t)
	r.limit = ceilingOf(t, "10.20.0.0/16 tcp 22,80,443", "10.30.0.0/24 tcp 80,443,5432")
	if err := r.db.Update(func(tx *bolt.Tx) error {
		wide := ceilingOf(t, "10.0.0.0/11 tcp 1-65535", "10.40.0.0/16 tcp 22")
		add := func(name, where string) string {
			w, err := places.ParseWhere(where)
			if err != nil {
				t.Fatal(err)
			}
			p, err := places.Add(tx, wide, name, w, "i-places", rootNow)
			if err != nil {
				t.Fatal(err)
			}
			return p.ID
		}
		database, files := add("Customer database", "10.30.0.5:5432"), add("File server", "10.20.1.20:22")
		add("Nobody's", "10.30.0.6:443")
		add("Outside already", "10.40.0.1:22")
		add("Half outside", "10.20.1.30:22,80")
		wiki, err := places.AddWeb(tx, wide, "Wiki", places.Web{Label: "wiki", App: places.App{At: netip.MustParseAddrPort("10.30.0.8:80")}}, "i-doc", rootNow)
		if err != nil {
			t.Fatal(err)
		}
		staff, err := people.AddGroup(tx, people.Opening{Name: "Staff", Window: 4 * time.Hour, Places: []string{database, files, wiki.ID}}, rootNow)
		if err != nil {
			t.Fatal(err)
		}
		// Aysel has two devices, Rauf one, Farid none; Kamal's end is past.
		n := byte(0)
		for name, of := range map[string]int{"Aysel": 2, "Rauf": 1, "Farid": 0, "Kamal": 1} {
			d := people.Details{Name: name, Groups: []string{staff.ID}}
			if name == "Kamal" {
				d.Until = rootNow.Add(-time.Hour).Unix()
			}
			p, err := people.Add(tx, d, rootNow.Add(-48*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			for range of {
				n++
				if _, err := people.Enrol(tx, people.Device{Key: [32]byte(bytes.Repeat([]byte{n}, 32)), Addr: netip.AddrFrom4([4]byte{10, 77, 0, 20 + n}), Person: p.ID, Name: "Laptop " + strconv.Itoa(int(n))}, rootNow); err != nil {
					t.Fatal(err)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ask := func(lines ...string) rootwire.Reply {
		t.Helper()
		req := rootwire.Request{Verb: rootwire.CeilingTry, Ceiling: string(ceilingOf(t, lines...).Marshal())}
		got := r.handle(t.Context(), req)
		if _, err := rootwire.EncodeReply(req, got); err != nil {
			t.Fatalf("the reply cannot be written: %v", err)
		}
		return got
	}
	for _, tc := range []struct {
		lines []string
		want  []rootwire.Left
	}{
		{[]string{"10.20.0.0/16 tcp 22,80,443", "10.30.0.0/24 tcp 80,443,5432"}, nil},
		{[]string{"10.20.0.0/16 tcp 22,80,443"}, []rootwire.Left{{Name: "Customer database", Where: "10.30.0.5, TCP 5432", People: 2},
			{Name: "Nobody's", Where: "10.30.0.6, TCP 443"}, {Name: "Wiki", Where: "http://10.30.0.8", People: 2}}},
		{[]string{"10.20.0.0/16 tcp 22", "10.30.0.0/24 tcp 80,443,5432"}, []rootwire.Left{{Name: "Half outside", Where: "10.20.1.30, TCP 22 and 80"}}},
	} {
		if got := ask(tc.lines...); !got.OK || !reflect.DeepEqual(got.Outside.Places, tc.want) || got.Outside.More != 0 {
			t.Errorf("%q: %+v", tc.lines, got.Outside)
		}
	}
	if got := r.handle(t.Context(), rootwire.Request{Verb: rootwire.CeilingTry, Ceiling: "allow all"}); got.OK {
		t.Error("a ceiling that is none was taken")
	}
	if len(r.audit(t)) != 0 || len(netd.changed()) != 0 {
		t.Error("the question changed something, or is on record")
	}
}
