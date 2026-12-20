package people

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
)

// holdings is what Reach says under the ceiling c.
func holdings(t *testing.T, s *store.Store, c string, at time.Time) (map[string]Holding, error) {
	t.Helper()
	ceil, err := ceiling.Parse([]byte(c))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]Holding
	err = s.View(func(tx *bolt.Tx) error {
		var err error
		out, err = Reach(tx, ceil, at)
		return err
	})
	return out, err
}

// reach is the grants among holdings: what devices connect to themselves.
func reach(t *testing.T, s *store.Store, c string, at time.Time) (map[string][]Grant, error) {
	t.Helper()
	all, err := holdings(t, s, c, at)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]Grant, len(all))
	for id, h := range all {
		out[id] = h.Grants
	}
	return out, nil
}

// said writes grants as borte-netd would hold them, one per line, each
// that needs a code saying so.
func said(gs []Grant) string {
	out := make([]string, 0, len(gs))
	for _, g := range gs {
		out = append(out, g.Where.Typed()+" until "+strconv.FormatInt(g.Until, 10)+map[bool]string{true: " needing a code"}[g.NeedsUnlock])
	}
	return strings.Join(out, "\n")
}

func grant(t *testing.T, typed string, until int64) Grant {
	t.Helper()
	w, err := places.ParseWhere(typed)
	if err != nil {
		t.Fatal(err)
	}
	return Grant{Where: w, Until: until}
}

// reachLab is Rauf, in two groups that keep every place always open, and
// three devices: his laptop, his IPv6 phone, and one no one holds yet.
type reachLab struct {
	s                      *store.Store
	rauf                   Person
	laptop, phone, unknown Device
	finance, everyone      Group
	places                 map[string]string
}

const wide = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 1-65535\nallow 10.20.0.0/16 udp 53\nallow fd00:20::/48 tcp 22,443\n"

func newReachLab(t *testing.T) reachLab {
	t.Helper()
	s := open(t)
	c, err := ceiling.Parse([]byte(wide))
	if err != nil {
		t.Fatal(err)
	}
	l := reachLab{s: s, places: map[string]string{}}
	for name, typed := range map[string]string{
		"Git":      "10.20.1.0/24:22",
		"Web":      "10.20.1.0/24:443,80",
		"Files":    "10.20.2.5:445",
		"DNS":      "10.20.0.53:53/udp",
		"Wiki":     "10.20.3.0/24:8080",
		"Git6":     "[fd00:20::/64]:22",
		"Printers": "10.20.4.0/24:631",
	} {
		w, err := places.ParseWhere(typed)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Update(func(tx *bolt.Tx) error {
			p, err := places.Add(tx, c, name, w, places.Guess(w), now)
			l.places[name] = p.ID
			return err
		})
	}
	l.finance = must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Finance", Places: []string{l.places["Files"], l.places["Web"], l.places["DNS"]},
		AlwaysOpen: []string{l.places["Files"], l.places["Web"], l.places["DNS"]}}))
	l.everyone = must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Everyone", Places: []string{l.places["Git"], l.places["Wiki"], l.places["Git6"], l.places["Web"]},
		AlwaysOpen: []string{l.places["Git"], l.places["Wiki"], l.places["Git6"], l.places["Web"]}}))
	l.rauf = must[Person](t)(addPerson(s, Details{Name: "Rauf", Groups: []string{l.finance.ID, l.everyone.ID}, Until: now.Unix() + 3600}))
	phone := seen(2)
	phone.Addr = netip.MustParseAddr("fd00:77::2")
	adopt(t, s, seen(1), phone, seen(3))
	kept := devices(t, s)
	l.laptop = must[Device](t)(assign(s, kept[0].ID, l.rauf.ID, "Laptop"))
	l.unknown = kept[1]
	l.phone = must[Device](t)(assign(s, kept[2].ID, l.rauf.ID, "Phone"))
	return l
}

func TestReachJoinsAPersonsPlacesByNetwork(t *testing.T) {
	l := newReachLab(t)
	got, err := reach(t, l.s, wide, now)
	if err != nil {
		t.Fatal(err)
	}
	end := strconv.FormatInt(now.Unix()+3600, 10)
	// TCP before UDP; by network within each; ports joined and in order.
	want := strings.Join([]string{
		"10.20.1.0/24:22,80,443 until " + end,
		"10.20.2.5:445 until " + end,
		"10.20.3.0/24:8080 until " + end,
		"10.20.0.53:53/udp until " + end,
	}, "\n")
	if said(got[l.laptop.ID]) != want {
		t.Fatalf("the laptop reaches\n%s\nnot\n%s", said(got[l.laptop.ID]), want)
	}
	// The IPv6 phone reaches the IPv6 places alone.
	if said(got[l.phone.ID]) != "[fd00:20::/64]:22 until "+end {
		t.Fatalf("the phone reaches %q", said(got[l.phone.ID]))
	}
	// Every device is there, the one no one holds with nothing.
	if g, ok := got[l.unknown.ID]; !ok || len(g) != 0 || len(got) != 3 {
		t.Fatalf("%d devices, the unknown one %v %v", len(got), g, ok)
	}
}

func TestReachLeavesOutWhatBorteNetdWouldRefuse(t *testing.T) {
	l := newReachLab(t)
	// Root narrowed the ceiling: what is outside it now is not asked for.
	got, err := reach(t, l.s, "borte-ceiling v1\nallow 10.20.1.0/24 tcp 22,80,443\nallow 10.20.2.0/24 tcp 22\n", now)
	if err != nil {
		t.Fatal(err)
	}
	end := strconv.FormatInt(now.Unix()+3600, 10)
	if said(got[l.laptop.ID]) != "10.20.1.0/24:22,80,443 until "+end || len(got[l.phone.ID]) != 0 {
		t.Fatalf("laptop %q, phone %q", said(got[l.laptop.ID]), said(got[l.phone.ID]))
	}
}

func TestReachEndsWithThePersonsAccess(t *testing.T) {
	l := newReachLab(t)
	for _, at := range []time.Time{now.Add(time.Hour), now.Add(2 * time.Hour)} {
		got, err := reach(t, l.s, wide, at)
		if err != nil || len(got[l.laptop.ID]) != 0 || len(got[l.phone.ID]) != 0 {
			t.Fatalf("at %v: %v %v", at, got, err)
		}
		var scopes map[string]Scope
		_ = l.s.View(func(tx *bolt.Tx) error { scopes, err = Scopes(tx, at); return err })
		if err != nil || len(scopes) != 0 {
			t.Fatalf("at %v: %v %v", at, scopes, err)
		}
	}
	// A second before, they still do.
	if got, err := reach(t, l.s, wide, now.Add(time.Hour-time.Second)); err != nil || len(got[l.laptop.ID]) != 4 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestReachedIsWhatBorteNetdLetsThrough(t *testing.T) {
	l := newReachLab(t)
	reached := func(c string, at time.Time) map[string]Scope {
		t.Helper()
		ceil, err := ceiling.Parse([]byte(c))
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]Scope
		if err := l.s.View(func(tx *bolt.Tx) error {
			out, err = Reached(tx, ceil, at)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ids := func(names ...string) []string {
		var out []string
		for _, n := range names {
			out = append(out, l.places[n])
		}
		slices.Sort(out)
		return out
	}
	end := now.Unix() + 3600
	// The laptop reaches each IPv4 place his groups open, the IPv6 phone
	// the IPv6 one alone; the device no one holds reaches nothing.
	got := reached(wide, now)
	if len(got) != 2 || !slices.Equal(got[l.laptop.ID].Places, ids("Files", "Web", "DNS", "Git", "Wiki")) || got[l.laptop.ID].Until != end ||
		!slices.Equal(got[l.phone.ID].Places, ids("Git6")) || got[l.phone.ID].Until != end {
		t.Fatalf("%+v", got)
	}
	// Under a narrower ceiling, what is outside it is not reached, and a
	// device left with nothing is not there.
	got = reached("borte-ceiling v1\nallow 10.20.1.0/24 tcp 22,80,443\nallow 10.20.2.0/24 tcp 22\n", now)
	if len(got) != 1 || !slices.Equal(got[l.laptop.ID].Places, ids("Git", "Web")) {
		t.Fatalf("%+v", got)
	}
	// Past Rauf's end, nothing is.
	if got := reached(wide, now.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

// odd lists n odd ports from first, as a place is typed: "1,3,5".
func odd(first, n int) string {
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, strconv.Itoa(first+2*i))
	}
	return strings.Join(out, ",")
}

func TestReachRefusesMoreThan64RangesOnOneNetwork(t *testing.T) {
	s := open(t)
	c, _ := ceiling.Parse([]byte(wide))
	var ids []string
	for _, typed := range []string{"10.20.9.0/24:" + odd(1, 40), "10.20.9.0/24:" + odd(81, 24), "10.20.9.0/24:" + odd(129, 1)} {
		w, err := places.ParseWhere(typed)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *bolt.Tx) error {
			p, err := places.Add(tx, c, "Ports "+strconv.Itoa(len(ids)), w, places.Guess(w), now)
			ids = append(ids, p.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	g := must[Group](t)(addGroup(s, Opening{Window: DefaultWindow, Name: "Many", Places: ids[:2]}))
	p := must[Person](t)(addPerson(s, Details{Name: "Rauf", Groups: []string{g.ID}}))
	adopt(t, s, seen(1))
	must[Device](t)(assign(s, devices(t, s)[0].ID, p.ID, "Laptop"))
	// 64 ranges is what borte-netd takes in one grant.
	if got, err := reach(t, s, wide, now); err != nil || len(got[devices(t, s)[0].ID][0].Where.Ports) != places.MaxPorts {
		t.Fatalf("%v %v", got, err)
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		_, _, _, err := ChangeGroup(tx, g.ID, Opening{Window: DefaultWindow, Name: "Many", Places: ids, People: []string{p.ID}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := reach(t, s, wide, now); !errors.Is(err, ErrPorts) {
		t.Fatal(err)
	}
	// Places that touch join into one range, and are not counted twice.
	_ = s.Update(func(tx *bolt.Tx) error {
		w, _ := places.ParseWhere("10.20.9.0/24:2-128")
		r, err := places.Add(tx, c, "Range", w, places.Guess(w), now)
		if err == nil {
			_, _, _, err = ChangeGroup(tx, g.ID, Opening{Window: DefaultWindow, Name: "Many", Places: append(slices.Clone(ids), r.ID), People: []string{p.ID}})
		}
		return err
	})
	if got, err := reach(t, s, wide, now); err != nil || said(got[devices(t, s)[0].ID]) != "10.20.9.0/24:1-129 until 0 needing a code" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestScopesCountEveryPlaceAndWidenedSaysWhoGains(t *testing.T) {
	l := newReachLab(t)
	scopes := func(at time.Time) map[string]Scope {
		var out map[string]Scope
		if err := l.s.View(func(tx *bolt.Tx) error {
			var err error
			out, err = Scopes(tx, at)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := scopes(now)
	// The phone's scope counts the IPv4 places too, which it cannot reach:
	// a scope is by place, so it never misses a widening.
	if len(got) != 2 || len(got[l.laptop.ID].Places) != 6 || !slices.Equal(got[l.laptop.ID].Places, got[l.phone.ID].Places) ||
		got[l.laptop.ID].Until != now.Unix()+3600 || !slices.IsSorted(got[l.laptop.ID].Places) {
		t.Fatalf("%+v", got)
	}
	a, b, c := "a", "b", "c"
	for _, w := range []struct {
		name          string
		before, after map[string]Scope
		want          string
	}{
		{"the same", map[string]Scope{"d": {Places: []string{a, b}, Until: 10}}, map[string]Scope{"d": {Places: []string{a, b}, Until: 10}}, ""},
		{"a new place", map[string]Scope{"d": {Places: []string{a}, Until: 0}}, map[string]Scope{"d": {Places: []string{a, b}, Until: 0}}, "d"},
		{"another place", map[string]Scope{"d": {Places: []string{a, b}, Until: 0}}, map[string]Scope{"d": {Places: []string{a, c}, Until: 0}}, "d"},
		{"fewer places", map[string]Scope{"d": {Places: []string{a, b}, Until: 0}}, map[string]Scope{"d": {Places: []string{b}, Until: 0}}, ""},
		{"reaching nothing now", map[string]Scope{"d": {Places: []string{a}, Until: 0}}, map[string]Scope{}, ""},
		{"reaching something now", map[string]Scope{}, map[string]Scope{"d": {Places: []string{a}, Until: 10}}, "d"},
		{"a later end", map[string]Scope{"d": {Places: []string{a}, Until: 10}}, map[string]Scope{"d": {Places: []string{a}, Until: 11}}, "d"},
		{"an earlier end", map[string]Scope{"d": {Places: []string{a}, Until: 10}}, map[string]Scope{"d": {Places: []string{a}, Until: 9}}, ""},
		{"no end now", map[string]Scope{"d": {Places: []string{a}, Until: 10}}, map[string]Scope{"d": {Places: []string{a}, Until: 0}}, "d"},
		{"an end now", map[string]Scope{"d": {Places: []string{a}, Until: 0}}, map[string]Scope{"d": {Places: []string{a}, Until: 10}}, ""},
		{"an end now, and a place", map[string]Scope{"d": {Places: []string{a}, Until: 0}}, map[string]Scope{"d": {Places: []string{a, b}, Until: 10}}, "d"},
		// A place behind a code now always open widens, as does a longer window.
		{"always open now", map[string]Scope{"d": {Places: []string{a, b}, Open: []string{a}, Window: time.Hour}},
			map[string]Scope{"d": {Places: []string{a, b}, Open: []string{a, b}}}, "d"},
		{"behind a code now", map[string]Scope{"d": {Places: []string{a, b}, Open: []string{a, b}}},
			map[string]Scope{"d": {Places: []string{a, b}, Open: []string{a}, Window: time.Hour}}, ""},
		{"a longer window", map[string]Scope{"d": {Places: []string{a}, Window: 4 * time.Hour}},
			map[string]Scope{"d": {Places: []string{a}, Window: 10 * time.Hour}}, "d"},
		{"a shorter window", map[string]Scope{"d": {Places: []string{a}, Window: 10 * time.Hour}},
			map[string]Scope{"d": {Places: []string{a}, Window: 4 * time.Hour}}, ""},
		{"two devices, in order", map[string]Scope{}, map[string]Scope{"z": {Places: []string{a}, Until: 0}, "e": {Places: []string{a}, Until: 0}, "m": {Places: []string{a}, Until: 0}}, "e m z"},
	} {
		if got := strings.Join(Widened(w.before, w.after), " "); got != w.want {
			t.Fatalf("%s: %q", w.name, got)
		}
	}
	// Taking Rauf out of Everyone narrows; putting him back widens both.
	before := scopes(now)
	_ = l.s.Update(func(tx *bolt.Tx) error {
		_, _, err := Change(tx, l.rauf.ID, Details{Name: "Rauf", Groups: []string{l.finance.ID}, Until: l.rauf.Until}, now)
		return err
	})
	narrowed := scopes(now)
	if w := Widened(before, narrowed); len(w) != 0 {
		t.Fatal(w)
	}
	if w := Widened(narrowed, before); len(w) != 2 {
		t.Fatal(w)
	}
}

// Two web places' IDs, in order.
const placeA, placeB = "0a000000000000000000000000000001", "0b000000000000000000000000000002"

func TestSentKeepsWhatBorteNetdTook(t *testing.T) {
	l := newReachLab(t)
	web := grant(t, "10.20.1.0/24:22,80,443", 9)
	dns := grant(t, "10.20.0.53:53/udp", 9)
	files := grant(t, "10.20.2.5:445", 0)
	admin := grant(t, "10.20.1.0/24:8443", 9)
	admin.NeedsUnlock = true
	if err := l.s.Update(func(tx *bolt.Tx) error {
		if err := SetSent(tx, l.laptop.ID, Holding{Grants: []Grant{dns, admin, files, web}, Web: []WebGrant{{placeB, 9}, {placeA, 0}}}); err != nil {
			return err
		}
		return SetSent(tx, l.phone.ID, Holding{})
	}); err != nil {
		t.Fatal(err)
	}
	var sent map[string]Holding
	_ = l.s.View(func(tx *bolt.Tx) error { var err error; sent, err = Sent(tx); return err })
	if said(sent[l.laptop.ID].Grants) != said([]Grant{web, admin, files, dns}) || !slices.Equal(sent[l.laptop.ID].Web, []WebGrant{{placeA, 0}, {placeB, 9}}) {
		t.Fatalf("%v", sent)
	}
	if phone, ok := sent[l.phone.ID]; !ok || !phone.Empty() || len(sent) != 2 {
		t.Fatalf("%v", sent)
	}
	// What borte-netd cannot hold is never written.
	for name, h := range map[string]Holding{
		"one network twice":      {Grants: []Grant{web, grant(t, "10.20.1.0/24:22", 0)}},
		"one locked twice":       {Grants: []Grant{admin, admin}},
		"a negative end":         {Grants: []Grant{grant(t, "10.20.2.5:445", -1)}},
		"one web place twice":    {Web: []WebGrant{{placeA, 0}, {placeB, 0}, {placeA, 9}}},
		"a web place's past end": {Web: []WebGrant{{placeA, -1}}},
		"a web place with no ID": {Web: []WebGrant{{"wiki", 0}}},
		"a web place numbered 0": {Web: []WebGrant{{strings.Repeat("0", 32), 0}}},
	} {
		if err := l.s.Update(func(tx *bolt.Tx) error { return SetSent(tx, l.unknown.ID, h) }); !errors.Is(err, ErrInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A device Borte no longer keeps is left alone.
	if err := l.s.Update(func(tx *bolt.Tx) error { return SetSent(tx, strings.Repeat("c", 32), Holding{Grants: []Grant{web}}) }); err != nil {
		t.Fatal(err)
	}
	_ = l.s.View(func(tx *bolt.Tx) error {
		if tx.Bucket(store.Grants).Get([]byte(strings.Repeat("c", 32))) != nil || tx.Bucket(store.Grants).Get([]byte(l.unknown.ID)) != nil {
			t.Fatal("a record was written for nothing")
		}
		return nil
	})
}

func TestADamagedSentRecordFailsSent(t *testing.T) {
	good := `{"grants":[{"where":"10.20.1.0/24:22,443","until":9},{"where":"10.20.2.5:445","until":0},{"where":"10.20.0.53:53/udp","until":9}],` +
		`"web":[{"place":"` + placeA + `","until":0},{"place":"` + placeB + `","until":9}]}`
	for _, bad := range []string{
		// Web places: each once, by ID, in order, with an end; none at all is
		// left out.
		`{"grants":[],"web":[]}`,
		`{"grants":[],"web":null}`,
		`{"web":[{"place":"` + placeA + `","until":0}]}`,
		strings.Replace(good, placeB, placeA, 1),
		strings.Replace(strings.Replace(good, placeA, "x", 1), placeB, placeA, 1),
		strings.Replace(good, placeA, "0c"+placeA[2:], 1),
		strings.Replace(good, placeA, strings.Repeat("0", 32), 1),
		strings.Replace(good, placeA+`","until":0`, placeA+`","until":-1`, 1),
		strings.Replace(good, placeA+`","until":0`, placeA+`"`, 1),
		strings.Replace(good, placeA+`",`, placeA+`","app":"10.20.1.81:80",`, 1),
		`{}`,
		`{"grants":null}`,
		`not JSON`,
		good + `{}`,
		strings.Replace(good, `]}`, `],"more":1}`, 1),
		strings.Replace(good, `"until":0`, `"until":-1`, 1),
		strings.Replace(good, `10.20.2.5:445`, `somewhere`, 1),
		strings.Replace(good, `10.20.2.5:445`, ` 10.20.2.5:445`, 1),
		strings.Replace(good, `10.20.2.5:445`, `10.20.2.5/32:445`, 1),
		strings.Replace(good, `22,443`, `443,22`, 1),
		strings.Replace(good, `10.20.0.53:53/udp`, `10.20.0.53:53/UDP`, 1),
		// The kind is a plain true, and only where it is.
		strings.Replace(good, `"until":0}`, `"until":0,"needs_unlock":1}`, 1),
		strings.Replace(good, `"until":0}`, `"until":0,"needs_unlock":"true"}`, 1),
		strings.Replace(good, `"until":0}`, `"until":0,"needs_unlock":null}`, 1),
		strings.Replace(good, `"until":0}`, `"until":0,"needs_unlock":true,"needs_unlock":false}`, 1),
		strings.Replace(good, `"until":0}`, `"until":0,"needs_unlock":false}`, 1),
		strings.Replace(good, `"until":0}`, `"until":0, "needs_unlock":true}`, 1),
		strings.Replace(good, `"until":9},`, `"until":9,"where":"10.20.1.0/24:22,443"},`, 1),
		// The one that needs a code before the open one on its network.
		`{"grants":[{"where":"10.20.1.0/24:22","until":0,"needs_unlock":true},{"where":"10.20.1.0/24:443","until":0}]}`,
		`{"grants":[{"where":"10.20.1.0/24:22","until":0,"needs_unlock":true},{"where":"10.20.1.0/24:443","until":0,"needs_unlock":true}]}`,
		// Out of order, and one network twice.
		`{"grants":[{"where":"10.20.2.5:445","until":0},{"where":"10.20.1.0/24:22","until":0}]}`,
		`{"grants":[{"where":"10.20.0.53:53/udp","until":0},{"where":"10.20.1.0/24:22","until":0}]}`,
		`{"grants":[{"where":"10.20.2.5:445","until":0},{"where":"10.20.2.5:446","until":0}]}`,
		`{"grants":[{"where":"10.20.2.5:445"}],"grants":null}`,
		good + strings.Repeat(" ", maxSent),
	} {
		l := newReachLab(t)
		_ = l.s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Grants).Put([]byte(l.laptop.ID), []byte(bad)) })
		if err := l.s.View(func(tx *bolt.Tx) error { _, err := Sent(tx); return err }); !errors.Is(err, ErrSentRecord) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	l := newReachLab(t)
	for key, why := range map[string]string{l.laptop.ID: "", strings.Repeat("c", 32): "a record for no device", "short": "a key Borte never writes"} {
		_ = l.s.Update(func(tx *bolt.Tx) error {
			_ = tx.Bucket(store.Grants).Delete([]byte(l.laptop.ID))
			return tx.Bucket(store.Grants).Put([]byte(key), []byte(good))
		})
		err := l.s.View(func(tx *bolt.Tx) error { _, err := Sent(tx); return err })
		if why == "" && err != nil || why != "" && !errors.Is(err, ErrSentRecord) {
			t.Fatalf("%s: %v", why, err)
		}
		_ = l.s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Grants).Delete([]byte(key)) })
	}
}

func TestDiffTakesBackFirstAndSendsWhatChanged(t *testing.T) {
	web := grant(t, "10.20.1.0/24:22,443", 0)
	webLater := grant(t, "10.20.1.0/24:22,443", 9)
	webMore := grant(t, "10.20.1.0/24:22,80,443", 0)
	webUDP := grant(t, "10.20.1.0/24:53/udp", 0)
	webLocked := web
	webLocked.NeedsUnlock = true
	files := grant(t, "10.20.2.5:445", 0)
	for _, c := range []struct {
		name          string
		sent, want    []Grant
		revoke, grant []Grant
	}{
		{"nothing", nil, nil, nil, nil},
		{"the same", []Grant{web, files}, []Grant{web, files}, nil, nil},
		{"a new one", []Grant{web}, []Grant{web, files}, nil, []Grant{files}},
		{"one gone", []Grant{web, files}, []Grant{files}, []Grant{web}, nil},
		{"all gone", []Grant{web, files}, []Grant{}, []Grant{web, files}, nil},
		// A changed grant replaces the old one whole: nothing to take back.
		{"another end", []Grant{web}, []Grant{webLater}, nil, []Grant{webLater}},
		{"more ports", []Grant{web}, []Grant{webMore}, nil, []Grant{webMore}},
		// UDP on the same network is another grant.
		{"another protocol", []Grant{web}, []Grant{webUDP}, []Grant{web}, []Grant{webUDP}},
		// So is the same network behind a code: the open one is taken back first.
		{"behind a code now", []Grant{web}, []Grant{webLocked}, []Grant{web}, []Grant{webLocked}},
		{"always open now", []Grant{webLocked}, []Grant{web}, []Grant{webLocked}, []Grant{web}},
		{"both kinds", []Grant{web}, []Grant{web, webLocked}, nil, []Grant{webLocked}},
	} {
		revoke, grant := Diff(Holding{Grants: c.sent}, Holding{Grants: c.want})
		if said(revoke.Grants) != said(c.revoke) || said(grant.Grants) != said(c.grant) || len(revoke.Web)+len(grant.Web) != 0 {
			t.Fatalf("%s: revoke %q, grant %q", c.name, said(revoke.Grants), said(grant.Grants))
		}
	}
	// A web place is one by its ID: another end is sent over the old one.
	a, b, later := WebGrant{placeA, 0}, WebGrant{placeB, 0}, WebGrant{placeA, 9}
	for _, c := range []struct{ sent, want, revoke, grant []WebGrant }{
		{nil, nil, nil, nil},
		{[]WebGrant{a, b}, []WebGrant{a, b}, nil, nil},
		{nil, []WebGrant{a}, nil, []WebGrant{a}},
		{[]WebGrant{a, b}, []WebGrant{b}, []WebGrant{a}, nil},
		{[]WebGrant{a}, []WebGrant{later}, nil, []WebGrant{later}},
		{[]WebGrant{a}, []WebGrant{b}, []WebGrant{a}, []WebGrant{b}},
	} {
		revoke, grant := Diff(Holding{Web: c.sent}, Holding{Web: c.want})
		if !slices.Equal(revoke.Web, c.revoke) || !slices.Equal(grant.Web, c.grant) || revoke.Empty() != (len(c.revoke) == 0) || grant.Empty() != (len(c.grant) == 0) {
			t.Fatalf("%v to %v: revoke %v, grant %v", c.sent, c.want, revoke, grant)
		}
	}
}

// TestReachLocksWhatNoGroupKeepsOpen: a place needs a code unless one of the
// person's groups keeps it always open, so groups add up. The window is the
// shortest among the groups that give the person a place needing a code: a
// group whose only such place another group keeps open does not shorten it
// (ADR 0010).
func TestReachLocksWhatNoGroupKeepsOpen(t *testing.T) {
	l := newReachLab(t)
	set := func(g Group, window time.Duration, open ...string) {
		t.Helper()
		ids := make([]string, 0, len(open))
		for _, n := range open {
			ids = append(ids, l.places[n])
		}
		if err := l.s.Update(func(tx *bolt.Tx) error {
			_, _, _, err := ChangeGroup(tx, g.ID, Opening{Name: g.Name, Places: g.Places, AlwaysOpen: ids, Window: window,
				People: []string{l.rauf.ID}})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	scopes := func() (reached, all map[string]Scope) {
		t.Helper()
		ceil, _ := ceiling.Parse([]byte(wide))
		if err := l.s.View(func(tx *bolt.Tx) error {
			var err error
			if reached, err = Reached(tx, ceil, now); err != nil {
				return err
			}
			all, err = Scopes(tx, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return reached, all
	}
	ids := func(names ...string) []string {
		out := []string{}
		for _, n := range names {
			out = append(out, l.places[n])
		}
		slices.Sort(out)
		return out
	}
	end := strconv.FormatInt(now.Unix()+3600, 10)

	// Finance keeps Files open, Everyone keeps Git and Git6 open: Web, which
	// both open, DNS and Wiki need a code.
	set(l.finance, 4*time.Hour, "Files")
	set(l.everyone, time.Hour, "Git", "Git6")
	got, err := reach(t, l.s, wide, now)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"10.20.1.0/24:22 until " + end,
		"10.20.1.0/24:80,443 until " + end + " needing a code",
		"10.20.2.5:445 until " + end,
		"10.20.3.0/24:8080 until " + end + " needing a code",
		"10.20.0.53:53/udp until " + end + " needing a code",
	}, "\n")
	if said(got[l.laptop.ID]) != want {
		t.Fatalf("the laptop reaches\n%s\nnot\n%s", said(got[l.laptop.ID]), want)
	}
	if said(got[l.phone.ID]) != "[fd00:20::/64]:22 until "+end {
		t.Fatalf("the phone reaches %q", said(got[l.phone.ID]))
	}
	reached, all := scopes()
	laptop := reached[l.laptop.ID]
	if !slices.Equal(laptop.Open, ids("Files", "Git")) || laptop.Window != time.Hour {
		t.Fatalf("the laptop: open %v, window %v; want Files and Git, an hour", laptop.Open, laptop.Window)
	}
	// The phone reaches Git6 alone, which is open, so it has no window; its
	// scope by every place has Everyone's.
	if phone := reached[l.phone.ID]; !slices.Equal(phone.Open, ids("Git6")) || phone.Window != 0 {
		t.Fatalf("the phone reaches %+v", phone)
	}
	if phone := all[l.phone.ID]; !slices.Equal(phone.Open, ids("Files", "Git", "Git6")) || phone.Window != time.Hour {
		t.Fatalf("the phone's scope %+v", phone)
	}

	// Everyone now keeps Web and Wiki open too. Web is open for Rauf, though
	// Finance does not keep it open, and Everyone gives him nothing needing
	// a code, so its hour no longer counts: the window is Finance's.
	set(l.everyone, time.Hour, "Git", "Git6", "Web", "Wiki")
	got, err = reach(t, l.s, wide, now)
	if err != nil {
		t.Fatal(err)
	}
	want = strings.Join([]string{
		"10.20.1.0/24:22,80,443 until " + end,
		"10.20.2.5:445 until " + end,
		"10.20.3.0/24:8080 until " + end,
		"10.20.0.53:53/udp until " + end + " needing a code",
	}, "\n")
	if said(got[l.laptop.ID]) != want {
		t.Fatalf("the laptop reaches\n%s\nnot\n%s", said(got[l.laptop.ID]), want)
	}
	if reached, _ = scopes(); reached[l.laptop.ID].Window != 4*time.Hour {
		t.Fatalf("the window is %v, want Finance's four hours", reached[l.laptop.ID].Window)
	}

	// With every place open, nothing needs a code and there is no window.
	set(l.finance, 4*time.Hour, "Files", "Web", "DNS")
	if reached, _ = scopes(); reached[l.laptop.ID].Window != 0 || len(reached[l.laptop.ID].Open) != 5 {
		t.Fatalf("%+v", reached[l.laptop.ID])
	}
	got, _ = reach(t, l.s, wide, now)
	if strings.Contains(said(got[l.laptop.ID]), "code") {
		t.Fatalf("a grant needs a code with every place open:\n%s", said(got[l.laptop.ID]))
	}
}

// webPlace keeps a web place on the reach lab's store.
func (l reachLab) webPlace(t *testing.T, label, at string) string {
	t.Helper()
	c, err := ceiling.Parse([]byte(wide))
	if err != nil {
		t.Fatal(err)
	}
	app, err := places.ParseApp(at)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if err := l.s.Update(func(tx *bolt.Tx) error {
		p, err := places.AddWeb(tx, c, "The "+label, places.Web{Label: label, App: app}, "i-globe", now)
		id = p.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// A group opens a web place to its people's devices by the place's ID
// alone, until their access ends: no grant gives a device its app's
// address, of either family. It needs a code whatever else is open, so an
// unlock has a window for it, and a change that opens it widens.
func TestNoGrantReachesAWebPlacesApp(t *testing.T) {
	l := newReachLab(t)
	before, err := reach(t, l.s, wide, now)
	if err != nil {
		t.Fatal(err)
	}
	scopes := func(f func(*bolt.Tx) (map[string]Scope, error)) map[string]Scope {
		t.Helper()
		var out map[string]Scope
		if err := l.s.View(func(tx *bolt.Tx) error { var err error; out, err = f(tx); return err }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	all := func(tx *bolt.Tx) (map[string]Scope, error) { return Scopes(tx, now) }
	narrow := scopes(all)
	// erp's app is one of IPv4, erp6's of IPv6; each device reaches both.
	web := []string{l.webPlace(t, "erp", "http://10.20.9.9:8069"), l.webPlace(t, "erp6", "http://[fd00:20::9]:443")}
	slices.Sort(web)
	if _, err := addGroup(l.s, Opening{Name: "ERP", Window: 4 * time.Hour, Places: web, People: []string{l.rauf.ID}}); err != nil {
		t.Fatal(err)
	}
	held, err := holdings(t, l.s, wide, now)
	if err != nil {
		t.Fatal(err)
	}
	end := now.Unix() + 3600
	for _, d := range []Device{l.laptop, l.phone} {
		if said(held[d.ID].Grants) != said(before[d.ID]) {
			t.Errorf("%s was granted %s", d.Name, said(held[d.ID].Grants))
		}
		if !slices.Equal(held[d.ID].Web, []WebGrant{{web[0], end}, {web[1], end}}) {
			t.Errorf("borte-proxy may open %v for %s", held[d.ID].Web, d.Name)
		}
	}
	if h, ok := held[l.unknown.ID]; !ok || !h.Empty() {
		t.Errorf("a device no one holds reaches %v", h)
	}
	after := scopes(all)
	c, err := ceiling.Parse([]byte(wide))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []map[string]Scope{after, scopes(func(tx *bolt.Tx) (map[string]Scope, error) { return Reached(tx, c, now) })} {
		for _, d := range []Device{l.laptop, l.phone} {
			for _, id := range web {
				if !slices.Contains(s[d.ID].Places, id) || slices.Contains(s[d.ID].Open, id) {
					t.Errorf("%s is not said to reach a web place with a code: %+v", d.Name, s[d.ID])
				}
			}
			if s[d.ID].Window != 4*time.Hour {
				t.Errorf("%s's unlock lasts %v", d.Name, s[d.ID].Window)
			}
		}
	}
	if w := Widened(narrow, after); len(w) != 2 {
		t.Errorf("opening a web place widened %v", w)
	}
	// Once Rauf's access ends, so does it.
	if held, err = holdings(t, l.s, wide, now.Add(time.Hour)); err != nil || !held[l.laptop.ID].Empty() || !held[l.phone.ID].Empty() {
		t.Errorf("after the end: %v, %v", held, err)
	}
	// A ceiling that no longer covers an app takes its place from everyone.
	narrower := strings.Replace(wide, "allow fd00:20::/48 tcp 22,443\n", "", 1)
	if held, err = holdings(t, l.s, narrower, now); err != nil {
		t.Fatal(err)
	}
	for _, g := range held[l.laptop.ID].Web {
		if g.Place == l.placeNamed(t, "The erp6") {
			t.Error("a web place outside the ceiling is still opened")
		}
	}
	if len(held[l.laptop.ID].Web) != 1 || len(held[l.phone.ID].Web) != 1 {
		t.Errorf("under a narrower ceiling: %v", held)
	}
}

func (l reachLab) placeNamed(t *testing.T, name string) string {
	t.Helper()
	var id string
	if err := l.s.View(func(tx *bolt.Tx) error {
		all, err := places.List(tx)
		for _, p := range all {
			if p.Name == name {
				id = p.ID
			}
		}
		return err
	}); err != nil || id == "" {
		t.Fatalf("no place is named %s: %v", name, err)
	}
	return id
}

// borte-netd opens a web place only inside an unlock window, so no group
// may keep one always open, and a store that says one does is damaged.
func TestNoGroupKeepsAWebPlaceOpen(t *testing.T) {
	l := newReachLab(t)
	web := l.webPlace(t, "erp", "http://10.20.9.9:8069")
	places := []string{l.places["Git"], web}
	for _, open := range [][]string{{web}, places} {
		o := Opening{Name: "ERP", Window: DefaultWindow, Places: places, AlwaysOpen: open}
		if _, err := addGroup(l.s, o); !errors.Is(err, ErrAlwaysOpen) {
			t.Fatalf("a group keeps a web place open: %v", err)
		}
		if err := l.s.Update(func(tx *bolt.Tx) error { _, _, _, err := ChangeGroup(tx, l.finance.ID, o); return err }); !errors.Is(err, ErrAlwaysOpen) {
			t.Fatalf("a group was made to keep a web place open: %v", err)
		}
	}
	if err := l.s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(store.Groups).Put([]byte(l.everyone.ID), []byte(`{"name":"Everyone","places":["`+web+`"],"always_open":["`+web+`"],"window_hours":10,"added":1800000000}`))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := holdings(t, l.s, wide, now); !errors.Is(err, ErrRecord) {
		t.Fatalf("a damaged group was read: %v", err)
	}
}
