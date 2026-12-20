package places

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
)

// borte-netd knows a web place by the first 32 bits of its ID; what is no
// ID has the number no web place has.
func TestAWebPlacesNumberIsTheStartOfItsID(t *testing.T) {
	for id, want := range map[string]uint32{
		"0a1b2c3d" + strings.Repeat("e", 24): 0x0a1b2c3d,
		strings.Repeat("f", 32):              0xffffffff,
		"00000001" + strings.Repeat("0", 24): 1,
		"00000000" + strings.Repeat("f", 24): 0,
		"":                                   0,
		"0a1b2c3d":                           0,
		"0A1B2C3D" + strings.Repeat("e", 24): 0,
		strings.Repeat("z", 32):              0,
	} {
		if n := Number(id); n != want {
			t.Errorf("%q has the number %x", id, n)
		}
	}
}

// A new web place never takes a number borte-netd may already know: another
// one's, one it has not yet taken back, or 0.
func TestANewWebPlaceTakesAFreeNumber(t *testing.T) {
	tail := strings.Repeat("0", 24)
	draws := func(ids ...string) func() (string, error) {
		return func() (string, error) {
			if len(ids) == 0 {
				return "", errors.New("nothing left to draw")
			}
			id := ids[0]
			ids = ids[1:]
			return id, nil
		}
	}
	inUse := map[uint32]bool{1: true, 2: true}
	if id, err := freeID(inUse, draws("00000001"+tail, "00000000"+tail, "00000002"+tail, "00000003"+tail, "00000004"+tail)); err != nil || id != "00000003"+tail {
		t.Fatalf("%s: %v", id, err)
	}
	if _, err := freeID(inUse, draws()); err == nil {
		t.Fatal("a draw that failed gave an ID")
	}
	same := make([]string, maxDraws+1)
	for i := range same {
		same[i] = "00000001" + tail
	}
	if _, err := freeID(inUse, draws(same...)); err == nil || err.Error() != "no free number for a web place" {
		t.Fatalf("numbers that repeat: %v", err)
	}

	// In use are the web places' numbers and those still with borte-netd, not
	// those of places devices connect to.
	s := open(t)
	c := mustCeiling(t, office)
	if err := s.Update(func(tx *bolt.Tx) error {
		where, err := ParseWhere("10.20.1.81:22")
		if err != nil {
			return err
		}
		direct, err := Add(tx, c, "Shell", where, "i-terminal", now)
		if err != nil {
			return err
		}
		kept, err := AddWeb(tx, c, "Wiki", webAt(t, "wiki", "http://10.20.1.81"), "i-globe", now)
		if err != nil {
			return err
		}
		gone, err := AddWeb(tx, c, "Old wiki", webAt(t, "old", "http://10.20.1.82"), "i-globe", now)
		if err != nil {
			return err
		}
		if err := SetBackend(tx, gone); err != nil {
			return err
		}
		if _, err := Remove(tx, gone.ID); err != nil {
			return err
		}
		all, err := List(tx)
		if err != nil {
			return err
		}
		used, err := numbers(tx, all)
		if err != nil {
			return err
		}
		if len(used) != 2 || !used[Number(kept.ID)] || !used[Number(gone.ID)] || used[Number(direct.ID)] {
			t.Errorf("in use: %v", used)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Two web places borte-netd could not tell apart are a damaged store: a
// device given one would open the other. Two places devices connect to may
// share the start of their IDs.
func TestTwoWebPlacesWithOneNumberFailTheList(t *testing.T) {
	web := func(label string) string {
		return `{"name":"` + label + `","icon":"i-globe","web":{"label":"` + label + `","app":"http://10.20.1.81"},"added":1800000000}`
	}
	direct := `{"name":"Shell","icon":"i-terminal","proto":6,"network":"10.20.1.81/32","ports":[[22,22]],"added":1800000000}`
	one, two, zero := "0a1b2c3d"+strings.Repeat("e", 24), "0a1b2c3d"+strings.Repeat("f", 24), strings.Repeat("0", 32)
	for name, c := range map[string]struct {
		put map[string]string
		ok  bool
	}{
		"two web places":      {map[string]string{one: web("wiki"), two: web("docs")}, false},
		"one of them direct":  {map[string]string{one: web("wiki"), two: direct}, true},
		"a web place of 0":    {map[string]string{zero: web("wiki")}, false},
		"a direct place of 0": {map[string]string{zero: direct}, true},
	} {
		s := open(t)
		if err := s.Update(func(tx *bolt.Tx) error {
			for id, v := range c.put {
				if err := tx.Bucket(store.Places).Put([]byte(id), []byte(v)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		err := s.View(func(tx *bolt.Tx) error { _, err := List(tx); return err })
		if c.ok && err != nil || !c.ok && !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBackendsKeepWhatBorteNetdMayHold(t *testing.T) {
	s := open(t)
	c := mustCeiling(t, office)
	read := func() map[string]netip.AddrPort {
		t.Helper()
		var out map[string]netip.AddrPort
		if err := s.View(func(tx *bolt.Tx) error { var err error; out, err = Backends(tx); return err }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if len(read()) != 0 {
		t.Fatal("a new store holds an app")
	}
	var wiki Place
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		if wiki, err = AddWeb(tx, c, "Wiki", webAt(t, "wiki", "http://10.20.1.81:443"), "i-globe", now); err != nil {
			return err
		}
		return SetBackend(tx, wiki)
	}); err != nil {
		t.Fatal(err)
	}
	if got := read(); len(got) != 1 || got[wiki.ID] != netip.MustParseAddrPort("10.20.1.81:443") {
		t.Fatalf("%v", got)
	}
	// It outlives the place, until borte-netd has dropped it.
	if err := s.Update(func(tx *bolt.Tx) error { _, err := Remove(tx, wiki.ID); return err }); err != nil || len(read()) != 1 {
		t.Fatalf("%v: %v", read(), err)
	}
	if err := s.Update(func(tx *bolt.Tx) error { return ForgetBackend(tx, wiki.ID) }); err != nil || len(read()) != 0 {
		t.Fatalf("%v: %v", read(), err)
	}
	// Only a web place has an app borte-netd is told of.
	for name, p := range map[string]Place{"a direct place": {ID: wiki.ID}, "no ID": {Web: wiki.Web}} {
		if err := s.Update(func(tx *bolt.Tx) error { return SetBackend(tx, p) }); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestADamagedBackendFailsTheList(t *testing.T) {
	good := `{"backend":"10.20.1.81:8080"}`
	id := "0a1b2c3d" + strings.Repeat("e", 24)
	for _, c := range []struct{ key, value string }{
		{id, `{}`}, {id, `null`}, {id, `not JSON`}, {id, good + `{}`}, {id, good + " "}, {id, `{"backend":null}`}, {id, `{"backend":""}`},
		{id, `{"backend":"10.20.1.81"}`}, {id, `{"backend":"10.20.1.81:0"}`}, {id, `{"backend":"wiki:80"}`}, {id, `{"Backend":"10.20.1.81:8080"}`},
		{id, `{"backend":"10.20.1.81:8080","more":1}`}, {id, `{"backend":"10.20.1.80:80","backend":"10.20.1.81:8080"}`},
		{id, `{"backend":"[2001:DB8::1]:80"}`}, {id, `{"backend":"[2001:db8::1%` + strings.Repeat("x", maxBackend) + `]:80"}`},
		{"wiki", good}, {strings.Repeat("0", 32), good},
	} {
		s := open(t)
		if err := s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Backends).Put([]byte(c.key), []byte(c.value)) }); err != nil {
			t.Fatal(err)
		}
		if err := s.View(func(tx *bolt.Tx) error { _, err := Backends(tx); return err }); !errors.Is(err, ErrBackend) {
			t.Errorf("%s under %q: %v", c.value, c.key, err)
		}
	}
}

// Adding a web place draws again while the number is another's, or is one
// borte-netd may still hold for a place since removed.
func TestAddingAWebPlaceDrawsAgainForANumberInUse(t *testing.T) {
	tail := strings.Repeat("0", 24)
	var ids []string
	saved := drawID
	drawID = func() (string, error) {
		if len(ids) == 0 {
			return "", errors.New("nothing left to draw")
		}
		id := ids[0]
		ids = ids[1:]
		return id, nil
	}
	t.Cleanup(func() { drawID = saved })
	s := open(t)
	add := func(label string, draws ...string) Place {
		t.Helper()
		ids = draws
		p, err := addWeb(t, s, label, webAt(t, label, "http://10.20.1.81"))
		if err != nil || len(ids) != 0 {
			t.Fatalf("%v, %d IDs left", err, len(ids))
		}
		return p
	}
	gone, kept := add("old", "00000001"+tail), add("wiki", "00000001"+strings.Repeat("f", 24), "00000002"+tail)
	if gone.ID != "00000001"+tail || kept.ID != "00000002"+tail {
		t.Fatalf("%s and %s", gone.ID, kept.ID)
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		if err := SetBackend(tx, gone); err != nil {
			return err
		}
		_, err := Remove(tx, gone.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if p := add("docs", "00000001"+strings.Repeat("e", 24), "00000003"+tail); p.ID != "00000003"+tail {
		t.Fatalf("a removed place's number was taken: %s", p.ID)
	}
	if err := s.Update(func(tx *bolt.Tx) error { return ForgetBackend(tx, gone.ID) }); err != nil {
		t.Fatal(err)
	}
	if p := add("git", "00000001"+strings.Repeat("d", 24)); Number(p.ID) != 1 {
		t.Fatalf("a number borte-netd dropped was not taken: %s", p.ID)
	}
}
