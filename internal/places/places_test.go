package places

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/web"
)

var now = time.Unix(1_800_000_000, 0)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func where(t testing.TB, typed string) Where {
	t.Helper()
	w, err := ParseWhere(typed)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func add(t *testing.T, s *store.Store, name, typed string) (Place, error) {
	t.Helper()
	c := mustCeiling(t, office)
	var p Place
	err := s.Update(func(tx *bolt.Tx) error {
		var err error
		w := where(t, typed)
		p, err = Add(tx, c, name, w, Guess(w), now)
		return err
	})
	return p, err
}

func list(t *testing.T, s *store.Store) []Place {
	t.Helper()
	var all []Place
	if err := s.View(func(tx *bolt.Tx) error {
		var err error
		all, err = List(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

func TestAPlaceIsKeptByARandomIDAndListedByName(t *testing.T) {
	s := open(t)
	files, err := add(t, s, "File server", "10.20.1.20:445")
	if err != nil {
		t.Fatal(err)
	}
	if !store.ValidID([]byte(files.ID)) || files.Name != "File server" || files.Where.Typed() != "10.20.1.20:445" || files.Added != now.Unix() {
		t.Fatalf("%+v", files)
	}
	servers, err := add(t, s, "apps", "10.20.2.0/24:22")
	if err != nil {
		t.Fatal(err)
	}
	if servers.ID == files.ID {
		t.Fatal("two places share an ID")
	}
	all := list(t, s)
	// By name in any case: "apps" before "File server".
	if len(all) != 2 || all[0].ID != servers.ID || all[1].ID != files.ID || !all[0].Where.Same(servers.Where) {
		t.Fatalf("%+v", all)
	}
	var got Place
	_ = s.View(func(tx *bolt.Tx) error { got, err = ByID(tx, servers.ID); return err })
	if err != nil || got.Name != "apps" || !got.Where.Same(servers.Where) {
		t.Fatalf("%+v %v", got, err)
	}
	// The record holds exactly the place, and nothing that came with it.
	var stored map[string]any
	_ = s.View(func(tx *bolt.Tx) error { return json.Unmarshal(tx.Bucket(store.Places).Get([]byte(files.ID)), &stored) })
	if len(stored) != 6 || stored["network"] != "10.20.1.20/32" || stored["proto"] != float64(6) || stored["icon"] != "i-folder" {
		t.Fatalf("%v", stored)
	}
}

func TestAddRefusesWhatCannotBeAPlace(t *testing.T) {
	s := open(t)
	if _, err := add(t, s, "File server", "10.20.1.20:445"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, typed string
		err         error
		say         string
	}{
		{"FILE SERVER", "10.20.1.21:445", ErrTaken, ""},
		{"Files", "10.20.1.20:445", ErrSame, "File server is there already."},
		{"Remote desktops", "10.20.3.0/24:3389", ErrOutside, "Outside the ceiling: root allowed TCP 22, 80, 443, 445 and 631 on 10.20.0.0/16, not 3389. Ask root to widen it on the server."},
		{"", "10.20.1.22:445", ErrName, ""},
		{" Files", "10.20.1.22:445", ErrName, ""},
		{"Files\n", "10.20.1.22:445", ErrName, ""},
		{"Fi\u202eles", "10.20.1.22:445", ErrName, ""},
		{strings.Repeat("x", 65), "10.20.1.22:445", ErrName, ""},
		{"Code 123456", "10.20.1.22:445", ErrName, ""},
		{"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "10.20.1.22:445", ErrName, ""},
	} {
		_, err := add(t, s, tc.name, tc.typed)
		if !errors.Is(err, tc.err) || tc.say != "" && Say(err) != tc.say {
			t.Fatalf("%q at %q: %v", tc.name, tc.typed, err)
		}
	}
	// A place that is not one ParseWhere returns, or a clock before 1970,
	// is refused outright.
	c := mustCeiling(t, office)
	for _, w := range []Where{{}, {Proto: 6, Network: where(t, "10.20.1.30:22").Network}, {Proto: 1, Network: where(t, "10.20.1.30:22").Network, Ports: ports(22, 22)},
		{Proto: 6, Network: where(t, "10.20.1.30:22").Network, Ports: ports(22, 22, 23, 23)}, {Proto: 6, Network: where(t, "10.20.1.30:22").Network, Ports: ports(30, 20)}} {
		if err := s.Update(func(tx *bolt.Tx) error { _, err := Add(tx, c, "Shell", w, "i-terminal", now); return err }); !errors.Is(err, ErrInput) {
			t.Fatalf("%+v: %v", w, err)
		}
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		_, err := Add(tx, c, "Shell", where(t, "10.20.1.30:22"), "i-terminal", time.Unix(0, 0))
		return err
	}); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	if len(list(t, s)) != 1 {
		t.Fatal("a refused place was kept")
	}
}

func TestBorteKeepsAtMost256Places(t *testing.T) {
	s := open(t)
	for i := range MaxPlaces {
		if _, err := add(t, s, fmt.Sprintf("Server %d", i), fmt.Sprintf("10.20.%d.%d:22", i/200, i%200+1)); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := add(t, s, "One more", "10.20.9.9:22"); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
}

func TestRemoveTakesOnlyThatPlace(t *testing.T) {
	s := open(t)
	files, _ := add(t, s, "File server", "10.20.1.20:445")
	printer, _ := add(t, s, "Printer", "10.20.1.40:631")
	var gone Place
	if err := s.Update(func(tx *bolt.Tx) error { var err error; gone, err = Remove(tx, files.ID); return err }); err != nil || gone.Name != "File server" {
		t.Fatal(gone, err)
	}
	if all := list(t, s); len(all) != 1 || all[0].ID != printer.ID {
		t.Fatalf("%+v", all)
	}
	for _, id := range []string{files.ID, "", "x", strings.ToUpper(printer.ID), printer.ID + "0", "../" + printer.ID[3:]} {
		if err := s.Update(func(tx *bolt.Tx) error { _, err := Remove(tx, id); return err }); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	if len(list(t, s)) != 1 {
		t.Fatal("a refused removal removed something")
	}
}

func TestADamagedRecordFailsTheList(t *testing.T) {
	good := `{"name":"File server","icon":"i-folder","proto":6,"network":"10.20.1.20/32","ports":[[445,445]],"added":1800000000}`
	id := strings.Repeat("a", 32)
	// A good record under a key Borte never writes is damage too.
	for _, bad := range []string{
		good,
		strings.Replace(good, `"File server"`, `""`, 1),
		strings.Replace(good, `"icon":"i-folder",`, ``, 1), // as version 4 kept it
		strings.Replace(good, `"i-folder"`, `""`, 1),
		strings.Replace(good, `"i-folder"`, `"i-book"`, 1),
		strings.Replace(good, `"i-folder"`, `"i-lock"`, 1),
		strings.Replace(good, `"i-folder"`, `"I-FOLDER"`, 1),
		strings.Replace(good, `"i-folder"`, `["i-folder"]`, 1),
		strings.Replace(good, `"proto":6`, `"proto":1`, 1),
		strings.Replace(good, `10.20.1.20/32`, `10.20.1.20/24`, 1),
		strings.Replace(good, `10.20.1.20/32`, `127.0.0.1/32`, 1),
		strings.Replace(good, `[[445,445]]`, `[]`, 1),
		strings.Replace(good, `[[445,445]]`, `[[446,445]]`, 1),
		strings.Replace(good, `[[445,445]]`, `[[0,0]]`, 1),
		strings.Replace(good, `[[445,445]]`, `[[445,445],[446,446]]`, 1),
		strings.Replace(good, `"added":1800000000`, `"added":0`, 1),
		strings.Replace(good, `}`, `,"groups":["x"]}`, 1),
		good + `{}`,
		good + strings.Repeat(" ", maxRecord),
		`{"name":"File server"}`,
	} {
		for _, key := range []string{id, "short"} {
			if key == id && bad == good {
				continue
			}
			s := open(t)
			_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Places).Put([]byte(key), []byte(bad)) })
			err := s.View(func(tx *bolt.Tx) error { _, err := List(tx); return err })
			if !errors.Is(err, ErrRecord) {
				t.Fatalf("%s %q: %v", key, bad, err)
			}
		}
	}
	// ByID looks up no key Borte never writes, even where a record lies
	// under one.
	s := open(t)
	_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Places).Put([]byte("short"), []byte(good)) })
	if err := s.View(func(tx *bolt.Tx) error { _, err := ByID(tx, "short"); return err }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// The good record itself reads.
	s = open(t)
	_ = s.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Places).Put([]byte(id), []byte(good)) })
	var all []Place
	if err := s.View(func(tx *bolt.Tx) error { var err error; all, err = List(tx); return err }); err != nil || len(all) != 1 || all[0].Where.Typed() != "10.20.1.20:445" {
		t.Fatal(all, err)
	}
}

func TestPlacesAreSafeAcrossGoroutines(t *testing.T) {
	s := open(t)
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := range 40 {
		wg.Go(func() {
			// Every other one takes a name another goroutine takes too.
			_, err := add(t, s, fmt.Sprintf("Server %d", i/2), fmt.Sprintf("10.20.3.%d:22", i+1))
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	taken := 0
	for err := range errs {
		switch {
		case errors.Is(err, ErrTaken):
			taken++
		case err != nil:
			t.Fatal(err)
		}
	}
	if all := list(t, s); len(all) != 20 || taken != 20 {
		t.Fatalf("%d places, %d refused", len(all), taken)
	}
	// Each name is kept once.
	seen := map[string]bool{}
	for _, p := range list(t, s) {
		if seen[strings.ToLower(p.Name)] {
			t.Fatal(p.Name)
		}
		seen[strings.ToLower(p.Name)] = true
	}
}

// The icons a place may have are ten of Borte's own, each drawn in the
// pages' icons, in the add form's order; Borte's every guess is one of them,
// and the list handed out is a copy.
func TestAPlacesIconIsOneOfBortesOwn(t *testing.T) {
	all := Icons()
	if len(all) != 10 || all[0].ID != "i-globe" || all[9].ID != "i-places" {
		t.Fatalf("%+v", all)
	}
	seen := map[string]bool{}
	for _, i := range all {
		if seen[i.ID] || i.Say == "" || !ValidIcon(i.ID) {
			t.Errorf("%+v", i)
		}
		seen[i.ID] = true
		if !bytes.Contains(web.Icons, []byte(`<symbol id="`+i.ID+`" `)) {
			t.Errorf("%s is not among the pages' icons", i.ID)
		}
	}
	for _, id := range []string{"", "i-book", "i-lock", "i-code", "I-GLOBE", "i-globe ", " i-globe", "i-globe\x00", "globe", "#i-globe"} {
		if ValidIcon(id) {
			t.Errorf("%q is taken", id)
		}
	}
	all[0].ID = "i-lock"
	if !ValidIcon("i-globe") || ValidIcon("i-lock") {
		t.Error("changing the list handed out changed Borte's")
	}
	for p, k := range known {
		if !ValidIcon(k.Icon) {
			t.Errorf("port %v guesses %s", p, k.Icon)
		}
	}
	for ports, icon := range Guesses() {
		if !ValidIcon(icon) || icon == "i-places" {
			t.Errorf("%s guesses %s", ports, icon)
		}
	}
	for typed, want := range map[string]string{
		"10.20.1.30:22": "i-terminal", "10.20.2.0/24:22": "i-terminal", "10.20.1.20:445": "i-folder",
		"10.20.1.80:80,443": "i-globe", "10.20.1.10:389": "i-places", "10.20.0.53:53/udp": "i-places",
		"10.20.1.20:445/udp": "i-places", "10.20.5.0/24:8000-8100": "i-places", "10.20.1.30:22,445": "i-places",
	} {
		if got := Guess(where(t, typed)); got != want {
			t.Errorf("%s: %s, want %s", typed, got, want)
		}
	}
	if g := Guesses(); g["22"] != "i-terminal" || g["80,443"] != "i-globe" || g["389"] != "" || g["53"] != "" {
		t.Errorf("%v", g)
	}
}

// Add keeps only one of Borte's icons, and a refused icon keeps nothing.
func TestAddTakesOnlyOneOfBortesIcons(t *testing.T) {
	s := open(t)
	c := mustCeiling(t, office)
	w := where(t, "10.20.1.20:445")
	for _, icon := range []string{"", "i-book", "i-lock", "I-FOLDER", "i-folder ", strings.Repeat("i", 4096)} {
		err := s.Update(func(tx *bolt.Tx) error { _, err := Add(tx, c, "File server", w, icon, now); return err })
		if !errors.Is(err, ErrIcon) {
			t.Fatalf("%q: %v", icon, err)
		}
	}
	if all := list(t, s); len(all) != 0 {
		t.Fatalf("a refused icon kept %+v", all)
	}
	var p Place
	if err := s.Update(func(tx *bolt.Tx) error {
		var err error
		p, err = Add(tx, c, "File server", w, "i-database", now)
		return err
	}); err != nil || p.Icon != "i-database" {
		t.Fatal(p, err)
	}
	if all := list(t, s); len(all) != 1 || all[0].Icon != "i-database" {
		t.Fatalf("%+v", all)
	}
}
