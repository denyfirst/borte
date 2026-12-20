package store

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store/storetest"
)

var (
	groupA  = strings.Repeat("a", 32)
	groupB  = strings.Repeat("b", 32)
	placeC  = strings.Repeat("c", 32)
	placeD  = strings.Repeat("d", 32)
	personE = strings.Repeat("e", 32)
)

// version1 writes a file as version 1 left it, holding the groups given as
// version 1 wrote them, a person and an audit record, and returns its
// directory.
func version1(t *testing.T, groups map[string]string) string {
	t.Helper()
	dir := storetest.Dir(t)
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, b := range known {
			if since(b) > 1 {
				continue
			}
			if _, err := tx.CreateBucket(b); err != nil {
				return err
			}
		}
		for k, v := range groups {
			if err := tx.Bucket(Groups).Put([]byte(k), []byte(v)); err != nil {
				return err
			}
		}
		return errors.Join(
			tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 1)),
			tx.Bucket(People).Put([]byte(personE), []byte(person1)),
			tx.Bucket(Audit).Put([]byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte("a record")),
		)
	}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// person1 is a person in groupA, as versions 1 and 2 both write one.
var person1 = `{"name":"Rauf","email":"","groups":["` + groupA + `"],"until":0,"added":1800000000}`

// read returns what the file in dir holds, opened as bbolt alone: its
// schema, and each bucket's records.
func read(t *testing.T, dir string) (uint32, map[string]map[string]string) {
	t.Helper()
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var schema uint32
	all := map[string]map[string]string{}
	_ = db.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(Meta).Get(keySchema); len(v) == 4 {
			schema = binary.BigEndian.Uint32(v)
		}
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			all[string(name)] = map[string]string{}
			return b.ForEach(func(k, v []byte) error { all[string(name)][string(k)] = string(v); return nil })
		})
	})
	return schema, all
}

// A version 1 file converts whole as it opens: every group gets the default
// window and keeps every place it opens always open, so no grant changes;
// nothing else changes, and the file says this version, with empty buckets
// for codes and passkeys.
func TestOpenConvertsAVersion1FileWhole(t *testing.T) {
	dir := version1(t, map[string]string{
		groupA: `{"name":"Finance","places":["` + placeC + `","` + placeD + `"],"added":1800000000}`,
		groupB: `{"name":"Front desk \u0026 \"guests\"","places":[],"added":1800000001}`,
	})
	_, before := read(t, dir)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.From() != 1 {
		t.Errorf("found version %d", s.From())
	}
	_ = s.Close()
	schema, after := read(t, dir)
	if schema != SchemaVersion {
		t.Fatalf("schema %d after the conversion", schema)
	}
	for _, b := range []string{"codes", "passkeys", "passkey_handles"} {
		if got, ok := after[b]; !ok || len(got) != 0 {
			t.Fatalf("the %s bucket: %v, %v", b, got, ok)
		}
	}
	want := map[string]string{
		groupA: `{"name":"Finance","places":["` + placeC + `","` + placeD + `"],"always_open":["` + placeC + `","` + placeD + `"],"window_hours":10,"added":1800000000}`,
		groupB: `{"name":"Front desk \u0026 \"guests\"","places":[],"always_open":[],"window_hours":10,"added":1800000001}`,
	}
	for k, v := range want {
		if after["groups"][k] != v {
			t.Errorf("group %s:\n got %s\nwant %s", k[:4], after["groups"][k], v)
		}
	}
	if len(after["groups"]) != len(want) {
		t.Errorf("%d groups", len(after["groups"]))
	}
	for _, b := range known {
		if string(b) == "groups" || string(b) == "meta" {
			continue
		}
		if len(after[string(b)]) != len(before[string(b)]) {
			t.Errorf("the %s bucket changed", b)
		}
		for k, v := range before[string(b)] {
			if after[string(b)][k] != v {
				t.Errorf("the %s bucket's %q changed", b, k)
			}
		}
	}
	// Opened again, it is version 2 already and nothing changes.
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.From() != SchemaVersion {
		t.Errorf("found version %d the second time", s.From())
	}
	_ = s.Close()
	if _, again := read(t, dir); again["groups"][groupA] != want[groupA] || again["groups"][groupB] != want[groupB] {
		t.Error("a second opening changed the groups")
	}
	// A new file is this version from the start.
	s, err = Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.From() != SchemaVersion {
		t.Errorf("a new file: version %d", s.From())
	}
}

// A group version 1 did not write stops the conversion, and the file is
// left as it was: version 1, with every record as it was.
func TestAConversionThatFailsLeavesTheFileAsItWas(t *testing.T) {
	good := `{"name":"Finance","places":["` + placeC + `"],"added":1800000000}`
	for _, bad := range []string{
		`{"name":"Ops","places":[],"added":1800000000,"people":[]}`,
		`{"name":"Ops","places":[],"always_open":[],"window_hours":10,"added":1800000000}`,
		`{"name":"Ops","added":1800000000}`,
		`{"places":[],"added":1800000000}`,
		`{"name":"Ops","places":[],"added":"1800000000"}`,
		`{"name":"Ops","places":[],"added":1800000000}{}`,
		`{"name":"Ops","places":[],"added":1800000000`,
		`["Ops"]`,
		`null`,
		``,
	} {
		dir := version1(t, map[string]string{groupA: good, groupB: bad})
		_, before := read(t, dir)
		if s, err := Open(dir); !errors.Is(err, ErrSchema) {
			if s != nil {
				_ = s.Close()
			}
			t.Errorf("%s: opened, %v", bad, err)
			continue
		}
		schema, after := read(t, dir)
		if schema != 1 || after["groups"][groupA] != good || after["groups"][groupB] != bad ||
			after["people"][personE] != before["people"][personE] {
			t.Errorf("%s: the file changed: schema %d, %v", bad, schema, after["groups"])
		}
	}
}

// Every version before this one has its conversion, so no file Borte wrote
// is left behind.
func TestEveryEarlierVersionHasAConversion(t *testing.T) {
	for v := uint32(1); v < SchemaVersion; v++ {
		if conversions[v] == nil {
			t.Errorf("no conversion from version %d", v)
		}
	}
	for v := range conversions {
		if v == 0 || v >= SchemaVersion {
			t.Errorf("a conversion from version %d", v)
		}
	}
}

// A version 2 file gains an empty bucket for people's codes, and nothing
// else changes.
func TestOpenConvertsAVersion2FileWhole(t *testing.T) {
	group := `{"name":"Finance","places":["` + placeC + `"],"always_open":[],"window_hours":4,"added":1800000000}`
	dir := version1(t, nil)
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		return errors.Join(tx.Bucket(Groups).Put([]byte(groupA), []byte(group)), tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 2)))
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	_, before := read(t, dir)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.From() != 2 {
		t.Errorf("found version %d", s.From())
	}
	_ = s.Close()
	schema, after := read(t, dir)
	if schema != SchemaVersion || after["groups"][groupA] != group || after["people"][personE] != before["people"][personE] {
		t.Fatalf("schema %d, %v", schema, after)
	}
	if codes, ok := after["codes"]; !ok || len(codes) != 0 {
		t.Fatalf("the codes bucket: %v, %v", codes, ok)
	}
}

// A version 3 file gains empty buckets for passkeys and their owners'
// handles, and nothing else changes: not a person, a group or a code.
func TestOpenConvertsAVersion3FileWhole(t *testing.T) {
	group := `{"name":"Finance","places":["` + placeC + `"],"always_open":[],"window_hours":4,"added":1800000000}`
	code := `{"key":"c2VhbGVk","set":1800000000}`
	dir := version1(t, nil)
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		codes, err := tx.CreateBucket(Codes)
		if err != nil {
			return err
		}
		return errors.Join(codes.Put([]byte(personE), []byte(code)), tx.Bucket(Groups).Put([]byte(groupA), []byte(group)),
			tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 3)))
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	_, before := read(t, dir)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.From() != 3 {
		t.Errorf("found version %d", s.From())
	}
	_ = s.Close()
	schema, after := read(t, dir)
	if schema != SchemaVersion {
		t.Fatalf("schema %d", schema)
	}
	for _, b := range []string{"passkeys", "passkey_handles"} {
		if got, ok := after[b]; !ok || len(got) != 0 {
			t.Errorf("the %s bucket: %v, %v", b, got, ok)
		}
	}
	for name, records := range before {
		if name == "meta" {
			continue
		}
		if len(after[name]) != len(records) {
			t.Errorf("the %s bucket changed", name)
		}
		for k, v := range records {
			if after[name][k] != v {
				t.Errorf("the %s bucket's %q changed", name, k)
			}
		}
	}
	if after["codes"][personE] != code || after["groups"][groupA] != group {
		t.Error("a code or a group changed")
	}
}

// version4 writes a file as version 4 left it, holding the places given as
// version 4 wrote them, and returns its directory.
func version4(t *testing.T, places map[string]string) string {
	t.Helper()
	dir := version1(t, nil)
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{Codes, Passkeys, PasskeyHandles} {
			if _, err := tx.CreateBucket(b); err != nil {
				return err
			}
		}
		for k, v := range places {
			if err := tx.Bucket(Places).Put([]byte(k), []byte(v)); err != nil {
				return err
			}
		}
		return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 4))
	}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// place4At is a place as version 4 wrote one.
func place4At(name string, proto int, network, ports string) string {
	return `{"name":"` + name + `","proto":` + strconv.Itoa(proto) + `,"network":"` + network + `","ports":` + ports + `,"added":1800000000}`
}

// A version 4 file converts whole: every place gets the icon Borte showed
// for its ports, LDAP the plain one, and its other fields stay byte for
// byte; nothing else in the file changes.
func TestOpenConvertsAVersion4FileWhole(t *testing.T) {
	cases := []struct{ before, icon string }{
		{place4At("Build servers", 6, "10.20.2.0/24", "[[22,22]]"), "i-terminal"},
		{place4At(`Files \u0026 \"scans\"`, 6, "10.20.1.20/32", "[[445,445]]"), "i-folder"},
		{place4At("Intranet", 6, "10.20.1.80/32", "[[80,80],[443,443]]"), "i-globe"},
		{place4At("Git", 6, "10.20.1.90/32", "[[9418,9418]]"), "i-git"},
		{place4At("Directory", 6, "10.20.1.10/32", "[[389,389]]"), "i-places"},
		{place4At("Office DNS", 17, "10.20.0.53/32", "[[53,53]]"), "i-places"},
		{place4At("Shares over UDP", 17, "10.20.1.20/32", "[[445,445]]"), "i-places"},
		{place4At("Apps", 6, "10.20.5.0/24", "[[8000,8100]]"), "i-places"},
		{place4At("Two", 6, "10.20.5.1/32", "[[22,22],[445,445]]"), "i-places"},
		{place4At("Range of one", 6, "fd00:20::5/128", "[[22,22]]"), "i-terminal"},
	}
	in, want := map[string]string{}, map[string]string{}
	for i, c := range cases {
		k := strings.Repeat(string(rune('a'+i)), 32)
		in[k] = c.before
		want[k] = strings.Replace(c.before, `","proto":`, `","icon":"`+c.icon+`","proto":`, 1)
	}
	dir := version4(t, in)
	_, before := read(t, dir)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.From() != 4 {
		t.Errorf("found version %d", s.From())
	}
	_ = s.Close()
	schema, after := read(t, dir)
	if schema != SchemaVersion {
		t.Fatalf("schema %d", schema)
	}
	for k, v := range want {
		if after["places"][k] != v {
			t.Errorf("place %s:\n got %s\nwant %s", k[:4], after["places"][k], v)
		}
	}
	if len(after["places"]) != len(want) {
		t.Errorf("%d places", len(after["places"]))
	}
	for name, records := range before {
		if name == "meta" || name == "places" {
			continue
		}
		if len(after[name]) != len(records) {
			t.Errorf("the %s bucket changed", name)
		}
		for k, v := range records {
			if after[name][k] != v {
				t.Errorf("the %s bucket's %q changed", name, k)
			}
		}
	}
}

// A place version 4 did not write stops the conversion, and the file is
// left as it was: version 4, with every place as it was.
func TestAPlaceVersion4DidNotWriteLeavesTheFileAsItWas(t *testing.T) {
	good := place4At("Git", 6, "10.20.1.90/32", "[[9418,9418]]")
	for _, bad := range []string{
		strings.Replace(good, `"name":"Git",`, `"name":"Git","icon":"i-git",`, 1),
		strings.Replace(good, `"name":"Git",`, ``, 1),
		strings.Replace(good, `"proto":6,`, ``, 1),
		strings.Replace(good, `"proto":6`, `"proto":"6"`, 1),
		strings.Replace(good, `"proto":6`, `"proto":600`, 1),
		strings.Replace(good, `"ports":[[9418,9418]]`, `"ports":"9418"`, 1),
		strings.Replace(good, `"ports":[[9418,9418]]`, `"ports":[[70000,70000]]`, 1),
		strings.Replace(good, `,"added":1800000000`, ``, 1),
		good + `{}`,
		`{"name":"Git"`,
		`null`,
		``,
	} {
		dir := version4(t, map[string]string{placeC: good, placeD: bad})
		if s, err := Open(dir); !errors.Is(err, ErrSchema) {
			if s != nil {
				_ = s.Close()
			}
			t.Errorf("%s: opened, %v", bad, err)
			continue
		}
		schema, after := read(t, dir)
		if schema != 4 || after["places"][placeC] != good || after["places"][placeD] != bad {
			t.Errorf("%s: the file changed: schema %d, %v", bad, schema, after["places"])
		}
	}
}

// A version 5 file keeps every record byte for byte: each place in it is one
// devices connect to, and stays so. It gains an empty bucket for web
// places' apps, and a Borte that knows no web place refuses the file rather
// than fail on one.
func TestOpenConvertsAVersion5FileWhole(t *testing.T) {
	place := `{"name":"Intranet","icon":"i-globe","proto":6,"network":"10.20.1.80/32","ports":[[443,443]],"added":1800000000}`
	dir := version4(t, map[string]string{placeC: place})
	db, err := bolt.Open(filepath.Join(dir, File), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(Meta).Put(keySchema, binary.BigEndian.AppendUint32(nil, 5))
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	_, before := read(t, dir)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.From() != 5 {
		t.Errorf("found version %d", s.From())
	}
	_ = s.Close()
	schema, after := read(t, dir)
	delete(before["meta"], string(keySchema))
	delete(after["meta"], string(keySchema))
	if got, ok := after["backends"]; !ok || len(got) != 0 {
		t.Errorf("the backends bucket: %v, %v", got, ok)
	}
	delete(after, "backends")
	if schema != SchemaVersion || !reflect.DeepEqual(before, after) || after["places"][placeC] != place {
		t.Fatalf("schema %d, %v", schema, after)
	}
}
