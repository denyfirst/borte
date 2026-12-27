package store_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

func all(_, _, v []byte) ([]byte, error) { return v, nil }

// copied reads a copy into one line for each bucket and record.
func copied(r io.Reader) (out []string, err error) {
	err = store.ReadCopy(r, func(b []byte) error {
		out = append(out, "bucket "+string(b))
		return nil
	}, func(b, k, v []byte) error {
		out = append(out, fmt.Sprintf("%s %q=%q", b, k, v))
		return nil
	})
	return out, err
}

// seen is the same from the database itself.
func seen(t *testing.T, s *store.Store) (out []string) {
	t.Helper()
	if err := s.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			out = append(out, "bucket "+string(name))
			return b.ForEach(func(k, v []byte) error {
				out = append(out, fmt.Sprintf("%s %q=%q", name, k, v))
				return nil
			})
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func filled(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	put := func(b []byte, k, v string) func(*bolt.Tx) error {
		return func(tx *bolt.Tx) error { return tx.Bucket(b).Put([]byte(k), []byte(v)) }
	}
	for _, f := range []func(*bolt.Tx) error{
		put(store.People, "p1", "Leyla"), put(store.People, "p2", ""), put(store.Places, "a\x00b", strings.Repeat("x", 100_000)),
		put(store.Codes, "gone", "a secret that was deleted"),
		func(tx *bolt.Tx) error { return tx.Bucket(store.Codes).Delete([]byte("gone")) },
	} {
		if err := s.Update(f); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestACopyHoldsWhatTheStoreHoldsAndNothingDeleted(t *testing.T) {
	s := filled(t)
	var b bytes.Buffer
	if err := s.View(func(tx *bolt.Tx) error { return store.WriteCopy(tx, &b, all) }); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b.Bytes(), []byte("deleted")) {
		t.Error("the copy holds a record that was deleted")
	}
	got, err := copied(&b)
	if err != nil {
		t.Fatal(err)
	}
	if want := seen(t, s); !slices.Equal(got, want) || len(want) < 15 {
		t.Fatalf("the copy holds %d lines, the store %d", len(got), len(want))
	}
}

func TestACopyKeepsOnlyWhatItIsToldTo(t *testing.T) {
	s := filled(t)
	var b bytes.Buffer
	if err := s.View(func(tx *bolt.Tx) error {
		return store.WriteCopy(tx, &b, func(bucket, k, v []byte) ([]byte, error) {
			switch {
			case bytes.Equal(bucket, store.Places):
				return nil, nil
			case string(k) == "p1":
				return []byte("someone"), nil
			}
			return v, nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	got, err := copied(&b)
	if err != nil || !slices.Contains(got, "bucket places") || !slices.Contains(got, `people "p1"="someone"`) || !slices.Contains(got, `people "p2"=""`) {
		t.Fatalf("%q, %v", got, err)
	}
	if slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "places ") }) {
		t.Error("a record left out is in the copy")
	}
}

func TestACopyThatCannotBeMadeSaysSo(t *testing.T) {
	s := filled(t)
	no := errors.New("no")
	view := func(w io.Writer, keep func(b, k, v []byte) ([]byte, error)) error {
		return s.View(func(tx *bolt.Tx) error { return store.WriteCopy(tx, w, keep) })
	}
	if err := view(io.Discard, func(_, _, _ []byte) ([]byte, error) { return nil, no }); !errors.Is(err, no) {
		t.Errorf("keep's error: %v", err)
	}
	if err := view(brokenDisk{}, all); !errors.Is(err, errBroken) {
		t.Errorf("a broken disk: %v", err)
	}
	var whole bytes.Buffer
	if err := view(&whole, all); err != nil {
		t.Fatal(err)
	}
	if err := view(&fullDisk{whole.Len() - 1}, all); !errors.Is(err, errBroken) {
		t.Errorf("a disk full at the last byte: %v", err)
	}
	if err := view(io.Discard, func(_, _, _ []byte) ([]byte, error) { return make([]byte, 1<<20+1), nil }); !errors.Is(err, store.ErrCopy) {
		t.Errorf("a record too large to read back: %v", err)
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		_, err := tx.Bucket(store.People).CreateBucket([]byte("inside"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := view(io.Discard, all); !errors.Is(err, store.ErrCopy) {
		t.Errorf("a bucket inside a bucket: %v", err)
	}
}

type brokenDisk struct{}

var errBroken = errors.New("the disk said no")

func (brokenDisk) Write([]byte) (int, error) { return 0, errBroken }

// fullDisk takes that many bytes.
type fullDisk struct{ left int }

func (d *fullDisk) Write(p []byte) (int, error) {
	n := min(len(p), d.left)
	d.left -= n
	if n < len(p) {
		return n, errBroken
	}
	return n, nil
}

// written is a copy by hand: B is a bucket, R a record of it.
func written(parts ...string) string {
	out := "borte store 1\n"
	for _, p := range parts {
		kind, rest, _ := strings.Cut(p, " ")
		switch kind {
		case "B":
			out += "B" + string(rune(len(rest))) + rest
		case "R":
			k, v, _ := strings.Cut(rest, "=")
			out += "R\x00" + string(rune(len(k))) + "\x00\x00\x00" + string(rune(len(v))) + k + v
		default:
			out += p
		}
	}
	return out
}

func TestACopyIsReadOnlyAsItWasWritten(t *testing.T) {
	good := written("B admins", "R a=1", "R b=", "B meta", "R a=2", "E")
	if got, err := copied(strings.NewReader(good)); err != nil || len(got) != 5 {
		t.Fatalf("%q, %v", got, err)
	}
	for n := range len(good) {
		if _, err := copied(strings.NewReader(good[:n])); !errors.Is(err, store.ErrCopy) {
			t.Fatalf("its first %d bytes: %v", n, err)
		}
	}
	for name, text := range map[string]string{
		"another version":      strings.Replace(good, "store 1", "store 2", 1),
		"something after":      good + "E",
		"no bucket first":      written("R a=1", "E"),
		"a bucket twice":       written("B meta", "B meta", "E"),
		"buckets out of order": written("B meta", "B admins", "E"),
		"a bucket of no name":  written("B ", "E"),
		"a key twice":          written("B meta", "R a=1", "R a=2", "E"),
		"keys out of order":    written("B meta", "R b=1", "R a=2", "E"),
		"a key of no letters":  written("B meta", "R =1", "E"),
		"an unknown mark":      written("B meta", "X", "E"),
		"a key too long":       written("B meta") + "R\x04\x01\x00\x00\x00\x00" + strings.Repeat("a", 1025) + "E",
		"a value too long":     written("B meta") + "R\x00\x01\x00\x10\x00\x01a" + strings.Repeat("a", 1<<20+1) + "E",
	} {
		if _, err := copied(strings.NewReader(text)); !errors.Is(err, store.ErrCopy) {
			t.Errorf("%s: %v", name, err)
		}
	}
	no := errors.New("no")
	if err := store.ReadCopy(strings.NewReader(good), func([]byte) error { return no }, nil); !errors.Is(err, no) {
		t.Errorf("the bucket's reader's error: %v", err)
	}
	if err := store.ReadCopy(strings.NewReader(good), func([]byte) error { return nil }, func(_, _, _ []byte) error { return no }); !errors.Is(err, no) {
		t.Errorf("the record's reader's error: %v", err)
	}
}

// Whatever is read is written again the same: a copy has one form.
func FuzzReadStoreCopy(f *testing.F) {
	f.Add([]byte(written("B admins", "R a=1", "R b=", "B meta", "R a=2", "E")))
	f.Add([]byte(written("E")))
	f.Fuzz(func(t *testing.T, b []byte) {
		out := []byte("borte store 1\n")
		err := store.ReadCopy(bytes.NewReader(b), func(name []byte) error {
			out = append(append(out, 'B', byte(len(name))), name...)
			return nil
		}, func(_, k, v []byte) error {
			out = append(out, 'R', byte(len(k)>>8), byte(len(k)), byte(len(v)>>24), byte(len(v)>>16), byte(len(v)>>8), byte(len(v)))
			out = append(append(out, k...), v...)
			return nil
		})
		if err == nil && !bytes.Equal(append(out, 'E'), b) {
			t.Fatal("a copy was read from a form WriteCopy does not write")
		}
	})
}

// Read back, a copy is the same store again, whatever number of transactions
// it took.
func TestAStoreIsMadeAgainFromItsCopy(t *testing.T) {
	s := filled(t)
	big := strings.Repeat("y", 1<<20) // the largest value a copy takes
	if err := s.Update(func(tx *bolt.Tx) error {
		for i := range 20 { // more than two transactions of FromCopy's
			if err := tx.Bucket(store.Groups).Put([]byte{'g', byte('a' + i)}, []byte(big)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := s.View(func(tx *bolt.Tx) error { return store.WriteCopy(tx, &b, all) }); err != nil {
		t.Fatal(err)
	}
	dir := storetest.Dir(t)
	back, err := store.FromCopy(dir, bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := seen(t, back), seen(t, s); !slices.Equal(got, want) || back.From() != store.SchemaVersion {
		t.Errorf("%d lines came back of %d", len(got), len(want))
	}
	if err := back.Close(); err != nil {
		t.Fatal(err)
	}
	// It never goes over a store that is there.
	if _, err := store.FromCopy(dir, bytes.NewReader(b.Bytes())); !errors.Is(err, fs.ErrExist) {
		t.Errorf("over a store: %v", err)
	}
}

func TestACopyOfAnotherShapeMakesNoStore(t *testing.T) {
	for name, text := range map[string]string{
		"half a copy":        written("B admins", "R a=1"),
		"no copy":            "PK\x03\x04",
		"an unknown bucket":  written("B meta", "R schema=\x00\x00\x00\x06", "B strangers", "E"),
		"a later schema":     written("B meta", "R schema=\x00\x00\x00\x63", "E"),
		"nothing but a head": written("B meta", "E"),
	} {
		if s, err := store.FromCopy(storetest.Dir(t), strings.NewReader(text)); err == nil || s != nil {
			t.Errorf("%s became a store", name)
		}
	}
}
