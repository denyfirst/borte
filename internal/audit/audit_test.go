package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func rec(i int) Record {
	return Record{Time: 1764666000 + int64(i), Actor: "Leyla Aliyeva", Device: netip.MustParseAddr("10.77.0.5"),
		Action: "revoke", Outcome: Done, Say: "Leyla Aliyeva revoked Murad's old phone."}
}

func appendN(t *testing.T, s *store.Store, n int) []Record {
	t.Helper()
	var out []Record
	for i := range n {
		if err := s.Update(func(tx *bolt.Tx) error {
			r, err := Append(tx, rec(i))
			out = append(out, r)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func verify(s *store.Store) (c Check) {
	_ = s.View(func(tx *bolt.Tx) error { c = Verify(tx); return nil })
	return c
}

// Records are numbered from 1, each holding the hash of the one before, and
// come back newest first, a page at a time.
func TestAppendChainsRecords(t *testing.T) {
	s := open(t)
	if c := verify(s); !c.Whole || c.Records != 0 {
		t.Fatalf("an empty log: %+v", c)
	}
	rs := appendN(t, s, 5)
	for i, r := range rs {
		if r.Seq != uint64(i+1) || (i > 0 && r.Prev != rs[i-1].Hash) || (i == 0 && r.Prev != [32]byte{}) || r.Hash != r.hash() {
			t.Fatalf("record %d: %+v", i+1, r)
		}
	}
	if c := verify(s); !c.Whole || c.Records != 5 || c.Why != "" {
		t.Fatalf("a whole log: %+v", c)
	}
	_ = s.View(func(tx *bolt.Tx) error {
		for _, p := range []struct {
			before uint64
			limit  int
			want   []uint64
		}{
			{0, 2, []uint64{5, 4}}, {4, 2, []uint64{3, 2}}, {2, 10, []uint64{1}}, {1, 10, nil}, {99, 1, []uint64{5}}, {0, 0, nil},
		} {
			got, err := Newest(tx, p.before, p.limit)
			var seqs []uint64
			for _, r := range got {
				seqs = append(seqs, r.Seq)
			}
			if err != nil || !equal(seqs, p.want) {
				t.Errorf("Newest(%d, %d) = %v, %v; want %v", p.before, p.limit, seqs, err, p.want)
			}
		}
		// And oldest first, from a record on.
		for _, p := range []struct {
			from  uint64
			limit int
			want  []uint64
		}{
			{1, 2, []uint64{1, 2}}, {4, 10, []uint64{4, 5}}, {5, 1, []uint64{5}}, {6, 10, nil}, {0, 2, []uint64{1, 2}}, {3, 0, nil},
		} {
			got, err := From(tx, p.from, p.limit)
			var seqs []uint64
			for _, r := range got {
				seqs = append(seqs, r.Seq)
			}
			if err != nil || !equal(seqs, p.want) {
				t.Errorf("From(%d, %d) = %v, %v; want %v", p.from, p.limit, seqs, err, p.want)
			}
		}
		return nil
	})
}

// Reading oldest first stops at a record that cannot be read, with the
// records before it.
func TestFromStopsAtARecordItCannotRead(t *testing.T) {
	s := open(t)
	appendN(t, s, 4)
	if err := s.Update(func(tx *bolt.Tx) error {
		put(t, tx, key(3), []byte("not a record"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.View(func(tx *bolt.Tx) error {
		got, err := From(tx, 1, 10)
		if !errors.Is(err, ErrRecord) || len(got) != 2 || got[1].Seq != 2 {
			t.Errorf("From over a damaged record: %d records, %v", len(got), err)
		}
		return nil
	})
	// A record kept under another's number is not read as either.
	if err := s.Update(func(tx *bolt.Tx) error {
		put(t, tx, key(3), bytes.Clone(tx.Bucket(store.Audit).Get(key(4))))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.View(func(tx *bolt.Tx) error {
		got, err := From(tx, 3, 10)
		if !errors.Is(err, ErrRecord) || len(got) != 0 {
			t.Errorf("From over a moved record: %d records, %v", len(got), err)
		}
		return nil
	})
}

func equal(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// What the log does not take is refused, and the log stays as it was.
func TestAppendRefusesWhatTheLogDoesNotTake(t *testing.T) {
	s := open(t)
	appendN(t, s, 1)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a, 0x17, 0xc3}, 11)[:32])
	for name, change := range map[string]func(*Record){
		"no time":                 func(r *Record) { r.Time = 0 },
		"an unknown outcome":      func(r *Record) { r.Outcome = 4 },
		"no outcome":              func(r *Record) { r.Outcome = 0 },
		"a capital in the action": func(r *Record) { r.Action = "Revoke" },
		"a space in the action":   func(r *Record) { r.Action = "re voke" },
		"no action":               func(r *Record) { r.Action = "" },
		"a long action":           func(r *Record) { r.Action = strings.Repeat("a", 33) },
		"no actor":                func(r *Record) { r.Actor = "" },
		"a long actor":            func(r *Record) { r.Actor = strings.Repeat("a", MaxActor+1) },
		"a line break":            func(r *Record) { r.Say = "first\nsecond" },
		"a tab":                   func(r *Record) { r.Say = "a\tb" },
		"an escape":               func(r *Record) { r.Say = "red \x1b[31m" },
		"broken UTF-8":            func(r *Record) { r.Say = "a\xffb" },
		"nothing to say":          func(r *Record) { r.Say = "" },
		"too much to say":         func(r *Record) { r.Say = strings.Repeat("a", MaxSay+1) },
		"a key in the sentence":   func(r *Record) { r.Say = "Enrolled with " + key },
		"a code in the sentence":  func(r *Record) { r.Say = "Signed in with 407291." },
		"a recovery code":         func(r *Record) { r.Say = "Used 7KQ4-M2XD-P9TA." },
		"a token as the actor":    func(r *Record) { r.Actor = key },
		"a mapped device":         func(r *Record) { r.Device = netip.MustParseAddr("::ffff:10.77.0.5") },
		"a device with a zone":    func(r *Record) { r.Device = netip.MustParseAddr("fe80::1%wg0") },
	} {
		r := rec(9)
		change(&r)
		err := s.Update(func(tx *bolt.Tx) error { _, err := Append(tx, r); return err })
		if !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if c := verify(s); !c.Whole || c.Records != 1 {
		t.Fatalf("refusals changed the log: %+v", c)
	}
	// Numbers and hashes are the log's to set, not the caller's.
	r := rec(3)
	r.Seq, r.Prev, r.Hash = 77, [32]byte{1}, [32]byte{2}
	_ = s.Update(func(tx *bolt.Tx) error {
		got, err := Append(tx, r)
		if err != nil || got.Seq != 2 || got.Prev == ([32]byte{1}) || got.Hash != got.hash() {
			t.Errorf("a record with its own numbers: %+v, %v", got, err)
		}
		return err
	})
}

// Verify says in plain words where the chain breaks, whatever was done to it.
func TestVerifySaysWhereTheChainBreaks(t *testing.T) {
	for name, c := range map[string]struct {
		damage func(t *testing.T, tx *bolt.Tx, rs []Record)
		at     uint64
		why    string
	}{
		"a changed sentence": {func(t *testing.T, tx *bolt.Tx, rs []Record) {
			v := bytes.Clone(tx.Bucket(store.Audit).Get(key(3)))
			i := bytes.Index(v, []byte("revoked"))
			copy(v[i:], "removed")
			put(t, tx, key(3), v)
		}, 3, "Record 3 was changed after it was written."},
		"a changed record whose hash was made again": {func(t *testing.T, tx *bolt.Tx, rs []Record) {
			r := rs[2]
			r.Say = "Nothing happened."
			r.Hash = r.hash()
			put(t, tx, key(3), append(r.encode(), r.Hash[:]...))
		}, 4, "Record 4 does not follow record 3."},
		"a removed record": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			if err := tx.Bucket(store.Audit).Delete(key(3)); err != nil {
				t.Fatal(err)
			}
		}, 3, "Record 3 is missing."},
		"records swapped": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			b := tx.Bucket(store.Audit)
			two, three := bytes.Clone(b.Get(key(2))), bytes.Clone(b.Get(key(3)))
			put(t, tx, key(2), three)
			put(t, tx, key(3), two)
		}, 2, "Record 2 cannot be read."},
		"the last record cut off": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			if err := tx.Bucket(store.Audit).Delete(key(5)); err != nil {
				t.Fatal(err)
			}
		}, 5, "The log ends at record 4, but 5 were written."},
		"every record cut off": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			for i := range uint64(5) {
				if err := tx.Bucket(store.Audit).Delete(key(i + 1)); err != nil {
					t.Fatal(err)
				}
			}
		}, 1, "The log ends at record 0, but 5 were written."},
		"the head removed": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			if err := tx.Bucket(store.Meta).Delete(keyHead); err != nil {
				t.Fatal(err)
			}
		}, 5, "The log's head does not match record 5, its last."},
		"the head garbled": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			put(t, tx, keyHead, []byte("nonsense"))
		}, 0, "The log's head cannot be read."},
		"garbage for a record": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			put(t, tx, key(2), []byte{1, 2, 3})
		}, 2, "Record 2 cannot be read."},
		"something after the records": {func(t *testing.T, tx *bolt.Tx, _ []Record) {
			if err := tx.Bucket(store.Audit).Put([]byte("zzz"), []byte("x")); err != nil {
				t.Fatal(err)
			}
		}, 6, "Record 5 is followed by something that is not a record."},
	} {
		s := open(t)
		rs := appendN(t, s, 5)
		if err := s.Update(func(tx *bolt.Tx) error { c.damage(t, tx, rs); return nil }); err != nil {
			t.Fatal(err)
		}
		got := verify(s)
		if got.Whole || got.At != c.at || got.Why != c.why {
			t.Errorf("%s: %+v; want at %d, %q", name, got, c.at, c.why)
		}
	}
}

func put(t *testing.T, tx *bolt.Tx, k, v []byte) {
	t.Helper()
	b := tx.Bucket(store.Audit)
	if bytes.Equal(k, keyHead) {
		b = tx.Bucket(store.Meta)
	}
	if err := b.Put(k, v); err != nil {
		t.Fatal(err)
	}
}

// FuzzDecodeRecord holds, for any stored bytes: decode never panics, and
// what it accepts is exactly what Append would have written.
func FuzzDecodeRecord(f *testing.F) {
	r := rec(1)
	r.Seq = 1
	r.Hash = r.hash()
	f.Add(append(r.encode(), r.Hash[:]...))
	r.Device = netip.MustParseAddr("fd77::5")
	f.Add(append(r.encode(), r.Hash[:]...))
	r.Device = netip.Addr{}
	f.Add(append(r.encode(), r.Hash[:]...))
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, v []byte) {
		got, ok := decode(v)
		if !ok {
			return
		}
		if again := append(got.encode(), got.Hash[:]...); !bytes.Equal(again, v) {
			t.Fatalf("accepted %x, which encodes to %x", v, again)
		}
	})
}

// The record's form is fixed: the bytes below are written out by hand from
// the format, and a record's hash is the SHA-256 of the domain and them. A
// change to either would break every log already written.
func TestARecordsHashCoversTheDomainAndEveryField(t *testing.T) {
	r := Record{Seq: 2, Time: 1764666000, Actor: "root", Device: netip.MustParseAddr("10.77.0.5"),
		Action: "enrol", Outcome: Refused, Say: "Hi.", Prev: [32]byte{0xab}}
	want := []byte{1}                                       // the form's version
	want = append(want, 0, 0, 0, 0, 0, 0, 0, 2)             // the number
	want = append(want, 0, 0, 0, 0, 0x69, 0x2e, 0xaa, 0x90) // the time
	want = append(want, 2)                                  // Refused
	want = append(want, 4, 10, 77, 0, 5)                    // the device
	want = append(want, 4, 'r', 'o', 'o', 't')
	want = append(want, 5, 'e', 'n', 'r', 'o', 'l')
	want = append(want, 0, 3, 'H', 'i', '.')
	want = append(want, 0xab)
	want = append(want, make([]byte, 31)...)
	if got := r.encode(); !bytes.Equal(got, want) {
		t.Fatalf("encode =\n%x\nwant\n%x", got, want)
	}
	if got, want := r.hash(), sha256.Sum256(append([]byte("borte audit v1\x00"), want...)); got != want {
		t.Fatalf("hash = %x, want %x", got, want)
	}
}

// After reads what is newer than a record, and nothing that cannot be read
// holds up what is behind it.
func TestAfterReadsWhatIsNewer(t *testing.T) {
	s := open(t)
	read := func(after uint64) (seqs []uint64, last uint64) {
		_ = s.View(func(tx *bolt.Tx) error {
			last = After(tx, after, func(r Record) { seqs = append(seqs, r.Seq) })
			if last != Last(tx) {
				t.Errorf("the last is %d and %d", last, Last(tx))
			}
			return nil
		})
		return seqs, last
	}
	if seqs, last := read(0); len(seqs) != 0 || last != 0 {
		t.Errorf("an empty log: %v, %d", seqs, last)
	}
	appendN(t, s, 5)
	for after, want := range map[uint64][]uint64{0: {1, 2, 3, 4, 5}, 3: {4, 5}, 4: {5}, 5: nil, 9: nil, math.MaxUint64: nil} {
		if seqs, last := read(after); !equal(seqs, want) || last != 5 {
			t.Errorf("after %d: %v, %d; want %v", after, seqs, last, want)
		}
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		put(t, tx, key(2), []byte("not a record"))
		put(t, tx, key(4), bytes.Clone(tx.Bucket(store.Audit).Get(key(5)))) // under another's number
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if seqs, last := read(0); !equal(seqs, []uint64{1, 3, 5}) || last != 5 {
		t.Errorf("over damaged records: %v, %d", seqs, last)
	}
}

// What a copy is sent from: a number of records at a time, whole ones, and how
// far that went. One that is damaged is passed and never holds the rest up.
func TestNextReadsSoManyRecords(t *testing.T) {
	s := open(t)
	read := func(after uint64, limit int) (seqs []uint64, upto uint64) {
		_ = s.View(func(tx *bolt.Tx) error {
			var rs []Record
			rs, upto = Next(tx, after, limit)
			for _, r := range rs {
				seqs = append(seqs, r.Seq)
				if r.Hash != HashAt(tx, r.Seq) || r.Hash == [32]byte{} {
					t.Errorf("record %d has hash %x, and the log says %x", r.Seq, r.Hash, HashAt(tx, r.Seq))
				}
			}
			return nil
		})
		return seqs, upto
	}
	if seqs, upto := read(0, 100); len(seqs) != 0 || upto != 0 {
		t.Errorf("an empty log: %v, %d", seqs, upto)
	}
	appendN(t, s, 5)
	for _, c := range []struct {
		after uint64
		limit int
		want  []uint64
		upto  uint64
	}{
		{0, 100, []uint64{1, 2, 3, 4, 5}, 5}, {0, 2, []uint64{1, 2}, 2}, {2, 2, []uint64{3, 4}, 4}, {4, 2, []uint64{5}, 5},
		{5, 2, nil, 5}, {9, 2, nil, 9}, // which says nothing of records there are not
	} {
		if seqs, upto := read(c.after, c.limit); !equal(seqs, c.want) || upto != c.upto {
			t.Errorf("%d after %d: %v up to %d; want %v up to %d", c.limit, c.after, seqs, upto, c.want, c.upto)
		}
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		for _, seq := range []uint64{0, 6} {
			if got := HashAt(tx, seq); got != [32]byte{} {
				t.Errorf("record %d, which is not there, has hash %x", seq, got)
			}
		}
		put(t, tx, key(2), []byte("not a record"))
		put(t, tx, key(5), bytes.Clone(tx.Bucket(store.Audit).Get(key(4)))) // under another's number
		_ = HashAt(tx, 2)                                                   // shorter than a hash
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if seqs, upto := read(0, 2); !equal(seqs, []uint64{1, 3}) || upto != 3 {
		t.Errorf("over a damaged record: %v up to %d", seqs, upto)
	}
	if seqs, upto := read(3, 100); !equal(seqs, []uint64{4}) || upto != 5 {
		t.Errorf("a damaged one at the end: %v up to %d", seqs, upto)
	}
}

func TestNumbersAreWrittenWithCommas(t *testing.T) {
	for n, want := range map[uint64]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 1284: "1,284", 123456: "123,456", 1234567: "1,234,567",
		math.MaxUint64: "18,446,744,073,709,551,615"} {
		if got := Thousands(n); got != want {
			t.Errorf("%d is written %q, not %q", n, got, want)
		}
	}
}

// Between two of Borte's processes a record goes as the log keeps it. What
// comes out is what the log took, with the hash that covers it.
func TestARecordReadsBackFromItsBytes(t *testing.T) {
	s := open(t)
	long := rec(1)
	long.Device, long.Action = netip.MustParseAddr("fd77::5"), strings.Repeat("a", 32)
	long.Actor, long.Say = strings.Repeat("Leyla ", 99)[:MaxActor], strings.Repeat("did it ", 99)[:MaxSay]
	var all []Record
	for _, r := range []Record{rec(0), long, rec(2)} {
		if err := s.Update(func(tx *bolt.Tx) (err error) { r, err = Append(tx, r); return err }); err != nil {
			t.Fatal(err)
		}
		if got, ok := ReadBytes(r.Bytes()); !ok || got != r {
			t.Errorf("%+v reads back as %+v (%v)", r, got, ok)
		}
		all = append(all, r)
	}
	if n := len(all[1].Bytes()); n != MaxBytes {
		t.Errorf("the longest record has %d bytes, and MaxBytes is %d", n, MaxBytes)
	}
	touched := func(change func(*Record), again bool) []byte {
		r := all[2]
		change(&r)
		if again {
			r.Hash = r.hash()
		}
		return r.Bytes()
	}
	whole := all[2].Bytes()
	for name, b := range map[string][]byte{
		"nothing":                 nil,
		"cut short":               whole[:len(whole)-1],
		"more behind it":          append(slices.Clone(whole), 0),
		"another sentence":        touched(func(r *Record) { r.Say = "Nothing happened." }, false),
		"another hash":            touched(func(r *Record) { r.Hash[0]++ }, false),
		"none before it":          touched(func(r *Record) { r.Prev = [32]byte{} }, true),
		"a first one after one":   touched(func(r *Record) { r.Seq = 1 }, true),
		"number 0":                touched(func(r *Record) { r.Seq = 0 }, true),
		"a sentence of two lines": touched(func(r *Record) { r.Say = "One.\nTwo." }, true),
		"a secret":                touched(func(r *Record) { r.Say = "It is " + strings.Repeat("Zm9v", 11) + "=" }, true),
	} {
		if got, ok := ReadBytes(b); ok {
			t.Errorf("%s: taken for %+v", name, got)
		}
	}
}
