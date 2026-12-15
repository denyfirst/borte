package passkey_test

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/unlock"
)

var t0 = time.Unix(1_800_000_000, 0)

// lab is a store with two people, Rauf and Nigar, and an admin, Leyla.
type lab struct {
	t                  *testing.T
	s                  *store.Store
	keys               *seal.Keys
	rauf, nigar, leyla string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	keys, err := seal.New(bytes.Repeat([]byte{5}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, s: s, keys: keys}
	seed, err := factor.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	l.do(func(tx *bolt.Tx) error {
		rauf, err := people.Add(tx, people.Details{Name: "Rauf"}, t0)
		if err != nil {
			return err
		}
		nigar, err := people.Add(tx, people.Details{Name: "Nigar"}, t0)
		if err != nil {
			return err
		}
		leyla, _, err := admins.Add(tx, keys, admins.New{Name: "Leyla", Device: netip.MustParseAddr("10.77.0.10"),
			DeviceKey: [32]byte{9}, Seed: seed, Code: factor.Code(seed, t0)}, t0)
		if err != nil {
			return err
		}
		l.rauf, l.nigar, l.leyla = rauf.ID, nigar.ID, leyla.ID
		return nil
	})
	return l
}

func (l *lab) do(fn func(*bolt.Tx) error) {
	l.t.Helper()
	if err := l.s.Update(fn); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) try(fn func(*bolt.Tx) error) error {
	var out error
	_ = l.s.Update(func(tx *bolt.Tx) error { out = fn(tx); return nil })
	return out
}

// made is a passkey that passed CheckCreation, named.
func made(t *testing.T, alg int, name string) passkey.Passkey {
	t.Helper()
	ch := challenge(t)
	k, err := passkey.CheckCreation(party, ch, passkeytest.New(party, alg, false).Create(ch, handle(t)))
	if err != nil {
		t.Fatal(err)
	}
	k.Name = name
	return k
}

func (l *lab) add(o passkey.Owner, k passkey.Passkey, at time.Time) (passkey.Passkey, error) {
	var got passkey.Passkey
	err := l.try(func(tx *bolt.Tx) (err error) { got, err = passkey.Add(tx, o, k, at); return err })
	return got, err
}

func (l *lab) list(o passkey.Owner) ([]passkey.Passkey, error) {
	var out []passkey.Passkey
	err := l.s.View(func(tx *bolt.Tx) (err error) { out, err = passkey.List(tx, o); return err })
	return out, err
}

func (l *lab) raw() map[string]string {
	out := map[string]string{}
	_ = l.s.View(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{store.Passkeys, store.PasskeyHandles} {
			_ = tx.Bucket(b).ForEach(func(k, v []byte) error { out[string(b)+"/"+string(k)] = string(v); return nil })
		}
		return nil
	})
	return out
}

// A passkey is kept for its owner alone: another person, or an admin with
// the same ID's kind changed, does not find it. Its use is noted, and it
// is removed.
func TestAPasskeyIsKeptForItsOwnerAlone(t *testing.T) {
	l := newLab(t)
	rauf, nigar := passkey.Person(l.rauf), passkey.Person(l.nigar)
	k := made(t, passkey.ES256, "Phone")
	got, err := l.add(rauf, k, t0)
	if err != nil || got.Added != t0.Unix() || got.Used != 0 || !bytes.Equal(got.ID, k.ID) {
		t.Fatalf("%+v, %v", got, err)
	}
	list, err := l.list(rauf)
	if err != nil || len(list) != 1 || list[0].Name != "Phone" || !bytes.Equal(list[0].Key, k.Key) {
		t.Fatalf("%+v, %v", list, err)
	}
	if list, err := l.list(nigar); err != nil || len(list) != 0 {
		t.Fatalf("Nigar's: %+v, %v", list, err)
	}
	_ = l.s.View(func(tx *bolt.Tx) error {
		for name, o := range map[string]passkey.Owner{"Nigar": nigar, "an admin": passkey.Admin(l.rauf), "no one": passkey.Person("x")} {
			if _, err := passkey.Get(tx, o, k.ID); !errors.Is(err, passkey.ErrNotFound) {
				t.Errorf("%s found it: %v", name, err)
			}
		}
		return nil
	})
	l.do(func(tx *bolt.Tx) error { return passkey.Used(tx, rauf, k.ID, 7, t0.Add(time.Hour)) })
	if list, _ := l.list(rauf); list[0].Count != 7 || list[0].Used != t0.Add(time.Hour).Unix() {
		t.Errorf("after a use: %+v", list[0])
	}
	if err := l.try(func(tx *bolt.Tx) error { return passkey.Used(tx, nigar, k.ID, 9, t0) }); !errors.Is(err, passkey.ErrNotFound) {
		t.Errorf("used as Nigar's: %v", err)
	}
	if err := l.try(func(tx *bolt.Tx) error { _, err := passkey.Remove(tx, nigar, k.ID); return err }); !errors.Is(err, passkey.ErrNotFound) {
		t.Errorf("removed as Nigar's: %v", err)
	}
	var gone passkey.Passkey
	l.do(func(tx *bolt.Tx) (err error) { gone, err = passkey.Remove(tx, rauf, k.ID); return err })
	if gone.Name != "Phone" {
		t.Errorf("removed %+v", gone)
	}
	if list, err := l.list(rauf); err != nil || len(list) != 0 {
		t.Errorf("after removing: %+v, %v", list, err)
	}
}

// No passkey is kept twice, for anyone; no owner has more than ten; and a
// passkey with no owner, a bad name or a key that does not parse is not
// kept. A refusal writes nothing.
func TestAddRefusesWhatItMustNotKeep(t *testing.T) {
	l := newLab(t)
	rauf, nigar, leyla := passkey.Person(l.rauf), passkey.Person(l.nigar), passkey.Admin(l.leyla)
	k := made(t, passkey.EdDSA, "Phone")
	if _, err := l.add(rauf, k, t0); err != nil {
		t.Fatal(err)
	}
	before := l.raw()
	ed := made(t, passkey.EdDSA, "Laptop")
	for name, c := range map[string]struct {
		o    passkey.Owner
		k    passkey.Passkey
		want error
	}{
		"again, for Rauf":          {rauf, k, passkey.ErrTaken},
		"again, for Nigar":         {nigar, k, passkey.ErrTaken},
		"again, for an admin":      {leyla, k, passkey.ErrTaken},
		"for no one":               {passkey.Person(strings.Repeat("e", 32)), ed, passkey.ErrOwner},
		"for a person as admin":    {passkey.Admin(l.rauf), ed, passkey.ErrOwner},
		"for an admin as person":   {passkey.Person(l.leyla), ed, passkey.ErrOwner},
		"for a bad ID":             {passkey.Person("rauf"), ed, passkey.ErrOwner},
		"with no name":             {nigar, named(ed, ""), passkey.ErrName},
		"with a long name":         {nigar, named(ed, strings.Repeat("Laptop ", 6)+"x"), passkey.ErrName},
		"with no ID":               {nigar, withID(ed, nil), passkey.ErrRecord},
		"with a long ID":           {nigar, withID(ed, bytes.Repeat([]byte{1}, passkey.IDMax+1)), passkey.ErrRecord},
		"as another algorithm":     {nigar, withAlg(ed, passkey.ES256), passkey.ErrRecord},
		"with no key":              {nigar, withKey(ed, nil), passkey.ErrRecord},
		"with a key not canonical": {nigar, withKey(ed, append(bytes.Clone(ed.Key), 0)), passkey.ErrRecord},
	} {
		if _, err := l.add(c.o, c.k, t0); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if after := l.raw(); len(after) != len(before) {
			t.Errorf("%s: wrote %d records", name, len(after)-len(before))
		}
	}
	for i := 1; i < passkey.Max; i++ {
		if _, err := l.add(rauf, made(t, passkey.EdDSA, "Key"), t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("%d: %v", i+1, err)
		}
	}
	if _, err := l.add(rauf, ed, t0); !errors.Is(err, passkey.ErrFull) {
		t.Errorf("an eleventh: %v", err)
	}
	if _, err := l.add(nigar, ed, t0); err != nil {
		t.Errorf("Nigar's first: %v", err)
	}
	list, _ := l.list(rauf)
	if len(list) != passkey.Max || list[0].Name != "Phone" {
		t.Errorf("Rauf's, oldest first: %d, %+v", len(list), list[0])
	}
}

func named(k passkey.Passkey, n string) passkey.Passkey   { k.Name = n; return k }
func withID(k passkey.Passkey, id []byte) passkey.Passkey { k.ID = id; return k }
func withAlg(k passkey.Passkey, a int) passkey.Passkey    { k.Alg = a; return k }
func withKey(k passkey.Passkey, b []byte) passkey.Passkey { k.Key = b; return k }

// A record Add did not write fails the whole list, the counts and Get,
// rather than hide a passkey or show a wrong one.
func TestADamagedRecordFailsTheList(t *testing.T) {
	k := made(t, passkey.ES256, "Phone")
	for name, damage := range map[string]func(v []byte) []byte{
		"an unknown field": func(v []byte) []byte { return bytes.Replace(v, []byte(`{`), []byte(`{"owner":"x",`), 1) },
		"two objects":      func(v []byte) []byte { return append(v, []byte(`{}`)...) },
		"not JSON":         func([]byte) []byte { return []byte("Phone") },
		"no name":          func(v []byte) []byte { return bytes.Replace(v, []byte(`"Phone"`), []byte(`""`), 1) },
		"another algorithm": func(v []byte) []byte {
			return bytes.Replace(v, []byte(`"alg":-7`), []byte(`"alg":-8`), 1)
		},
		"never added":      func(v []byte) []byte { return bytes.Replace(v, []byte(`"added":1800000000`), []byte(`"added":0`), 1) },
		"used before time": func(v []byte) []byte { return bytes.Replace(v, []byte(`}`), []byte(`,"used":-1}`), 1) },
		"too long":         func(v []byte) []byte { return append(v, bytes.Repeat([]byte(" "), 4096)...) },
	} {
		l := newLab(t)
		rauf := passkey.Person(l.rauf)
		if _, err := l.add(rauf, k, t0); err != nil {
			t.Fatal(err)
		}
		l.do(func(tx *bolt.Tx) error {
			b := tx.Bucket(store.Passkeys)
			key, v := b.Cursor().First()
			return b.Put(bytes.Clone(key), damage(bytes.Clone(v)))
		})
		if _, err := l.list(rauf); !errors.Is(err, passkey.ErrRecord) {
			t.Errorf("%s: the list: %v", name, err)
		}
		_ = l.s.View(func(tx *bolt.Tx) error {
			if _, err := passkey.Count(tx, false); !errors.Is(err, passkey.ErrRecord) {
				t.Errorf("%s: the counts: %v", name, err)
			}
			if _, err := passkey.Get(tx, rauf, k.ID); !errors.Is(err, passkey.ErrRecord) {
				t.Errorf("%s: Get: %v", name, err)
			}
			return nil
		})
	}
	// A passkey whose owner is gone from the store, as no removal leaves
	// one, is damaged too.
	l := newLab(t)
	if _, err := l.add(passkey.Person(l.rauf), k, t0); err != nil {
		t.Fatal(err)
	}
	l.do(func(tx *bolt.Tx) error { return tx.Bucket(store.People).Delete([]byte(l.rauf)) })
	_ = l.s.View(func(tx *bolt.Tx) error {
		if _, err := passkey.Count(tx, false); !errors.Is(err, passkey.ErrRecord) {
			t.Errorf("an owner gone: %v", err)
		}
		return nil
	})
}

// The lists count each owner's passkeys, people's and admins' apart.
func TestCountSaysHowManyEachOwnerHas(t *testing.T) {
	l := newLab(t)
	for i, o := range []passkey.Owner{passkey.Person(l.rauf), passkey.Person(l.rauf), passkey.Person(l.nigar), passkey.Admin(l.leyla)} {
		if _, err := l.add(o, made(t, passkey.EdDSA, "Key"), t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.s.View(func(tx *bolt.Tx) error {
		ppl, err := passkey.Count(tx, false)
		if err != nil || len(ppl) != 2 || ppl[l.rauf] != 2 || ppl[l.nigar] != 1 {
			t.Errorf("people's: %v, %v", ppl, err)
		}
		ads, err := passkey.Count(tx, true)
		if err != nil || len(ads) != 1 || ads[l.leyla] != 1 {
			t.Errorf("admins': %v, %v", ads, err)
		}
		return nil
	})
}

// Each owner's handle is 32 random bytes, made once and kept while their
// passkeys come and go; only removing the owner forgets it.
func TestAHandleIsMadeOnceAndKept(t *testing.T) {
	l := newLab(t)
	rauf := passkey.Person(l.rauf)
	_ = l.s.View(func(tx *bolt.Tx) error {
		if h, err := passkey.HandleOf(tx, rauf); h != nil || err != nil {
			t.Errorf("before any: %x, %v", h, err)
		}
		return nil
	})
	var h, again, nigar []byte
	l.do(func(tx *bolt.Tx) (err error) { h, err = passkey.Handle(tx, rauf); return err })
	l.do(func(tx *bolt.Tx) (err error) { again, err = passkey.Handle(tx, rauf); return err })
	l.do(func(tx *bolt.Tx) (err error) { nigar, err = passkey.Handle(tx, passkey.Person(l.nigar)); return err })
	if len(h) != passkey.HandleSize || !bytes.Equal(h, again) || bytes.Equal(h, nigar) || bytes.Contains(h, []byte(l.rauf)) {
		t.Fatalf("%x, %x, %x", h, again, nigar)
	}
	if err := l.try(func(tx *bolt.Tx) error { _, err := passkey.Handle(tx, passkey.Person(l.leyla)); return err }); !errors.Is(err, passkey.ErrOwner) {
		t.Errorf("a handle for no one: %v", err)
	}
	if _, err := l.add(rauf, made(t, passkey.ES256, "Phone"), t0); err != nil {
		t.Fatal(err)
	}
	l.do(func(tx *bolt.Tx) error {
		n, err := passkey.RemoveAll(tx, rauf)
		if n != 1 {
			t.Errorf("removed %d", n)
		}
		return err
	})
	_ = l.s.View(func(tx *bolt.Tx) error {
		if got, _ := passkey.HandleOf(tx, rauf); !bytes.Equal(got, h) {
			t.Error("RemoveAll forgot the handle")
		}
		return nil
	})
	l.do(func(tx *bolt.Tx) error { return passkey.Forget(tx, rauf) })
	_ = l.s.View(func(tx *bolt.Tx) error {
		if got, _ := passkey.HandleOf(tx, rauf); got != nil {
			t.Error("Forget kept the handle")
		}
		return nil
	})
}

// Every path that ends a person, an admin or a person's code takes their
// passkeys with it, and leaves everyone else's.
func TestRemovingAnOwnerOrResettingACodeRemovesTheirPasskeys(t *testing.T) {
	l := newLab(t)
	rauf, nigar, leyla := passkey.Person(l.rauf), passkey.Person(l.nigar), passkey.Admin(l.leyla)
	for _, o := range []passkey.Owner{rauf, nigar, leyla} {
		l.do(func(tx *bolt.Tx) error { _, err := passkey.Handle(tx, o); return err })
		if _, err := l.add(o, made(t, passkey.ES256, "Phone"), t0); err != nil {
			t.Fatal(err)
		}
	}
	count := func(prefix string) int {
		n := 0
		for k := range l.raw() {
			if strings.HasPrefix(k, prefix) {
				n++
			}
		}
		return n
	}
	// A reset is for a lost factor: the passkeys go, the handle stays.
	l.do(func(tx *bolt.Tx) error { _, _, err := unlock.MakeSetup(tx, l.keys, l.nigar, t0); return err })
	l.do(func(tx *bolt.Tx) error { _, err := unlock.Reset(tx, l.nigar); return err })
	if count("passkeys/p:"+l.nigar) != 0 || count("passkey_handles/p:"+l.nigar) != 1 {
		t.Errorf("after Nigar's reset: %v", l.raw())
	}
	l.do(func(tx *bolt.Tx) error { _, err := people.Remove(tx, l.rauf); return err })
	if count("passkeys/p:"+l.rauf) != 0 || count("passkey_handles/p:"+l.rauf) != 0 {
		t.Errorf("after Rauf left: %v", l.raw())
	}
	if count("passkeys/a:"+l.leyla) != 1 {
		t.Error("an admin's passkey went with a person")
	}
	l.do(func(tx *bolt.Tx) error { return admins.Remove(tx, l.leyla) })
	if len(l.raw()) != 1 || count("passkey_handles/p:"+l.nigar) != 1 {
		t.Errorf("after Leyla left: %v", l.raw())
	}
}
