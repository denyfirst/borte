package admins

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

var now = time.Unix(1_800_000_015, 0)

func open(t *testing.T) (*store.Store, *seal.Keys) {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	k, err := seal.New(bytes.Repeat([]byte{3}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return s, k
}

// admin is a new admin numbered n, with the code their app shows now.
func admin(t *testing.T, n byte, name string) New {
	t.Helper()
	seed, err := factor.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return New{Name: name, Device: netip.AddrFrom4([4]byte{10, 77, 0, 10 + n}), DeviceKey: [32]byte{n, 1}, Seed: seed, Code: factor.Code(seed, now)}
}

func add(s *store.Store, k *seal.Keys, n New) (a Admin, codes factor.Codes, err error) {
	err = s.Update(func(tx *bolt.Tx) error {
		var e error
		a, codes, e = Add(tx, k, n, now)
		return e
	})
	return a, codes, err
}

func raw(t *testing.T, s *store.Store, id string) record {
	t.Helper()
	var r record
	if err := s.View(func(tx *bolt.Tx) error { return json.Unmarshal(tx.Bucket(store.Admins).Get([]byte(id)), &r) }); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAnAdminIsAddedOnlyWithTheCodeTheirAppShows(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla Aliyeva")

	// A code the key does not give now: nothing is kept.
	for _, code := range []string{"", "000000", factor.Code(n.Seed, now.Add(2*factor.Step*time.Second)), factor.Code(factor.Seed{9}, now)} {
		wrong := n
		wrong.Code = code
		if _, _, err := add(s, k, wrong); !errors.Is(err, ErrCode) {
			t.Errorf("code %q: %v", code, err)
		}
	}
	if err := s.View(func(tx *bolt.Tx) error {
		if tx.Bucket(store.Admins).Stats().KeyN != 0 {
			return errors.New("an admin was kept without the code")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	a, codes, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	if !store.ValidID([]byte(a.ID)) || a.Name != n.Name || a.Device != n.Device || a.DeviceKey != n.DeviceKey || a.Added != now.Unix() || a.RecoveryLeft != factor.RecoveryCodes {
		t.Fatalf("the admin: %+v", a)
	}
	if len(codes) != factor.RecoveryCodes {
		t.Fatalf("%d recovery codes", len(codes))
	}

	// The store holds no secret in the clear: not the key, not its text,
	// not a recovery code.
	var stored []byte
	_ = s.View(func(tx *bolt.Tx) error { stored = bytes.Clone(tx.Bucket(store.Admins).Get([]byte(a.ID))); return nil })
	for _, secret := range append([][]byte{n.Seed[:], []byte(n.Seed.Text())}, func() (out [][]byte) {
		for _, c := range codes {
			letters, _ := factor.ParseRecovery(c)
			out = append(out, []byte(c), []byte(letters))
		}
		return out
	}()...) {
		if bytes.Contains(stored, secret) {
			t.Fatalf("the record holds a secret in the clear: %s", stored)
		}
	}

	r := raw(t, s, a.ID)
	// The sealed key opens for this admin alone, to the key.
	if got, err := k.Open(sealUse, a.ID, r.Seed); err != nil || !bytes.Equal(got, n.Seed[:]) {
		t.Fatalf("the sealed key: %v", err)
	}
	if _, err := k.Open(sealUse, strings.Repeat("0", 32), r.Seed); err == nil {
		t.Fatal("the sealed key opens for another admin")
	}
	// The proving code's step is taken: that code cannot sign in again.
	if step, _ := factor.Check(n.Seed, n.Code, now, -1); r.Last != step {
		t.Fatalf("the last step taken is %d, not %d", r.Last, step)
	}
	// Each recovery code is kept as its keyed hash for this admin.
	for i, c := range codes {
		letters, _ := factor.ParseRecovery(c)
		d, _ := k.Digest(a.ID, letters)
		if !bytes.Equal(r.Recovery[i], d[:]) {
			t.Fatalf("recovery code %d is not kept as its keyed hash", i)
		}
	}
}

func TestNamesAreUniqueInAnyCaseAndADeviceIsOneAdmins(t *testing.T) {
	s, k := open(t)
	if _, _, err := add(s, k, admin(t, 1, "Leyla")); err != nil {
		t.Fatal(err)
	}
	sameName := admin(t, 2, "LEYLA")
	if _, _, err := add(s, k, sameName); !errors.Is(err, ErrTaken) {
		t.Errorf("the same name in capitals: %v", err)
	}
	sameDevice := admin(t, 2, "Farid")
	sameDevice.Device = admin(t, 1, "x").Device
	if _, _, err := add(s, k, sameDevice); !errors.Is(err, ErrDevice) {
		t.Errorf("the same device address: %v", err)
	}
	sameKey := admin(t, 2, "Farid")
	sameKey.DeviceKey = admin(t, 1, "x").DeviceKey
	if _, _, err := add(s, k, sameKey); !errors.Is(err, ErrDevice) {
		t.Errorf("the same device key: %v", err)
	}
	if _, _, err := add(s, k, admin(t, 2, "Farid")); err != nil {
		t.Errorf("another admin: %v", err)
	}
}

func TestAnAdminsNameIsOneLineOfText(t *testing.T) {
	for _, good := range []string{"Leyla", "Leyla Aliyeva", "Ləman Əliyeva", "李雷", "O'Brien-Smith", strings.Repeat("Ali ", 15) + "Alin"} {
		if !ValidName(good) {
			t.Errorf("%q was refused", good)
		}
	}
	for _, bad := range []string{
		"", " Leyla", "Leyla ", "Le\nyla", "Le\tyla", "Le\u200byla", "Leyla\u2028", "Le\u2029yla", "Le\u202eyla", "\xffLeyla",
		strings.Repeat("Ali ", 16) + "A", strings.Repeat("ə", 33), "123456", "Leyla 123456",
		"OYXJ2E3LBQGDIPTXPI7X6WSTKSHBE7YR", "7KQ4-M2XD-P9TA",
	} {
		if ValidName(bad) {
			t.Errorf("%q was taken", bad)
		}
	}
	s, k := open(t)
	if _, _, err := add(s, k, admin(t, 1, " Leyla")); !errors.Is(err, ErrName) {
		t.Errorf("Add took a bad name: %v", err)
	}
}

func TestAddRefusesWhatIsNotAnAdmin(t *testing.T) {
	s, k := open(t)
	for name, change := range map[string]func(*New){
		"no device":         func(n *New) { n.Device = netip.Addr{} },
		"an IPv4 in IPv6":   func(n *New) { n.Device = netip.MustParseAddr("::ffff:10.77.0.11") },
		"a zone":            func(n *New) { n.Device = netip.MustParseAddr("fe80::1%wg0") },
		"every address":     func(n *New) { n.Device = netip.IPv4Unspecified() },
		"no device key":     func(n *New) { n.DeviceKey = [32]byte{} },
		"no sign-in key":    func(n *New) { n.Seed = factor.Seed{} },
		"a code for no key": func(n *New) { n.Seed, n.Code = factor.Seed{}, factor.Code(factor.Seed{}, now) },
	} {
		n := admin(t, 1, "Leyla")
		change(&n)
		if _, _, err := add(s, k, n); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := add(s, nil, admin(t, 1, "Leyla")); !errors.Is(err, ErrInput) {
		t.Errorf("no keys: %v", err)
	}
}

func TestBorteKeepsAtMost64Admins(t *testing.T) {
	s, k := open(t)
	for i := range MaxAdmins {
		if _, _, err := add(s, k, admin(t, byte(i), fmt.Sprintf("Admin %d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := add(s, k, admin(t, 200, "One too many")); !errors.Is(err, ErrFull) {
		t.Fatalf("admin %d: %v", MaxAdmins+1, err)
	}
}

func TestAdminsAreListedByNameAndRemovedOneByOne(t *testing.T) {
	s, k := open(t)
	ids := map[string]string{}
	for i, name := range []string{"farid", "Leyla", "aynur"} {
		a, _, err := add(s, k, admin(t, byte(i), name))
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = a.ID
	}
	var all []Admin
	_ = s.View(func(tx *bolt.Tx) error { all, _ = List(tx); return nil })
	if len(all) != 3 || all[0].Name != "aynur" || all[1].Name != "farid" || all[2].Name != "Leyla" {
		t.Fatalf("listed %+v", all)
	}
	if err := s.Update(func(tx *bolt.Tx) error {
		a, err := ByName(tx, "LEYLA")
		if err != nil || a.ID != ids["Leyla"] {
			return fmt.Errorf("by name: %+v, %v", a, err)
		}
		if err := Remove(tx, a.ID); err != nil {
			return err
		}
		if _, err := ByName(tx, "Leyla"); !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("a removed admin is found: %v", err)
		}
		if err := Remove(tx, a.ID); !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("removed twice: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Leyla's name and device are free again.
	if _, _, err := add(s, k, admin(t, 1, "Leyla")); err != nil {
		t.Fatal(err)
	}
}

// A record is read whole and as Add writes it, or not at all.
func TestADamagedRecordIsRefusedWhole(t *testing.T) {
	s, k := open(t)
	a, _, err := add(s, k, admin(t, 1, "Leyla"))
	if err != nil {
		t.Fatal(err)
	}
	good := raw(t, s, a.ID)
	encode := func(r record) []byte { v, _ := json.Marshal(r); return v }
	for name, put := range map[string][2][]byte{
		"an unknown field":      {[]byte(a.ID), append(encode(good)[:len(encode(good))-1], []byte(`,"admin":true}`)...)},
		"more after the record": {[]byte(a.ID), append(encode(good), []byte(`{}`)...)},
		"not JSON":              {[]byte(a.ID), []byte("Leyla")},
		"an ID in capitals":     {[]byte(strings.ToUpper(a.ID)), encode(good)},
		"a short ID":            {[]byte(a.ID[:31]), encode(good)},
		"too large":             {[]byte(a.ID), append(encode(good), bytes.Repeat([]byte(" "), 4096)...)},
		"a sealed key cut":      {[]byte(a.ID), encode(func(r record) record { r.Seed = r.Seed[:47]; return r }(good))},
		"a hash cut":            {[]byte(a.ID), encode(func(r record) record { r.Recovery = [][]byte{r.Recovery[0][:31]}; return r }(good))},
		"eleven hashes":         {[]byte(a.ID), encode(func(r record) record { r.Recovery = append(r.Recovery, r.Recovery[0]); return r }(good))},
		"a bad name":            {[]byte(a.ID), encode(func(r record) record { r.Name = "Le\nyla"; return r }(good))},
		"no device":             {[]byte(a.ID), encode(func(r record) record { r.Device = netip.Addr{}; return r }(good))},
		"a zero device key":     {[]byte(a.ID), encode(func(r record) record { r.DeviceKey = make([]byte, 32); return r }(good))},
		"a short device key":    {[]byte(a.ID), encode(func(r record) record { r.DeviceKey = r.DeviceKey[:31]; return r }(good))},
		"a step before 1970":    {[]byte(a.ID), encode(func(r record) record { r.Last = -1; return r }(good))},
		"added at no time":      {[]byte(a.ID), encode(func(r record) record { r.Added = 0; return r }(good))},
	} {
		if err := s.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(store.Admins)
			if err := b.Delete([]byte(a.ID)); err != nil {
				return err
			}
			if err := b.Put(put[0], put[1]); err != nil {
				return err
			}
			if _, err := List(tx); !errors.Is(err, ErrRecord) {
				return fmt.Errorf("listed: %v", err)
			}
			if _, _, err := Add(tx, k, admin(t, 2, "Farid"), now); !errors.Is(err, ErrRecord) {
				return fmt.Errorf("added beside it: %v", err)
			}
			return errors.New("roll back")
		}); err == nil || err.Error() != "roll back" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The good record still reads.
	if err := s.View(func(tx *bolt.Tx) error { _, err := List(tx); return err }); err != nil {
		t.Fatal(err)
	}
}

// A backup's record of an admin signs them in with their app, and with no
// recovery code: one used since the backup would work again.
func TestABackupHoldsNoRecoveryCode(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, codes, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	before := raw(t, s, a.ID)
	if err := s.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(store.Admins)
		v, err := WithoutRecovery([]byte(a.ID), b.Get([]byte(a.ID)))
		if err != nil {
			return err
		}
		return b.Put([]byte(a.ID), v)
	}); err != nil {
		t.Fatal(err)
	}
	after := raw(t, s, a.ID)
	if len(before.Recovery) != factor.RecoveryCodes || after.Recovery == nil || len(after.Recovery) != 0 {
		t.Fatalf("%d codes became %d", len(before.Recovery), len(after.Recovery))
	}
	before.Recovery = after.Recovery
	if !reflect.DeepEqual(before, after) {
		t.Error("something else of the record changed")
	}
	if _, err := WithoutRecovery([]byte(a.ID), []byte("{}")); !errors.Is(err, ErrRecord) {
		t.Errorf("a damaged record: %v", err)
	}
	if got, err := prove(s, k, a.ID, SignIn, Proof{Recovery: codes[0]}, now); err != nil || got.OK {
		t.Errorf("a recovery code from before: %+v, %v", got, err)
	}
	later := now.Add(factor.Step * time.Second)
	if got, err := prove(s, k, a.ID, SignIn, Proof{Code: factor.Code(n.Seed, later)}, later); err != nil || !got.OK {
		t.Errorf("their app's code: %+v, %v", got, err)
	}
}

func TestNewRecoveryCodesTakeThePlaceOfTheOldOnes(t *testing.T) {
	s, k := open(t)
	n := admin(t, 1, "Leyla")
	a, old, err := add(s, k, n)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := add(s, k, admin(t, 2, "Farid"))
	if err != nil {
		t.Fatal(err)
	}
	before, others := raw(t, s, a.ID), raw(t, s, other.ID)
	// As after a restore, when none is left, and as while some are.
	for _, left := range [][][]byte{{}, before.Recovery} {
		var codes factor.Codes
		if err := s.Update(func(tx *bolt.Tx) (err error) {
			r := before
			r.Recovery, r.Failures, r.Wait = left, 7, now.Unix()+60
			v, _ := json.Marshal(r)
			if err := tx.Bucket(store.Admins).Put([]byte(a.ID), v); err != nil {
				return err
			}
			codes, err = RenewRecovery(tx, k, a.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		r := raw(t, s, a.ID)
		if len(codes) != factor.RecoveryCodes || len(r.Recovery) != factor.RecoveryCodes {
			t.Fatalf("%d codes, %d kept", len(codes), len(r.Recovery))
		}
		use := func(code string) (at Attempt) {
			_ = s.Update(func(tx *bolt.Tx) error {
				at, _ = Prove(tx, k, a.ID, SignIn, Proof{Recovery: code}, now.Add(time.Hour))
				return errors.New("only a look: nothing is kept")
			})
			return at
		}
		for _, c := range old {
			if use(c).OK {
				t.Error("an earlier code still signs in")
			}
		}
		for _, c := range codes {
			if !use(c).OK {
				t.Error("a new code does not sign in")
			}
		}
		r.Recovery, before.Failures, before.Wait = before.Recovery, 7, now.Unix()+60
		if !reflect.DeepEqual(r, before) {
			t.Errorf("more than the codes changed: %+v", r)
		}
	}
	if got := raw(t, s, other.ID); !reflect.DeepEqual(got, others) {
		t.Error("another admin's codes changed")
	}
	if err := s.Update(func(tx *bolt.Tx) error { _, err := RenewRecovery(tx, k, strings.Repeat("0", 32)); return err }); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such admin: %v", err)
	}
	if err := s.Update(func(tx *bolt.Tx) error { _, err := RenewRecovery(tx, nil, a.ID); return err }); !errors.Is(err, ErrInput) {
		t.Errorf("no keys: %v", err)
	}
}
