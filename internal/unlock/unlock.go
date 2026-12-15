// Package unlock keeps each person's code ([ADR 0010]): the key their
// authenticator app holds, sealed under the credential systemd keeps; the
// last step taken, so a code works once; and their wrong codes, counted
// across all their devices by the admins' rule, so more devices buy no more
// tries.
//
// A person gets their key in one of two ways, and only while they have no
// code:
//   - In person: an admin's dialog shows a new key, and the code the
//     person's app then gives, typed into the same dialog, makes it theirs.
//   - From afar: an admin makes a setup code, kept only as its keyed hash.
//     Typed on the unlock page from one of the person's own devices, it is
//     used up and shows a new key on that device; a code from that key,
//     typed on the same device, makes it theirs.
//
// A key shown is kept sealed only until its first code, and only for a few
// minutes. Nothing of it is the person's code until that code checks.
//
// Each person's code is one record in the store's codes bucket under the
// person's ID, read only whole and as written. A person with nothing to keep
// has no record, and removing a person removes theirs. The caller writes
// the audit record in the same transaction.
//
// [ADR 0010]: https://github.com/denyfirst/borte/blob/main/docs/adr/0010-unlocking.md
package unlock

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
)

const (
	// InPerson is how long a key shown in an admin's dialog waits for its
	// first code: the dialog shows its QR code for two minutes.
	InPerson = 2 * time.Minute
	// Afar is how long a key a setup code showed waits for its first code.
	Afar = 10 * time.Minute
	// SetupLife is how long a setup code may be used.
	SetupLife = 24 * time.Hour

	// keyUse seals a person's code key, and shownUse a key shown and not
	// yet proved, so neither can stand in for the other, nor for an
	// admin's sign-in key.
	keyUse   = "code key"
	shownUse = "code key shown"
	// maxRecord bounds one stored record: a full one is under 600 bytes.
	maxRecord = 2048
)

var (
	ErrNoPerson = errors.New("no such person")
	ErrDevice   = errors.New("that device is not the person's")
	ErrRecord   = errors.New("a person's code record is damaged")
	ErrInput    = errors.New("not a code this package takes")
	ErrCodeSet  = errors.New("the person has a code already: reset it first")
	ErrNoCode   = errors.New("the person has no code")
	ErrNoSetup  = errors.New("no setup code or shown key waits for this")
	ErrCode     = errors.New("the code is not the one the key gives now: the app did not scan it, or its clock is wrong")
	ErrWait     = errors.New("too many wrong codes in a row: unlocking is closed for a while")
)

// Code is what may be shown of a person's code: nothing secret.
type Code struct {
	Set        int64  // when it was set up, Unix seconds; 0 for no code
	Afar       bool   // set up from afar, with a setup code
	Unlocked   int64  // the last unlock, Unix seconds; 0 for none since
	UnlockedOn string // the device it was on, by ID
	Failures   int    // wrong codes in a row
	Wait       int64  // no code is tried before then, Unix seconds; 0 for none
	WrongOn    string // the device of the last wrong code, by ID
	SetupUntil int64  // a setup code may be used until then; 0 for none
	// ShownOn is the device a setup code showed a key on, which waits there
	// for its first code until ShownUntil; "" for none.
	ShownOn    string
	ShownUntil int64
}

// Attempt is how a typed code went.
type Attempt struct {
	OK     bool
	Wrong  int       // wrong codes in a row, this one included
	Wait   time.Time // no code is tried before then; zero for none
	Closed bool      // this wrong code closed unlocking
}

// record is a person's code as the store keeps it. Each part is written
// only while it holds something.
type record struct {
	Key         []byte `json:"key,omitempty"`  // sealed
	Last        int64  `json:"last,omitempty"` // the last TOTP step taken
	Set         int64  `json:"set,omitempty"`
	Afar        bool   `json:"afar,omitempty"`
	Unlocked    int64  `json:"unlocked,omitempty"`
	UnlockedOn  string `json:"unlocked_on,omitempty"`
	Failures    int    `json:"failures,omitempty"`
	Wait        int64  `json:"wait,omitempty"`
	WrongOn     string `json:"wrong_on,omitempty"`
	Setup       []byte `json:"setup,omitempty"` // a setup code's keyed hash
	SetupUntil  int64  `json:"setup_until,omitempty"`
	Shown       []byte `json:"shown,omitempty"` // sealed
	ShownUntil  int64  `json:"shown_until,omitempty"`
	ShownDevice string `json:"shown_device,omitempty"` // shown from afar on this device
	ShownAdmin  string `json:"shown_admin,omitempty"`  // shown in this admin's dialog
}

func (r record) code() Code {
	c := Code{Set: r.Set, Afar: r.Afar, Unlocked: r.Unlocked, UnlockedOn: r.UnlockedOn, Failures: r.Failures,
		Wait: r.Wait, WrongOn: r.WrongOn, SetupUntil: r.SetupUntil}
	if r.Shown != nil && r.ShownDevice != "" {
		c.ShownOn, c.ShownUntil = r.ShownDevice, r.ShownUntil
	}
	return c
}

func (r record) empty() bool {
	return r.Key == nil && r.Setup == nil && r.Shown == nil && r.Failures == 0
}

// Of returns a person's code.
func Of(tx *bolt.Tx, person string) (Code, error) {
	r, err := load(tx, person)
	return r.code(), err
}

// All returns every code a record holds, by person ID; a person with no
// record has none of it.
func All(tx *bolt.Tx) (map[string]Code, error) {
	out := map[string]Code{}
	err := tx.Bucket(store.Codes).ForEach(func(k, v []byte) error {
		if _, err := people.ByID(tx, string(k)); err != nil {
			return ErrRecord
		}
		r, err := decode(k, v)
		if err != nil {
			return err
		}
		out[string(k)] = r.code()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ShowInPerson makes a new key for a person with no code, to show in an
// admin's dialog. It waits InPerson for its first code, from that admin's
// dialog alone; a key shown before ends.
func ShowInPerson(tx *bolt.Tx, keys *seal.Keys, person, admin string, now time.Time) (factor.Seed, error) {
	if keys == nil || !store.ValidID([]byte(admin)) || now.Unix() <= 0 {
		return factor.Seed{}, ErrInput
	}
	r, err := load(tx, person)
	if err != nil {
		return factor.Seed{}, err
	}
	if r.Key != nil {
		return factor.Seed{}, ErrCodeSet
	}
	seed, err := r.show(keys, person, now.Add(InPerson))
	if err != nil {
		return factor.Seed{}, err
	}
	r.ShownAdmin = admin
	return seed, keep(tx, person, r)
}

// FinishInPerson takes the first code from a key ShowInPerson showed, typed
// in the same admin's dialog, and makes the key the person's code. A wrong
// code is ErrCode and changes nothing: the admin is there, and the dialog
// may be tried again until the key's time is up.
func FinishInPerson(tx *bolt.Tx, keys *seal.Keys, person, admin, code string, now time.Time) error {
	if keys == nil || !store.ValidID([]byte(admin)) || now.Unix() <= 0 || !validCode(code) {
		return ErrInput
	}
	r, err := load(tx, person)
	if err != nil {
		return err
	}
	if r.Key != nil {
		return ErrCodeSet
	}
	if r.Shown == nil || r.ShownAdmin != admin || now.Unix() >= r.ShownUntil {
		return ErrNoSetup
	}
	seed, err := openKey(keys, shownUse, person, r.Shown)
	if err != nil {
		return err
	}
	defer clear(seed[:])
	step, ok := factor.Check(seed, code, now, -1)
	if !ok {
		return ErrCode
	}
	if err := r.set(keys, person, seed, step, false, now); err != nil {
		return err
	}
	return keep(tx, person, r)
}

// MakeSetup makes a setup code for a person with no code: good once, until
// SetupLife from now, typed from one of the person's own devices. A setup
// code made before ends, and so does a key shown. The store keeps only the
// code's keyed hash; the code itself exists only in the answer.
func MakeSetup(tx *bolt.Tx, keys *seal.Keys, person string, now time.Time) (factor.Setup, time.Time, error) {
	if keys == nil || now.Unix() <= 0 {
		return "", time.Time{}, ErrInput
	}
	r, err := load(tx, person)
	if err != nil {
		return "", time.Time{}, err
	}
	if r.Key != nil {
		return "", time.Time{}, ErrCodeSet
	}
	s, err := factor.NewSetup()
	if err != nil {
		return "", time.Time{}, err
	}
	letters, ok := factor.ParseSetup(string(s))
	if !ok {
		return "", time.Time{}, ErrInput
	}
	d, err := keys.Digest(person, letters)
	if err != nil {
		return "", time.Time{}, err
	}
	r.Setup, r.SetupUntil = d[:], now.Add(SetupLife).Unix()
	r.endShown()
	if err := keep(tx, person, r); err != nil {
		return "", time.Time{}, err
	}
	return s, time.Unix(r.SetupUntil, 0), nil
}

// UseSetup takes a setup code typed on the unlock page from device, one of
// the person's. A right one is used up and shows a new key, which waits
// Afar for its first code from that device alone. A wrong one counts as a
// wrong code. While unlocking is closed, no code is tried, nothing is
// written, and the error is ErrWait. Malformed input is ErrInput and is not
// counted: it cannot be right.
func UseSetup(tx *bolt.Tx, keys *seal.Keys, person, device, typed string, now time.Time) (factor.Seed, Attempt, error) {
	r, err := begin(tx, keys, person, device, now)
	if err != nil {
		return factor.Seed{}, Attempt{Wrong: r.Failures, Wait: waitOf(r)}, err
	}
	letters, ok := factor.ParseSetup(typed)
	if !ok {
		return factor.Seed{}, Attempt{}, ErrInput
	}
	if r.Key != nil {
		return factor.Seed{}, Attempt{}, ErrCodeSet
	}
	if r.Setup == nil || now.Unix() >= r.SetupUntil {
		return factor.Seed{}, Attempt{}, ErrNoSetup
	}
	d, err := keys.Digest(person, letters)
	if err != nil {
		return factor.Seed{}, Attempt{}, err
	}
	if subtle.ConstantTimeCompare(d[:], r.Setup) != 1 {
		a := r.wrong(device, now)
		return factor.Seed{}, a, keep(tx, person, r)
	}
	r.Setup, r.SetupUntil = nil, 0
	r.right()
	seed, err := r.show(keys, person, now.Add(Afar))
	if err != nil {
		return factor.Seed{}, Attempt{}, err
	}
	r.ShownDevice = device
	if err := keep(tx, person, r); err != nil {
		return factor.Seed{}, Attempt{}, err
	}
	return seed, Attempt{OK: true}, nil
}

// FinishAfar takes the first code from a key UseSetup showed, typed on the
// device it was shown on. A right code makes the key the person's code; a
// wrong one counts, as at UseSetup.
func FinishAfar(tx *bolt.Tx, keys *seal.Keys, person, device, code string, now time.Time) (Attempt, error) {
	r, err := begin(tx, keys, person, device, now)
	if err != nil {
		return Attempt{Wrong: r.Failures, Wait: waitOf(r)}, err
	}
	if !validCode(code) {
		return Attempt{}, ErrInput
	}
	if r.Key != nil {
		return Attempt{}, ErrCodeSet
	}
	if r.Shown == nil || r.ShownDevice != device || now.Unix() >= r.ShownUntil {
		return Attempt{}, ErrNoSetup
	}
	seed, err := openKey(keys, shownUse, person, r.Shown)
	if err != nil {
		return Attempt{}, err
	}
	defer clear(seed[:])
	step, ok := factor.Check(seed, code, now, -1)
	if !ok {
		a := r.wrong(device, now)
		return a, keep(tx, person, r)
	}
	if err := r.set(keys, person, seed, step, true, now); err != nil {
		return Attempt{}, err
	}
	// The first code was typed on this device, which it then unlocks, so
	// it counts as an unlock there: the person may add a passkey at once.
	r.Unlocked, r.UnlockedOn = now.Unix(), device
	return Attempt{OK: true}, keep(tx, person, r)
}

// Prove checks a code typed to unlock device, one of the person's. A right
// code is taken once: its step is kept, and so is this unlock. A wrong one
// counts, as at UseSetup.
func Prove(tx *bolt.Tx, keys *seal.Keys, person, device, code string, now time.Time) (Attempt, error) {
	r, err := begin(tx, keys, person, device, now)
	if err != nil {
		return Attempt{Wrong: r.Failures, Wait: waitOf(r)}, err
	}
	if !validCode(code) {
		return Attempt{}, ErrInput
	}
	if r.Key == nil {
		return Attempt{}, ErrNoCode
	}
	seed, err := openKey(keys, keyUse, person, r.Key)
	if err != nil {
		return Attempt{}, err
	}
	defer clear(seed[:])
	step, ok := factor.Check(seed, code, now, r.Last)
	if !ok {
		a := r.wrong(device, now)
		return a, keep(tx, person, r)
	}
	r.Last, r.Unlocked, r.UnlockedOn = step, now.Unix(), device
	r.right()
	return Attempt{OK: true}, keep(tx, person, r)
}

// ProvePasskey checks a passkey used to unlock device, one of the person's
// ([ADR 0011]): check says whether it is right, with nil, or refused, with
// passkey.ErrRefused or passkey.ErrCounter. A passkey is taken only from a
// person whose code is set up, and while unlocking is closed check is not
// run at all. A refused passkey counts as a wrong code, by the same rule;
// a right one keeps this unlock, as a right code does. Any other error from
// check is returned as it is, and nothing is counted.
func ProvePasskey(tx *bolt.Tx, keys *seal.Keys, person, device string, now time.Time, check func() error) (Attempt, error) {
	r, err := begin(tx, keys, person, device, now)
	if err != nil {
		return Attempt{Wrong: r.Failures, Wait: waitOf(r)}, err
	}
	if r.Key == nil {
		return Attempt{}, ErrNoCode
	}
	switch err := check(); {
	case errors.Is(err, passkey.ErrRefused) || errors.Is(err, passkey.ErrCounter):
		a := r.wrong(device, now)
		return a, keep(tx, person, r)
	case err != nil:
		return Attempt{}, err
	}
	r.Unlocked, r.UnlockedOn = now.Unix(), device
	r.right()
	return Attempt{OK: true}, keep(tx, person, r)
}

// AddWithin is how long after unlocking a device with the code or a passkey
// its person may add or remove a passkey on it ([ADR 0011]).
const AddWithin = 10 * time.Minute

// MayAddUntil returns until when the person whose code is c may add or
// remove a passkey on device: AddWithin after their last unlock, when it
// was on that device. Zero means not now.
func MayAddUntil(c Code, device string, now time.Time) time.Time {
	if c.Set == 0 || c.Unlocked == 0 || c.UnlockedOn != device || c.Unlocked > now.Unix() {
		return time.Time{}
	}
	until := time.Unix(c.Unlocked, 0).Add(AddWithin)
	if !now.Before(until) {
		return time.Time{}
	}
	return until
}

// Reset removes a person's code: its key, a setup code waiting, a key
// shown, and their passkeys, since a reset is for a lost factor
// ([ADR 0011]). Wrong codes and their wait stay, so a reset does not open
// unlocking. It returns the code as it was, and ErrNoCode when there was
// nothing to remove.
//
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md
func Reset(tx *bolt.Tx, person string) (Code, error) {
	r, err := load(tx, person)
	if err != nil {
		return Code{}, err
	}
	before := r.code()
	if r.Key == nil && r.Setup == nil && r.Shown == nil {
		return before, ErrNoCode
	}
	r.Key, r.Last, r.Set, r.Afar, r.Unlocked, r.UnlockedOn = nil, 0, 0, false, 0, ""
	r.Setup, r.SetupUntil = nil, 0
	r.endShown()
	if _, err := passkey.RemoveAll(tx, passkey.Person(person)); err != nil {
		return Code{}, err
	}
	return before, keep(tx, person, r)
}

// EndWait lets a person try codes again at once, and starts their count of
// wrong codes anew. It returns the code as it was.
func EndWait(tx *bolt.Tx, person string) (Code, error) {
	r, err := load(tx, person)
	if err != nil {
		return Code{}, err
	}
	before := r.code()
	r.right()
	return before, keep(tx, person, r)
}

// begin reads the record a code typed on the unlock page needs, after the
// checks every such code takes: the device is the person's, and unlocking
// is open. While it is closed the error is ErrWait, with the record.
func begin(tx *bolt.Tx, keys *seal.Keys, person, device string, now time.Time) (record, error) {
	if keys == nil || now.Unix() <= 0 {
		return record{}, ErrInput
	}
	d, err := people.DeviceByID(tx, device)
	if errors.Is(err, people.ErrNoDevice) {
		return record{}, ErrDevice
	} else if err != nil {
		return record{}, err
	}
	r, err := load(tx, person)
	if err != nil {
		return record{}, err
	}
	if d.Person != person {
		return record{}, ErrDevice
	}
	if now.Unix() < r.Wait {
		return r, ErrWait
	}
	return r, nil
}

func waitOf(r record) time.Time {
	if r.Wait == 0 {
		return time.Time{}
	}
	return time.Unix(r.Wait, 0)
}

// show makes a new key, keeps it sealed as the key shown until then, and
// returns it. The caller says where it was shown.
func (r *record) show(keys *seal.Keys, person string, until time.Time) (factor.Seed, error) {
	seed, err := factor.NewSeed()
	if err != nil {
		return factor.Seed{}, err
	}
	sealed, err := keys.Seal(shownUse, person, seed[:])
	if err != nil {
		clear(seed[:])
		return factor.Seed{}, err
	}
	r.endShown()
	r.Shown, r.ShownUntil = sealed, until.Unix()
	return seed, nil
}

func (r *record) endShown() {
	r.Shown, r.ShownUntil, r.ShownDevice, r.ShownAdmin = nil, 0, "", ""
}

// set makes seed the person's code key, its proving step the last one
// taken; what waited for it ends, and so does the count of wrong codes.
func (r *record) set(keys *seal.Keys, person string, seed factor.Seed, step int64, afar bool, now time.Time) error {
	sealed, err := keys.Seal(keyUse, person, seed[:])
	if err != nil {
		return err
	}
	r.Key, r.Last, r.Set, r.Afar, r.Unlocked, r.UnlockedOn = sealed, step, now.Unix(), afar, 0, ""
	r.Setup, r.SetupUntil = nil, 0
	r.endShown()
	r.right()
	return nil
}

// openKey opens a key sealed for that use and person.
func openKey(keys *seal.Keys, use, person string, sealed []byte) (factor.Seed, error) {
	plain, err := keys.Open(use, person, sealed)
	if err != nil {
		return factor.Seed{}, ErrRecord
	}
	defer clear(plain)
	var s factor.Seed
	if len(plain) != len(s) {
		return factor.Seed{}, ErrRecord
	}
	copy(s[:], plain)
	return s, nil
}

// wrong counts a wrong code typed on device, and closes unlocking for the
// admins' wait when the count calls for one.
func (r *record) wrong(device string, now time.Time) Attempt {
	r.Failures = min(r.Failures+1, admins.MaxFailures)
	r.WrongOn = device
	a := Attempt{Wrong: r.Failures}
	if wait := admins.WaitAfter(r.Failures); wait > 0 {
		r.Wait = now.Add(wait).Unix()
		a.Wait, a.Closed = time.Unix(r.Wait, 0), true
	}
	return a
}

// right opens unlocking and starts the count of wrong codes anew.
func (r *record) right() { r.Failures, r.Wait, r.WrongOn = 0, 0, "" }

// validCode is six decimal digits, the only form a code takes.
func validCode(code string) bool {
	if len(code) != factor.Digits {
		return false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// load reads a person's record: an empty one when they have none.
func load(tx *bolt.Tx, person string) (record, error) {
	if _, err := people.ByID(tx, person); errors.Is(err, people.ErrNotFound) {
		return record{}, ErrNoPerson
	} else if err != nil {
		return record{}, err
	}
	v := tx.Bucket(store.Codes).Get([]byte(person))
	if v == nil {
		return record{}, nil
	}
	return decode([]byte(person), v)
}

// keep writes a person's record, or deletes it when nothing is left in it.
func keep(tx *bolt.Tx, person string, r record) error {
	b := tx.Bucket(store.Codes)
	if r.empty() {
		return b.Delete([]byte(person))
	}
	v, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return b.Put([]byte(person), v)
}

// decode reads a record exactly as keep writes one: every part whole and
// consistent with the rest, and never empty.
func decode(id, v []byte) (record, error) {
	if !store.ValidID(id) || len(v) > maxRecord {
		return record{}, ErrRecord
	}
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	var r record
	if err := d.Decode(&r); err != nil || d.Decode(&struct{}{}) != io.EOF {
		return record{}, ErrRecord
	}
	sealedKey := factor.SeedSize + seal.Overhead
	optionalID := func(s string) bool { return s == "" || store.ValidID([]byte(s)) }
	switch {
	case r.empty(),
		r.Key != nil && len(r.Key) != sealedKey, (r.Key != nil) != (r.Set > 0), r.Set < 0, r.Last < 0,
		r.Key == nil && (r.Last != 0 || r.Afar || r.Unlocked != 0),
		r.Unlocked < 0, (r.Unlocked > 0) != (r.UnlockedOn != ""), !optionalID(r.UnlockedOn),
		r.Failures < 0, r.Failures > admins.MaxFailures, r.Wait < 0, !optionalID(r.WrongOn),
		(r.Failures > 0) != (r.WrongOn != ""), r.Failures == 0 && r.Wait != 0,
		r.Setup != nil && len(r.Setup) != 32, (r.Setup != nil) != (r.SetupUntil > 0), r.SetupUntil < 0,
		r.Shown != nil && len(r.Shown) != sealedKey, (r.Shown != nil) != (r.ShownUntil > 0), r.ShownUntil < 0,
		!optionalID(r.ShownDevice), !optionalID(r.ShownAdmin),
		(r.Shown != nil) != ((r.ShownDevice != "") != (r.ShownAdmin != "")),
		r.Shown == nil && (r.ShownDevice != "" || r.ShownAdmin != ""),
		r.Key != nil && (r.Setup != nil || r.Shown != nil):
		return record{}, ErrRecord
	}
	return r, nil
}
