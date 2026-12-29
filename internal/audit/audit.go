// Package audit keeps borted's audit log: every change, enrolment, sign-in
// and refusal, in order ([ADR 0007]).
//
// The log is append-only and hash-chained. Each record holds the SHA-256 of
// the record before it, and its own hash covers all it says, so a record
// changed, removed or moved later no longer fits its neighbours. The
// database also keeps the log's head, the last record's number and hash, so
// records cut from the end show too. Check walks the chain and says in
// plain words where it breaks.
//
// A record is written in the same transaction as the change it records, so
// there is never a change without its record.
//
// The chain shows what someone changed without care for it. Whoever can
// write borted's database can also write a new, consistent chain, which only a
// copy on another machine shows ([Record.Line]).
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/store"
)

// Outcome says how a recorded action ended.
type Outcome uint8

const (
	Done    Outcome = 1
	Refused Outcome = 2
	Failed  Outcome = 3
)

// Limits on what a record says.
const (
	MaxActor = 64
	MaxSay   = 400
)

// Restore is the action of the record that root brought the gate back from a
// backup, the first one after those the backup held.
const Restore = "restore"

// Record is one line of the log.
type Record struct {
	Seq     uint64     // 1 for the first record, then one more each time
	Time    int64      // Unix seconds
	Actor   string     // who acted: an admin's name, "root" or "Borte"
	Device  netip.Addr // the tunnel address it came from; zero for root's terminal or Borte itself
	Action  string     // what kind of thing happened, a short word such as "revoke"
	Outcome Outcome
	Say     string   // the sentence the audit page shows
	Prev    [32]byte // the record before's hash; zero for the first
	Hash    [32]byte
}

// ErrRecord is returned for a record the log does not take.
var ErrRecord = errors.New("not a record the audit log takes")

var action = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)

// valid reports whether r says something the log takes: a known outcome, an
// action word, one line of printable text with no secret in it.
func (r Record) valid() bool {
	return r.formed() && !logsafe.Secret(r.Actor) && !logsafe.Secret(r.Say)
}

// formed is valid without the look for secrets. A copy is read by it: what
// Borte takes for a secret may change, and an old record is none the worse.
func (r Record) formed() bool {
	return r.Time > 0 && r.Outcome >= Done && r.Outcome <= Failed && action.MatchString(r.Action) &&
		plain(r.Actor, MaxActor) && plain(r.Say, MaxSay) && r.Say != "" && r.Actor != "" &&
		(r.Device == netip.Addr{} || (r.Device.IsValid() && r.Device.Zone() == "" && !r.Device.Is4In6()))
}

func plain(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(c rune) bool { return !unicode.IsPrint(c) }) < 0
}

var keyHead = []byte("audit-head")

// The domain the hash covers, so no other SHA-256 in Borte can stand for a
// record's.
const domain = "borte audit v1\x00"

// encode writes everything but the hash, in one fixed form.
func (r Record) encode() []byte {
	b := []byte{1}
	b = binary.BigEndian.AppendUint64(b, r.Seq)
	b = binary.BigEndian.AppendUint64(b, uint64(r.Time)) // #nosec G115 -- valid holds it positive.
	b = append(b, byte(r.Outcome))
	switch {
	case !r.Device.IsValid():
		b = append(b, 0)
	case r.Device.Is4():
		v := r.Device.As4()
		b = append(append(b, 4), v[:]...)
	default:
		v := r.Device.As16()
		b = append(append(b, 6), v[:]...)
	}
	b = append(b, byte(len(r.Actor))) // #nosec G115 -- valid bounds it to MaxActor.
	b = append(b, r.Actor...)
	b = append(b, byte(len(r.Action))) // #nosec G115 -- 32 at most.
	b = append(b, r.Action...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.Say))) // #nosec G115 -- valid bounds it to MaxSay.
	b = append(b, r.Say...)
	return append(b, r.Prev[:]...)
}

func (r Record) hash() [32]byte {
	return sha256.Sum256(append([]byte(domain), r.encode()...))
}

// decode reads a stored record and accepts only what Append writes.
func decode(v []byte) (Record, bool) {
	if len(v) < 1+8+8+1+1+1+1+2+32+32 || v[0] != 1 {
		return Record{}, false
	}
	var r Record
	in := v[1:]
	take := func(n int) []byte {
		if len(in) < n {
			return nil
		}
		out := in[:n]
		in = in[n:]
		return out
	}
	r.Seq = binary.BigEndian.Uint64(take(8))
	t := binary.BigEndian.Uint64(take(8))
	if t > 1<<62 {
		return Record{}, false
	}
	r.Time = int64(t) // #nosec G115 -- checked above.
	r.Outcome = Outcome(take(1)[0])
	switch take(1)[0] {
	case 0:
	case 4:
		a := take(4)
		if a == nil {
			return Record{}, false
		}
		r.Device = netip.AddrFrom4([4]byte(a))
	case 6:
		a := take(16)
		if a == nil {
			return Record{}, false
		}
		r.Device = netip.AddrFrom16([16]byte(a))
	default:
		return Record{}, false
	}
	str := func(n int) (string, bool) {
		s := take(n)
		return string(s), s != nil
	}
	n := take(1)
	if n == nil {
		return Record{}, false
	}
	actor, ok1 := str(int(n[0]))
	n = take(1)
	if n == nil {
		return Record{}, false
	}
	act, ok2 := str(int(n[0]))
	n2 := take(2)
	if n2 == nil {
		return Record{}, false
	}
	say, ok3 := str(int(binary.BigEndian.Uint16(n2)))
	prev, hash := take(32), take(32)
	if !ok1 || !ok2 || !ok3 || prev == nil || hash == nil || len(in) != 0 {
		return Record{}, false
	}
	r.Actor, r.Action, r.Say = actor, act, say
	r.Prev, r.Hash = [32]byte(prev), [32]byte(hash)
	return r, r.Seq > 0 && r.valid()
}

// MaxBytes is the most bytes a record has as Bytes writes it.
const MaxBytes = 1 + 8 + 8 + 1 + 1 + 16 + 1 + MaxActor + 1 + 32 + 2 + MaxSay + 32 + 32

// Bytes is r as the log keeps it, for another of Borte's processes.
func (r Record) Bytes() []byte { return append(r.encode(), r.Hash[:]...) }

// ReadBytes reads what Bytes wrote. It takes only a record Append can have
// written, with the hash that covers what it says.
func ReadBytes(b []byte) (Record, bool) {
	r, ok := decode(b)
	return r, ok && r.follows() && r.Hash == r.hash()
}

// follows reports whether r names the record before it, which only the first
// has none of.
func (r Record) follows() bool { return (r.Seq == 1) == (r.Prev == [32]byte{}) }

func key(seq uint64) []byte { return binary.BigEndian.AppendUint64(nil, seq) }

// Append writes r as the log's next record and returns it with its number
// and hashes. It refuses a record that says too much, says it in more than
// one line, or holds anything that looks like a secret.
func Append(tx *bolt.Tx, r Record) (Record, error) {
	if !r.valid() {
		return Record{}, ErrRecord
	}
	seq, last, err := head(tx)
	if err != nil {
		return Record{}, err
	}
	r.Seq, r.Prev = seq+1, last
	r.Hash = r.hash()
	if err := tx.Bucket(store.Audit).Put(key(r.Seq), r.Bytes()); err != nil {
		return Record{}, err
	}
	return r, tx.Bucket(store.Meta).Put(keyHead, append(key(r.Seq), r.Hash[:]...))
}

// head reads the log's head: the last record's number and hash.
func head(tx *bolt.Tx) (uint64, [32]byte, error) {
	v := tx.Bucket(store.Meta).Get(keyHead)
	switch {
	case v == nil:
		return 0, [32]byte{}, nil
	case len(v) != 8+32:
		return 0, [32]byte{}, fmt.Errorf("%w: the log's head cannot be read", ErrRecord)
	}
	return binary.BigEndian.Uint64(v), [32]byte(v[8:]), nil
}

// Check is what Verify found.
type Check struct {
	Records uint64 // records that hold, from the first
	Whole   bool
	At      uint64 // the first record that does not hold; 0 when whole
	Why     string // in plain words, for the audit page; empty when whole
}

// Verify walks the whole log from its first record and checks each
// record's hash, its place after the record before, and the log's head.
func Verify(tx *bolt.Tx) Check {
	seqHead, hashHead, err := head(tx)
	if err != nil {
		return Check{Why: "The log's head cannot be read."}
	}
	var (
		next = uint64(1)
		prev [32]byte
	)
	c := tx.Bucket(store.Audit).Cursor()
	for k, v := c.First(); k != nil; k, v = c.Next() {
		if len(k) != 8 {
			return broken(next, fmt.Sprintf("Record %d is followed by something that is not a record.", next-1))
		}
		at := binary.BigEndian.Uint64(k)
		if at != next {
			return broken(next, fmt.Sprintf("Record %d is missing.", next))
		}
		r, ok := decode(v)
		if !ok || r.Seq != at {
			return broken(at, fmt.Sprintf("Record %d cannot be read.", at))
		}
		if r.Hash != r.hash() {
			return broken(at, fmt.Sprintf("Record %d was changed after it was written.", at))
		}
		if r.Prev != prev {
			return broken(at, fmt.Sprintf("Record %d does not follow record %d.", at, at-1))
		}
		prev, next = r.Hash, next+1
	}
	written := next - 1
	switch {
	case seqHead > written:
		return broken(written+1, fmt.Sprintf("The log ends at record %d, but %d were written.", written, seqHead))
	case seqHead < written || !bytes.Equal(hashHead[:], prev[:]):
		return broken(written, fmt.Sprintf("The log's head does not match record %d, its last.", written))
	}
	return Check{Records: written, Whole: true}
}

func broken(at uint64, why string) Check {
	return Check{Records: at - 1, At: at, Why: why}
}

// Newest returns up to limit records, newest first, that come before the
// record numbered before; 0 starts from the newest of all.
func Newest(tx *bolt.Tx, before uint64, limit int) ([]Record, error) {
	if limit <= 0 {
		return nil, nil
	}
	c := tx.Bucket(store.Audit).Cursor()
	var k, v []byte
	if before == 0 {
		k, v = c.Last()
	} else {
		k, _ = c.Seek(key(before))
		if k == nil {
			k, v = c.Last()
		} else {
			k, v = c.Prev()
		}
	}
	var out []Record
	for ; k != nil && len(out) < limit; k, v = c.Prev() {
		r, ok := decode(v)
		if !ok || !bytes.Equal(k, key(r.Seq)) {
			return out, fmt.Errorf("%w: record %x cannot be read", ErrRecord, k)
		}
		out = append(out, r)
	}
	return out, nil
}

// From returns up to limit records, oldest first, from the record numbered
// from on.
func From(tx *bolt.Tx, from uint64, limit int) ([]Record, error) {
	var out []Record
	c := tx.Bucket(store.Audit).Cursor()
	for k, v := c.Seek(key(from)); k != nil && len(out) < limit; k, v = c.Next() {
		r, ok := decode(v)
		if !ok || !bytes.Equal(k, key(r.Seq)) {
			return out, fmt.Errorf("%w: record %x cannot be read", ErrRecord, k)
		}
		out = append(out, r)
	}
	return out, nil
}

// After gives f every record after the one numbered after that can be read,
// oldest first, and returns the last one's number, 0 for an empty log. One
// that cannot be read is Verify's to say; what comes behind it is not held
// up by it.
func After(tx *bolt.Tx, after uint64, f func(Record)) uint64 {
	last := Last(tx)
	if last <= after {
		return last
	}
	c := tx.Bucket(store.Audit).Cursor()
	for k, v := c.Seek(key(after + 1)); k != nil; k, v = c.Next() {
		if r, ok := decode(v); ok && bytes.Equal(k, key(r.Seq)) {
			f(r)
		}
	}
	return last
}

// Next returns up to limit records after the one numbered after that hold by
// themselves, oldest first, and the number of the last one it looked at, which
// is after when there is none. One that does not hold is Verify's to say, and
// does not hold up those behind it.
func Next(tx *bolt.Tx, after uint64, limit int) (rs []Record, upto uint64) {
	upto = after
	c := tx.Bucket(store.Audit).Cursor()
	for k, v := c.Seek(key(after + 1)); k != nil && len(rs) < limit; k, v = c.Next() {
		if len(k) != 8 {
			continue
		}
		upto = binary.BigEndian.Uint64(k)
		if r, ok := ReadBytes(v); ok && r.Seq == upto {
			rs = append(rs, r)
		}
	}
	return rs, upto
}

// HashAt is the hash the log holds for the record numbered seq, and zero when
// it holds none.
func HashAt(tx *bolt.Tx, seq uint64) (hash [32]byte) {
	v := tx.Bucket(store.Audit).Get(key(seq))
	copy(hash[:], v[max(0, len(v)-len(hash)):])
	return hash
}

// Thousands writes a record's number, or how many there are, with a comma
// between each three digits.
func Thousands(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Last is the number of the log's last record, 0 for an empty log.
func Last(tx *bolt.Tx) uint64 {
	k, _ := tx.Bucket(store.Audit).Cursor().Last()
	if len(k) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(k)
}
