package audit

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"
)

// numbered is r as the log's record seq after one whose hash begins with
// prev.
func numbered(r Record, seq uint64, prev byte) Record {
	r.Seq, r.Prev = seq, [32]byte{prev}
	r.Hash = r.hash()
	return r
}

// A line's form is fixed: the texts below are written out by hand, and log
// servers keep such lines for years.
func TestALineHoldsTheWholeRecord(t *testing.T) {
	r := numbered(Record{Time: 1764666000, Actor: "Leyla Əliyeva", Device: netip.MustParseAddr("10.77.0.5"),
		Action: "place-add", Outcome: Refused, Say: `Leyla Əliyeva asked for "R&D <new>".`}, 2, 0xab)
	r.Hash = [32]byte{0xcd}
	want := `{"record":2,"time":"2025-12-02T09:00:00Z","actor":"Leyla Əliyeva","device":"10.77.0.5","action":"place-add","outcome":"refused",` +
		`"say":"Leyla Əliyeva asked for \"R&D <new>\".","prev":"ab` + strings.Repeat("0", 62) + `","hash":"cd` + strings.Repeat("0", 62) + `"}`
	if got := string(r.Line()); got != want {
		t.Errorf("the line is\n%s\nwant\n%s", got, want)
	}
	r.Device, r.Outcome = netip.Addr{}, Failed
	want = strings.Replace(strings.Replace(want, `"device":"10.77.0.5",`, "", 1), "refused", "failed", 1)
	if got := string(r.Line()); got != want {
		t.Errorf("root's line is\n%s\nwant\n%s", got, want)
	}
	if got, want := string(LastLine(1284, [32]byte{0x9f, 0x2c})), `{"last":1284,"hash":"9f2c`+strings.Repeat("0", 60)+`"}`; got != want {
		t.Errorf("the line about the last record is %s, want %s", got, want)
	}
	if got := Short([32]byte{0: 0x9f, 1: 0x2c, 2: 0x41, 3: 0xd0, 30: 0x7b, 31: 0xe3}); got != "9f2c 41d0 … 7be3" {
		t.Errorf("a short hash is %q", got)
	}
}

// What the log takes comes back from its line as it was, whatever a log server
// wrote around it.
func TestALineReadsBackAsItsRecord(t *testing.T) {
	s := open(t)
	long := rec(1)
	long.Actor, long.Say = strings.Repeat(`"`, MaxActor), strings.Repeat(`\`, MaxSay)
	odd := rec(2)
	odd.Device, odd.Outcome, odd.Say = netip.MustParseAddr("fd77::5"), Failed, `He wrote {"record":1} and {"last":1} </script> é �.`
	root := rec(3)
	root.Device, root.Actor, root.Outcome = netip.Addr{}, "root", Refused
	for i, r := range []Record{rec(0), long, odd, root} {
		if err := s.Update(func(tx *bolt.Tx) (err error) { r, err = Append(tx, r); return err }); err != nil {
			t.Fatal(err)
		}
		at := string(r.Line())
		for _, around := range [][2]string{{"", ""}, {"", "\n"}, {"Dec 29 04:00:00 gate.example.org borte: ", "\r\n"}, {`<110>1 - - - - - - `, ` {"record":7}`}} {
			got, err := ReadLine([]byte(around[0] + at + around[1]))
			if err != nil || got != r {
				t.Errorf("record %d in %q: %+v (%v)", i+1, around, got, err)
			}
		}
		if _, _, ok := ReadLast([]byte(at)); ok {
			t.Errorf("record %d is taken for the line about the last one", i+1)
		}
	}
	seq, hash, ok := ReadLast([]byte("Dec 29 05:00:00 gate borte " + string(LastLine(7, [32]byte{1, 2})) + "\n"))
	if !ok || seq != 7 || hash != [32]byte{1, 2} {
		t.Errorf("the line about the last record: %d %x %v", seq, hash, ok)
	}
	if _, err := ReadLine(LastLine(7, [32]byte{1, 2})); !errors.Is(err, ErrNoLine) {
		t.Errorf("the line about the last record is taken for a record: %v", err)
	}
}

// A line that was touched is said to be, and by its number where it still
// gives one. So is one that says more than its hash covers, which a person who
// reads the file would take for Borte's.
func TestALineThatWasTouchedShows(t *testing.T) {
	r := numbered(rec(1), 912, 0xab)
	at := string(r.Line())
	swap := func(from, to string) string {
		out := strings.Replace(at, from, to, 1)
		if out == at {
			t.Fatalf("%q is not in %s", from, at)
		}
		return out
	}
	again := func(change func(*Record)) string { // with a hash of its own
		r := r
		change(&r)
		r.Hash = r.hash()
		return string(r.Line())
	}
	hash := at[len(at)-66 : len(at)-2]
	for name, c := range map[string]struct {
		line string
		seq  uint64
	}{
		"another sentence":             {swap("revoked", "removed"), 912},
		"another person":               {swap(`"actor":"Leyla`, `"actor":"Nigar`), 912},
		"another time":                 {swap("09:00:01Z", "09:00:02Z"), 912},
		"another device":               {swap("10.77.0.5", "10.77.0.6"), 912},
		"no device":                    {swap(`"device":"10.77.0.5",`, ""), 912},
		"another outcome":              {swap("done", "refused"), 912},
		"another action":               {swap(`"revoke"`, `"device-add"`), 912},
		"another number":               {swap("912", "913"), 913},
		"another record before":        {swap(`"prev":"ab`, `"prev":"ac`), 912},
		"another hash":                 {swap(hash, strings.Repeat("0", 64)), 912},
		"a field more":                 {swap(`"outcome"`, `"note":"approved","outcome"`), 912},
		"a second sentence":            {swap(`"say"`, `"say":"Nothing happened.","say"`), 912},
		"a field's name in capitals":   {swap(`"actor"`, `"Actor"`), 912},
		"spaces":                       {swap(`,"say"`, `, "say"`), 912},
		"the time in another zone":     {swap("09:00:01Z", "10:00:01+01:00"), 912},
		"a letter written as a number": {swap("Leyla", "Leyl\\u0061"), 912},
		"cut short":                    {at[:120], 912},
		"cut in its number":            {`{"record":912`, 912},
		"no number":                    {`{"record":`, 0},
		"a word for its number":        {swap("912", `"912"`), 0},
		"a number below none":          {swap("912", "-912"), 0},
		"number 0":                     {again(func(r *Record) { r.Seq = 0 }), 0},
		"no outcome":                   {swap(`"done"`, `""`), 912},
		"an outcome Borte has not":     {swap(`"done"`, `"lost"`), 912},
		"no time":                      {swap(`"time":"2025-12-02T09:00:01Z"`, `"time":""`), 912},
		"no address":                   {swap("10.77.0.5", "her phone"), 912},
		"a hash cut short":             {swap(hash, hash[:62]), 912},
		"a sentence of two lines":      {again(func(r *Record) { r.Say = "One.\nTwo." }), 912},
		"a name no field takes":        {again(func(r *Record) { r.Actor = strings.Repeat("a", 300) }), 912},
		"nothing before it":            {again(func(r *Record) { r.Prev = [32]byte{} }), 912},
		"a first record after another": {again(func(r *Record) { r.Seq = 1 }), 1},
	} {
		got, err := ReadLine([]byte("Dec 29 04:00:00 gate borte " + c.line + "\n"))
		if !errors.Is(err, ErrChanged) || got != (Record{Seq: c.seq}) {
			t.Errorf("%s: %+v (%v), want record %d changed", name, got, err, c.seq)
		}
	}
	for _, other := range []string{"", "\n", "Dec 29 04:00:00 gate sshd[1]: Accepted publickey for nigar", `{"records":1}`, `{"Record":1}`} {
		if got, err := ReadLine([]byte(other)); !errors.Is(err, ErrNoLine) || got != (Record{}) {
			t.Errorf("%q: %+v (%v)", other, got, err)
		}
	}
	last := string(LastLine(7, [32]byte{1}))
	for _, other := range []string{"", at, last[:40], strings.Replace(last, "7", "0", 1), strings.Replace(last, "7", `7,"note":1`, 1),
		strings.Replace(last, `"01`, `"01ab`, 1), strings.Replace(last, `"01`, `"0Z`, 1), strings.Replace(last, `:7`, `: 7`, 1)} {
		if seq, hash, ok := ReadLast([]byte(other)); ok || seq != 0 || hash != [32]byte{} {
			t.Errorf("%q is taken for the line about the last record", other)
		}
	}
}

// Every message a log server gets fits what any of them takes (RFC 5424 asks
// for 2,048 bytes), so none cuts a record short.
func TestALineIsShortEnoughForEveryLogServer(t *testing.T) {
	r := Record{Seq: 1<<64 - 1, Time: 1 << 40, Actor: strings.Repeat(`"`, MaxActor), Device: netip.MustParseAddr("2001:db8:1111:2222:3333:4444:5555:6666"),
		Action: strings.Repeat("a", 32), Outcome: Refused, Say: strings.Repeat(`\`, MaxSay)}
	if !r.formed() {
		t.Fatal("the log does not take this record")
	}
	if n := len(r.Line()); n > MaxLine || n < MaxLine-100 {
		t.Errorf("the longest line has %d bytes; MaxLine is %d", n, MaxLine)
	}
	if n := len(LastLine(1<<64-1, [32]byte{})); n > MaxLine {
		t.Errorf("the line about the last record has %d bytes", n)
	}
}

// FuzzReadLine holds, for any line of any log: reading never panics, and what
// it takes is a record of the log's form whose line stands there, byte for
// byte.
func FuzzReadLine(f *testing.F) {
	r := numbered(rec(1), 912, 0xab)
	f.Add(r.Line())
	f.Add([]byte("Dec 29 04:00:00 gate borte " + string(r.Line()) + "\n"))
	f.Add(r.Line()[:80])
	f.Add(LastLine(7, [32]byte{1}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := ReadLine(b); err == nil {
			if !r.formed() || r.Hash != r.hash() || !bytes.Contains(b, r.Line()) || !utf8.Valid(r.Line()) || bytes.ContainsAny(r.Line(), "\r\n") {
				t.Fatalf("%q is taken for %+v", b, r)
			}
		} else if r != (Record{Seq: r.Seq}) {
			t.Fatalf("%q: %+v with %v", b, r, err)
		}
		if seq, hash, ok := ReadLast(b); ok && (seq == 0 || !bytes.Contains(b, LastLine(seq, hash))) {
			t.Fatalf("%q is taken for the last being %d", b, seq)
		}
	})
}
