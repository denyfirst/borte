package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// A copy of the log holds each record as one line of JSON: "Download" on the
// audit log's page gives the log so, and so it goes to a log server
// ([ADR 0018]). A line holds the record's own hash and the one before, so a
// copy can be checked by itself, record by record.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md

// MaxLine is the most bytes a line has.
const MaxLine = 1300

// line is a record as a copy holds it, its fields in this order.
type line struct {
	Record  uint64 `json:"record"`
	Time    string `json:"time"` // UTC, to the second
	Actor   string `json:"actor"`
	Device  string `json:"device,omitempty"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Say     string `json:"say"`
	Prev    string `json:"prev"`
	Hash    string `json:"hash"`
}

// last is the line that says how far the log is, while it stands still.
type last struct {
	Last uint64 `json:"last"`
	Hash string `json:"hash"`
}

// How the two begin. In JSON a quote inside a text is written \", so neither
// is ever found inside a record.
var (
	lineHead = []byte(`{"record":`)
	lastHead = []byte(`{"last":`)
)

var outcomes = map[Outcome]string{Done: "done", Refused: "refused", Failed: "failed"}

func (o Outcome) String() string { return outcomes[o] }

// Line is r as a copy holds it, without a newline.
func (r Record) Line() []byte {
	l := line{Record: r.Seq, Time: time.Unix(r.Time, 0).UTC().Format(time.RFC3339), Actor: r.Actor, Action: r.Action,
		Outcome: r.Outcome.String(), Say: r.Say, Prev: hex.EncodeToString(r.Prev[:]), Hash: hex.EncodeToString(r.Hash[:])}
	if r.Device.IsValid() {
		l.Device = r.Device.String()
	}
	return written(l)
}

// Short is a hash as people compare it: its first and last digits, as the
// audit log's page shows them beside a record.
func Short(hash [32]byte) string {
	return fmt.Sprintf("%x %x … %x", hash[:2], hash[2:4], hash[30:])
}

// LastLine is the line that says the log's last record is the one numbered
// seq, whose hash is hash.
func LastLine(seq uint64, hash [32]byte) []byte {
	return written(last{Last: seq, Hash: hex.EncodeToString(hash[:])})
}

func written(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)       // no browser reads it as a page
	_ = e.Encode(v)              // text and numbers alone
	return b.Bytes()[:b.Len()-1] // without the newline
}

var (
	// ErrNoLine is a line that holds no record.
	ErrNoLine = errors.New("this line holds no record of the audit log")
	// ErrChanged is a line that holds a record, but not as Borte wrote it.
	ErrChanged = errors.New("this record was changed after it was written")
)

// ReadLine reads the record in one line of a log server's file, whatever that
// server wrote before and behind it. It returns ErrNoLine for a line without
// one, and ErrChanged for one that is not as Line wrote it, down to the byte:
// changed, cut short, or with something put in that its hash does not cover.
// With ErrChanged the record has the number the line gives, or 0, and nothing
// else.
func ReadLine(b []byte) (Record, error) {
	i := bytes.Index(b, lineHead)
	if i < 0 {
		return Record{}, ErrNoLine
	}
	b = b[i:]
	var l line
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&l); err != nil {
		var n uint64
		_, _ = fmt.Sscanf(string(b[len(lineHead):min(len(b), len(lineHead)+20)]), "%d", &n)
		return Record{Seq: n}, ErrChanged
	}
	r, ok := l.read()
	if !ok || !bytes.Equal(r.Line(), b[:d.InputOffset()]) || r.Hash != r.hash() {
		return Record{Seq: l.Record}, ErrChanged
	}
	return r, nil
}

// read takes l for a record of the form the log takes. Whether it is written
// as Line writes it is ReadLine's to say.
func (l line) read() (Record, bool) {
	r := Record{Seq: l.Record, Actor: l.Actor, Action: l.Action, Say: l.Say}
	at, err := time.Parse(time.RFC3339, l.Time)
	if err != nil {
		return Record{}, false
	}
	r.Time = at.Unix()
	for o, word := range outcomes {
		if word == l.Outcome {
			r.Outcome = o
		}
	}
	if l.Device != "" {
		if r.Device, err = netip.ParseAddr(l.Device); err != nil {
			return Record{}, false
		}
	}
	if !unhex(&r.Prev, l.Prev) || !unhex(&r.Hash, l.Hash) {
		return Record{}, false
	}
	// Only the first record has none before it.
	return r, r.Seq > 0 && r.formed() && (r.Seq == 1) == (r.Prev == [32]byte{})
}

// ReadLast reads the line that says how far the log is, and reports whether b
// holds one.
func ReadLast(b []byte) (seq uint64, hash [32]byte, ok bool) {
	i := bytes.Index(b, lastHead)
	if i < 0 {
		return 0, hash, false
	}
	b = b[i:]
	var l last
	d := json.NewDecoder(bytes.NewReader(b))
	if d.Decode(&l) != nil || l.Last == 0 || !unhex(&hash, l.Hash) || !bytes.Equal(LastLine(l.Last, hash), b[:d.InputOffset()]) {
		return 0, [32]byte{}, false
	}
	return l.Last, hash, true
}

func unhex(out *[32]byte, s string) bool {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(out) {
		return false
	}
	*out = [32]byte(b)
	return true
}
