package auditsend

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// some are n records of a log, the first as long as one can be.
func some(t testing.TB, n int) (out []audit.Record) {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(tx *bolt.Tx) error {
		for i := range n {
			r := audit.Record{Time: 1798534800 + int64(i), Actor: "Leyla", Device: netip.MustParseAddr("10.77.0.10"),
				Action: "sign-in", Outcome: audit.Done, Say: "Leyla signed in."}
			if i == 0 {
				r.Device, r.Action = netip.MustParseAddr("fd77::5"), strings.Repeat("a", 32)
				r.Actor, r.Say = strings.Repeat("Leyla ", 99)[:audit.MaxActor], strings.Repeat("did it ", 99)[:audit.MaxSay]
			}
			r, err := audit.Append(tx, r)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func theServer() logserver.Server {
	return logserver.Server{At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org", Cert: appcert.Cert{Name: "*.example.org"}}
}

func same(a, b request) bool {
	return a.verb == b.verb && slices.Equal(a.records, b.records) && a.seq == b.seq && a.hash == b.hash
}

func TestARequestReadsBackAsItWasAsked(t *testing.T) {
	rs := some(t, MaxRecords)
	for _, r := range []request{{verb: records, records: rs}, {verb: records, records: rs[3:4]}, {verb: last, seq: 7, hash: [32]byte{1, 2}},
		{verb: last, seq: 1<<64 - 1}, {verb: where}} {
		b, err := r.encode()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := decode(b); err != nil || !same(got, r) {
			t.Errorf("verb %d with %d records reads back as %d with %d (%v)", r.verb, len(r.records), got.verb, len(got.records), err)
		}
		if len(b) > maxMessage {
			t.Errorf("a request of %d bytes, and maxMessage is %d", len(b), maxMessage)
		}
	}
	touched := rs[5]
	touched.Say = "Leyla did nothing."
	for name, r := range map[string]request{
		"no records":        {verb: records},
		"too many":          {verb: records, records: append(slices.Clone(rs), rs[0])},
		"one that is false": {verb: records, records: []audit.Record{rs[4], touched}},
		"none is the last":  {verb: last},
		"no verb":           {},
		"another verb":      {verb: 4},
	} {
		if b, err := r.encode(); !errors.Is(err, ErrMalformed) || b != nil {
			t.Errorf("%s: %d bytes (%v)", name, len(b), err)
		}
	}
}

// borte-log sends nothing that is not a record of the log: no words borted
// made up, no record that was touched, and none with a secret in it.
func TestOnlyWholeRequestsOfRecordsAreTaken(t *testing.T) {
	rs := some(t, 3)
	encoded := func(r request) []byte {
		b, err := r.encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good, end := encoded(request{verb: records, records: rs[1:]}), encoded(request{verb: last, seq: 7, hash: [32]byte{1}})
	with := func(b []byte, at int, to byte) []byte {
		b = slices.Clone(b)
		b[at] = to
		return b
	}
	raw := func(texts ...[]byte) []byte { // records as they stand, whatever they are
		b := []byte{version, records}
		for _, x := range texts {
			b = append(append(b, byte(len(x)>>8), byte(len(x))), x...)
		}
		return b
	}
	touched := rs[1]
	touched.Say = "Leyla did nothing."
	many := make([][]byte, MaxRecords+1)
	for i := range many {
		many[i] = rs[1].Bytes()
	}
	for name, b := range map[string][]byte{
		"nothing":                nil,
		"a version alone":        {version},
		"another version":        with(good, 0, version+1),
		"no verb":                with(good, 1, 0),
		"another verb":           with(good, 1, 4),
		"no records":             {version, records},
		"a record cut short":     good[:len(good)-1],
		"a byte behind them":     append(slices.Clone(good), 0),
		"a length behind them":   append(slices.Clone(good), 0, 0),
		"a record of no bytes":   raw(rs[1].Bytes(), nil),
		"words":                  raw([]byte("Nothing happened.")),
		"its line":               raw(rs[1].Line()),
		"a record that is false": raw(rs[1].Bytes(), touched.Bytes()),
		"more records":           raw(many...),
		"a longer message":       append(slices.Clone(good), make([]byte, maxMessage)...),
		"a last one cut short":   end[:len(end)-1],
		"a last one and more":    append(slices.Clone(end), 0),
		"none is the last":       append([]byte{version, last}, make([]byte, 40)...),
		"where, and more":        {version, where, 0},
	} {
		if r, err := decode(b); !errors.Is(err, ErrMalformed) || !same(r, request{}) {
			t.Errorf("%s: taken as verb %d with %d records (%v)", name, r.verb, len(r.records), err)
		}
	}
	if _, err := decode(raw(many[1:]...)); err != nil {
		t.Errorf("as many records as go in one request: %v", err)
	}
}

func TestAnAnswerIsAResultOrTheServer(t *testing.T) {
	for r := range logserver.Result(255) {
		got, err := decodeResult(last, encodeResult(last, r))
		if r.Valid() && (err != nil || got != r) || !r.Valid() && (!errors.Is(err, ErrMalformed) || got != 0) {
			t.Errorf("result %d reads as %d (%v)", r, got, err)
		}
	}
	for name, b := range map[string][]byte{
		"nothing": nil, "no result": {version, last}, "two": {version, last, 1, 1}, "another version": {version + 1, last, 1},
		"another verb's": {version, records, 1}, "the server": encodeServer(theServer()),
	} {
		if r, err := decodeResult(last, b); !errors.Is(err, ErrMalformed) || r != 0 {
			t.Errorf("%s: result %d (%v)", name, r, err)
		}
	}
	if s, err := decodeServer(encodeServer(theServer())); err != nil || s != theServer() {
		t.Errorf("%+v (%v)", s, err)
	}
	for name, b := range map[string][]byte{
		"nothing": nil, "no server": {version, where}, "a result": encodeResult(last, logserver.Arrived),
		"another version": append([]byte{version + 1, where}, theServer().String()...),
		"another verb's":  append([]byte{version, last}, theServer().String()...),
		"words":           append([]byte{version, where}, "the server you asked for"...),
	} {
		if s, err := decodeServer(b); !errors.Is(err, ErrMalformed) || s != (logserver.Server{}) {
			t.Errorf("%s: %+v (%v)", name, s, err)
		}
	}
}

// FuzzSendRequest holds, for any message: reading never panics, and what is
// taken is written back byte for byte.
func FuzzSendRequest(f *testing.F) {
	rs := some(f, 3)
	for _, r := range []request{{verb: records, records: rs[1:]}, {verb: last, seq: 7, hash: [32]byte{1}}, {verb: where}} {
		b, err := r.encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := decode(b)
		if err != nil {
			return
		}
		if again, err := r.encode(); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("%x is taken, and written back as %x (%v)", b, again, err)
		}
	})
}

// fake is a log server that ends every call as it is told.
type fake struct {
	mu      sync.Mutex
	result  logserver.Result
	records [][]audit.Record
	lasts   []uint64
	hold    chan struct{} // when set, each call waits for it to close
}

func (f *fake) Send(ctx context.Context, rs []audit.Record) logserver.Result {
	f.mu.Lock()
	hold := f.hold
	f.records = append(f.records, rs)
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.result
}

func (f *fake) SendLast(_ context.Context, now time.Time, seq uint64, hash [32]byte) logserver.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(now).Abs() < time.Minute && hash == [32]byte{1, 2} {
		f.lasts = append(f.lasts, seq)
	}
	return f.result
}

func (f *fake) ends(r logserver.Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.result = r
}

// calls is what the server got: how many records in each call, and which was
// said to be the last.
func (f *fake) calls() (sent []int, lasts []uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rs := range f.records {
		sent = append(sent, len(rs))
	}
	return sent, slices.Clone(f.lasts)
}

// journal is what a test's server logs.
type journal struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (j *journal) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.Write(b)
}

func (j *journal) lines() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return strings.Split(strings.TrimSuffix(j.b.String(), "\n"), "\n")
}

func testServer(f *fake) (*server, *journal) {
	j := &journal{}
	return &server{where: theServer(), send: f, log: slog.New(slog.NewTextHandler(j, nil))}, j
}

// The journal says that the copy goes, and that it no longer does and why. It
// does not say so again with each record, and never what a record says.
func TestTheJournalSaysWhenTheCopyStopsAndGoesOn(t *testing.T) {
	rs := some(t, 2)
	f := &fake{}
	s, j := testServer(f)
	for _, r := range []logserver.Result{logserver.Arrived, logserver.Arrived, logserver.Closed, logserver.Unreachable, logserver.Unreachable,
		logserver.Another, logserver.Arrived} {
		f.ends(r)
		for _, req := range []request{{verb: records, records: rs[1:]}, {verb: last, seq: 2, hash: [32]byte{1, 2}}} {
			if got, err := decodeResult(req.verb, s.answer(context.Background(), req)); err != nil || got != r {
				t.Errorf("result %d comes back as %d (%v)", r, got, err)
			}
		}
	}
	if got, err := decodeServer(s.answer(context.Background(), request{verb: where})); err != nil || got != theServer() {
		t.Errorf("%+v (%v)", got, err)
	}
	const takes, not = "the log server takes the audit log's copy", "the audit log's copy does not reach the log server"
	want := []string{takes, not, not, takes}
	lines := j.lines()
	if len(lines) != len(want) {
		t.Fatalf("%d lines:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for i, line := range lines {
		if !strings.Contains(line, want[i]) || !strings.Contains(line, "server=10.20.0.9:6514") || strings.Contains(line, "Leyla") {
			t.Errorf("line %d: %s", i+1, line)
		}
	}
	if !strings.Contains(lines[1], "it does not answer") || !strings.Contains(lines[2], "another certificate") {
		t.Errorf("the journal does not say why:\n%s", strings.Join(lines, "\n"))
	}
	if sent, lasts := f.calls(); len(sent) != 7 || len(lasts) != 7 {
		t.Errorf("%v and %v were sent", sent, lasts)
	}
}

func TestOnlyWholeConfigurationsAreServed(t *testing.T) {
	good := func() Config {
		return Config{BortedUID: 991, Log: slog.New(slog.DiscardHandler),
			Sender: &logserver.Sender{Gate: "gate.example.org", Server: theServer(), Dial: (&net.Dialer{}).DialContext}}
	}
	if !good().valid() {
		t.Fatal("a whole configuration is refused")
	}
	for name, change := range map[string]func(*Config){
		"root asks":         func(c *Config) { c.BortedUID = 0 },
		"no journal":        func(c *Config) { c.Log = nil },
		"nothing to send":   func(c *Config) { c.Sender = nil },
		"no way there":      func(c *Config) { c.Sender.Dial = nil },
		"no gate":           func(c *Config) { c.Sender.Gate = "" },
		"no log server":     func(c *Config) { c.Sender.Server = logserver.Server{} },
		"no certificate":    func(c *Config) { c.Sender.Server.Cert = appcert.Cert{} },
		"a gate of 2 words": func(c *Config) { c.Sender.Gate = "gate example.org" },
	} {
		c := good()
		change(&c)
		if c.valid() {
			t.Errorf("%s: served", name)
		}
	}
}
