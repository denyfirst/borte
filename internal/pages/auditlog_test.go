package pages

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/web"
)

// write appends records to the log, as the code that keeps them would.
func (l *lab) write(rs ...audit.Record) {
	l.t.Helper()
	if err := l.db.Update(func(tx *bolt.Tx) error {
		for _, r := range rs {
			if _, err := audit.Append(tx, r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		l.t.Fatal(err)
	}
}

// writeN appends n records by Leyla, from her device.
func (l *lab) writeN(n int) {
	l.t.Helper()
	rs := make([]audit.Record, n)
	for i := range rs {
		rs[i] = audit.Record{Time: l.now.Unix(), Actor: "Leyla Aliyeva", Device: leylaAt, Action: "place-add", Outcome: audit.Done,
			Say: fmt.Sprintf("Leyla Aliyeva added the place number %d.", i)}
	}
	l.write(rs...)
}

// all reads the whole log, oldest first.
func (l *lab) all() []audit.Record {
	l.t.Helper()
	var out []audit.Record
	if err := l.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = audit.From(tx, 1, math.MaxInt)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// damage changes the stored log behind Borte's back.
func (l *lab) damage(f func(log, meta *bolt.Bucket)) {
	l.t.Helper()
	if err := l.db.Update(func(tx *bolt.Tx) error {
		f(tx.Bucket(store.Audit), tx.Bucket(store.Meta))
		return nil
	}); err != nil {
		l.t.Fatal(err)
	}
}

func seq(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func (l *lab) auditPage(token, query string) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.do(call{method: "GET", path: "/audit" + query, from: leylaAt, cookie: token})
}

// copyFrom asks for a copy of the log with these Sec-Fetch-Site headers.
func (l *lab) copyFrom(method, token string, from netip.Addr, sites ...string) *httptest.ResponseRecorder {
	l.t.Helper()
	r := httptest.NewRequest(method, "https://"+name+"/audit/download", nil)
	r.TLS = &tls.ConnectionState{ServerName: name}
	r.RemoteAddr = netip.AddrPortFrom(from, 51234).String()
	if sites != nil {
		r.Header["Sec-Fetch-Site"] = sites
	}
	if token != "" {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})
	}
	w := httptest.NewRecorder()
	l.h.ServeHTTP(w, r)
	return w
}

func (l *lab) copies() int {
	n := 0
	for _, r := range l.all() {
		if r.Action == "audit-download" {
			n++
		}
	}
	return n
}

// has fails for each piece the body lacks.
func has(t *testing.T, body string, pieces ...string) {
	t.Helper()
	for _, p := range pieces {
		if !strings.Contains(body, p) {
			t.Errorf("the page lacks %q", p)
		}
	}
}

// ids are the records the page lists, in its order.
func ids(body string) []int {
	var out []int
	for _, m := range regexp.MustCompile(`id="record-(\d+)"`).FindAllStringSubmatch(body, -1) {
		n, _ := strconv.Atoi(m[1])
		out = append(out, n)
	}
	return out
}

func numbered(from, to int) []int {
	var out []int
	for n := from; ; {
		out = append(out, n)
		if n == to {
			return out
		}
		if from < to {
			n++
		} else {
			n--
		}
	}
}

func TestTheAuditLogShowsTheNewestRecordsAndTheWholeChain(t *testing.T) {
	l := newLab(t)
	now := l.now.Unix()
	l.write(
		audit.Record{Time: now - 3*86400, Actor: "root", Action: "admin-add", Outcome: audit.Done, Say: "Root made Nərmin Ə. an admin, in the terminal."},
		audit.Record{Time: now - 86400, Actor: "Borte", Action: "device-found", Outcome: audit.Done,
			Say: "Borte found the device 10.77.0.40 in borte-netd. It reaches nothing until an admin gives it a person."})
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.write(
		audit.Record{Time: now, Actor: "Leyla Aliyeva", Device: leylaAt, Action: "place-add", Outcome: audit.Refused,
			Say: "Leyla Aliyeva could not add the place Wiki: 10.30.0.5 is outside the ceiling."},
		audit.Record{Time: now, Actor: "Leyla Aliyeva", Device: leylaAt, Action: "everyone-out", Outcome: audit.Failed,
			Say: "Leyla Aliyeva asked to send everyone out, but borte-netd did not answer, so Borte kept its records as they were."},
		audit.Record{Time: now, Actor: "Kamal", Device: kamalAt, Action: "lamp-on", Outcome: audit.Done, Say: "Kamal turned the lamp on."},
		audit.Record{Time: now, Actor: `<img src=x>`, Device: otherAt, Action: "person-add", Outcome: audit.Done, Say: `<img src=x> added the person "Q&A".`})
	stored := l.all()
	if len(stored) != 7 {
		t.Fatalf("the log holds %d records", len(stored))
	}
	w := l.auditPage(token, "")
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("the audit log: %d\n%s", w.Code, body)
	}
	hash := func(n int) string { h := stored[n-1].Hash; return hex.EncodeToString(h[:]) }
	short := func(n int) string { h := hash(n); return h[:4] + " " + h[4:8] + " … " + h[60:] }
	has(t, body,
		`<a href="/audit" data-tip="Audit log" aria-current="page">`,
		`<a class="btn secondary" href="/audit/download">Download</a>`,
		`<div class="banner ok" role="status">`,
		`<strong>The chain is whole:</strong> 7 records, from the first on <time datetime="2027-01-12T08:00:45Z" data-local="date">12 January 2027</time> to now. Checked <span data-checked>just now</span>.`,
		`<a class="btn secondary small" href="/audit">Check again</a>`,
		// The days, newest first, in UTC until the script names them again.
		`<h2 class="eyebrow">Today</h2>`, `<h2 class="eyebrow">Yesterday</h2>`, `<h2 class="eyebrow">Tuesday 12 January 2027</h2>`,
		`<time datetime="2027-01-15T08:00:45Z" data-local="clock" title="15 Jan 2027, 08:00 UTC">08:00</time>`,
		// Root's terminal, Borte itself and an admin device.
		// Where each was done and its hash, each by its icon, the words
		// kept for a screen reader.
		`<p class="event-say"><strong>Root</strong> made Nərmin Ə. an admin, in the terminal.</p><p class="event-meta"><span>record 1</span><span class="via"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-terminal"/></svg><span class="visually-hidden">in </span>root&#39;s terminal</span><span class="hash" title="sha256 `+hash(1)+`"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-chain"/></svg><span class="visually-hidden">sha256 </span>`+short(1)+`</span></p>`,
		`<strong>Borte</strong> found the device 10.77.0.40 in borte-netd.`, `<span>record 2</span><span class="via"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-reach"/></svg><span class="visually-hidden">by </span>Borte itself</span>`,
		`<strong>Leyla Aliyeva</strong> signed in.</p><p class="event-meta"><span>record 3</span><span class="via"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-devices"/></svg><span class="visually-hidden">from </span>10.77.0.10</span>`,
		// Each record's kind is its tile's icon, named on hover and to a
		// screen reader; an unknown kind by its own word.
		`<span class="kind" title="Sign-in"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-key"/></svg><span class="visually-hidden">Sign-in: </span></span>`,
		`<span class="kind" title="Admin">`, `<span class="kind" title="Found">`,
		`<li class="event" id="record-6">`, `<span class="kind" title="lamp-on"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-info"/></svg><span class="visually-hidden">lamp-on: </span></span>`,
		// A refusal is red, a failure amber: the kind's tile keeps its icon
		// and wears the outcome's mark, and the outcome is said in a word.
		`<li class="event refused" id="record-4">`, `<span class="badge bad">Refused</span>`,
		`<span class="kind" title="Place"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-places"/></svg><span class="kind-mark"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-ban"/></svg></span>`,
		`<li class="event failed" id="record-5">`, `<span class="badge warn">Failed</span>`,
		`<span class="kind" title="Everyone out"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-shield"/></svg><span class="kind-mark"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-alert"/></svg></span>`,
		// What admins typed is escaped.
		`<strong>&lt;img src=x&gt;</strong> added the person &#34;Q&amp;A&#34;.`)
	// Only an outcome other than done is said in a word, and only it
	// wears a mark.
	if n, m := strings.Count(body, `class="badge`), strings.Count(body, `class="kind-mark"`); n != 2 || m != 2 {
		t.Errorf("%d words and %d marks for two records not done", n, m)
	}
	if strings.Contains(body, "<img") {
		t.Error("a name reached the page unescaped")
	}
	if got := ids(body); !slices.Equal(got, numbered(7, 1)) {
		t.Errorf("the records listed: %v", got)
	}
	today, yesterday, older := strings.Index(body, ">Today<"), strings.Index(body, ">Yesterday<"), strings.Index(body, ">Tuesday 12 January 2027<")
	if today > yesterday || yesterday > older {
		t.Error("the days are not newest first")
	}
	if strings.Contains(body, "Older records") || strings.Contains(body, "Newest records") {
		t.Error("one page of records offers another")
	}
	// Reading the page writes nothing.
	l.auditPage(token, "")
	if n := len(l.all()); n != 7 {
		t.Fatalf("reading the page wrote %d records", n-7)
	}
	// A log of one record says so.
	one := newLab(t)
	token, _ = one.signIn("Leyla Aliyeva", leylaAt)
	has(t, one.auditPage(token, "").Body.String(), `<strong>The chain is whole:</strong> 1 record, from the first on `)
}

func TestTheAuditLogPagesBackByRecordNumber(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.writeN(249)
	for _, p := range []struct {
		query        string
		from, to     int
		older, newer string
	}{
		{"", 250, 151, `href="/audit?before=151">Older records`, ""},
		{"?before=151", 150, 51, `href="/audit?before=51">Older records`, `href="/audit">Newest records`},
		{"?before=51", 50, 1, "", `href="/audit">Newest records`},
		{"?before=101", 100, 1, "", `href="/audit">Newest records`},
		{"?before=999", 250, 151, `href="/audit?before=151">Older records`, `href="/audit">Newest records`},
		{"?before=18446744073709551615", 250, 151, `href="/audit?before=151">Older records`, `href="/audit">Newest records`},
	} {
		w := l.auditPage(token, p.query)
		body := w.Body.String()
		if w.Code != http.StatusOK || !slices.Equal(ids(body), numbered(p.from, p.to)) {
			t.Errorf("%q: %d, records %v", p.query, w.Code, ids(body))
		}
		for want, has := range map[string]bool{p.older: strings.Contains(body, "Older records"), p.newer: strings.Contains(body, "Newest records")} {
			if (want != "") != has || want != "" && !strings.Contains(body, want) {
				t.Errorf("%q: the links to other pages, want %q", p.query, want)
			}
		}
		has(t, body, `<strong>The chain is whole:</strong> 250 records`, `href="/audit`+p.query+`">Check again</a>`)
	}
	has(t, l.auditPage(token, "?before=1").Body.String(), "No records before these.")
	// The page's one query is before=N, in digits and nothing else.
	for _, q := range []string{"?before=0", "?before=", "?before=01", "?before=-1", "?before=+1", "?before=1e3", "?before=abc",
		"?before=18446744073709551616", "?before=99999999999999999999", "?before=5&before=6", "?x=1", "?before=5&x=1", "?Before=5",
		"?before=%35", "?before=5%00", "?before=%205", "?before=5%20", "?&before=5", "?before=5&", "?before=１"} {
		if w := l.auditPage(token, q); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "record-") {
			t.Errorf("%q: %d", q, w.Code)
		}
	}
}

func TestTheAuditLogSaysWhereTheChainBreaks(t *testing.T) {
	for name, c := range map[string]struct {
		damage func(log, meta *bolt.Bucket)
		says   []string
		lists  []int
	}{
		"a changed sentence": {func(log, _ *bolt.Bucket) {
			v := bytes.Clone(log.Get(seq(3)))
			i := bytes.Index(v, []byte("number"))
			copy(v[i:], "NUMBER")
			_ = log.Put(seq(3), v)
		}, []string{`<strong>The chain breaks at record 3.</strong> Record 3 was changed after it was written. The 2 records before it hold; from it on, none can be trusted. <a href="/audit?before=4#record-3">Show record 3</a>`,
			`<li class="event broken" id="record-3">`, `<span class="badge bad">Breaks here</span>`}, numbered(5, 1)},
		"the second record changed": {func(log, _ *bolt.Bucket) {
			v := bytes.Clone(log.Get(seq(2)))
			v[len(v)-1] ^= 1
			_ = log.Put(seq(2), v)
		}, []string{`<strong>The chain breaks at record 2.</strong> Record 2 was changed after it was written. The record before it holds; from it on, none can be trusted.`,
			`<li class="event broken" id="record-2">`}, numbered(5, 1)},
		"the first record removed": {func(log, _ *bolt.Bucket) { _ = log.Delete(seq(1)) },
			[]string{`<strong>The chain breaks at record 1.</strong> Record 1 is missing. No record can be trusted. <a href="/audit?before=2#record-1">Show record 1</a>`}, numbered(5, 2)},
		"the last record cut off": {func(log, _ *bolt.Bucket) { _ = log.Delete(seq(5)) },
			[]string{`<strong>The chain breaks at record 5.</strong> The log ends at record 4, but 5 were written. The 4 records before it hold;`}, numbered(4, 1)},
		"the head garbled": {func(_, meta *bolt.Bucket) { _ = meta.Put([]byte("audit-head"), []byte("nonsense")) },
			[]string{`<strong>The chain cannot be checked.</strong> The log&#39;s head cannot be read. No record can be trusted.</p>`}, numbered(5, 1)},
		"a record that cannot be read": {func(log, _ *bolt.Bucket) { _ = log.Put(seq(4), []byte("not a record")) },
			[]string{`<strong>The chain breaks at record 4.</strong> Record 4 cannot be read.`}, []int{5}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			token, _ := l.signIn("Leyla Aliyeva", leylaAt)
			l.writeN(4)
			l.damage(c.damage)
			w := l.auditPage(token, "")
			body := w.Body.String()
			if w.Code != http.StatusOK || strings.Contains(body, "The chain is whole") || strings.Contains(body, "Older records") {
				t.Fatalf("%d\n%s", w.Code, body)
			}
			has(t, body, append(c.says, `<div class="banner bad" role="alert">`, `href="/audit">Check again</a>`)...)
			if got := ids(body); !slices.Equal(got, c.lists) {
				t.Errorf("the records listed: %v, want %v", got, c.lists)
			}
			if strings.Count(body, "Breaks here") > 1 || strings.Count(body, "Show record") > 1 || name == "the head garbled" && strings.Contains(body, "Show record") {
				t.Error("the page marks more than where the chain breaks")
			}
		})
	}
}

func TestTheAuditLogNeedsASessionFromItsDevice(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	kamal, _ := l.signIn("Kamal", kamalAt)
	for name, c := range map[string]call{
		"no session":          {from: leylaAt},
		"someone else's":      {from: kamalAt, cookie: token},
		"a session not given": {from: leylaAt, cookie: "x" + kamal},
	} {
		c.method, c.path = "GET", "/audit"
		if w := l.do(c); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" || strings.Contains(w.Body.String(), "record-") {
			t.Errorf("%s: %d %q", name, w.Code, w.Header().Get("Location"))
		}
	}
	if w := l.do(call{method: "POST", path: "/audit", from: kamalAt, cookie: kamal}); w.Code != http.StatusNotFound {
		t.Errorf("POST to the page: %d", w.Code)
	}
}

// keys are the fields each line of a copy holds; a record by root or Borte
// has no device.
var keys = []string{"action", "actor", "device", "hash", "outcome", "prev", "record", "say", "time"}

func TestACopyOfTheAuditLogHoldsEveryRecordAndItsOwn(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.write(audit.Record{Time: l.now.Unix(), Actor: "root", Action: "admin-remove", Outcome: audit.Refused, Say: "Root's request to remove an admin was refused: there is none called Murad."})
	// The first copy's own record ends a part, and the second's starts the
	// next one alone.
	l.writeN(2*auditPart - 3)
	for round, want := range []int{2 * auditPart, 2*auditPart + 1} {
		w := l.copyFrom("GET", token, leylaAt, "same-origin")
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/jsonl; charset=utf-8" ||
			w.Header().Get("Content-Disposition") != `attachment; filename="borte-audit-2027-01-15.jsonl"` {
			t.Fatalf("a copy: %d %v", w.Code, w.Header())
		}
		stored := l.all()
		lines := strings.Split(strings.TrimSuffix(w.Body.String(), "\n"), "\n")
		if len(lines) != want || len(stored) != want {
			t.Fatalf("copy %d: %d lines of %d records, want %d", round+1, len(lines), len(stored), want)
		}
		prev := strings.Repeat("0", 64)
		for i, line := range lines {
			var fields map[string]any
			if err := json.Unmarshal([]byte(line), &fields); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			want := slices.Clone(keys)
			if !stored[i].Device.IsValid() {
				want = slices.DeleteFunc(want, func(k string) bool { return k == "device" })
			}
			if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
				t.Fatalf("line %d holds %v", i+1, got)
			}
			var c copied
			d := json.NewDecoder(strings.NewReader(line))
			d.DisallowUnknownFields()
			if err := d.Decode(&c); err != nil {
				t.Fatal(err)
			}
			r := stored[i]
			if c != copyOf(r) || c.Record != uint64(i+1) || c.Prev != prev || c.Hash != hex.EncodeToString(r.Hash[:]) ||
				c.Time != time.Unix(r.Time, 0).UTC().Format(time.RFC3339) || c.Outcome != outcomes[r.Outcome] || c.Say != r.Say {
				t.Fatalf("line %d: %+v\nrecord %+v", i+1, c, r)
			}
			prev = c.Hash
		}
		// The copy ends with its own record, and the next copy holds it.
		var last copied
		_ = json.Unmarshal([]byte(lines[len(lines)-1]), &last)
		if last.Action != "audit-download" || last.Actor != "Leyla Aliyeva" || last.Device != "10.77.0.10" || last.Outcome != "done" ||
			last.Say != "Leyla Aliyeva took a copy of the audit log, up to this record." {
			t.Fatalf("the copy's own record: %+v", last)
		}
		if !strings.Contains(lines[1], `"outcome":"refused"`) || strings.Contains(lines[1], `"device"`) {
			t.Fatalf("root's refused record: %s", lines[1])
		}
	}
	has(t, l.auditPage(token, "").Body.String(), `<strong>Leyla Aliyeva</strong> took a copy of the audit log, up to this record.`,
		`<span class="kind" title="Copy"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-download"/>`)
}

func TestACopyOfTheAuditLogIsTakenOnlyFromItsPage(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	for name, sites := range map[string][]string{
		"no Sec-Fetch-Site": nil, "typed in": {"none"}, "a web place": {"same-site"}, "another site": {"cross-site"},
		"twice": {"same-origin", "same-origin"}, "in another case": {"Same-Origin"}, "empty": {""},
	} {
		if w := l.copyFrom("GET", token, leylaAt, sites...); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "record") {
			t.Errorf("%s: %d %q", name, w.Code, w.Body.String())
		}
	}
	if w := l.copyFrom("HEAD", token, leylaAt, "same-origin"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("HEAD: %d", w.Code)
	}
	if w := l.copyFrom("POST", token, leylaAt, "same-origin"); w.Code != http.StatusNotFound {
		t.Errorf("POST: %d", w.Code)
	}
	for name, c := range map[string]struct {
		token string
		from  netip.Addr
	}{"no session": {"", leylaAt}, "a session not given": {"x" + token, leylaAt}, "from another device": {token, kamalAt}} {
		if w := l.copyFrom("GET", c.token, c.from, "same-origin"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if n := l.copies(); n != 0 {
		t.Fatalf("refused copies left %d records", n)
	}
}

func TestACopyOfTheAuditLogStopsAtARecordItCannotRead(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.writeN(auditPart + 10)
	l.damage(func(log, _ *bolt.Bucket) { _ = log.Put(seq(auditPart+5), []byte("not a record")) })
	var w *httptest.ResponseRecorder
	func() {
		defer func() {
			if r := recover(); !errors.Is(r.(error), http.ErrAbortHandler) {
				t.Fatalf("the copy went on: %v", r)
			}
		}()
		w = l.copyFrom("GET", token, leylaAt, "same-origin")
	}()
	if w != nil {
		t.Fatal("the copy ended as if whole")
	}
	if !strings.Contains(l.logs.String(), "copying the audit log") {
		t.Errorf("the pages logged %q", l.logs.String())
	}
}

// The copy's lines, as the browser would have them before the abort.
func TestACopyOfTheAuditLogSendsWhatItReadBeforeItStops(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.writeN(auditPart + 10)
	l.damage(func(log, _ *bolt.Bucket) { _ = log.Put(seq(auditPart+5), []byte("not a record")) })
	srv := httptest.NewUnstartedServer(l.h)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{ServerName: name}
		r.Host = name
		r.RemoteAddr = netip.AddrPortFrom(leylaAt, 51234).String()
		l.h.ServeHTTP(w, r)
	})
	srv.Config.ErrorLog = nil
	srv.Start()
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/audit/download", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := 0
	s := bufio.NewScanner(resp.Body)
	for s.Scan() {
		lines++
	}
	if s.Err() == nil || lines != auditPart+4 {
		t.Fatalf("%d lines, then %v; want %d lines and a broken download", lines, s.Err(), auditPart+4)
	}
}

func TestTheChainIsCheckedOnceAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c chainCheck
		var walks, running, most atomic.Int32
		release := make(chan struct{})
		walk := func() chainFound {
			walks.Add(1)
			if n := running.Add(1); n > most.Load() {
				most.Store(n)
			}
			<-release
			running.Add(-1)
			return chainFound{Check: audit.Check{Records: uint64(walks.Load()), Whole: true}}
		}
		got := make(chan chainFound, 6)
		go func() { got <- c.check(walk) }()
		synctest.Wait()
		for range 5 {
			go func() { got <- c.check(walk) }()
		}
		synctest.Wait()
		close(release)
		for range 6 {
			if f := <-got; f.Records != 1 || !f.Whole {
				t.Errorf("a page took %+v", f)
			}
		}
		if walks.Load() != 1 || most.Load() != 1 {
			t.Fatalf("%d walks, %d at once", walks.Load(), most.Load())
		}
		// The next page walks again.
		if f := c.check(walk); f.Records != 2 || walks.Load() != 2 {
			t.Fatalf("a later page took %+v", f)
		}
	})
}

func TestEveryKindOfRecordHasItsIcon(t *testing.T) {
	svg := web.Icons
	for action, k := range kinds {
		if !bytes.Contains(svg, []byte(`id="`+k.icon+`"`)) || k.word == "" {
			t.Errorf("%s: %+v", action, k)
		}
	}
	for _, icon := range []string{"i-ban", "i-alert", "i-info", "i-chain", "i-audit"} {
		if !bytes.Contains(svg, []byte(`id="`+icon+`"`)) {
			t.Errorf("no %s", icon)
		}
	}
}

func TestAuditLogWords(t *testing.T) {
	for _, c := range []struct{ actor, say, who, rest string }{
		{"Leyla Aliyeva", "Leyla Aliyeva added the place Wiki.", "Leyla Aliyeva", " added the place Wiki."},
		{"root", "Root's request was refused.", "Root", "'s request was refused."},
		{"Ə", "ə did it.", "ə", " did it."},
		{"Leyla", "Leyla", "Leyla", ""},
		{"Rauf", "Raufa did it.", "", "Raufa did it."},
		{"Rauf", "Rauf2 did it.", "", "Rauf2 did it."},
		{"Rauf", "Kamal saw Rauf.", "", "Kamal saw Rauf."},
		{"Leyla Aliyeva", "Leyla", "", "Leyla"},
		{"", "Something.", "", "Something."},
		// Folds equal only by cutting é in two: the Kelvin sign is three
		// bytes and K one, and é's first byte reads as U+FFFD.
		{"K�", "Ké did it.", "", "Ké did it."},
		{"K", "K did it.", "", "K did it."}, // the Kelvin sign folds to K but is three bytes
	} {
		if who, rest := whoSaid(c.actor, c.say); who != c.who || rest != c.rest {
			t.Errorf("whoSaid(%q, %q) = %q, %q", c.actor, c.say, who, rest)
		}
	}
	for n, want := range map[uint64]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 1284: "1,284", 123456: "123,456", 1234567: "1,234,567",
		math.MaxUint64: "18,446,744,073,709,551,615"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q", n, got)
		}
	}
	for raw, want := range map[string]uint64{"": 0, "before=1": 1, "before=151": 151, "before=18446744073709551615": math.MaxUint64} {
		if got, ok := beforeOf(raw); !ok || got != want {
			t.Errorf("beforeOf(%q) = %d, %v", raw, got, ok)
		}
	}
	now := time.Date(2027, 1, 15, 0, 30, 0, 0, time.UTC)
	for at, want := range map[time.Time]string{now: "Today", now.Add(-31 * time.Minute): "Yesterday",
		now.AddDate(0, 0, -2): "Wednesday 13 January 2027", now.AddDate(-1, 0, 0): "Thursday 15 January 2026"} {
		if got := dayLabel(at, now); got != want {
			t.Errorf("dayLabel(%v) = %q, want %q", at, got, want)
		}
	}
}

// TestCertificateRecordsHaveTheirOwnWord: the records of the pages'
// certificate, root's yes to the CA's agreement and Borte's orders, show
// as Certificate, and a failed order as a failure.
func TestCertificateRecordsHaveTheirOwnWord(t *testing.T) {
	r := audit.Record{Seq: 1, Time: 1, Actor: "root", Action: "certificate", Outcome: audit.Done, Say: "Root said yes."}
	if e := eventOf(r, 0); e.Kind != "Certificate" || e.Icon != "i-lock" || e.Word != "" || e.Mark != "" {
		t.Errorf("root's yes shows as %+v", e)
	}
	r.Actor, r.Outcome = "Borte", audit.Failed
	if e := eventOf(r, 0); e.Kind != "Certificate" || e.Icon != "i-lock" || e.Word != "Failed" || e.Badge != "warn" || e.Mark != "i-alert" {
		t.Errorf("a failed order shows as %+v", e)
	}
}
