package pages

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
)

// The audit log's page and its copy ([ADR 0007], "The audit log page").
const (
	auditPage  = 100              // records on one page
	auditPart  = 1000             // records in one read of a copy
	partWithin = 30 * time.Second // each part of a copy leaves within this
)

// kind is how the page marks a record: its icon and its word.
type kind struct{ icon, word string }

// kinds are the actions the log holds. One Borte does not know yet is shown
// by its own word.
var kinds = map[string]kind{
	"sign-in":           {"i-key", "Sign-in"},
	signInRecovery:      {"i-key", "Sign-in"},
	signInClosed:        {"i-key", "Sign-in"},
	"fresh-code":        {"i-lock", "Fresh code"},
	"sign-out":          {"i-signout", "Sign-out"},
	"session-moved":     {"i-alert", "Session"},
	"everyone-out":      {"i-shield", "Everyone out"},
	"admin-add":         {"i-shield", "Admin"},
	"admin-remove":      {"i-shield", "Admin"},
	"admin-codes":       {"i-key", "Admin"},
	"device-add":        {"i-qr", "Enrol"},
	"device-assign":     {"i-devices", "Assign"},
	"device-revoke":     {"i-devices", "Revoke"},
	"device-end":        {"i-clock", "Until"},
	"device-found":      {"i-devices", "Found"},
	"device-gone":       {"i-devices", "Gone"},
	"person-add":        {"i-people", "Person"},
	"person-change":     {"i-people", "Person"},
	"person-remove":     {"i-people", "Person"},
	"group-add":         {"i-people", "Group"},
	"group-change":      {"i-people", "Group"},
	"group-remove":      {"i-people", "Group"},
	"place-add":         {"i-places", "Place"},
	placeOutside:        {"i-places", "Place"},
	"place-remove":      {"i-places", "Place"},
	"place-trust":       {"i-lock", "Certificate"},
	"place-stop":        {"i-ban", "Stopped"},
	"audit-download":    {"i-download", "Copy"},
	"backup":            {"i-backup", "Backup"},
	"backup-code":       {"i-key", "Backup"},
	"notices":           {"i-bell", "Notices"},
	"restore":           {"i-backup", "Restore"},
	"upgrade":           {"i-download", "Upgrade"},
	"certificate":       {"i-lock", "Certificate"},
	"certificate-renew": {"i-lock", "Certificate"},
	"unlock":            {"i-lock", "Unlock"},
	unlockClosed:        {"i-lock", "Unlock"},
	"code-setup":        {"i-key", "Code"},
	"code-wait":         {"i-key", "Code"},
	"code-reset":        {"i-key", "Code"},
	"passkey-add":       {"i-passkey", "Passkey"},
	"passkey-remove":    {"i-passkey", "Passkey"},
	"lock":              {"i-lock", "Lock"},
}

type auditView struct {
	shell
	Chain chainView
	Days  []auditDay
	Older uint64 // the next page holds the records before this one; 0 for none
	Newer bool   // this is not the newest page
	Here  string // this page's address, to check again
}

// chainView is the banner over the log.
type chainView struct {
	Whole   bool
	Records string    // "1,284 records"
	First   time.Time // the first record's time; zero for none
	At      uint64    // the first record that does not hold; 0 when whole or unknown
	Why     string
	Hold    string // what can still be trusted
	Show    string // the page that holds record At
}

type auditDay struct {
	Label  string
	Events []auditEvent
}

type auditEvent struct {
	Seq         uint64
	Number      string // "1,284"
	At          time.Time
	Clock       string // "14:32", in UTC until the script says it in the reader's zone
	Icon, Kind  string // what was done: its icon and its word
	Mark        string // the outcome's icon on the kind's tile; "" for done
	Word        string // the outcome in a word; "" for done
	Lit         string // "refused", "failed" or "broken"; "" for done
	Badge       string // "bad" or "warn", with Word
	Who, Rest   string // the sentence, with who acted apart
	From        *via   // where it was done; nil when the record does not say
	Hash, Short string
}

// via is where a record was done, as an icon and words; Pre leads the
// words for a screen reader, which hears no icon.
type via struct{ Icon, Pre, Say string }

// auditLog is the audit log's page: the chain's state, then the records,
// newest first, a page at a time.
func (a *adminPages) auditLog(w http.ResponseWriter, r *http.Request, in signedIn) {
	before, ok := beforeOf(r.URL.RawQuery)
	if !ok {
		plain(w, http.StatusNotFound, "There is no page here.")
		return
	}
	found := a.chain.check(a.walkChain)
	v := auditView{Here: "/audit", Newer: before > 0}
	if before > 0 {
		v.Here += "?before=" + strconv.FormatUint(before, 10)
	}
	var rs []audit.Record
	var unread error
	if err := a.Store.View(func(tx *bolt.Tx) error {
		v.shell = a.shellFor(r, tx, in, "audit", "Audit log")
		// One more than a page says whether an older page has any.
		rs, unread = audit.Newest(tx, before, auditPage+1)
		return nil
	}); err != nil {
		a.Log.Error("reading the audit log", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read its audit log.")
		return
	}
	if unread != nil {
		// The banner says where the chain breaks; the page shows what it read.
		a.Log.Error("reading the audit log", "why", unread.Error())
	} else if len(rs) > auditPage {
		v.Older = rs[auditPage-1].Seq
	}
	rs = rs[:min(len(rs), auditPage)]
	v.Chain = chainSays(found)
	now := a.Now()
	for _, rec := range rs {
		e := eventOf(rec, found.At)
		label := dayLabel(e.At, now)
		if n := len(v.Days); n == 0 || v.Days[n-1].Label != label {
			v.Days = append(v.Days, auditDay{Label: label})
		}
		d := &v.Days[len(v.Days)-1]
		d.Events = append(d.Events, e)
	}
	a.render(w, http.StatusOK, "audit", v)
}

// beforeOf reads the page's one query, before=N: N in digits, from 1, with
// no sign or leading zero. No query is the newest page.
func beforeOf(raw string) (uint64, bool) {
	if raw == "" {
		return 0, true
	}
	n, ok := strings.CutPrefix(raw, "before=")
	if !ok || strings.HasPrefix(n, "0") {
		return 0, false
	}
	v, err := strconv.ParseUint(n, 10, 64)
	return v, err == nil
}

// eventOf is one record as the page shows it. at is the first record that
// does not hold, or 0.
func eventOf(r audit.Record, at uint64) auditEvent {
	k, ok := kinds[r.Action]
	if !ok {
		k = kind{"i-info", r.Action}
	}
	t := time.Unix(r.Time, 0).UTC()
	e := auditEvent{Seq: r.Seq, Number: thousands(r.Seq), At: t, Clock: t.Format("15:04"), Icon: k.icon, Kind: k.word,
		Hash: hex.EncodeToString(r.Hash[:]), Short: fmt.Sprintf("%x %x … %x", r.Hash[:2], r.Hash[2:4], r.Hash[30:])}
	switch r.Outcome {
	case audit.Refused:
		e.Mark, e.Word, e.Lit, e.Badge = "i-ban", "Refused", "refused", "bad"
	case audit.Failed:
		e.Mark, e.Word, e.Lit, e.Badge = "i-alert", "Failed", "failed", "warn"
	}
	if r.Seq == at {
		e.Mark, e.Word, e.Lit, e.Badge = "i-alert", "Breaks here", "broken", "bad"
	}
	e.Who, e.Rest = whoSaid(r.Actor, r.Say)
	switch {
	case r.Device.IsValid():
		e.From = &via{"i-devices", "from ", r.Device.String()}
	case r.Actor == "root":
		e.From = &via{"i-terminal", "in ", "root's terminal"}
	case r.Actor == "Borte":
		e.From = &via{"i-reach", "by ", "Borte itself"}
	}
	return e
}

// whoSaid parts a sentence that begins with who acted, in any case, so the
// page can show the name in bold.
func whoSaid(actor, say string) (string, string) {
	n := len(actor)
	if n == 0 || len(say) < n || !utf8.ValidString(say[:n]) || !strings.EqualFold(say[:n], actor) {
		return "", say
	}
	if next, _ := utf8.DecodeRuneInString(say[n:]); unicode.IsLetter(next) || unicode.IsDigit(next) {
		return "", say
	}
	return say[:n], say[n:]
}

// dayLabel names a record's day in UTC; the script names it again in the
// reader's zone.
func dayLabel(t, now time.Time) string {
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02") }
	switch day(t) {
	case day(now):
		return "Today"
	case day(now.AddDate(0, 0, -1)):
		return "Yesterday"
	}
	return t.UTC().Format("Monday 2 January 2006")
}

// thousands writes n with a comma between each three digits.
func thousands(n uint64) string {
	s := strconv.FormatUint(n, 10)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// chainFound is what a check of the chain found.
type chainFound struct {
	audit.Check
	First time.Time // the first record's time; zero for none
}

// walkChain checks the whole chain and reads when it began.
func (a *adminPages) walkChain() chainFound {
	var f chainFound
	if err := a.Store.View(func(tx *bolt.Tx) error {
		f.Check = audit.Verify(tx)
		if first, _ := audit.From(tx, 1, 1); len(first) == 1 && first[0].Seq == 1 {
			f.First = time.Unix(first[0].Time, 0)
		}
		return nil
	}); err != nil {
		a.Log.Error("checking the audit log", "why", err.Error())
		f.Check = audit.Check{Why: "Borte could not read its audit log."}
	}
	return f
}

// chainSays is the banner for what a check found.
func chainSays(f chainFound) chainView {
	v := chainView{Whole: f.Whole, First: f.First, At: f.At, Why: f.Why}
	switch {
	case f.Whole && f.Records == 0:
		v.Records, v.First = "no records yet", time.Time{}
	case f.Whole && f.Records == 1:
		v.Records = "1 record"
	case f.Whole:
		v.Records = thousands(f.Records) + " records"
	case f.At <= 1:
		v.Hold = "No record can be trusted."
	case f.At == 2:
		v.Hold = "The record before it holds; from it on, none can be trusted."
	default:
		v.Hold = "The " + thousands(f.At-1) + " records before it hold; from it on, none can be trusted."
	}
	if f.At > 0 {
		v.Show = "/audit?before=" + strconv.FormatUint(f.At+1, 10) + "#record-" + strconv.FormatUint(f.At, 10)
	}
	return v
}

// chainCheck runs one check of the chain at a time. A page asked for while
// one runs takes its answer, so pages asked for together cost one walk of
// the log.
type chainCheck struct {
	mu  sync.Mutex
	run *chainRun
}

type chainRun struct {
	done  chan struct{}
	found chainFound
}

func (c *chainCheck) check(walk func() chainFound) chainFound {
	c.mu.Lock()
	if r := c.run; r != nil {
		c.mu.Unlock()
		<-r.done
		return r.found
	}
	r := &chainRun{done: make(chan struct{})}
	c.run = r
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.run = nil
		c.mu.Unlock()
		close(r.done)
	}()
	r.found = walk()
	return r.found
}

// copied is one line of a copy of the log.
type copied struct {
	Record  uint64 `json:"record"`
	Time    string `json:"time"`
	Actor   string `json:"actor"`
	Device  string `json:"device,omitempty"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Say     string `json:"say"`
	Prev    string `json:"prev"`
	Hash    string `json:"hash"`
}

var outcomes = map[audit.Outcome]string{audit.Done: "done", audit.Refused: "refused", audit.Failed: "failed"}

// auditCopy gives the whole log as JSON Lines, oldest first. It is taken
// only from the audit log's page, and the log records who took it before
// it is read, so the copy ends with its own record. A record that cannot
// be read stops the copy, so the browser says it failed.
func (a *adminPages) auditCopy(w http.ResponseWriter, r *http.Request, in signedIn) {
	if r.Method != http.MethodGet {
		plain(w, http.StatusMethodNotAllowed, "The pages do not take this method.")
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) != 1 || site[0] != "same-origin" {
		plain(w, http.StatusForbidden, "Take a copy of the log from the audit log's page.")
		return
	}
	now := a.Now()
	var last uint64
	if err := a.Store.Update(func(tx *bolt.Tx) error {
		rec, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "audit-download",
			Outcome: audit.Done, Say: in.admin.Name + " took a copy of the audit log, up to this record."})
		last = rec.Seq
		return err
	}); err != nil {
		a.Log.Error("recording a copy of the audit log", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not record the copy, so it made none.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/jsonl; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="borte-audit-`+now.UTC().Format("2006-01-02")+`.jsonl"`)
	rc := http.NewResponseController(w)
	for from := uint64(1); from <= last; {
		var part []audit.Record
		unread := a.Store.View(func(tx *bolt.Tx) error {
			var err error
			part, err = audit.From(tx, from, auditPart)
			return err
		})
		var b bytes.Buffer
		for _, rec := range part {
			if rec.Seq > last {
				break
			}
			line, _ := json.Marshal(copyOf(rec))
			b.Write(append(line, '\n'))
		}
		_ = rc.SetWriteDeadline(time.Now().Add(partWithin))
		if _, err := w.Write(b.Bytes()); err != nil {
			return
		}
		if unread != nil {
			a.Log.Error("copying the audit log", "why", unread.Error())
			_ = rc.Flush()
			panic(http.ErrAbortHandler)
		}
		if len(part) == 0 {
			return
		}
		from = part[len(part)-1].Seq + 1
	}
}

func copyOf(r audit.Record) copied {
	c := copied{Record: r.Seq, Time: time.Unix(r.Time, 0).UTC().Format(time.RFC3339), Actor: r.Actor, Action: r.Action,
		Outcome: outcomes[r.Outcome], Say: r.Say, Prev: hex.EncodeToString(r.Prev[:]), Hash: hex.EncodeToString(r.Hash[:])}
	if r.Device.IsValid() {
		c.Device = r.Device.String()
	}
	return c
}
