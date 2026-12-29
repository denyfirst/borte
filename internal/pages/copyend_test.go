package pages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/store"
)

// logServer is the log server of these tests, called name.
func logServer(name string) logserver.Server {
	return logserver.Server{At: netip.MustParseAddrPort("10.20.1.50:6514"), Name: name, Cert: appcert.Cert{SHA256: [32]byte{1, 2, 3}, Until: 2_000_000_000}}
}

// keepsCopy has the gate know this of its audit log's copy.
func (l *lab) keepsCopy(s auditcopy.State) {
	l.t.Helper()
	b, err := json.Marshal(s)
	if err == nil {
		err = l.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("audit-copy"), b) })
	}
	if err == nil {
		err = l.db.View(func(tx *bolt.Tx) error { _, err := auditcopy.Read(tx); return err })
	}
	if err != nil {
		l.t.Fatal(err)
	}
}

// ends is the card of the log's two ends.
func (l *lab) ends(token string) string {
	l.t.Helper()
	page := l.page(token, "/audit")
	i := strings.Index(page, `<section class="card log-ends"`)
	if i < 0 {
		l.t.Fatalf("the audit log's page shows no ends:\n%s", page)
	}
	return page[i : i+strings.Index(page[i:], "</section>")]
}

// menuOf is the menu of a page.
func (l *lab) menuOf(token, path string) string {
	l.t.Helper()
	page := l.page(token, path)
	return page[strings.Index(page, `<ul class="nav">`):strings.Index(page, `</ul>`)]
}

const copyMark = `<span class="rail-label">Audit log</span><span class="nav-mark warn" title="The audit log's copy does not arrive"><span class="visually-hidden">: the audit log's copy does not arrive</span></span></a>`

// TestTheAuditLogsPageSaysHowItsCopyStands: the page says where the log's copy
// goes, what that server has and when the last record arrived, or since when
// none does, why, and what helps. It says no more than Borte knows, and the
// menu marks the page on every page while nothing arrives.
func TestTheAuditLogsPageSaysHowItsCopyStands(t *testing.T) {
	const (
		none  = `If you have a log server, root sends it a copy with <code class="nobr">sudo borte audit --to HOST</code>. It holds names, and when people signed in and unlocked.`
		warns = `<div class="banner warn" role="alert">`
		host  = `<h2 class="end-name">logs.example.org</h2>`
	)
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.writeN(1283) // and her sign-in
	now := l.now
	hash := bytes.Repeat([]byte{7}, 32)
	last, lost := now.Add(-2*time.Minute), now.Add(-90*time.Minute)
	stamp := func(at time.Time) string { return at.UTC().Format(time.RFC3339) }
	arrived := fmt.Sprintf(`<time datetime="%s" title="%s" data-ticks>2 minutes ago</time>.</p>`, stamp(last), when(last))
	since := fmt.Sprintf(`Nothing arrived since <time datetime="%s" data-local="at">%s</time>.</p>`, stamp(lost), when(lost))
	at := func(sent uint64, change func(*auditcopy.Copy)) *auditcopy.Copy {
		c := &auditcopy.Copy{Server: logServer("logs.example.org").String(), Since: now.Add(-48 * time.Hour).Unix(), Ends: true}
		if sent != 0 {
			c.Sent, c.Hash, c.Arrived, c.Heard = sent, hash, last.Unix(), last.Unix()
		}
		if change != nil {
			change(c)
		}
		return c
	}
	fails := func(why logserver.Result) func(*auditcopy.Copy) {
		return func(c *auditcopy.Copy) { c.Failing, c.Tries, c.Why = lost.Unix(), 4, why }
	}
	closes := func(c *auditcopy.Copy) { c.Ends = false }
	for _, tt := range []struct {
		name   string
		state  auditcopy.State
		draw   string
		marked bool
		has    []string
	}{
		{"no copy", auditcopy.State{}, "none", false, []string{none, `<h2 class="end-name">No copy elsewhere</h2><p class="end-say">Whoever takes this server over could write the log anew, and nobody could tell.</p>`}},
		{"on", auditcopy.State{On: at(1284, nil)}, "on", false, []string{host + `<p class="end-say">Has every record. The last one arrived ` + arrived}},
		{"one record behind", auditcopy.State{On: at(1283, nil)}, "on", false, []string{`<p class="end-say">Has the records up to 1,283. The last one arrived ` + arrived}},
		{"a server that only closes", auditcopy.State{On: at(1284, closes)}, "on", false, []string{`<p class="end-say">Every record went there, the last one ` + arrived}},
		{"the same, one behind", auditcopy.State{On: at(1283, closes)}, "on", false, []string{`<p class="end-say">The records up to 1,283 went there, the last one ` + arrived}},
		{"no answer", auditcopy.State{On: at(1272, fails(logserver.Unreachable))}, "stopped", true, []string{host + `<p class="end-say">Has the records up to 1,272. ` + since,
			warns, `<p><strong>logs.example.org does not answer.</strong> Nothing is lost: 12 records wait here, and go once it does. Borte tries again every 15 minutes.</p>`}},
		{"no answer, with nothing new", auditcopy.State{On: at(1284, fails(logserver.Unreachable))}, "stopped", true, []string{`<p class="end-say">Has every record. ` + since,
			`<p><strong>logs.example.org does not answer.</strong> Borte tries again every 15 minutes.</p>`}},
		{"no answer from one that only closed", auditcopy.State{On: at(1272, func(c *auditcopy.Copy) { fails(logserver.Unreachable)(c); closes(c) })}, "stopped", true,
			[]string{`<p class="end-say">The records up to 1,272 went there. ` + since}},
		{"another certificate", auditcopy.State{On: at(1272, fails(logserver.Another))}, "stopped", true, []string{
			`<p><strong>logs.example.org shows another certificate</strong> than the one root said yes to, so Borte sends it nothing. If the server got a new one, root looks at it and says yes with <code class="nobr">sudo borte audit --to logs.example.org</code>. Nothing is lost: 12 records wait here. Borte tries again every 15 minutes.</p>`}},
		{"borte-log silent", auditcopy.State{On: at(1272, fails(0))}, "stopped", true, []string{
			`<p><strong>borte-log, which sends the copy, does not answer.</strong> See why on this server with <code class="nobr">journalctl -u borte-log</code>. Nothing is lost:`}},
		// Root's command is at it, or was cut off.
		{"on its way", auditcopy.State{Trial: at(300, nil)}, "none", false, []string{host + `<p class="end-say">The whole log is on its way there: 300 of 1,284 records arrived.</p>`}},
		{"on its way to another", auditcopy.State{On: at(1284, nil), Trial: at(0, func(c *auditcopy.Copy) { c.Server = logServer("next.example.org").String() })}, "none", false,
			[]string{`<h2 class="end-name">next.example.org</h2><p class="end-say">The whole log is on its way there: 0 of 1,284 records arrived.</p>`}},
		{"stuck on its way", auditcopy.State{Trial: at(300, fails(logserver.Broke))}, "stopped", true, []string{`300 of 1,284 records arrived. ` + since,
			`<p><strong>The connection ended before logs.example.org had read everything.</strong> Nothing is lost: 984 records wait here.`}},
	} {
		l.keepsCopy(tt.state)
		card := l.ends(token)
		has(t, card, append(tt.has, `<section class="card log-ends" data-copy="`+tt.draw+`" aria-label="The log, and its copy">`)...)
		if n := strings.Count(card, `class="note"`); (n == 1) != (tt.name == "no copy") {
			t.Errorf("%s: %d notes", tt.name, n)
		}
		if strings.Contains(card, warns) != tt.marked || strings.Contains(card, "banner bad") {
			t.Errorf("%s: the card warns: %v", tt.name, !tt.marked)
		}
		for _, page := range signedInPages {
			if menu := l.menuOf(token, page); strings.Contains(menu, copyMark) != tt.marked || strings.Contains(menu, "nav-mark") != tt.marked {
				t.Errorf("%s: the menu of %s marks the log: %v", tt.name, page, !tt.marked)
			}
		}
	}
	// The page never holds the certificate or the address: a stolen session
	// learns the name alone.
	if card := l.ends(token); strings.Contains(card, "10.20.1.50") || strings.Contains(card, "010203") {
		t.Errorf("the card says more than the name:\n%s", card)
	}
}

// TestTheCopysPageHoldsWhereTheLogDoesNot: with a chain that breaks the page
// says that the copy has what stood there only when it had that record.
func TestTheCopysPageHoldsWhereTheLogDoesNot(t *testing.T) {
	const (
		stood = ` The copy shows what stood there: on the log server, run <code class="nobr">borte audit --check FILE</code>.</p>`
		every = `Has every record as it was when it was written.</p>`
	)
	hash := bytes.Repeat([]byte{7}, 32)
	for name, tt := range map[string]struct {
		sent         uint64
		trial, fails bool
		head         bool
		says         []string
		stood, warns bool
	}{
		"it has all of it":             {sent: 5, says: []string{every}, stood: true},
		"it has that record":           {sent: 3, says: []string{"Has the records up to 3. The last one arrived "}, stood: true},
		"it has not":                   {sent: 2, says: []string{"Has the records up to 2. The last one arrived "}},
		"it has it, and does not come": {sent: 5, fails: true, says: []string{"Has every record. Nothing arrived since ", "does not answer."}, stood: true, warns: true},
		"it is on its way":             {sent: 5, trial: true, says: []string{"5 of 5 records arrived.</p>"}},
		"nobody knows where it breaks": {sent: 5, head: true, says: []string{"Has the records up to 5. The last one arrived "}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			token, _ := l.signIn("Leyla Aliyeva", leylaAt)
			l.writeN(4)
			l.damage(func(log, meta *bolt.Bucket) {
				if tt.head {
					_ = meta.Put([]byte("audit-head"), []byte("nonsense"))
					return
				}
				v := bytes.Clone(log.Get(seq(3)))
				copy(v[bytes.Index(v, []byte("number")):], "NUMBER")
				_ = log.Put(seq(3), v)
			})
			c := &auditcopy.Copy{Server: logServer("logs.example.org").String(), Since: 1, Ends: true, Sent: tt.sent, Hash: hash, Arrived: l.now.Unix(), Heard: l.now.Unix()}
			if tt.fails {
				c.Failing, c.Tries, c.Why = l.now.Unix(), 1, logserver.Unreachable
			}
			s := auditcopy.State{On: c}
			if tt.trial {
				s = auditcopy.State{Trial: c}
			}
			l.keepsCopy(s)
			card := l.ends(token)
			has(t, card, append(tt.says, ` data-chain="broken" `, `<div class="banner bad" role="alert">`)...)
			if strings.Contains(card, stood) != tt.stood || strings.Contains(card, "The copy shows") != tt.stood || strings.Contains(card, "banner warn") != tt.warns {
				t.Errorf("the card:\n%s", card)
			}
			if !tt.stood && strings.Contains(card, "as it was") {
				t.Error("the copy is said to hold what it may not")
			}
		})
	}
}

// TestACopyThatCannotBeReadIsSaid: the page and the menu say that Borte does
// not know how the copy stands, and the journal says why.
func TestACopyThatCannotBeReadIsSaid(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	l.damage(func(_, meta *bolt.Bucket) { _ = meta.Put([]byte("audit-copy"), []byte(`{"on":{"server":"nonsense"}}`)) })
	card := l.ends(token)
	has(t, card, ` data-copy="stopped" `, `<h2 class="end-name">The copy elsewhere</h2><p class="end-say">Borte could not read how it stands. The server&#39;s journal says why.</p>`)
	if strings.Contains(card, "nonsense") || strings.Contains(card, "banner") || strings.Contains(card, `class="note"`) {
		t.Errorf("the card:\n%s", card)
	}
	has(t, l.menuOf(token, "/people"), copyMark)
	if !strings.Contains(l.logs.String(), "how the audit log's copy stands") {
		t.Errorf("the journal: %q", l.logs.String())
	}
}

// TestALogServersNameIsShownAsText: whatever a log server is called, its name
// is text on the page, and no mark or command of Borte's own.
func TestALogServersNameIsShownAsText(t *testing.T) {
	c := &auditcopy.Copy{Server: logServer("logs.example.org").String(), Since: 1, Failing: 1, Tries: 1, Why: logserver.Another}
	for _, long := range []string{"logs.example.org", strings.Repeat(strings.Repeat("a", 60)+".", 3) + "example.org"} {
		c.Server = logServer(long).String()
		v := endOf(auditcopy.State{On: c}, true, 1, chainFound{Check: audit.Check{Whole: true}}, time.Unix(100, 0))
		var out strings.Builder
		if err := views.ExecuteTemplate(&out, "audit", auditView{Chain: chainView{Whole: true}, Copy: v, Here: "/audit"}); err != nil {
			t.Fatal(err)
		}
		short := len(long) < 40
		has(t, out.String(), `<strong>`+long+` shows another certificate</strong>`)
		if strings.Contains(out.String(), `<code class="nobr">sudo borte audit --to `+long+`</code>`) != short || strings.Contains(out.String(), `<code>sudo borte audit --to `+long+`</code>`) == short {
			t.Errorf("%s: the command", long)
		}
	}
}

// TestAnOpenAuditLogKeepsUpWithItsCopy: a page that is open sees that the copy
// stopped, and not that a minute went by.
func TestAnOpenAuditLogKeepsUpWithItsCopy(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	state := func() string {
		t.Helper()
		r := l.do(call{method: http.MethodGet, path: "/audit", from: leylaAt, cookie: token, header: map[string]string{liveHeader: "1", "Sec-Fetch-Site": "same-origin"}})
		if r.Code != http.StatusOK {
			t.Fatalf("a check: %d %s", r.Code, r.Body)
		}
		return r.Body.String()
	}
	c := &auditcopy.Copy{Server: logServer("logs.example.org").String(), Since: 1, Ends: true, Sent: 1, Hash: bytes.Repeat([]byte{7}, 32), Arrived: l.now.Unix(), Heard: l.now.Unix()}
	l.keepsCopy(auditcopy.State{On: c})
	was := state()
	l.now = l.now.Add(3 * time.Minute)
	c.Heard = l.now.Unix()
	l.keepsCopy(auditcopy.State{On: c})
	if state() != was {
		t.Error("the page is drawn anew for the time alone")
	}
	c.Failing, c.Tries, c.Why = l.now.Unix(), 1, logserver.Unreachable
	l.keepsCopy(auditcopy.State{On: c})
	if state() == was {
		t.Error("an open page does not see that the copy stopped")
	}
}
