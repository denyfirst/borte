package pages

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/newest"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/updates"
)

// updatesCard is the Updates card of the gate's page.
func (l *lab) updatesCard(token string) string {
	l.t.Helper()
	page := l.page(token, "/gate")
	i := strings.Index(page, `<section class="section" id="updates">`)
	if i < 0 {
		return ""
	}
	return page[i : i+strings.Index(page[i:], "</section>")]
}

// knowsOfUpdates has the gate know this of newer releases.
func (l *lab) knowsOfUpdates(s newest.State) {
	l.t.Helper()
	s.By = updates.ReleaseKey
	b, err := json.Marshal(s)
	if err == nil {
		err = l.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("updates"), b) })
	}
	if err == nil {
		err = l.db.View(func(tx *bolt.Tx) error { _, err := newest.Read(tx); return err })
	}
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) updatesState() (s newest.State) {
	l.t.Helper()
	if err := l.db.View(func(tx *bolt.Tx) (err error) { s, err = newest.Read(tx); return err }); err != nil {
		l.t.Fatal(err)
	}
	return s
}

// TestTheUpdatesCardSaysHowTheGateStands: the gate's page says which release
// runs and what the last look found, names root's command only when there is
// something to take, and never shows a line to paste. The menu marks the page
// while somebody has to see to it.
func TestTheUpdatesCardSaysHowTheGateStands(t *testing.T) {
	now := t0.Truncate(24 * time.Hour).Add(12 * time.Hour)
	const (
		h, day  = time.Hour, 24 * time.Hour
		root    = `<span>Root upgrades the gate: <code class="nobr">sudo borte updates</code> on the server shows the lines to paste.`
		asks    = `<span>Borte asks GitHub, which sees this server's address and the time and nothing else.`
		runs    = `<span class="release"><b>v0.2.0</b><span>runs here</span></span></p>`
		tag     = `href="https://github.com/denyfirst/borte/releases/tag/v0.3.0" target="_blank" rel="noopener noreferrer"`
		all     = `<a href="https://github.com/denyfirst/borte/releases" target="_blank" rel="noopener noreferrer">See the releases</a> before you upgrade.</p>`
		own     = "Of a Borte you built yourself only you know whether it is older."
		again   = " Borte tries again every hour."
		between = " If it stays so, look at what stands between this server and GitHub.</p>"
		failed  = "The last look, "
	)
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	stamp := func(d time.Duration) string {
		u := now.Add(-d).UTC()
		return fmt.Sprintf(`<time datetime="%s" data-local>%s</time>`, u.Format(time.RFC3339), when(u))
	}
	onDay := func(d time.Duration) string {
		u := now.Add(-d).UTC()
		return fmt.Sprintf(`<time datetime="%s" data-local="date">%s</time>`, u.Format(time.RFC3339), u.Format("2 January 2006"))
	}
	looked := func(named, best string, before time.Duration) newest.State {
		return newest.State{Tried: ago(before), Looked: ago(before), Named: named, Newest: best, Since: ago(before + 2*day)}
	}
	with := func(s newest.State, f func(*newest.State)) newest.State { f(&s); return s }
	daily := func(s *newest.State) { s.Daily = true }
	fails := func(since time.Duration, why updates.Result) func(*newest.State) {
		return func(s *newest.State) { s.Failing, s.Tried, s.Why = ago(since), ago(h/2), why }
	}
	for name, tt := range map[string]struct {
		runs        string
		s           newest.State
		tone, mark  string
		says, lacks []string
	}{
		"nobody looked": {"v0.2.0", newest.State{}, "wait", "",
			[]string{"<h3>Nobody has looked for a newer Borte</h3>", runs, "A newer one may close a hole that this one has.", asks, `aria-checked="false"`}, []string{"banner", root, "cert-left"}},
		"a look is asked for": {"v0.2.0", newest.State{Asked: true}, "wait", "",
			[]string{"<h3>Nobody has looked", `data-running="updates"`, "Borte is asking GitHub now.", `data-look-now disabled>Check now`}, []string{failed}},
		"the first look failed": {"v0.2.0", with(newest.State{}, fails(h/2, updates.Unreachable)), "wait", "",
			[]string{`<h3>Borte could not look<span class="cert-left" data-ticks>30 minutes ago</span></h3>`, runs, `<div class="banner" role="status">`,
				failed + stamp(h/2) + ", failed: GitHub does not answer.</p>"}, []string{again, between, "Nobody has looked"}},
		"no look had an answer for long, and none is made every day": {"v0.2.0", with(newest.State{}, fails(90*day, updates.NoName)), "wait", "",
			[]string{"<h3>Borte could not look<", "failed: the name github.com cannot be looked up.</p>"}, []string{again, "banner warn"}},
		"none is released": {"development", looked("", "", 3*h), "wait", "",
			[]string{`<h3>denyfirst has released no Borte yet<span class="cert-left" data-ticks>looked 3 hours ago</span></h3>`, "runs here: built from source</span></p>"}, []string{"banner", root, own}},
		"a newer one is out": {"v0.2.0", with(looked("v0.3.0", "v0.3.0", 3*h), daily), "warn", "A newer Borte is out",
			[]string{`<h3>Borte v0.3.0 is out<span class="cert-left" data-ticks>seen first 2 days ago</span></h3>`, `<span class="release"><b>v0.2.0</b><span>runs here</span></span><span class="releases-to"><span class="releases-way" aria-hidden="true"></span>` +
				`<span class="release newest"><b>v0.3.0</b>the newest</span></span></p>`, tag, "By denyfirst's release key.", "<dt>Looked</dt><dd>" + stamp(3*h) + "</dd>", root, `aria-checked="true"`},
			[]string{"banner", asks}},
		"a newer one is out, and GitHub is silent since": {"v0.2.0", with(with(looked("v0.3.0", "v0.3.0", 9*day), daily), fails(8*day, updates.Untrusted)), "warn", "A newer Borte is out",
			[]string{"<h3>Borte v0.3.0 is out", failed + stamp(h/2) + ", failed: what answers has no certificate for GitHub&#39;s name." + again + "</p>", root}, []string{between, "banner warn"}},
		"a candidate runs, and its release is out": {"v0.3.0-rc2", looked("v0.3.0", "v0.3.0", 3*h), "warn", "A newer Borte is out",
			[]string{"<h3>Borte v0.3.0 is out", "<b>v0.3.0-rc2</b><span>runs here<"}, nil},
		"the newest runs": {"v0.2.0", with(looked("v0.2.0", "v0.2.0", 3*h), daily), "ok", "",
			[]string{`<h3>This gate runs the newest Borte<span class="cert-left" data-ticks>looked 3 hours ago</span></h3>`, `<span class="release newest"><b>v0.2.0</b>runs here, and is the newest</span></p>`, asks},
			[]string{"banner", root}},
		"the newest ran at the last look": {"v0.2.0", looked("v0.2.0", "v0.2.0", 4*day), "wait", "",
			[]string{`<h3>v0.2.0 was the newest Borte<span class="cert-left" data-ticks>looked 4 days ago</span></h3>`, runs, "A newer one may be out by now."}, []string{"banner", "put in place since"}},
		"upgraded since the last look": {"v0.3.0", looked("v0.2.0", "v0.2.0", 3*h), "wait", "",
			[]string{"<h3>v0.2.0 was the newest Borte<", "<b>v0.3.0</b><span>runs here</span></span></p>", "v0.3.0 was put in place since, and Borte has not looked again."}, []string{"by now", root}},
		"silent for two days": {"v0.2.0", with(with(looked("v0.2.0", "v0.2.0", 3*day-h), daily), fails(2*day, updates.Odd)), "ok", "",
			[]string{"<h3>This gate runs the newest Borte", "failed: GitHub answers in a way this Borte does not know." + again + "</p>"}, []string{between, "banner warn"}},
		"silent for three": {"v0.2.0", with(with(looked("v0.2.0", "v0.2.0", 4*day-h), daily), fails(3*day, updates.Unreachable)), "warn", "The updates need a look",
			[]string{"<h3>Borte could not look since " + onDay(3*day) + `<span class="cert-left" data-ticks>3 days ago</span></h3>`, "<b>v0.2.0</b><span>runs here, the newest on " + onDay(4*day-h) + "</span></span></p>",
				`<div class="banner warn" role="alert">`, "failed: GitHub does not answer." + again + between}, nil},
		"borte-updates is away": {"v0.2.0", with(with(newest.State{}, daily), fails(5*day, 0)), "warn", "The updates need a look",
			[]string{runs, "<code>borte-updates</code>, the part of Borte that asks GitHub, does not answer.", `<code class="nobr">journalctl -u borte-updates</code>.` + again + "</p>"}, []string{between, "the newest on"}},
		"not signed": {"v0.2.0", with(with(with(looked("v0.3.0", "v0.3.0", 30*h), daily), fails(6*h, updates.NotSigned)), func(s *newest.State) { s.Unsigned = ago(5 * h) }), "bad", "Do not upgrade Borte now",
			[]string{`<h3>Do not upgrade now<span class="cert-left">since ` + stamp(5*h) + "</span></h3>", runs, `<div class="banner bad" role="alert">`,
				"<strong>denyfirst did not sign what GitHub gave.</strong>", "This gate took nothing from it, and looks again every hour.</p>", "#i-alert"}, []string{failed, root, "v0.3.0", tag}},
		"not signed, looked at once": {"v0.2.0", with(with(newest.State{}, fails(h/2, updates.NotSigned)), func(s *newest.State) { s.Unsigned = ago(h / 2) }), "bad", "Do not upgrade Borte now",
			[]string{"This gate took nothing from it.</p>"}, []string{"every hour", failed}},
		"not signed, and silent since": {"v0.2.0", with(with(with(newest.State{}, daily), fails(4*day, updates.Unreachable)), func(s *newest.State) { s.Unsigned = ago(5 * day) }), "bad", "Do not upgrade Borte now",
			[]string{"denyfirst did not sign", failed + stamp(h/2) + ", failed: GitHub does not answer."}, []string{"could not look since"}},
		"an older one, and then a list that is not signed": {"v0.3.0", with(with(with(looked("v0.2.0", "v0.3.0", 30*h), daily), fails(6*h, updates.NotSigned)), func(s *newest.State) { s.Back, s.Unsigned = ago(30*h), ago(6*h) }), "bad", "Do not upgrade Borte now",
			[]string{"<h3>Do not upgrade now<", "denyfirst did not sign"}, []string{"no longer the newest", failed}},
		"an older one, and GitHub is silent since": {"v0.3.0", with(with(with(looked("v0.2.0", "v0.3.0", 9*day), daily), fails(8*day, updates.Unreachable)), func(s *newest.State) { s.Back = ago(9 * day) }), "warn", "The updates need a look",
			[]string{"<h3>v0.3.0 is no longer the newest on GitHub<", failed + stamp(h/2) + ", failed: GitHub does not answer." + again + "</p>"}, []string{"could not look since", between}},
		"an older one than before": {"v0.1.0", with(looked("v0.2.0", "v0.3.0", 3*h), func(s *newest.State) { s.Back = ago(3 * h) }), "warn", "The updates need a look",
			[]string{`<h3>v0.3.0 is no longer the newest on GitHub<span class="cert-left">since ` + stamp(3*h) + "</span></h3>", "<b>v0.1.0</b><span>runs here</span></span></p>",
				"<strong>GitHub names v0.2.0 now, and named v0.3.0 before.</strong> denyfirst signed both. Either v0.3.0 was taken back, or somebody keeps the newest from this gate. " + all}, []string{root, tag}},
		"an older one than runs": {"v0.3.0", with(looked("v0.2.0", "v0.3.0", 3*h), func(s *newest.State) { s.Back = ago(3 * h) }), "warn", "The updates need a look",
			[]string{"<strong>GitHub names v0.2.0 now, and this gate runs v0.3.0.</strong> Either v0.3.0 was", all}, nil},
		"none any more": {"v0.3.0", with(looked("", "v0.3.0", 3*h), func(s *newest.State) { s.Back = ago(3 * h) }), "warn", "The updates need a look",
			[]string{"<strong>GitHub has no release of Borte now, and this gate runs v0.3.0.</strong>"}, []string{"released no Borte yet"}},
		"built from source": {"development", looked("v0.2.0", "v0.2.0", 3*h), "ok", "",
			[]string{`<h3>The newest Borte is v0.2.0<span`, `runs here: built from source</span><span class="release newest"><b>v0.2.0</b>the newest</span></p>`, own}, []string{"banner", root}},
		"built from source, looked at long ago": {"development", looked("v0.2.0", "v0.2.0", 40*day), "wait", "",
			[]string{"<h3>v0.2.0 was the newest Borte<", own}, []string{"by now", "put in place"}},
		"upgraded since a look of long ago": {"v0.3.0", looked("v0.2.0", "v0.2.0", 40*day), "wait", "",
			[]string{"<h3>v0.2.0 was the newest Borte<", "v0.3.0 was put in place since, and Borte has not looked again."}, []string{"by now"}},
		"a candidate, looked at long ago": {"v0.3.0-rc2", looked("v0.2.0", "v0.2.0", 40*day), "wait", "",
			[]string{"<h3>v0.2.0 was the newest Borte<", "<b>v0.3.0-rc2</b><span>runs here<", "A newer one may be out by now."}, []string{"put in place", own}},
		"a candidate of the next one": {"v0.3.0-rc2", looked("v0.2.0", "v0.2.0", 3*h), "ok", "",
			[]string{"<h3>The newest Borte is v0.2.0<", "<b>v0.3.0-rc2</b><span>runs here<", "v0.3.0-rc2 is a candidate, made to be tried before its release."}, []string{own, root}},
	} {
		l := newLab(t)
		l.now, l.release = now, tt.runs
		l.serve()
		l.knowsOfUpdates(tt.s)
		token, _ := l.signIn("Leyla Aliyeva", leylaAt)
		card, menu := l.updatesCard(token), l.page(token, "/devices")
		if !strings.Contains(card, `<div class="card cert" data-tone="`+tt.tone+`">`) {
			t.Errorf("%s: not %s", name, tt.tone)
		}
		for _, s := range tt.says {
			if !strings.Contains(card, s) {
				t.Errorf("%s: the card lacks %q:\n%s", name, s, card)
			}
		}
		// What is pasted as root comes from root's own program alone.
		for _, s := range append(tt.lacks, "curl", "ssh-keygen", "tar ", "allowed_signers", "borte upgrade", "download/", "0001", "1970") {
			if strings.Contains(card, s) {
				t.Errorf("%s: the card holds %q", name, s)
			}
		}
		if got := strings.Contains(menu, `<span class="nav-mark `+tt.tone+`" title="`+tt.mark+`">`); got != (tt.mark != "") || tt.mark == "" && strings.Contains(menu, "nav-mark") {
			t.Errorf("%s: the menu marks the gate: %v", name, got)
		}
	}
}

// Above the cards the page says which release runs, and that a newer one is
// out.
func TestTheGatesFactsNameItsRelease(t *testing.T) {
	const installed = `<time datetime="2026-11-30T23:41:07Z" data-local="dated">30 Nov 2026</time>`
	for _, tt := range []struct {
		runs  string
		s     newest.State
		says  string
		lacks string
	}{
		{"", newest.State{Looked: 1, Newest: "v0.3.0"}, "Installed</dt><dd>" + installed + `<span class="fact-sub">by root</span></dd>`, "updates"},
		{"v0.2.0", newest.State{}, `Runs</dt><dd><span class="mono">v0.2.0</span><span class="fact-sub">installed ` + installed + "</span></dd>", "is out"},
		{"v0.2.0", newest.State{Looked: 1, Named: "v0.3.0", Newest: "v0.3.0", Since: 1}, `<span class="mono">v0.2.0</span><a class="chip warn" href="#updates">v0.3.0 is out</a><span class="fact-sub">`, "Installed"},
		{"v0.2.0", newest.State{Looked: 1, Named: "v0.1.0", Newest: "v0.3.0", Since: 1, Back: 1}, `<span class="mono">v0.2.0</span><span class="fact-sub">`, "is out"},
		{"development", newest.State{}, `<span>Built from source</span><span class="fact-sub">`, "development"},
	} {
		l := newLab(t)
		l.release = tt.runs
		l.serve()
		l.knowsOfUpdates(tt.s)
		token, _ := l.signIn("Leyla Aliyeva", leylaAt)
		page := l.page(token, "/gate")
		facts := page[strings.Index(page, `<dl class="card facts">`):]
		facts = facts[:strings.Index(facts, "</dl>")]
		if !strings.Contains(facts, tt.says) || strings.Contains(facts, tt.lacks) {
			t.Errorf("%q runs: %s", tt.runs, facts)
		}
		if (l.updatesCard(token) == "") != (tt.runs == "") {
			t.Errorf("%q runs, and there is a card: %t", tt.runs, l.updatesCard(token) != "")
		}
	}
}

// TestCheckNowAsksForOneLook: an admin's Check now is kept for borted to do,
// once however often it is pressed, and nothing else changes. It needs no
// fresh code. What is no empty object asks for nothing.
func TestCheckNowAsksForOneLook(t *testing.T) {
	l := newLab(t)
	l.release = "v0.2.0"
	l.serve()
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	l.now = l.now.Add(11 * time.Minute) // no code counts as fresh any more
	records := len(l.all())
	for _, body := range []string{``, `[]`, `null`, `{"daily":"on"}`, `{} {}`} {
		if w := l.change(token, csrf, "/api/updates/look", body); w.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", body, w.Code)
		}
	}
	if got := l.updatesState(); got != (newest.State{}) {
		t.Fatalf("a malformed body left %+v", got)
	}
	for range 3 {
		if w := l.change(token, csrf, "/api/updates/look", `{}`); w.Code != http.StatusOK || said(t, w) != (reply{}) {
			t.Fatalf("Check now: %d", w.Code)
		}
		if got := l.updatesState(); got != (newest.State{Asked: true, By: updates.ReleaseKey}) {
			t.Fatalf("Check now left %+v", got)
		}
	}
	if got := len(l.all()); got != records {
		t.Errorf("Check now wrote %d records", got-records)
	}
}

// TestTheDailyLookTakesAFreshCodeEitherWay: neither turning the daily look on
// nor off goes by a code typed long ago, and each stands in the audit log with
// who did it. What changes nothing is not recorded.
func TestTheDailyLookTakesAFreshCodeEitherWay(t *testing.T) {
	l := newLab(t)
	l.release = "v0.2.0"
	l.serve()
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	turn := func(body string) (int, reply) {
		t.Helper()
		w := l.change(token, csrf, "/api/updates/daily", body)
		return w.Code, said(t, w)
	}
	for _, body := range []string{``, `{}`, `{"daily":""}`, `{"daily":true}`, `{"daily":"ON"}`, `{"daily":"yes"}`, `{"daily":"on","daily":"off"}`, `{"daily":"on","at":"1"}`} {
		if code, r := turn(body); code != http.StatusBadRequest || r != (reply{Say: sayRead}) {
			t.Errorf("%q: %d %+v", body, code, r)
		}
	}
	for _, tt := range []struct {
		daily string
		on    bool
		asks  string
		say   string
	}{
		{"on", true, "Having the gate look every day needs a fresh check. ", "Leyla Aliyeva had the gate look for a newer Borte every day."},
		{"off", false, "Ending the daily look needs a fresh check. ", "Leyla Aliyeva ended the gate's daily look for a newer Borte."},
	} {
		body := `{"daily":"` + tt.daily + `"}`
		l.now = l.now.Add(11 * time.Minute)
		was, records := l.updatesState(), len(l.all())
		if code, r := turn(body); code != http.StatusForbidden || !r.Fresh || !strings.HasPrefix(r.Say, tt.asks) {
			t.Errorf("%s with an old code: %d %+v", tt.daily, code, r)
		}
		if l.updatesState() != was || len(l.all()) != records {
			t.Fatalf("%s with an old code changed %+v", tt.daily, l.updatesState())
		}
		if w := l.change(token, csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); w.Code != http.StatusOK {
			t.Fatalf("a fresh code: %d", w.Code)
		}
		records = len(l.all())
		for range 2 { // the second changes nothing
			if code, r := turn(body); code != http.StatusOK || r != (reply{}) {
				t.Fatalf("%s: %d %+v", tt.daily, code, r)
			}
			if got := l.updatesState(); got.Daily != tt.on || got.Asked != tt.on {
				t.Fatalf("%s left %+v", tt.daily, got)
			}
		}
		all := l.all()
		if len(all) != records+1 {
			t.Fatalf("%s wrote %d records", tt.daily, len(all)-records)
		}
		if got := all[records]; got.Action != "updates-daily" || got.Outcome != audit.Done || got.Say != tt.say || got.Actor != "Leyla Aliyeva" || got.Device != leylaAt || got.Time != l.now.Unix() {
			t.Errorf("%s: the record %+v", tt.daily, got)
		}
		if card := l.updatesCard(token); !strings.Contains(card, fmt.Sprintf(`aria-checked="%t"`, tt.on)) {
			t.Errorf("%s: the switch: %s", tt.daily, card)
		}
	}
}

// A state that cannot be read is a gate's that does not look: the page says so
// and the journal why, and the switch begins it anew.
func TestAnUnreadableStateOfUpdatesIsBegunAnew(t *testing.T) {
	l := newLab(t)
	l.release = "v0.2.0"
	l.serve()
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	if err := l.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(store.Meta).Put([]byte("updates"), []byte(`{"daily":true,"newest":"<b>"}`))
	}); err != nil {
		t.Fatal(err)
	}
	if card := l.updatesCard(token); !strings.Contains(card, "Nobody has looked") || !strings.Contains(card, `aria-checked="false"`) || !strings.Contains(l.logs.String(), "newer releases") {
		t.Errorf("the card: %s\nthe journal: %s", card, l.logs)
	}
	if w := l.change(token, csrf, "/api/updates/daily", `{"daily":"on"}`); w.Code != http.StatusOK || !l.updatesState().Daily {
		t.Errorf("turned on: %d, %+v", w.Code, l.updatesState())
	}
}
