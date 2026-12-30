package pages

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/telling"
)

// noticeCard is the Notices card of the gate's page.
func (l *lab) noticeCard(token string) string {
	l.t.Helper()
	page := l.page(token, "/gate")
	i := strings.Index(page, `<section class="section" id="notices">`)
	if i < 0 {
		return ""
	}
	return page[i : i+strings.Index(page[i:], "</section>")]
}

// keepsNotices has the gate know this of its notices.
func (l *lab) keepsNotices(s telling.State) {
	l.t.Helper()
	b, err := json.Marshal(s)
	if err == nil {
		err = l.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("notices"), b) })
	}
	if err == nil {
		err = l.db.View(func(tx *bolt.Tx) error { _, err := telling.Read(tx); return err })
	}
	if err != nil {
		l.t.Fatal(err)
	}
}

// TestTheNoticesCardSaysHowTheyGo: the gate's page says whether notices are
// on and where they go, the last one in its own words and whether it
// arrived, and what root can do when none does; the menu marks the page
// while that is so.
func TestTheNoticesCardSaysHowTheyGo(t *testing.T) {
	now := t0.Truncate(24 * time.Hour).Add(12 * time.Hour)
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	stamp := func(at int64) string {
		u := time.Unix(at, 0).UTC()
		return fmt.Sprintf(`<time datetime="%s" data-local>%s</time>`, u.Format(time.RFC3339), when(u))
	}
	const (
		h      = time.Hour
		plain  = `<dl class="cert-facts notice-facts">`
		quote  = `<blockquote class="notice-last">`
		off    = `Root turns them on with <code class="nobr">sudo borte notices --telegram</code> or <code class="nobr">--mail</code> on the server.`
		on     = `Root changes where they go with <code class="nobr">sudo borte notices</code> on the server, and tries them with <code class="nobr">sudo borte notices --test</code>.`
		ask    = `<p class="notice-ask">Was it one of you? The audit log says who, and from which device.</p>`
		still  = "Notices by mail still arrive."
		until  = "Borte keeps trying until "
		again  = `Root sets them up again with <code class="nobr">sudo borte notices `
		token  = `Root gives a new token with <code class="nobr">sudo borte notices --telegram</code>.</p>`
		sender = `</svg>Telegram: IT on call</span>`
		letter = `</svg>it@example.org and 1 more</span>`
	)
	closed := []notice.Event{{Kind: notice.PersonClosed, N: 2}}
	device := []telling.Waiting{{Kind: notice.Device, N: 3, At: ago(2 * h), Kept: ago(h)}}
	phone := func(f func(*telling.Channel)) telling.Channel {
		c := telling.Channel{Channel: notice.Telegram, To: "IT on call", Since: ago(50 * h)}
		f(&c)
		return c
	}
	mail := func(f func(*telling.Channel)) telling.Channel {
		c := telling.Channel{Channel: notice.Mail, To: "it@example.org and 1 more", Since: ago(40 * h)}
		f(&c)
		return c
	}
	quiet := func(*telling.Channel) {}
	arrived := func(before time.Duration, as notice.Result) func(*telling.Channel) {
		return func(c *telling.Channel) { c.Last, c.Arrived, c.ArrivedAs = closed, ago(before), as }
	}
	fails := func(why notice.Result, waiting []telling.Waiting) func(*telling.Channel) {
		return func(c *telling.Channel) {
			arrived(30*h, notice.Sent)(c)
			c.Failing, c.Tries, c.Why, c.Waiting, c.Next = ago(2*h), 5, why, waiting, ago(-h)
		}
	}
	for name, tt := range map[string]struct {
		on          []telling.Channel
		tone        string
		says, lacks []string
	}{
		"off": {nil, "wait", []string{"<h3>Off</h3>", "Nothing tells you when a device joins at night", plain, off, "these pages never see it", "#i-bell"},
			[]string{quote, "banner", "cert-chips", on}},
		"nothing to tell yet": {[]telling.Channel{phone(quiet), mail(quiet)}, "ok",
			[]string{`<h3>Nothing to tell yet<span class="cert-left">on since <time datetime="` + time.Unix(ago(50*h), 0).UTC().Format(time.RFC3339) + `" data-local="date">`,
				`<span class="chip ok"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-send"/>` + sender,
				`<span class="chip ok"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-mail"/>` + letter, plain, on}, []string{quote, "banner", off}},
		"the newest that arrived": {[]telling.Channel{phone(arrived(3*h, notice.Sent)), mail(arrived(5*h, notice.Sent))}, "ok",
			[]string{"<h3>Last notice " + stamp(ago(3*h)) + `<span class="cert-left" data-ticks>3 hours ago</span></h3>`, quote, `<p class="notice-from">borte · ` + name + `</p>`,
				`<p class="notice-what">Wrong codes closed someone&#39;s unlocking, twice.</p>`, ask, plain}, []string{"banner", "i-alert", "did not get through sooner"}},
		"something waits a minute for others": {[]telling.Channel{phone(func(c *telling.Channel) { c.Waiting, c.Next = device, ago(-time.Minute) })}, "ok",
			[]string{"<h3>Nothing to tell yet"}, []string{quote, "banner"}},
		"one of two": {[]telling.Channel{phone(fails(notice.SignInRefused, device)), mail(arrived(3*h, notice.Sent))}, "warn",
			[]string{"<h3>Last notice " + stamp(ago(3*h)), quote, "twice.</p>", `<span class="chip warn"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-alert"/>` + sender,
				`<span class="chip ok"><svg class="icon" aria-hidden="true"><use href="/assets/icons.svg#i-mail"/>` + letter,
				`<div class="banner warn" role="alert">`, "Telegram refuses the bot&#39;s token. Nothing has arrived by Telegram since " + stamp(ago(2*h)) + ". " + still + " " + token},
			[]string{plain, until, again, "gave up"}},
		"one of two, and the other had nothing to tell": {[]telling.Channel{phone(quiet), mail(func(c *telling.Channel) {
			fails(notice.SenderRefused, device)(c)
			c.Arrived, c.ArrivedAs, c.Last = 0, 0, nil
		})}, "warn", []string{"<h3>The last notice did not arrive", "Three new devices joined.</p>", "Notices by Telegram still arrive. " + again + "--mail</code>.</p>"}, []string{plain, until}},
		"none": {[]telling.Channel{mail(fails(notice.Unreachable, device))}, "bad",
			[]string{`<h3>The last notice did not arrive<span class="cert-left" data-ticks>2 hours ago</span></h3>`, quote, `<p class="notice-what">Three new devices joined.</p>`, ask,
				`<div class="banner bad" role="alert">`, "The mail server does not answer. Nothing has arrived by mail since " + stamp(ago(2*h)) + ". " + until + stamp(ago(h)+24*60*60) + ".</p>"},
			[]string{plain, "twice", "still arrive", again, "did not get through sooner"}},
		"neither of two": {[]telling.Channel{phone(fails(notice.Unreachable, nil)), mail(fails(notice.SignInRefused, device))}, "bad",
			[]string{"Three new devices joined.</p>", "by Telegram since " + stamp(ago(2*h)) + ". Borte gave up after a day, and tries again with the next notice.</p>",
				"The mail server refuses the user name or the password. ", again + "--mail</code>.</p>"}, []string{"still arrive", token}},
		"both wait, one gave up": {[]telling.Channel{phone(fails(notice.Unreachable, device)), mail(fails(notice.Unreachable, nil))}, "bad",
			[]string{"Three new devices joined.</p>", "gave up after a day", until + stamp(ago(h)+24*60*60)}, []string{"still arrive"}},
		"given up": {[]telling.Channel{mail(fails(notice.Busy, nil))}, "bad",
			[]string{"<h3>The last notice did not arrive", "The mail server asks to wait. ", "gave up after a day"}, []string{quote, until}},
		"borte-notice is away": {[]telling.Channel{phone(fails(0, device))}, "bad",
			[]string{"<code>borte-notice</code>, the part of Borte that sends them, does not answer.", `<code class="nobr">journalctl -u borte-notice</code>`, until}, []string{again, "gives a new token"}},
		"some of the addresses": {[]telling.Channel{phone(arrived(5*h, notice.Sent)), mail(arrived(3*h, notice.SentToSome))}, "warn",
			[]string{"<h3>Last notice " + stamp(ago(3*h)), "The mail server took the last one for some of the addresses and refused the others. Root looks them over with <code class=\"nobr\">sudo borte notices --mail</code>.</p>",
				`#i-alert"/>` + letter, `#i-send"/>` + sender}, []string{plain, "Nothing has arrived"}},
	} {
		var card, menu string
		l := newLab(t)
		l.now = now
		l.serve()
		l.keepsNotices(telling.State{On: tt.on})
		token, _ := l.signIn("Leyla Aliyeva", leylaAt)
		card, menu = l.noticeCard(token), l.page(token, "/devices")
		if !strings.Contains(card, `<div class="card cert" data-tone="`+tt.tone+`">`) {
			t.Errorf("%s: not %s", name, tt.tone)
		}
		for _, s := range tt.says {
			if !strings.Contains(card, s) {
				t.Errorf("%s: the card lacks %q:\n%s", name, s, card)
			}
		}
		// The page changes none of it: that is root's.
		for _, s := range append(tt.lacks, "<form", "<button", "<a ") {
			if strings.Contains(card, s) {
				t.Errorf("%s: the card holds %q", name, s)
			}
		}
		marked := tt.tone == "warn" || tt.tone == "bad"
		if got := strings.Contains(menu, "The notices need a look"); got != marked || got && !strings.Contains(menu, `nav-mark `+tt.tone) {
			t.Errorf("%s: the menu marks the gate: %v", name, got)
		}
	}
}

// The menu has one mark for the gate: the worst thing there names it.
func TestTheMenuMarksTheWorstOfTheGate(t *testing.T) {
	for _, tt := range []struct{ cert, backup, notices, updates, tone, say string }{
		{"bad", "warn", "warn", "warn", "bad", "certificate"}, {"warn", "bad", "warn", "warn", "bad", "backup"}, {"warn", "warn", "bad", "bad", "bad", "notices"},
		{"warn", "warn", "warn", "bad", "bad", "newer"}, {"ok", "warn", "warn", "warn", "warn", "backup"}, {"ok", "ok", "warn", "warn", "warn", "notices"},
		{"ok", "wait", "wait", "warn", "warn", "newer"}, {"ok", "wait", "wait", "wait", "", ""}, {"ok", "wait", "wait", "ok", "", ""},
	} {
		tone, say := marked([]*certView{{Tone: tt.cert}}, &backupView{Tone: tt.backup, Daily: true}, &noticesView{Tone: tt.notices}, &updatesView{Tone: tt.updates, Mark: "A newer one"})
		if tone != tt.tone || !strings.Contains(say, tt.say) || (say == "") != (tt.say == "") {
			t.Errorf("%+v: %q, %q", tt, tone, say)
		}
	}
}

// Each way a try ends has a sentence, and root is sent to the terminal only
// where that can help.
func TestWhatRootCanDoAboutNoticesThatDoNotArrive(t *testing.T) {
	root := map[notice.Result]bool{notice.SignInRefused: true, notice.NoTLS: true, notice.NoPassword: true, notice.SenderRefused: true, notice.RecipientRefused: true, notice.Off: true}
	for r := notice.NoName; r.Valid(); r++ {
		for _, c := range []notice.Channel{notice.Telegram, notice.Mail} {
			w := noticeWayOf(telling.Channel{Channel: c, To: "x", Failing: 1, Why: r}, "")
			if w.Why == "" || (w.Token || w.Again) != root[r] || w.Token && (w.Again || w.Mail) || w.Flag != "--"+strings.ToLower(c.String()) {
				t.Errorf("%s, %d: %+v", c, r, w)
			}
		}
	}
}

// What a chat is called is shown as text, whatever it is.
func TestTheNoticesCardEscapesWhatItShows(t *testing.T) {
	l := newLab(t)
	if err := l.db.Update(func(tx *bolt.Tx) error {
		return telling.TurnOn(tx, notice.Telegram, `<b onclick="x">IT</b>`, l.now)
	}); err != nil {
		t.Fatal(err)
	}
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	if card := l.noticeCard(token); strings.Contains(card, "<b") && !strings.Contains(card, "<blockquote") || !strings.Contains(card, "Telegram: &lt;b onclick=&#34;x&#34;&gt;IT&lt;/b&gt;</span>") {
		t.Error(card)
	}
}

// What the gate knows of its notices is said, or the page goes without it.
func TestANoticeStateThatCannotBeReadLeavesThePageWhole(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	if err := l.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("notices"), []byte("no")) }); err != nil {
		t.Fatal(err)
	}
	if page := l.page(token, "/gate"); strings.Contains(page, "Notices</h2>") || !strings.Contains(page, "Everyone out") {
		t.Error("the card says something, or the page is not whole")
	}
	if !strings.Contains(l.logs.String(), "what the gate knows of its notices cannot be read") {
		t.Error("the journal does not say so")
	}
}
