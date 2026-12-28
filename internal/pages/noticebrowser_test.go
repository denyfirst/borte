package pages

import (
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/telling"
)

// TestBrowserTheNoticesCardFitsAndKeepsUp: on a laptop and on a phone the
// gate's page shows how notices go without scrolling sideways, however long
// a chat's name is, and an open page shows by itself that one arrived.
func TestBrowserTheNoticesCardFitsAndKeepsUp(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l := newLab(t)
		b := browse(t, l, nil)
		change := func(channels ...telling.Channel) {
			t.Helper()
			b.at(func() { l.keepsNotices(telling.State{On: channels}) })
		}
		at := l.now.Unix() - 7200
		chat := telling.Channel{Channel: notice.Telegram, To: "Everyone_who_looks_after_the_gate_at_night_and_at_weekends_too", Since: at}
		mail := telling.Channel{Channel: notice.Mail, To: "the-people-who-look-after-it@example.org and 9 more", Since: at}
		change()
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { l.now = l.now.Add(time.Minute); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/gate")
		look := func(when, title, mark string) {
			t.Helper()
			if got := p.text(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`, true); got != "0" {
				t.Errorf("%dpx, %s: the page scrolls sideways by %s", s.width, when, got)
			}
			if got := p.text(`document.querySelector("#notices h3").firstChild.textContent.trim()`, true); got != title {
				t.Errorf("%dpx, %s: the card is headed %q", s.width, when, got)
			}
			if got := p.text(`document.querySelector(".nav-mark")?.className ?? ""`, true); got != mark {
				t.Errorf("%dpx, %s: the menu's mark is %q", s.width, when, got)
			}
			if got := p.text(`String([...document.querySelectorAll("#notices *")].filter((e) => { const r = e.getBoundingClientRect(), c = document.querySelector("#notices .card").getBoundingClientRect(); return r.right > c.right + 1 || r.left < c.left - 1; }).length)`, true); got != "0" {
				t.Errorf("%dpx, %s: %s things stand out of the card", s.width, when, got)
			}
		}
		next := func(what string, channels ...telling.Channel) {
			t.Helper()
			p.mark()
			change(channels...)
			p.lookNow()
			p.reloaded(5*time.Second, what)
		}
		look("off", "Off", "")
		next("a channel that came on", chat, mail)
		look("on", "Nothing to tell yet", "")
		chat.Failing, chat.Tries, chat.Why = at, 2, notice.SignInRefused
		mail.Failing, mail.Tries, mail.Why = at, 2, notice.Unreachable
		for k := notice.Admin; k <= notice.EveryoneOut; k++ {
			chat.Waiting = append(chat.Waiting, telling.Waiting{Kind: k, N: notice.MaxTimes, At: at, Kept: at})
		}
		mail.Waiting = chat.Waiting
		next("notices that do not arrive", chat, mail)
		look("neither arrives", "The last notice did not arrive", "nav-mark bad")
		mail = telling.Channel{Channel: notice.Mail, To: mail.To, Since: at, Arrived: at, ArrivedAs: notice.Sent, Last: []notice.Event{{Kind: notice.Device, N: 1}}}
		next("one that arrived by mail", chat, mail)
		look("one arrives", "Last notice", "nav-mark warn")
		p.calm()
	}
}
