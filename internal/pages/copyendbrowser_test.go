package pages

import (
	"bytes"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/logserver"
)

// TestBrowserTheLogsTwoEndsFitAndKeepUp: on a laptop and on a phone the audit
// log's page shows this gate and the log server without scrolling sideways,
// however long the server's name is, side by side where there is room for it,
// and an open page shows by itself that the copy stopped.
func TestBrowserTheLogsTwoEndsFitAndKeepUp(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l := newLab(t)
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { l.now = l.now.Add(time.Minute); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/audit")
		look := func(when, draw, name, mark string) {
			t.Helper()
			for what, x := range map[string]struct{ ask, want string }{
				"the page scrolls sideways by": {`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`, "0"},
				"the card is drawn as":         {`document.querySelector(".log-ends").dataset.copy`, draw},
				"the other end is":             {`document.querySelectorAll(".end-name")[1].textContent`, name},
				"the menu's mark is":           {`document.querySelector(".nav-mark")?.className ?? ""`, mark},
				"the ends are side by side:":   {`String((([a, b]) => a.getBoundingClientRect().right < b.getBoundingClientRect().left)(document.querySelectorAll(".log-end")))`, map[bool]string{true: "false", false: "true"}[s.width < 760]},
				"what stands out of the card:": {`String([...document.querySelectorAll(".log-ends *")].filter((e) => { const r = e.getBoundingClientRect(), c = document.querySelector(".log-ends").getBoundingClientRect(); return r.width > 0 && (r.right > c.right + 1 || r.left < c.left - 1); }).length)`, "0"},
			} {
				if got := p.text(x.ask, true); got != x.want {
					t.Errorf("%dpx, %s: %s %q, not %q", s.width, when, what, got, x.want)
				}
			}
		}
		next := func(what string, change func()) {
			t.Helper()
			p.mark()
			b.at(change)
			p.lookNow()
			p.reloaded(5*time.Second, what)
		}
		look("no copy", "none", "No copy elsewhere", "")
		c := auditcopy.Copy{Server: logServer("logs.example.org").String(), Since: 1, Ends: true, Sent: 1, Hash: bytes.Repeat([]byte{7}, 32), Arrived: l.now.Unix(), Heard: l.now.Unix()}
		next("a copy that came on", func() { l.keepsCopy(auditcopy.State{On: &c}) })
		look("it arrives", "on", "logs.example.org", "")
		long := strings.Repeat(strings.Repeat("a", 60)+".", 3) + "example.org"
		c.Server = logServer(long).String()
		c.Failing, c.Tries, c.Why = l.now.Add(-time.Hour).Unix(), 5, logserver.Another
		next("a copy that stopped", func() { l.keepsCopy(auditcopy.State{On: &c}) })
		look("it does not arrive", "stopped", long, "nav-mark warn")
		if got := p.text(`document.querySelectorAll(".end-say time[data-local=at]")[0].textContent.replace(/[0-9:]+/, "N")`, true); !strings.HasSuffix(got, " at N") || strings.Contains(got, "UTC") {
			t.Errorf("%dpx: since %q, not in the reader's time", s.width, got)
		}
		next("a log that was changed", func() {
			l.damage(func(log, _ *bolt.Bucket) { _ = log.Put(seq(1), []byte("not a record")) })
		})
		look("the log does not hold", "stopped", long, "nav-mark warn")
		if got := p.text(`String(document.querySelectorAll(".log-ends > .banner").length) + document.querySelector(".log-ends").dataset.chain`, true); got != "2broken" {
			t.Errorf("%dpx: a broken log shows %q", s.width, got)
		}
		p.calm()
	}
}
