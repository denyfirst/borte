package pages

import (
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/daily"
)

// TestBrowserTheBackupsCardFitsAndKeepsUp: on a laptop and on a phone the
// gate's page shows a mark for each of the last days without scrolling
// sideways, and an open page shows the day's backup, or why it failed, by
// itself.
func TestBrowserTheBackupsCardFitsAndKeepsUp(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l := newLab(t)
		b := browse(t, l, nil)
		change := func(f func(*bolt.Tx) error) {
			t.Helper()
			b.at(func() {
				if err := l.db.Update(f); err != nil {
					t.Error(err)
				}
			})
		}
		change(func(tx *bolt.Tx) error {
			if err := daily.Turn(tx, true, l.now.AddDate(0, 0, -30)); err != nil {
				return err
			}
			for d := 20; d > 0; d-- {
				if err := daily.Made(tx, 190_400, l.now.AddDate(0, 0, -d)); err != nil {
					return err
				}
			}
			return daily.Failed(tx, "the disk has too little room left", l.now)
		})
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { l.now = l.now.Add(time.Minute); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/gate")
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		look := func(when, marks, chip string) {
			t.Helper()
			if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`); got != "0" {
				t.Errorf("%dpx, %s: the page scrolls sideways by %s", s.width, when, got)
			}
			// A day with a backup is a tall mark, and so is one that failed.
			if got := read(`[...document.querySelectorAll("#backups .day-marks i")].map((e) => (e.className || "-")[0] + (e.offsetHeight > 12 ? "" : "?")).join("")`); got != marks {
				t.Errorf("%dpx, %s: the marks are %s, want %s", s.width, when, got, marks)
			}
			if got := read(`document.querySelector("#backups .cert-chips").innerText.trim().split("\n")[0]`); got != chip {
				t.Errorf("%dpx, %s: the card says %q", s.width, when, got)
			}
			if got := read(`String([...document.querySelectorAll("#backups *")].filter((e) => e.getBoundingClientRect().right > document.querySelector("#backups .card").getBoundingClientRect().right + 1).length)`); got != "0" {
				t.Errorf("%dpx, %s: %s things stand out of the card", s.width, when, got)
			}
		}
		look("one failed", "mmmmmmmmmmmmmf", "The last one failed")
		p.mark()
		change(func(tx *bolt.Tx) error { return daily.Made(tx, 191_000, l.now) })
		p.lookNow()
		p.reloaded(5*time.Second, "the day's backup")
		look("made", "mmmmmmmmmmmmmm", "Every day on its own")
		p.calm()
	}
}
