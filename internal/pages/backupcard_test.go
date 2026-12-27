package pages

import (
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/store"
)

// backupCard is the Backups card of the gate's page.
func (l *lab) backupCard(token string) string {
	l.t.Helper()
	page := l.page(token, "/gate")
	i := strings.Index(page, `<section class="section" id="backups">`)
	if i < 0 {
		return ""
	}
	return page[i : i+strings.Index(page[i:], "</section>")]
}

// TestTheBackupsCardSaysHowTheyGo: the gate's page says when the last backup
// was made and how the last days went, where they are kept and what opens
// them, and what root runs; it warns when none is made or one failed, and
// the menu does while Borte makes them every day.
func TestTheBackupsCardSaysHowTheyGo(t *testing.T) {
	noon := t0.Truncate(24 * time.Hour).Add(12 * time.Hour)
	ago := func(days int) time.Time { return noon.AddDate(0, 0, -days).Add(-9 * time.Hour) }
	put := func(f func(*bolt.Tx, time.Time) error, when time.Time) func(*bolt.Tx) error {
		return func(tx *bolt.Tx) error { return f(tx, when) }
	}
	on := func(tx *bolt.Tx, now time.Time) error { return daily.Turn(tx, true, now) }
	made := func(tx *bolt.Tx, now time.Time) error { return daily.Made(tx, 190_400, now) }
	failed := func(tx *bolt.Tx, now time.Time) error {
		return daily.Failed(tx, "the disk <b>is</b> full", now)
	}
	good := []func(*bolt.Tx) error{put(daily.NewCode, ago(27)), put(on, ago(20))}
	for d := 20; d >= 4; d-- {
		good = append(good, put(made, ago(d)))
	}
	all := append(good[:len(good):len(good)], put(made, ago(3)), put(made, ago(2)), put(made, ago(1)), put(made, ago(0)))
	stamp := func(at time.Time) string {
		return fmt.Sprintf(`<time datetime="%s" data-local>%s</time>`, at.UTC().Format(time.RFC3339), when(at.UTC()))
	}
	const row = `<p class="days"><span class="day-marks" aria-hidden="true">`
	const daySecret, dailyOn = `<code class="nobr">sudo borte backup --setup</code>`, `<code class="nobr">sudo borte backup --daily on</code>`
	for name, tt := range map[string]struct {
		did         []func(*bolt.Tx) error
		tone, mark  string
		says, lacks []string
	}{
		"none ever": {nil, "warn", "",
			[]string{"<h3>No backup yet</h3>", `<div class="banner warn" role="status">`, "every device needs a new QR code", daySecret, "It makes the recovery code that opens them"},
			[]string{row, "Last backup", "cert-facts", "chip"}},
		"a code and none": {[]func(*bolt.Tx) error{put(daily.NewCode, ago(1))}, "warn", "",
			[]string{"<h3>No backup yet</h3>", dailyOn, "The recovery code root wrote down opens them."}, []string{daySecret, "cert-facts"}},
		"every day": {all, "ok", "",
			[]string{"<h3>Last backup " + stamp(ago(0)) + `<span class="cert-left" data-ticks>9 hours ago</span></h3>`,
				row + strings.Repeat(`<i class="made"></i>`, 14) + "</span>14 of the last 14 days</p>", "Every day on its own</span>",
				`<span class="chip">190 KB</span>`, `The newest 14, in <span class="mono">/var/backups/borte</span>. That is on this server alone, and Borte sends none anywhere: copy them to another machine`,
				`The recovery code root wrote down on <time datetime="` + ago(27).UTC().Format(time.RFC3339) + `" data-local="date">` + ago(27).UTC().Format("2 January 2006") + "</time>. This server does not have it",
				`<code class="nobr">sudo borte backup FILE</code>`, `<code class="nobr">borte backup --check FILE</code>`},
			[]string{"banner", dailyOn, "i-alert"}},
		"the first day": {[]func(*bolt.Tx) error{put(daily.NewCode, ago(0)), put(made, ago(0)), put(on, ago(0))}, "ok", "",
			[]string{row + `<i class="made"></i></span>The first day</p>`}, []string{"banner"}},
		"the last one failed": {append(good[:len(good):len(good)], put(made, ago(3)), put(made, ago(2)), put(made, ago(1)), put(failed, ago(0))), "warn", "warn",
			[]string{"<h3>Last backup " + stamp(ago(1)), row + strings.Repeat(`<i class="made"></i>`, 13) + `<i class="failed"></i></span>13 of the last 14 days</p>`, "The last one failed</span>",
				`<div class="banner warn" role="alert">`, "The try " + stamp(ago(0)) + " failed: the disk &lt;b&gt;is&lt;/b&gt; full. Borte tries again every day, and takes no earlier one away until it has a new one.</p>"},
			[]string{"<b>", "Every day on its own", "journalctl"}},
		"one failed after a good one": {append(all[:len(all):len(all)], put(failed, noon.Add(-time.Hour))), "warn", "warn",
			[]string{"14 of the last 14 days</p>", "The last one failed</span>", "The try " + stamp(noon.Add(-time.Hour))}, []string{"Every day on its own"}},
		"three failed": {append(good[:len(good):len(good)], put(made, ago(3)), put(failed, ago(2)), put(failed, ago(1)), put(failed, ago(0))), "bad", "bad",
			[]string{`<div class="banner bad" role="alert">`, "11 of the last 14 days"}, nil},
		"the first one failed": {[]func(*bolt.Tx) error{put(on, ago(0)), put(failed, ago(0))}, "warn", "warn",
			[]string{"<h3>No backup yet</h3>", "Borte tries again every day.</p>"}, []string{"earlier one", "every device needs", "KB"}},
		"silent for two days": {append(good[:len(good):len(good)], put(made, ago(3)), put(made, ago(2))), "warn", "warn",
			[]string{"None for 2 days</span>", "nothing was heard of it for 2 days", `<code class="nobr">journalctl -u borte-backup</code>`, "<i></i><i></i></span>12 of the last 14 days</p>"}, []string{"Every day on its own"}},
		"silent for four": {good, "bad", "bad", []string{"None for 4 days</span>", `<div class="banner bad" role="alert">`}, nil},
		"by hand": {[]func(*bolt.Tx) error{put(daily.NewCode, ago(10)), put(made, ago(10))}, "wait", "",
			[]string{`<span class="chip none">Not every day</span>`, "To have one made every day, root runs " + dailyOn, "10 days ago"}, []string{"banner", "/var/backups/borte", row}},
		"by hand, long ago": {[]func(*bolt.Tx) error{put(daily.NewCode, ago(40)), put(made, ago(31))}, "warn", "",
			[]string{"What changed since then is in no backup.", `<div class="banner warn" role="status">`}, nil},
		"before the new code": {append(all[:len(all):len(all)], put(daily.NewCode, noon.Add(-time.Hour))), "ok", "",
			[]string{"The recovery code from before the one root wrote down on ", "which opens the next ones. This server has neither</dd>"}, []string{"This server does not have it"}},
	} {
		l := newLab(t)
		l.now = noon
		l.serve()
		if err := l.db.Update(func(tx *bolt.Tx) error {
			for _, f := range tt.did {
				if err := f(tx); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		token, _ := l.signIn("Leyla Aliyeva", leylaAt)
		card := l.backupCard(token)
		if !strings.Contains(card, `<div class="card cert" data-tone="`+tt.tone+`">`) {
			t.Errorf("%s: not %s", name, tt.tone)
		}
		for _, s := range tt.says {
			if !strings.Contains(card, s) {
				t.Errorf("%s: the card lacks %q:\n%s", name, s, card)
			}
		}
		for _, s := range tt.lacks {
			if strings.Contains(card, s) {
				t.Errorf("%s: the card says %q", name, s)
			}
		}
		// The page makes none and gives none: that is root's.
		for _, s := range []string{"<form", "<button", "<a ", "download"} {
			if strings.Contains(card, s) {
				t.Errorf("%s: the card holds %s", name, s)
			}
		}
		menu := l.page(token, "/devices")
		if got := strings.Contains(menu, "The daily backup needs a look"); got != (tt.mark != "") || got && !strings.Contains(menu, `nav-mark `+tt.mark) {
			t.Errorf("%s: the menu marks the gate: %v", name, got)
		}
	}
}

// What the gate knows of its backups is said, or the page goes without it.
func TestABackupStateThatCannotBeReadLeavesThePageWhole(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	if err := l.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put([]byte("backups"), []byte("no")) }); err != nil {
		t.Fatal(err)
	}
	if page := l.page(token, "/gate"); strings.Contains(page, "Backups</h2>") || !strings.Contains(page, "Everyone out") {
		t.Error("the card says something, or the page is not whole")
	}
	if !strings.Contains(l.logs.String(), "what the gate knows of its backups cannot be read") {
		t.Error("the journal does not say so")
	}
}

func TestABackupsSizeReadsAsOne(t *testing.T) {
	for n, want := range map[int64]string{1: "1 KB", 1499: "1 KB", 1500: "2 KB", 190_400: "190 KB", 999_499: "999 KB", 1_000_000: "1.0 MB", 25_300_000: "25.3 MB", 1_200_000_000: "1.2 GB"} {
		if got := sizeSays(n); got != want {
			t.Errorf("%d: %s, want %s", n, got, want)
		}
	}
}
