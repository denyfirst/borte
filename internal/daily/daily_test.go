package daily

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// zone is a server's own, four hours ahead of UTC: its days are not UTC's.
var zone = time.FixedZone("", 4*3600)

// at is a moment of December 2026, by the server's clock.
func at(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, zone) }

func open(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func do(t *testing.T, db *store.Store, f func(*bolt.Tx) error) {
	t.Helper()
	if err := db.Update(f); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, db *store.Store) State {
	t.Helper()
	var s State
	if err := db.View(func(tx *bolt.Tx) (err error) { s, err = Read(tx); return err }); err != nil {
		t.Fatal(err)
	}
	return s
}

// marks writes a row as one letter a day: g for good, f for failed, - for none.
func marks(row []Mark) string {
	var b strings.Builder
	for _, m := range row {
		b.WriteByte("-fg"[m])
	}
	return b.String()
}

func TestTheGateKnowsHowItsBackupsGo(t *testing.T) {
	db := open(t)
	if s := read(t, db); s.On || s.Made != 0 || s.Row(at(1, 12, 0)) != nil {
		t.Errorf("before the first: %+v", s)
	}
	do(t, db, func(tx *bolt.Tx) error { return NewCode(tx, at(1, 9, 0)) })
	do(t, db, func(tx *bolt.Tx) error { return Made(tx, 190_000, at(1, 9, 5)) })
	if s := read(t, db); s.Row(at(1, 12, 0)) != nil || s.Code != at(1, 9, 0).Unix() || s.Made != at(1, 9, 5).Unix() || s.Size != 190_000 {
		t.Errorf("made by hand: %+v", s)
	}
	do(t, db, func(tx *bolt.Tx) error { return Turn(tx, true, at(1, 9, 6)) })
	do(t, db, func(tx *bolt.Tx) error { return Made(tx, 191_000, at(2, 3, 14)) })
	do(t, db, func(tx *bolt.Tx) error { return Failed(tx, "the disk is full", at(3, 3, 14)) })
	s := read(t, db)
	if s.Made != at(2, 3, 14).Unix() || s.Failed != at(3, 3, 14).Unix() || s.Why != "the disk is full" || marks(s.Row(at(3, 4, 0))) != "ggf" {
		t.Errorf("one failed: %+v, %s", s, marks(s.Row(at(3, 4, 0))))
	}
	// Turned on again, it was on since the first time.
	do(t, db, func(tx *bolt.Tx) error { return Turn(tx, true, at(3, 5, 0)) })
	// A good one the same day makes the day good, and one that fails later
	// that day does not undo it, but is told.
	do(t, db, func(tx *bolt.Tx) error { return Made(tx, 192_000, at(3, 11, 0)) })
	if s = read(t, db); s.Failed != 0 || s.Why != "" || s.Since != at(1, 9, 6).Unix() || marks(s.Row(at(3, 12, 0))) != "ggg" {
		t.Errorf("mended: %+v", s)
	}
	do(t, db, func(tx *bolt.Tx) error { return Failed(tx, "no", at(3, 13, 0)) })
	if s = read(t, db); s.Failed == 0 || marks(s.Row(at(3, 14, 0))) != "ggg" {
		t.Errorf("a day with both: %+v", s)
	}
	do(t, db, func(tx *bolt.Tx) error { return Turn(tx, false, at(4, 0, 0)) })
	if s = read(t, db); s.On || s.Since != 0 || s.Row(at(4, 12, 0)) != nil || s.Made == 0 {
		t.Errorf("turned off: %+v", s)
	}
}

func TestADayWithoutABackupShows(t *testing.T) {
	var days []Day
	for d := 1; d <= 20; d++ {
		if d != 10 && d < 18 {
			days = append(days, Day{at(d, 0, 0).Format(time.DateOnly), true})
		}
	}
	s := State{On: true, Since: at(1, 0, 0).Unix(), Days: days[len(days)-Keep:]}
	for _, tt := range []struct {
		now  time.Time
		want string
	}{
		// The day's own is not late before five, and one that came counts.
		{at(18, 4, 59), "ggggggg-ggggggg"[1:]},
		{at(18, 5, 0), "gggggg-ggggggg-"[1:]},
		{at(20, 5, 0), "gggg-ggggggg---"[1:]},
		{at(17, 3, 20), "gggggg-ggggggg"},
	} {
		if got := marks(s.Row(tt.now)); got != tt.want || len(got) != Keep {
			t.Errorf("%s: %s, want %s", tt.now, got, tt.want)
		}
	}
	// No day before it was turned on counts, nor one after now.
	s.Since = at(16, 23, 0).Unix()
	if got := marks(s.Row(at(17, 12, 0))); got != "gg" {
		t.Errorf("on for two days: %s", got)
	}
	s.Since = at(18, 1, 0).Unix()
	if got := s.Row(at(18, 2, 0)); len(got) != 0 {
		t.Errorf("on for an hour: %s", marks(got))
	}
	s.Since = at(25, 1, 0).Unix()
	if got := s.Row(at(18, 12, 0)); len(got) != 0 {
		t.Errorf("turned on in the future: %s", marks(got))
	}
}

// A day is the server's: a change of its clocks loses and doubles none.
func TestTheDaysAreTheServersOwn(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	for _, turn := range []time.Time{time.Date(2026, 3, 29, 3, 30, 0, 0, berlin), time.Date(2026, 10, 25, 3, 30, 0, 0, berlin)} {
		s := State{On: true, Since: turn.AddDate(0, 0, -3).Unix()}
		for d := -3; d <= 3; d++ {
			s.day(turn.AddDate(0, 0, d), true)
		}
		if got := marks(s.Row(turn.AddDate(0, 0, 3))); got != "ggggggg" {
			t.Errorf("around %s: %s", turn, got)
		}
	}
}

func TestOnlyTheLastDaysAreKept(t *testing.T) {
	db := open(t)
	do(t, db, func(tx *bolt.Tx) error { return Turn(tx, true, at(1, 0, 0)) })
	for d := 1; d <= 20; d++ {
		do(t, db, func(tx *bolt.Tx) error { return Made(tx, 1, at(d, 3, 0)) })
	}
	s := read(t, db)
	if len(s.Days) != Keep || s.Days[0].Date != "2026-12-07" || s.Days[Keep-1].Date != "2026-12-20" {
		t.Errorf("%v", s.Days)
	}
	// A clock that was ahead is set right: its days go.
	do(t, db, func(tx *bolt.Tx) error { return Made(tx, 1, at(12, 3, 0)) })
	if s = read(t, db); len(s.Days) != 6 || s.Days[5].Date != "2026-12-12" {
		t.Errorf("after the clock was set back: %v", s.Days)
	}
}

func TestALongReasonIsCutBetweenLetters(t *testing.T) {
	db := open(t)
	do(t, db, func(tx *bolt.Tx) error { return Failed(tx, "x"+strings.Repeat("ə", MaxWhy), at(1, 3, 0)) })
	if got := read(t, db).Why; len(got) != MaxWhy-1 || got != "x"+strings.Repeat("ə", (MaxWhy-1)/2) {
		t.Errorf("%d bytes: %q", len(got), got)
	}
}

func TestARestoredGateHasNoBackupYet(t *testing.T) {
	for _, on := range []bool{true, false} {
		db := open(t)
		do(t, db, func(tx *bolt.Tx) error { return NewCode(tx, at(1, 9, 0)) })
		do(t, db, func(tx *bolt.Tx) error { return Turn(tx, on, at(1, 9, 0)) })
		do(t, db, func(tx *bolt.Tx) error { return Made(tx, 5, at(2, 3, 0)) })
		do(t, db, func(tx *bolt.Tx) error { return Failed(tx, "no", at(3, 3, 0)) })
		var was bool
		do(t, db, func(tx *bolt.Tx) (err error) { was, err = Restored(tx); return err })
		if s := read(t, db); was != on || s.On || s.Made != 0 || s.Failed != 0 || len(s.Days) != 0 || s.Code != at(1, 9, 0).Unix() {
			t.Errorf("on %v: %v, %+v", on, was, s)
		}
	}
}

func TestAStateOutOfShapeIsRefusedAndBegunAnew(t *testing.T) {
	db := open(t)
	many := make([]string, Keep+1)
	for i := range many {
		many[i] = fmt.Sprintf(`{"date":"2026-12-%02d","made":true}`, i+1)
	}
	for name, v := range map[string]string{
		"nothing":            "",
		"not JSON":           "on",
		"a field of its own": `{"code":1,"key":"x"}`,
		"a time below zero":  `{"made":-1}`,
		"a size below zero":  `{"size":-1}`,
		"on since never":     `{"on":true}`,
		"off since a day":    `{"since":5}`,
		"a failure, no why":  `{"failed":5}`,
		"a why, no failure":  `{"why":"no"}`,
		"a long why":         `{"failed":5,"why":"` + strings.Repeat("a", MaxWhy+1) + `"}`,
		"a day that is none": `{"days":[{"date":"2026-02-30","made":true}]}`,
		"a day twice":        `{"days":[{"date":"2026-02-03","made":true},{"date":"2026-02-03","made":false}]}`,
		"days out of order":  `{"days":[{"date":"2026-02-04","made":true},{"date":"2026-02-03","made":false}]}`,
		"too many days":      `{"days":[` + strings.Join(many, ",") + `]}`,
	} {
		do(t, db, func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(key, []byte(v)) })
		if err := db.View(func(tx *bolt.Tx) error { _, err := Read(tx); return err }); !errors.Is(err, ErrState) {
			t.Errorf("%s: %v", name, err)
		}
		do(t, db, func(tx *bolt.Tx) error { return Made(tx, 7, at(5, 3, 0)) })
		if s := read(t, db); s.Size != 7 || s.On || len(s.Days) != 1 {
			t.Errorf("%s: begun anew as %+v", name, s)
		}
	}
	// A change that would break the shape changes nothing.
	if err := db.Update(func(tx *bolt.Tx) error { return Failed(tx, "", at(6, 3, 0)) }); !errors.Is(err, ErrState) {
		t.Errorf("a failure for no reason: %v", err)
	}
	if s := read(t, db); s.Size != 7 || s.Failed != 0 {
		t.Errorf("%+v", s)
	}
}

// Without counts what Row shows at its end, and goes on where Row stops.
func TestTheDaysWithoutABackupAreCounted(t *testing.T) {
	db := open(t)
	do(t, db, func(tx *bolt.Tx) error { return Turn(tx, true, at(1, 14, 0)) })
	do(t, db, func(tx *bolt.Tx) error { return Made(tx, 5, at(1, 14, 1)) })
	do(t, db, func(tx *bolt.Tx) error { return Made(tx, 5, at(2, 3, 10)) })
	do(t, db, func(tx *bolt.Tx) error { return Failed(tx, "the disk is full", at(4, 3, 10)) })
	s := read(t, db)
	for day := 2; day < 40; day++ {
		for _, hour := range []int{0, 4, 5, 23} {
			now := at(day, hour, 30)
			shown := 0
			row := s.Row(now)
			for i := len(row) - 1; i >= 0 && row[i] != Good; i-- {
				shown++
			}
			if got := s.Without(now); min(got, Keep) != shown || got > Keep && got != day-2-map[bool]int{true: 1}[hour < due] {
				t.Errorf("day %d at %d: %d, and the page shows %d", day, hour, got, shown)
			}
		}
	}
	if got := s.Without(at(2, 1, 0)); got != 0 {
		t.Errorf("before the last one: %d", got)
	}
	// None was ever made: from the day it was turned on.
	fresh := State{On: true, Since: at(10, 9, 0).Unix()}
	for hour, want := range map[int]int{4: 3, 6: 4} {
		if got := fresh.Without(at(13, hour, 0)); got != want {
			t.Errorf("never made one, day 13 at %d: %d, not %d", hour, got, want)
		}
	}
	// One made by hand long before counts for nothing then.
	fresh.Made = at(1, 9, 0).Unix()
	if got := fresh.Without(at(13, 6, 0)); got != 4 {
		t.Errorf("an old one by hand: %d", got)
	}
	do(t, db, func(tx *bolt.Tx) error { return Turn(tx, false, at(5, 9, 0)) })
	if got := read(t, db).Without(at(30, 9, 0)); got != 0 {
		t.Errorf("with none made every day: %d", got)
	}
}
