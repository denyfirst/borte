package pages

import (
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/daily"
)

// When the gate's page warns of backups: of a last one made by hand that is
// so old, and in red once so many days in a row have none.
const (
	oldBackup = 30 * 24 * time.Hour
	redDays   = 3
)

// backupView is the gate's page's card of its backups ([ADR 0014]). The page
// makes none and gives none to download: that is root's, on the server.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
type backupView struct {
	Tone string // "ok", "wait", "warn" or "bad"
	// Made is the last one, zero when there is none, Ago how long ago that
	// was, and Size how large it is.
	Made      time.Time
	Ago, Size string
	Daily     bool
	// Days is how the last days went, "made", "failed" or "" for each, and
	// Of says how many of them have a backup.
	Days []string
	Of   string
	// FailedAt is when the last daily one failed, for the reason in Why.
	FailedAt time.Time
	Why      string
	Missing  string // "4 days": how long none was heard of; "" while they come
	Old      bool   // made by hand, long ago
	// Code is when root made the recovery code; zero when not known. NewCode
	// says that the last backup is from before it.
	Code    time.Time
	NewCode bool
	Dir     string
	Keep    int
}

// backups draws the card from what the store holds; nil when it cannot be
// read, which the journal says: the rest of the page does not go by it.
func (a *adminPages) backups(tx *bolt.Tx) *backupView {
	s, err := daily.Read(tx)
	if err != nil {
		a.Log.Error("reading what the gate knows of its backups", "why", err.Error())
		return nil
	}
	return backupOf(s, a.Now())
}

func backupOf(s daily.State, now time.Time) *backupView {
	v := &backupView{Tone: "ok", Daily: s.On, Dir: daily.Dir, Keep: daily.Keep}
	if s.Code != 0 {
		v.Code = time.Unix(s.Code, 0)
	}
	if s.Made != 0 {
		v.Made, v.Size = time.Unix(s.Made, 0), sizeSays(s.Size)
		v.Ago = ago(v.Made, now)
		v.NewCode = s.Code > s.Made
	}
	if !s.On {
		switch {
		case s.Made == 0:
			v.Tone = "warn"
		case now.Sub(v.Made) > oldBackup:
			v.Tone, v.Old = "warn", true
		default:
			v.Tone = "wait"
		}
		return v
	}
	row := s.Row(now)
	good, without := 0, 0 // without counts the newest days that have none
	for _, m := range row {
		without++
		switch m {
		case daily.Good:
			good, without = good+1, 0
			v.Days = append(v.Days, "made")
		case daily.Fail:
			v.Days = append(v.Days, "failed")
		default:
			v.Days = append(v.Days, "")
		}
	}
	v.Of = fmt.Sprintf("%d of the last %d days", good, len(row))
	if len(row) == 1 {
		v.Of = "The first day"
	}
	if s.Failed != 0 {
		v.FailedAt, v.Why = time.Unix(s.Failed, 0), s.Why
	} else if without != 0 {
		v.Missing = span(time.Duration(without) * 24 * time.Hour)
	}
	switch {
	case without >= redDays:
		v.Tone = "bad"
	case without != 0 || s.Failed != 0:
		v.Tone = "warn"
	}
	return v
}

// sizeSays is a size as a person reads it.
func sizeSays(n int64) string {
	const kb = 1000
	switch {
	case n < kb*kb:
		return fmt.Sprintf("%d KB", max(1, (n+kb/2)/kb))
	case n < kb*kb*kb:
		return fmt.Sprintf("%.1f MB", float64(n)/(kb*kb))
	}
	return fmt.Sprintf("%.1f GB", float64(n)/(kb*kb*kb))
}
