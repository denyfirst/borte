package pages

import (
	"net/http"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/newest"
	"github.com/denyfirst/borte/internal/updates"
	release "github.com/denyfirst/borte/internal/version"
)

const (
	// lookedLately is how long a look counts: a day until the next one, and
	// three on which it may fail before the page says so.
	lookedLately = 4 * 24 * time.Hour
	// lookFails is after how long without an answer the page and the menu
	// say so, while the gate looks every day.
	lookFails = 3 * 24 * time.Hour
)

// What the gate's page's Updates card is about.
const (
	aboutNever    = "never"    // nobody has looked, or no look has said anything
	aboutNone     = "none"     // denyfirst has released none
	aboutNewer    = "newer"    // a newer one is out
	aboutNewest   = "newest"   // the newest runs here
	aboutOwn      = "own"      // no release runs here, so nobody can say
	aboutOld      = "old"      // the last look is too old to say, or was before an upgrade
	aboutAway     = "away"     // GitHub has not answered for days
	aboutBack     = "back"     // GitHub names an older one than before
	aboutUnsigned = "unsigned" // denyfirst did not sign what GitHub gives
)

// updatesView is the gate's page's card of newer releases ([ADR 0019]). It
// names the command that shows root how to upgrade, and never a line to paste:
// those come from root's own program.
//
// [ADR 0019]: https://github.com/denyfirst/borte/blob/main/docs/adr/0019-a-newer-release.md
type updatesView struct {
	About string
	Tone  string // "ok", "wait", "warn" or "bad"
	Mark  string // what the menu says beside the gate; "" for nothing

	// Runs is the release that runs here, "" for one built from source.
	Runs string
	// Named is the one GitHub last called the newest, "" when it had none,
	// and Newest the newest the gate ever heard of or ran.
	Named, Newest string

	// Upgraded says that the release that runs was put in place since GitHub
	// last answered.
	Upgraded bool

	Daily bool // the gate looks every day
	Asked bool // a look is asked for, and has not ended

	// Looked is when GitHub last said which one is the newest, and Tried when
	// the last look ended. LookedAgo and TriedAgo say how long ago that was.
	Looked, Tried       time.Time
	LookedAgo, TriedAgo string
	// Since is since when it is as the card says, and SinceAgo how long.
	Since    time.Time
	SinceAgo string
	// Failed says that the last look had no answer, for the reason in Why: ""
	// when borte-updates itself did not answer.
	Failed bool
	Why    string
}

// updates draws the card from what the store holds; nil when borted does not
// say which release runs. A state that cannot be read is one of a gate that
// does not look, as borted takes it too, and the switch begins it anew.
func (a *adminPages) updates(tx *bolt.Tx) *updatesView {
	if a.Release == "" {
		return nil
	}
	s, err := newest.Read(tx)
	if err != nil {
		a.Log.Error("reading what the gate knows of newer releases", "why", err.Error())
	}
	return updatesOf(s, a.Release, a.Now())
}

func updatesOf(s newest.State, runs string, now time.Time) *updatesView {
	v := &updatesView{Named: s.Named, Newest: s.Newest, Daily: s.Daily, Asked: s.Asked}
	if runs != release.Development {
		v.Runs = runs
	}
	at := func(unix int64) (time.Time, string) {
		if unix == 0 {
			return time.Time{}, ""
		}
		t := time.Unix(unix, 0)
		return t, ago(t, now)
	}
	v.Looked, v.LookedAgo = at(s.Looked)
	v.Tried, v.TriedAgo = at(s.Tried)
	since := int64(0)
	final := release.Final(runs)
	switch {
	case s.Unsigned != 0:
		v.About, v.Tone, v.Mark, since = aboutUnsigned, "bad", "Do not upgrade Borte now", s.Unsigned
	case s.Back != 0:
		v.About, v.Tone, v.Mark, since = aboutBack, "warn", "The updates need a look", s.Back
	case s.Newer(runs):
		v.About, v.Tone, v.Mark, since = aboutNewer, "warn", "A newer Borte is out", s.Since
	case s.Daily && s.Failing != 0 && now.Sub(time.Unix(s.Failing, 0)) >= lookFails:
		v.About, v.Tone, v.Mark, since = aboutAway, "warn", "The updates need a look", s.Failing
	case s.Looked == 0:
		v.About, v.Tone = aboutNever, "wait"
	case s.Named == "":
		v.About, v.Tone = aboutNone, "wait"
	case final && s.Newest != runs: // or it would be the newest heard of
		v.About, v.Tone, v.Upgraded = aboutOld, "wait", true
	case now.Sub(v.Looked) >= lookedLately:
		v.About, v.Tone = aboutOld, "wait"
	case final:
		v.About, v.Tone = aboutNewest, "ok"
	default:
		v.About, v.Tone = aboutOwn, "ok"
	}
	v.Since, v.SinceAgo = at(since)
	if s.Failing != 0 && s.Why != updates.NotSigned {
		v.Failed = true
		if s.Why != 0 {
			v.Why = s.Why.String()
		}
	}
	return v
}

// lookNow has the gate look for a newer Borte once. borted does it as soon as
// it sees that somebody asked, and the page follows it. It is no change to the
// gate, so it asks for no fresh code and the audit log does not hold it.
func (a *adminPages) lookNow(w http.ResponseWriter, r *http.Request, _ signedIn) {
	if _, ok := object(r); !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if err := a.Store.Update(newest.Ask); err != nil {
		a.Log.Error("asking for a look for a newer Borte", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	answer(w, http.StatusOK, reply{})
}

// lookDaily has the gate look every day, or no longer. Either takes a fresh
// code and stands in the audit log, so whoever stole a session cannot quietly
// keep the admins from hearing of a newer Borte.
func (a *adminPages) lookDaily(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "daily")
	on := body["daily"] == "on"
	if !ok || !on && body["daily"] != "off" {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	what, say := "Ending the daily look", in.admin.Name+" ended the gate's daily look for a newer Borte."
	if on {
		what, say = "Having the gate look every day", in.admin.Name+" had the gate look for a newer Borte every day."
	}
	if !codeFresh(w, in, what, now) {
		return
	}
	err := a.Store.Update(func(tx *bolt.Tx) error {
		changed, err := newest.Turn(tx, on)
		if err != nil || !changed {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "updates-daily", Outcome: audit.Done, Say: say})
		return err
	})
	if err != nil {
		a.Log.Error("turning the daily look for a newer Borte on or off", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	answer(w, http.StatusOK, reply{})
}
