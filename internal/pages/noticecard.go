package pages

import (
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/telling"
)

// noticesView is the gate's page's card of its notices ([ADR 0016]). It says
// how they go and changes nothing: root turns them on, off and elsewhere, on
// the server.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
type noticesView struct {
	Tone string // "ok", "wait", "warn" or "bad"
	// Ways are those root turned on, none while notices are off.
	Ways []noticeWay
	// Lines are the last notice in the words it went out in, Gate being the
	// name on it. Arrived is when it did. Lost is since when none does, when
	// that is the last notice; both are zero while nothing was to tell.
	Gate          string
	Lines         []notice.Line
	Arrived, Lost time.Time
	Ago           string
	// Since is when the first way came on.
	Since time.Time
}

// noticeWay is one way they go.
type noticeWay struct {
	By   string // "Telegram" or "mail"
	Mail bool
	To   string
	// Lost is since when nothing arrives there; zero while all is well. Why
	// is what stopped the last try, "" when borte-notice did not answer.
	Lost time.Time
	Why  string
	// Until is when Borte gives up what waits, zero once it did.
	Until time.Time
	// Token and Again say what root can do about it: give a new token, or set
	// this way up again. Without either Borte can only try again.
	Token, Again bool
	Flag         string // root's flag for this way
	Other        string // the way they still arrive by, "" for none
	// Some says that the last notice reached only some of the addresses.
	Some bool
}

// notices draws the card from what the store holds; nil when it cannot be
// read, which the journal says: the rest of the page does not go by it.
func (a *adminPages) notices(tx *bolt.Tx) *noticesView {
	s, err := telling.Read(tx)
	if err != nil {
		a.Log.Error("reading what the gate knows of its notices", "why", err.Error())
		return nil
	}
	return noticesOf(s, a.Name, a.Now())
}

func noticesOf(s telling.State, gate string, now time.Time) *noticesView {
	v := &noticesView{Tone: "wait", Gate: gate}
	// told and lost are the way the last notice arrived by, and the first one
	// where none does.
	var told, lost *telling.Channel
	well := ""
	for i := range s.On {
		c := &s.On[i]
		if since := time.Unix(c.Since, 0); v.Since.IsZero() || since.Before(v.Since) {
			v.Since = since
		}
		if c.Arrived != 0 && (told == nil || c.Arrived > told.Arrived) {
			told = c
		}
		if c.Failing == 0 {
			well = c.Channel.String()
		} else if lost == nil || len(lost.Waiting) == 0 {
			lost = c
		}
	}
	for _, c := range s.On {
		v.Ways = append(v.Ways, noticeWayOf(c, well))
	}
	switch {
	case len(s.On) == 0:
		return v
	case well == "":
		v.Tone = "bad"
	case lost != nil:
		v.Tone = "warn"
	default:
		v.Tone = "ok"
	}
	for _, w := range v.Ways {
		if w.Some { // so one way works, and it is not "bad"
			v.Tone = "warn"
		}
	}
	switch {
	case lost != nil && (well == "" || told == nil):
		v.Lost = time.Unix(lost.Failing, 0)
		v.Ago = ago(v.Lost, now)
		v.Lines = v.says(lost.Message(now).Events, v.Lost)
	case told != nil:
		v.Arrived = time.Unix(told.Arrived, 0)
		v.Ago = ago(v.Arrived, now)
		v.Lines = v.says(told.Last, v.Arrived)
	}
	return v
}

// says is a notice of these things in words. How late it was is the card's to
// say.
func (v *noticesView) says(events []notice.Event, at time.Time) []notice.Line {
	if len(events) == 0 { // given up
		return nil
	}
	return notice.Say(notice.Message{Events: events, Since: at}, v.Gate, at).Lines
}

// noticeWayOf is one way, well being another one where they arrive, or "".
func noticeWayOf(c telling.Channel, well string) noticeWay {
	w := noticeWay{By: c.Channel.String(), Mail: c.Channel == notice.Mail, To: c.To, Flag: "--telegram"}
	if w.Mail {
		w.Flag = "--mail"
	}
	if c.Failing == 0 {
		w.Some = c.ArrivedAs == notice.SentToSome
		return w
	}
	w.Lost, w.Until, w.Other = time.Unix(c.Failing, 0), c.GivesUp(), well
	w.Why = c.Why.Say(c.Channel)
	switch c.Why {
	case notice.SignInRefused:
		w.Token, w.Again = !w.Mail, w.Mail
	case notice.NoTLS, notice.NoPassword, notice.SenderRefused, notice.RecipientRefused, notice.Off:
		w.Again = true
	}
	return w
}
