package main

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/ceilings"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/store"
)

// noteCeiling has the audit log say when the ceiling is another than at the
// start before, whether root's command changed it or root's editor, and
// keeps since when devices send to each network: sends is what a device added
// from now on does.
func noteCeiling(db *store.Store, c *ceiling.Ceiling, sends []netip.Prefix, now time.Time) error {
	var unread error
	err := db.Update(func(tx *bolt.Tx) error {
		changed, err := ceilings.Note(tx, c, sends, now)
		if errors.Is(err, ceilings.ErrState) {
			unread = err // begun anew
		} else if err != nil || len(changed) == 0 {
			return err
		}
		if len(changed) == 0 {
			return nil
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "ceiling", Outcome: audit.Done, Say: ceilingSays(changed)})
		return err
	})
	if err != nil {
		return err
	}
	return unread
}

// ceilingSays is what the audit log says of a change of the ceiling. Where
// lines with many ports do not fit, it names fewer of those.
func ceilingSays(changed []ceiling.Change) string {
	say := ceilingSaysOf(changed, 10)
	if len(say) > audit.MaxSay {
		say = ceilingSaysOf(changed, 4)
	}
	return say
}

func ceilingSaysOf(changed []ceiling.Change, mostPorts int) string {
	var came, went []string
	for _, c := range changed {
		if c.Fate == ceiling.Came {
			came = append(came, places.RuleText(c.Rule, mostPorts))
		} else {
			went = append(went, places.RuleText(c.Rule, mostPorts))
		}
	}
	const head = "Root changed the ceiling on the server: "
	is := func(lines []string) string {
		if len(lines) == 1 {
			return " is"
		}
		return " are"
	}
	const each = (audit.MaxSay - len(head) - len(" are in it now, and  are not in it any more.")) / 2
	switch {
	case len(went) == 0:
		return head + several(came, 2*each) + is(came) + " in it now."
	case len(came) == 0:
		return head + several(went, 2*each) + is(went) + " not in it any more."
	}
	return head + several(came, each) + is(came) + " in it now, and " + several(went, each) + is(went) + " not in it any more."
}

// several names as many of lines as room bytes hold, and counts the others.
func several(lines []string, room int) string {
	out := lines[0]
	for i, l := range lines[1:] {
		left := len(lines) - i - 1
		if len(out)+len(", ")+len(l)+len(" and 999 more") > room {
			return out + " and " + strconv.Itoa(left) + " more"
		}
		if left == 1 {
			return out + " and " + l
		}
		out += ", " + l
	}
	return out
}

// ceilingTry says which places another ceiling would leave outside, that the
// one there is does not, and how many people reach each of them now. It
// changes nothing.
func (r *root) ceilingTry(req rootwire.Request) rootwire.Reply {
	next, err := ceiling.Parse([]byte(req.Ceiling))
	if err != nil {
		return refuse("borted does not understand that ceiling")
	}
	var left []rootwire.Left
	err = r.db.View(func(tx *bolt.Tx) error {
		all, err := places.List(tx)
		if err != nil {
			return err
		}
		devices, err := people.Devices(tx)
		if err != nil {
			return err
		}
		reached, err := people.Reached(tx, r.limit, r.now())
		if err != nil {
			return err
		}
		for _, p := range all {
			if p.Outside(r.limit) != "" || p.Outside(next) == "" {
				continue
			}
			holders := map[string]bool{}
			for _, d := range devices {
				if slices.Contains(reached[d.ID].Places, p.ID) {
					holders[d.Person] = true
				}
			}
			l := rootwire.Left{Name: p.Name, People: len(holders)}
			if p.Web != nil {
				l.Where = p.Web.App.String()
			} else {
				l.Where = p.Where.Host() + ", " + p.Where.Service()
			}
			left = append(left, l)
		}
		return nil
	})
	if err != nil {
		r.log.Error("reading the places for root", "why", err.Error())
		return refuse("borted could not read its places; see: journalctl -u borted")
	}
	var o rootwire.Outside
	o.Hold(left)
	return rootwire.Reply{OK: true, Outside: &o}
}
