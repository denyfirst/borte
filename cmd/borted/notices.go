package main

import (
	"fmt"
	"log/slog"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/telling"
	"github.com/denyfirst/borte/internal/version"
)

// noticeNote keeps that root turned notices on or off ([ADR 0016]), and the
// audit log says so. borted learns where they go, and never what they go
// with. A channel that was off already is nothing to record.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
func (r *root) noticeNote(req rootwire.Request) rootwire.Reply {
	now := r.now()
	if err := r.db.Update(func(tx *bolt.Tx) error {
		say := fmt.Sprintf("Root turned off notices by %s.", req.Channel)
		if req.Note == rootwire.NoteNoticesOn {
			say = fmt.Sprintf("Root turned on notices by %s, to %s.", req.Channel, logsafe.Clean(req.Name))
			if err := telling.TurnOn(tx, req.Channel, req.Name, now); err != nil {
				return err
			}
		} else if was, err := telling.TurnOff(tx, req.Channel); err != nil || !was {
			return err
		}
		_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "notices", Outcome: audit.Done, Say: say})
		return err
	}); err != nil {
		r.log.Error("an audit record was not written", "action", "notices", "why", err.Error())
		return refuse("the audit log did not take the record; see: journalctl -u borted")
	}
	return rootwire.Reply{OK: true}
}

// certCards is each of the gate's certificates as its page says it: the
// pages', and the web places' once there are any.
type certCards []func(tx *bolt.Tx) (pages.Cert, bool)

// urgent are those somebody has to see to, by the same rule as the page's red
// card, or one that asks for a record.
func (cards certCards) urgent(tx *bolt.Tx, now time.Time) []telling.Certificate {
	var out []telling.Certificate
	for _, card := range cards {
		c, shown := card(tx)
		if !shown || c.Leaf == nil || !c.Urgent(now) && !c.Due(now) {
			continue
		}
		kind := notice.PagesCert
		early := c.Leaf.NotAfter.Sub(now) > notice.MaxCertDays*24*time.Hour
		switch {
		case c.Places && c.Hand:
			if kind = notice.PlacesHand; early {
				kind = notice.PlacesEarly
			}
		case c.Hand:
			if kind = notice.PagesHand; early {
				kind = notice.PagesEarly
			}
		case c.Places && c.Own():
			kind = notice.PlacesOwnCert
		case c.Places:
			kind = notice.PlacesCert
		case c.Own():
			kind = notice.PagesOwnCert
		}
		out = append(out, telling.Certificate{Kind: kind, Until: c.Leaf.NotAfter})
	}
	return out
}

// tellerOf is what tells of what happens on this gate, and of what is wrong
// with it, while root has notices on.
func tellerOf(db *store.Store, notices telling.Notices, cards certCards, log *slog.Logger) *telling.Teller {
	return &telling.Teller{Store: db, Notices: notices, Certificates: cards.urgent, Running: version.Release(),
		Now: time.Now, Log: log.With("part", "notices")}
}
