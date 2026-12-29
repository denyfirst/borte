package main

import (
	"context"
	"errors"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/rootwire"
)

// auditCopy says how the audit log's copy stands ([ADR 0018]), or keeps what
// root did with it. Which log server it goes to borted asks borte-log, whose
// file only root writes.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
func (r *root) auditCopy(ctx context.Context, req rootwire.Request) rootwire.Reply {
	now := r.now()
	var err error
	switch req.Note {
	case rootwire.NoteCopyTo:
		switch err := r.copier.Begin(ctx); {
		case errors.Is(err, auditcopy.ErrEmpty):
			return refuse("the audit log is empty, so nothing would show whether it arrives. Add the first admin, and then turn the copy on")
		case err != nil:
			r.log.Error("the audit log's copy did not begin", "why", err.Error())
			return refuse("borte-log does not say where it sends, or borted did not keep it; see: journalctl -u borte-log -u borted")
		}
	case rootwire.NoteCopyBack:
		err = r.db.Update(func(tx *bolt.Tx) error { return auditcopy.Back(tx, now) })
	case rootwire.NoteCopyOff:
		err = r.db.Update(func(tx *bolt.Tx) error { return auditcopy.End(tx, now) })
	default:
		return r.copyStands()
	}
	if err != nil {
		r.log.Error("the audit log's copy: what root did was not kept", "why", err.Error())
		return refuse("the audit log did not take the record; see: journalctl -u borted")
	}
	return rootwire.Reply{OK: true}
}

func (r *root) copyStands() rootwire.Reply {
	var s auditcopy.State
	var last uint64
	if err := r.db.View(func(tx *bolt.Tx) (err error) {
		last = audit.Last(tx)
		s, err = auditcopy.Read(tx)
		return err
	}); err != nil {
		r.log.Error("the audit log's copy: reading how it stands", "why", err.Error())
		return refuse("borted cannot say how the audit log's copy stands; see: journalctl -u borted")
	}
	c := s.Now()
	if c == nil {
		return rootwire.Reply{OK: true}
	}
	out := &rootwire.Copy{Server: c.Server, Trial: s.Trial != nil, Since: c.Since, Sent: c.Sent, Last: last,
		Arrived: c.Arrived, Unsure: c.Arrived != 0 && !c.Ends, Tries: c.Tries, Failing: c.Failing, Wrong: c.Wrong().String(), Waiting: c.Waiting(last)}
	return rootwire.Reply{OK: true, Copy: out}
}
