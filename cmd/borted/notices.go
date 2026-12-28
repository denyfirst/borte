package main

import (
	"fmt"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/rootwire"
)

// noticeNote writes to the audit log that root turned notices on or off
// ([ADR 0016]). borted learns where they go, and never what they go with.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
func (r *root) noticeNote(req rootwire.Request) rootwire.Reply {
	say := fmt.Sprintf("Root turned off notices by %s.", req.Channel)
	if req.Note == rootwire.NoteNoticesOn {
		say = fmt.Sprintf("Root turned on notices by %s, to %s.", req.Channel, logsafe.Clean(req.Name))
	}
	if err := r.db.Update(func(tx *bolt.Tx) error {
		_, err := audit.Append(tx, audit.Record{Time: r.now().Unix(), Actor: "root", Action: "notices", Outcome: audit.Done, Say: say})
		return err
	}); err != nil {
		r.log.Error("an audit record was not written", "action", "notices", "why", err.Error())
		return refuse("the audit log did not take the record; see: journalctl -u borted")
	}
	return rootwire.Reply{OK: true}
}
