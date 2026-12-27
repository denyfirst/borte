package main

import (
	"bytes"
	"errors"
	"fmt"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/store"
)

// kept says what a backup holds of each record of the store ([ADR 0014]).
// It holds no passkey and no recovery code: an old backup would bring back
// a passkey removed for a lost phone, and a code already used.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
func kept(bucket, key, value []byte) ([]byte, error) {
	switch {
	case bytes.Equal(bucket, store.Passkeys), bytes.Equal(bucket, store.PasskeyHandles):
		return nil, nil
	case bytes.Equal(bucket, store.Admins):
		return admins.WithoutRecovery(key, value)
	}
	return value, nil
}

// backupNote writes what became of a backup to the audit log, and keeps what
// the gate's page says of them. One that root made by hand and that failed is
// for root's terminal alone to say: it says nothing of the daily ones.
func (r *root) backupNote(req rootwire.Request) rootwire.Reply {
	now := r.now()
	rec := audit.Record{Time: now.Unix(), Actor: "root", Action: "backup", Outcome: audit.Done, Say: "Root made a backup of this gate."}
	what, where := "A backup of this gate", "Root's terminal said why."
	if req.Daily {
		rec.Actor, rec.Say = "Borte", "Borte made the day's backup of this gate."
		what, where = "The day's backup of this gate", "The server's journal says why: journalctl -u borte-backup."
	}
	why := logsafe.Clean(req.Why)
	keep := func(tx *bolt.Tx) error { return daily.Made(tx, req.Bytes, now) }
	switch req.Note {
	case rootwire.NoteCode:
		rec.Action, rec.Say = "backup-code", "Root made a new recovery code for backups. It opens the backups made from now on."
		keep = func(tx *bolt.Tx) error { return daily.NewCode(tx, now) }
	case rootwire.NoteDailyOn:
		rec.Say = fmt.Sprintf("Root turned on a backup every day, of which the newest %d stay on the server.", daily.Keep)
		keep = func(tx *bolt.Tx) error { return daily.Turn(tx, true, now) }
	case rootwire.NoteDailyOff:
		rec.Say = "Root turned the daily backup off. One is made only when root makes it."
		keep = func(tx *bolt.Tx) error { return daily.Turn(tx, false, now) }
	case rootwire.NoteFailed:
		rec.Outcome, rec.Say = audit.Failed, what+" was not made: "+why+"."
		keep = func(tx *bolt.Tx) error {
			if !req.Daily {
				return nil
			}
			return daily.Failed(tx, why, now)
		}
	}
	write := func() error {
		return r.db.Update(func(tx *bolt.Tx) error {
			if err := keep(tx); err != nil {
				return err
			}
			_, err := audit.Append(tx, rec)
			return err
		})
	}
	err := write()
	if errors.Is(err, audit.ErrRecord) && req.Note == rootwire.NoteFailed {
		// The reason holds something the log does not take. That a backup
		// failed is said all the same.
		rec.Say, why = what+" was not made. "+where, "the reason is in the server's journal"
		err = write()
	}
	if err != nil {
		r.log.Error("an audit record was not written", "action", rec.Action, "why", err.Error())
		return refuse("the audit log did not take the record; see: journalctl -u borted")
	}
	return rootwire.Reply{OK: true}
}
