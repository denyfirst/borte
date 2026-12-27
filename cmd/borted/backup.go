package main

import (
	"bytes"
	"errors"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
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

// backupNote writes what became of root's backup to the audit log.
func (r *root) backupNote(req rootwire.Request) rootwire.Reply {
	rec := audit.Record{Time: r.now().Unix(), Actor: "root", Action: "backup", Outcome: audit.Done, Say: "Root made a backup of this gate."}
	switch req.Note {
	case rootwire.NoteCode:
		rec.Action, rec.Say = "backup-code", "Root made a new recovery code for backups. It opens the backups made from now on."
	case rootwire.NoteFailed:
		rec.Outcome, rec.Say = audit.Failed, "A backup of this gate was not made: "+logsafe.Clean(req.Why)+"."
	}
	write := func() error {
		return r.db.Update(func(tx *bolt.Tx) error {
			_, err := audit.Append(tx, rec)
			return err
		})
	}
	err := write()
	if errors.Is(err, audit.ErrRecord) && req.Note == rootwire.NoteFailed {
		// The reason holds something the log does not take. That a backup
		// failed is said all the same.
		rec.Say = "A backup of this gate was not made. Root's terminal said why."
		err = write()
	}
	if err != nil {
		r.log.Error("an audit record was not written", "action", rec.Action, "why", err.Error())
		return refuse("the audit log did not take the record; see: journalctl -u borted")
	}
	return rootwire.Reply{OK: true}
}
