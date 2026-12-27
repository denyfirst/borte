package main

import (
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/store"
)

// keyRelease is where the store's Meta bucket keeps which release runs the
// gate.
var keyRelease = []byte("release")

// noteRelease has the audit log say when another release runs the gate than
// before: after an upgrade, or once an older one's backup was restored.
func noteRelease(db *store.Store, now time.Time, release string) error {
	return db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(store.Meta)
		was := string(b.Get(keyRelease))
		if was == release {
			return nil
		}
		if was != "" {
			if _, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "Borte", Action: "upgrade", Outcome: audit.Done,
				Say: "Borte " + release + " runs this gate now. Before it, " + was + " did."}); err != nil {
				return err
			}
		}
		return b.Put(keyRelease, []byte(release))
	})
}
