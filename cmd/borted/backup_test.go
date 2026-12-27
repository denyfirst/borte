package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/store"
)

// withSecrets adds an admin, and records in the buckets a backup leaves out.
func withSecrets(t *testing.T, r *root) {
	t.Helper()
	req, _ := addition(t, "Leyla Aliyeva", "10.77.0.10", 1)
	if reply := r.handle(context.Background(), req); !reply.OK {
		t.Fatalf("refused: %s", reply.Why)
	}
	if err := r.db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{store.Passkeys, store.PasskeyHandles, store.People} {
			if err := tx.Bucket(b).Put([]byte("k"), append([]byte("in "), b...)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// held is what a copy holds, by bucket.
func held(t *testing.T, copied []byte) map[string]map[string][]byte {
	t.Helper()
	out := map[string]map[string][]byte{}
	if err := store.ReadCopy(bytes.NewReader(copied), func(b []byte) error {
		out[string(b)] = map[string][]byte{}
		return nil
	}, func(b, k, v []byte) error {
		out[string(b)][string(k)] = bytes.Clone(v)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// checkHeld holds a copy to what a backup may hold of withSecrets' store.
func checkHeld(t *testing.T, copied []byte) {
	t.Helper()
	got := held(t, copied)
	for _, b := range [][]byte{store.Passkeys, store.PasskeyHandles} {
		if records, there := got[string(b)]; !there || len(records) != 0 {
			t.Errorf("%s: %d records, there %v", b, len(records), there)
		}
	}
	if string(got["people"]["k"]) != "in people" || len(got["audit"]) != 1 || len(got["meta"]) < 2 {
		t.Errorf("people, the audit log or its head is missing: %d, %d, %d", len(got["people"]), len(got["audit"]), len(got["meta"]))
	}
	if len(got["admins"]) != 1 {
		t.Fatalf("%d admins", len(got["admins"]))
	}
	for _, v := range got["admins"] {
		if !bytes.Contains(v, []byte(`"recovery":[]`)) || !bytes.Contains(v, []byte("Leyla Aliyeva")) {
			t.Errorf("the admin's record: %s", v)
		}
	}
}

func TestABackupLeavesOutPasskeysAndRecoveryCodes(t *testing.T) {
	r, _ := newRoot(t)
	withSecrets(t, r)
	var b bytes.Buffer
	if err := r.db.View(func(tx *bolt.Tx) error { return store.WriteCopy(tx, &b, kept) }); err != nil {
		t.Fatal(err)
	}
	checkHeld(t, b.Bytes())
	for _, a := range r.admins(t) {
		if a.RecoveryLeft != factor.RecoveryCodes {
			t.Errorf("the backup took %s's recovery codes from the gate itself: %d are left", a.Name, a.RecoveryLeft)
		}
	}
}

func TestTheAuditLogSaysWhatBecameOfABackup(t *testing.T) {
	r, _ := newRoot(t)
	for _, tt := range []struct {
		req     rootwire.Request
		action  string
		outcome audit.Outcome
		say     string
	}{
		{rootwire.Request{Note: rootwire.NoteCode}, "backup-code", audit.Done, "Root made a new recovery code for backups. It opens the backups made from now on."},
		{rootwire.Request{Note: rootwire.NoteMade, Bytes: 5}, "backup", audit.Done, "Root made a backup of this gate."},
		{rootwire.Request{Note: rootwire.NoteFailed, Why: "the disk is full"}, "backup", audit.Failed, "A backup of this gate was not made: the disk is full."},
		// A reason the log does not take loses its secret, or itself.
		{rootwire.Request{Note: rootwire.NoteFailed, Why: "it said 7KQ4-M2XD-P9TA"}, "backup", audit.Failed, "A backup of this gate was not made: it said [withheld]."},
		{rootwire.Request{Note: rootwire.NoteFailed, Why: "a\u200bb"}, "backup", audit.Failed, "A backup of this gate was not made. Root's terminal said why."},
		{rootwire.Request{Note: rootwire.NoteFailed, Why: strings.Repeat("no", rootwire.MaxNoteWhy/2)}, "backup", audit.Failed,
			"A backup of this gate was not made: " + strings.Repeat("no", rootwire.MaxNoteWhy/2) + "."},
	} {
		tt.req.Verb = rootwire.BackupNote
		if _, err := rootwire.EncodeRequest(tt.req); err != nil {
			t.Fatalf("not a request root sends: %q", tt.req.Why)
		}
		if reply := r.handle(context.Background(), tt.req); !reply.OK {
			t.Fatalf("refused: %s", reply.Why)
		}
		got := r.audit(t)[0]
		if got.Actor != "root" || got.Action != tt.action || got.Outcome != tt.outcome || got.Say != tt.say {
			t.Errorf("%+v", got)
		}
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteMade, Bytes: 5}); reply.OK {
		t.Error("a record that was not written was said to be")
	}
}

// What the gate's page says of the backups goes with what the audit log says,
// in one step. A backup root made by hand that failed is no word on the
// daily ones.
func TestTheGateKeepsWhatBecameOfItsBackups(t *testing.T) {
	r, _ := newRoot(t)
	kept := func() daily.State {
		var s daily.State
		if err := r.db.View(func(tx *bolt.Tx) (err error) { s, err = daily.Read(tx); return err }); err != nil {
			t.Fatal(err)
		}
		return s
	}
	now := rootNow.Unix()
	for _, tt := range []struct {
		req   rootwire.Request
		actor string
		say   string
		want  func(daily.State) bool
	}{
		{rootwire.Request{Note: rootwire.NoteCode}, "root", "Root made a new recovery code", func(s daily.State) bool { return s.Code == now && s.Made == 0 }},
		{rootwire.Request{Note: rootwire.NoteMade, Bytes: 7}, "root", "Root made a backup of this gate.", func(s daily.State) bool { return s.Made == now && s.Size == 7 && !s.On }},
		{rootwire.Request{Note: rootwire.NoteFailed, Why: "no"}, "root", "A backup of this gate was not made: no.", func(s daily.State) bool { return s.Failed == 0 }},
		{rootwire.Request{Note: rootwire.NoteDailyOn}, "root", "Root turned on a backup every day, of which the newest 14 stay on the server.", func(s daily.State) bool { return s.On && s.Since == now }},
		{rootwire.Request{Note: rootwire.NoteFailed, Daily: true, Why: "it said 7KQ4-M2XD-P9TA"}, "Borte", "The day's backup of this gate was not made: it said [withheld].",
			func(s daily.State) bool { return s.Failed == now && s.Why == "it said [withheld]" }},
		{rootwire.Request{Note: rootwire.NoteFailed, Daily: true, Why: "a\u200bb"}, "Borte", "The day's backup of this gate was not made. The server's journal says why: journalctl -u borte-backup.",
			func(s daily.State) bool { return s.Failed == now && s.Why == "the reason is in the server's journal" }},
		{rootwire.Request{Note: rootwire.NoteMade, Daily: true, Bytes: 8}, "Borte", "Borte made the day's backup of this gate.", func(s daily.State) bool { return s.Size == 8 && s.Failed == 0 && len(s.Days) == 1 }},
		{rootwire.Request{Note: rootwire.NoteDailyOff}, "root", "Root turned the daily backup off. One is made only when root makes it.", func(s daily.State) bool { return !s.On && s.Size == 8 }},
	} {
		tt.req.Verb = rootwire.BackupNote
		if _, err := rootwire.EncodeRequest(tt.req); err != nil {
			t.Fatalf("not a request root sends: %+v", tt.req)
		}
		if reply := r.handle(context.Background(), tt.req); !reply.OK {
			t.Fatalf("refused: %s", reply.Why)
		}
		if got := r.audit(t)[0]; got.Actor != tt.actor || !strings.HasPrefix(got.Say, tt.say) {
			t.Errorf("%+v", got)
		}
		if s := kept(); !tt.want(s) {
			t.Errorf("after %+v: %+v", tt.req, s)
		}
	}
	// What the page would say wrong is not noted, and root is told.
	was, records := kept(), len(r.audit(t))
	r.now = func() time.Time { return time.Unix(-5, 0) }
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteMade, Bytes: 9}); reply.OK || kept().Size != was.Size || len(r.audit(t)) != records {
		t.Errorf("a backup from before the clock began: %+v, %+v", reply, kept())
	}
	r.now = func() time.Time { return rootNow }
	// A reason too long for the audit log once logsafe was through it is said
	// to be in the journal, in the log and on the page.
	long := strings.Repeat("123456 ", rootwire.MaxNoteWhy/7)
	if reply := r.handle(context.Background(), rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteFailed, Daily: true, Why: long}); !reply.OK {
		t.Fatalf("refused: %s", reply.Why)
	}
	if s, got := kept(), r.audit(t)[0].Say; s.Why != "the reason is in the server's journal" || !strings.HasSuffix(got, "was not made. The server's journal says why: journalctl -u borte-backup.") {
		t.Errorf("%q, %q", s.Why, got)
	}
}
