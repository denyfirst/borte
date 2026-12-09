package renew

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// state reads the agreement kept and the audit log, newest first.
func state(t *testing.T, db *store.Store) (string, []audit.Record) {
	t.Helper()
	var agreed string
	var records []audit.Record
	if err := db.View(func(tx *bolt.Tx) error {
		var err error
		if agreed, err = Agreed(tx); err != nil {
			return err
		}
		records, err = audit.Newest(tx, 0, 100)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return agreed, records
}

// TestRootsYesIsKeptWithItsRecord: root's yes is kept with its record in
// the audit log, or neither is: an agreement root could not have said yes
// to leaves both as they were. A long address leaves the record short
// enough, without it.
func TestRootsYesIsKeptWithItsRecord(t *testing.T) {
	db := openStore(t)
	for _, bad := range []string{"", "yes", "https://example.org/a b", strings.Repeat("h", issuer.MaxTerms+1)} {
		if err := db.Update(func(tx *bolt.Tx) error { return SayYes(tx, bad, dir, t0) }); !errors.Is(err, ErrTerms) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if agreed, records := state(t, db); agreed != "" || len(records) != 0 {
		t.Fatalf("a refused yes left %q and %d records", agreed, len(records))
	}
	if err := db.Update(func(tx *bolt.Tx) error { return SayYes(tx, terms, dir, t0) }); err != nil {
		t.Fatal(err)
	}
	agreed, records := state(t, db)
	want := "Root said yes to the subscriber agreement of Let's Encrypt, " + terms + ", so Borte gets the pages' certificate from it."
	if agreed != terms || len(records) != 1 || records[0].Say != want || records[0].Actor != "root" ||
		records[0].Action != "certificate" || records[0].Outcome != audit.Done || records[0].Time != t0.Unix() {
		t.Fatalf("kept %q, recorded %+v", agreed, records)
	}
	long := "https://letsencrypt.org/" + strings.Repeat("a", 900)
	if err := db.Update(func(tx *bolt.Tx) error {
		return SayYes(tx, long, "https://acme-staging-v02.api.letsencrypt.org/directory", t0)
	}); err != nil {
		t.Fatal(err)
	}
	agreed, records = state(t, db)
	want = "Root said yes to the subscriber agreement of Let's Encrypt's staging service, so Borte gets the pages' certificate from it."
	if agreed != long || records[0].Say != want {
		t.Fatalf("kept %q, recorded %q", agreed, records[0].Say)
	}
}

// TestWithdrawForgetsAndSaysSoOnlyWhenHeld: root's own certificate forgets
// the agreement, with a record, so no order runs. With none kept, nothing
// is written; one the store holds out of shape is forgotten all the same.
func TestWithdrawForgetsAndSaysSoOnlyWhenHeld(t *testing.T) {
	db := openStore(t)
	withdraw := func() bool {
		var held bool
		if err := db.Update(func(tx *bolt.Tx) error {
			var err error
			held, err = Withdraw(tx, t0)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return held
	}
	if withdraw() {
		t.Fatal("nothing kept, but something was forgotten")
	}
	if _, records := state(t, db); len(records) != 0 {
		t.Fatalf("recorded %+v", records)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return SayYes(tx, terms, dir, t0) }); err != nil {
		t.Fatal(err)
	}
	if !withdraw() {
		t.Fatal("the agreement was not forgotten")
	}
	agreed, records := state(t, db)
	if agreed != "" || len(records) != 2 || records[0].Actor != "root" || records[0].Action != "certificate" ||
		!strings.Contains(records[0].Say, "a certificate of their own, so Borte orders none until root says yes") {
		t.Fatalf("kept %q, recorded %+v", agreed, records)
	}
	_ = db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(keyTerms, []byte("no-scheme")) })
	if !withdraw() {
		t.Fatal("an agreement out of shape was not forgotten")
	}
	if agreed, _ := state(t, db); agreed != "" {
		t.Fatalf("kept %q", agreed)
	}
}

// TestIdleWaitsForTheOrderRunning: root's own certificate waits for an
// order that runs, gives up when it does not end in time, and while it
// forgets the agreement no order can start.
func TestIdleWaitsForTheOrderRunning(t *testing.T) {
	w := newWorld(t)
	w.certd.block, w.certd.started = make(chan struct{}), make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := w.r.Order(context.Background(), terms, nil)
		done <- err
	}()
	<-w.certd.started
	ran := false
	short, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := w.r.Idle(short, func() error { ran = true; return nil }); !errors.Is(err, ErrBusy) || ran {
		t.Fatalf("during an order: %v, ran %v", err, ran)
	}
	inside := make(chan struct{})
	release := make(chan struct{})
	idle := make(chan error, 1)
	go func() {
		idle <- w.r.Idle(context.Background(), func() error {
			close(inside)
			<-release
			return errors.New("the store said no")
		})
	}()
	close(w.certd.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	<-inside
	if _, err := w.r.Order(context.Background(), terms, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("an order started while the agreement was forgotten: %v", err)
	}
	close(release)
	if err := <-idle; err == nil || err.Error() != "the store said no" {
		t.Errorf("Idle returned %v", err)
	}
	if _, err := w.r.Order(context.Background(), terms, nil); err != nil {
		t.Errorf("after Idle: %v", err)
	}
}

// TestWhyTellsRootInPlainWords: an order root asked for ends in a sentence
// for root's terminal: the step and the reason, or what went wrong in
// borted, then when Borte tries again on its own.
func TestWhyTellsRootInPlainWords(t *testing.T) {
	w := newWorld(t)
	for err, want := range map[error]string{
		&issuer.Failure{Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}: `at the step "Checking the DNS token": no deSEC token was given yet`,
		fmt.Errorf("certclient: %w", certwire.ErrMalformed):                     "borte-certd answered in a form Borte does not take",
		fmt.Errorf("%w: %w", ErrKey, errors.New("entropy")):                     "borted could not make a key for the pages",
		fmt.Errorf("%w: %w", ErrKeep, errors.New("disk full")):                  "the certificate came, but borted could not write it, so the one in use stays",
		fmt.Errorf("%w: it is not for gate.example.org", pages.ErrCertificate):  "Borte refused the certificate the CA sent: it is not for gate.example.org",
		fmt.Errorf("%w: \x1b[2J", pages.ErrCertificate):                         "Borte refused the certificate the CA sent: it is not one for this gate's name and key, or not valid now",
		errors.New("dial unixpacket: connection refused"):                       "borte-certd did not answer; see: journalctl -u borte-certd",
	} {
		if got := w.r.Why(err); got != want+". Borte tries again on its own in 1 minute." {
			t.Errorf("%v: %q", err, got)
		}
	}
	w.certd.issue = func(crypto.PublicKey) ([][]byte, error) {
		return nil, &issuer.Failure{Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}
	}
	_, err := w.r.Order(context.Background(), terms, nil)
	if got := w.r.Why(err); got != `at the step "Let's Encrypt is checking the record": Let's Encrypt did not find the challenge record. Borte tries again on its own in 1 hour.` {
		t.Errorf("after a failed order: %q", got)
	}
	// The wait is counted from now, not from when the order failed.
	w.at(40 * time.Minute)
	if got := w.r.Why(err); !strings.HasSuffix(got, " Borte tries again on its own in 20 minutes.") {
		t.Errorf("40 minutes later: %q", got)
	}
	// A certificate that came but could not be written is said so.
	w.certd.issue, w.keepErr = nil, errors.New("disk full")
	w.at(2 * time.Hour)
	_, err = w.r.Order(context.Background(), terms, nil)
	if got := w.r.Why(err); !strings.HasPrefix(got, "the certificate came, but borted could not write it, so the one in use stays. ") {
		t.Errorf("after a write that failed: %q", got)
	}
}
