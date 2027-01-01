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
	"github.com/denyfirst/borte/internal/keypair"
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

// state reads what root's yes kept and the audit log, newest first.
func state(t *testing.T, db *store.Store) (issuer.Yes, []audit.Record) {
	t.Helper()
	var agreed issuer.Yes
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

// TestRootsYesIsKeptWithItsRecord: root's yes, a CA and its agreement, is
// kept with its record in the audit log, or neither is: a yes root could
// not have given leaves both as they were. A yes to another CA replaces
// the one kept whole. A long address leaves the record short enough,
// without it.
func TestRootsYesIsKeptWithItsRecord(t *testing.T) {
	db := openStore(t)
	for what, bad := range map[string]issuer.Yes{
		"nothing":                   {},
		"the agreement alone":       {Terms: terms},
		"the CA alone":              {Directory: dir},
		"an agreement not a URL":    {Directory: dir, Terms: "yes"},
		"an agreement with a space": {Directory: dir, Terms: "https://example.org/a b"},
		"a long agreement":          {Directory: dir, Terms: strings.Repeat("h", issuer.MaxTerms+1)},
		"a CA by plain HTTP":        {Directory: "http://acme.example.org/dir", Terms: terms},
		"a CA with an escape":       {Directory: "https://acme.example.org/\x1b[2J", Terms: terms},
	} {
		if err := db.Update(func(tx *bolt.Tx) error { return SayYes(tx, bad, t0) }); !errors.Is(err, ErrTerms) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if agreed, records := state(t, db); agreed != (issuer.Yes{}) || len(records) != 0 {
		t.Fatalf("a refused yes left %+v and %d records", agreed, len(records))
	}
	if err := db.Update(func(tx *bolt.Tx) error { return SayYes(tx, yes, t0) }); err != nil {
		t.Fatal(err)
	}
	agreed, records := state(t, db)
	want := "Root said yes to the subscriber agreement of Let's Encrypt, " + terms + ", so Borte gets the gate's certificates from it."
	if agreed != yes || len(records) != 1 || records[0].Say != want || records[0].Actor != "root" ||
		records[0].Action != "certificate" || records[0].Outcome != audit.Done || records[0].Time != t0.Unix() {
		t.Fatalf("kept %+v, recorded %+v", agreed, records)
	}
	staging := issuer.Yes{Directory: "https://acme-staging-v02.api.letsencrypt.org/directory", Terms: "https://letsencrypt.org/" + strings.Repeat("a", 900)}
	if err := db.Update(func(tx *bolt.Tx) error { return SayYes(tx, staging, t0) }); err != nil {
		t.Fatal(err)
	}
	agreed, records = state(t, db)
	want = "Root said yes to the subscriber agreement of Let's Encrypt's staging service, so Borte gets the gate's certificates from it."
	if agreed != staging || records[0].Say != want {
		t.Fatalf("kept %+v, recorded %q", agreed, records[0].Say)
	}
}

// TestRootsOwnWildcardStopsOnlyTheWebPlacesOrders: root's own wildcard is
// noted with its record. A renewer that reads root's yes through AgreedFor
// then orders nothing for the web places, while the pages' renews as
// before. Forgetting the yes, for the pages' own, keeps the note; root's
// next yes is for both again.
func TestRootsOwnWildcardStopsOnlyTheWebPlacesOrders(t *testing.T) {
	db := openStore(t)
	update := func(f func(tx *bolt.Tx) error) {
		t.Helper()
		if err := db.Update(f); err != nil {
			t.Fatal(err)
		}
	}
	look := func(which issuer.Which) (y issuer.Yes, own bool) {
		t.Helper()
		if err := db.View(func(tx *bolt.Tx) error {
			var err error
			y, err = AgreedFor(tx, which)
			own = PlacesOwn(tx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return y, own
	}
	orders := func(which issuer.Which) int {
		t.Helper()
		w := newWorldOf(t, which)
		w.r.Agreed = func() (y issuer.Yes, err error) {
			err = db.View(func(tx *bolt.Tx) error { y, err = AgreedFor(tx, which); return err })
			return y, err
		}
		w.r.Step(context.Background())
		return w.certd.orders()
	}

	update(func(tx *bolt.Tx) error { return SayYes(tx, yes, t0) })
	if y, own := look(issuer.Places); y != yes || own {
		t.Fatalf("before root's own: %+v, %v", y, own)
	}
	update(func(tx *bolt.Tx) error { return KeepPlacesOwn(tx, t0) })
	if y, own := look(issuer.Places); y != (issuer.Yes{}) || !own {
		t.Fatalf("the web places under root's own: %+v, %v", y, own)
	}
	if y, _ := look(issuer.Pages); y != yes {
		t.Fatalf("the pages under root's own wildcard: %+v", y)
	}
	if _, records := state(t, db); len(records) != 2 || records[0].Actor != "root" || records[0].Action != "certificate" || records[0].Outcome != audit.Done ||
		records[0].Say != "Root is giving the web places a certificate of their own, so Borte orders none for them until root says yes to the CA's agreement again. The pages' certificate is renewed as before." {
		t.Fatalf("recorded %+v", records)
	}
	if pages, places := orders(issuer.Pages), orders(issuer.Places); pages != 1 || places != 0 {
		t.Fatalf("ordered for the pages %d, for the web places %d", pages, places)
	}

	// Root's own for the pages too: no yes, and the note stays.
	update(func(tx *bolt.Tx) error { _, err := Withdraw(tx, t0); return err })
	if y, own := look(issuer.Pages); y != (issuer.Yes{}) || !own {
		t.Fatalf("with the yes forgotten: %+v, %v", y, own)
	}
	// Root's next yes is for both.
	update(func(tx *bolt.Tx) error { return SayYes(tx, yes, t0) })
	if y, own := look(issuer.Places); y != yes || own {
		t.Fatalf("after root's next yes: %+v, %v", y, own)
	}
	if places := orders(issuer.Places); places != 1 {
		t.Fatalf("after root's next yes, ordered for the web places %d", places)
	}
}

// TestWithdrawForgetsAndSaysSoOnlyWhenHeld: root's own certificate forgets
// the yes, with a record, so no order runs. With none kept, nothing is
// written; one the store holds out of shape, or in half, is forgotten all
// the same.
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
	if err := db.Update(func(tx *bolt.Tx) error { return SayYes(tx, yes, t0) }); err != nil {
		t.Fatal(err)
	}
	if !withdraw() {
		t.Fatal("the yes was not forgotten")
	}
	agreed, records := state(t, db)
	if agreed != (issuer.Yes{}) || len(records) != 2 || records[0].Actor != "root" || records[0].Action != "certificate" ||
		!strings.Contains(records[0].Say, "a certificate of their own, so Borte orders none until root says yes") {
		t.Fatalf("kept %+v, recorded %+v", agreed, records)
	}
	for what, key := range map[string][]byte{"an agreement out of shape, alone": keyTerms, "a CA alone": keyCA} {
		_ = db.Update(func(tx *bolt.Tx) error { return tx.Bucket(store.Meta).Put(key, []byte("no-scheme")) })
		if !withdraw() {
			t.Fatalf("%s was not forgotten", what)
		}
		if agreed, _ := state(t, db); agreed != (issuer.Yes{}) {
			t.Fatalf("%s: kept %+v", what, agreed)
		}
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
		_, err := w.r.Order(context.Background(), yes, nil)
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
	if _, err := w.r.Order(context.Background(), yes, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("an order started while the agreement was forgotten: %v", err)
	}
	close(release)
	if err := <-idle; err == nil || err.Error() != "the store said no" {
		t.Errorf("Idle returned %v", err)
	}
	if _, err := w.r.Order(context.Background(), yes, nil); err != nil {
		t.Errorf("after Idle: %v", err)
	}
}

// TestWhyTellsRootInPlainWords: an order root asked for ends in a sentence
// for root's terminal: the step and the reason, or what went wrong in
// borted, then when Borte tries again on its own.
func TestWhyTellsRootInPlainWords(t *testing.T) {
	w := newWorld(t)
	for err, want := range map[error]string{
		&issuer.Failure{Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}:  `at the step "Checking the DNS token": no deSEC token was given yet`,
		fmt.Errorf("certclient: %w", certwire.ErrMalformed):                      "borte-certd answered in a form Borte does not take",
		fmt.Errorf("%w: %w", keypair.ErrKey, errors.New("entropy")):              "borted could not make a key for the pages",
		fmt.Errorf("%w: %w", keypair.ErrKeep, errors.New("disk full")):           "the certificate came, but borted could not write it, so the one in use stays",
		fmt.Errorf("%w: it is not for gate.example.org", keypair.ErrCertificate): "Borte refused the certificate the CA sent: it is not for gate.example.org",
		fmt.Errorf("%w: \x1b[2J", keypair.ErrCertificate):                        "Borte refused the certificate the CA sent: it is not one for this gate's name and key, or not valid now",
		errors.New("dial unixpacket: connection refused"):                        "borte-certd did not answer; see: journalctl -u borte-certd",
	} {
		if got := w.r.Why(yes, err); got != want+". Borte tries again on its own in 1 minute." {
			t.Errorf("%v: %q", err, got)
		}
	}
	w.certd.issue = func(crypto.PublicKey) ([][]byte, error) {
		return nil, &issuer.Failure{Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}
	}
	_, err := w.r.Order(context.Background(), yes, nil)
	if got := w.r.Why(yes, err); got != `at the step "Let's Encrypt is checking the record": Let's Encrypt did not find the challenge record. Borte tries again on its own in 1 hour.` {
		t.Errorf("after a failed order: %q", got)
	}
	// The wait is counted from now, not from when the order failed.
	w.at(40 * time.Minute)
	if got := w.r.Why(yes, err); !strings.HasSuffix(got, " Borte tries again on its own in 20 minutes.") {
		t.Errorf("40 minutes later: %q", got)
	}
	// A certificate that came but could not be written is said so.
	w.certd.issue, w.keepErr = nil, errors.New("disk full")
	w.at(2 * time.Hour)
	_, err = w.r.Order(context.Background(), yes, nil)
	if got := w.r.Why(yes, err); !strings.HasPrefix(got, "the certificate came, but borted could not write it, so the one in use stays. ") {
		t.Errorf("after a write that failed: %q", got)
	}
}
