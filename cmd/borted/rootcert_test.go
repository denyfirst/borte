package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/rootwire"
)

const (
	leTerms = "https://letsencrypt.org/documents/LE-SA-v1.6-August-18-2025.pdf"
	leDir   = "https://acme-v02.api.letsencrypt.org/directory"
)

// leYes is root's yes to Let's Encrypt.
var leYes = issuer.Yes{Directory: leDir, Terms: leTerms}

// certdFake answers as borte-certd would: the CA's agreement, its state,
// and orders it issues from a CA of its own, telling every stage.
type certdFake struct {
	mu       sync.Mutex
	terms    string
	termsErr error
	status   certwire.Status
	stateErr error
	fail     error          // an order fails with it, after its first stage
	block    chan struct{}  // when set, an order waits for it or its end
	started  chan struct{}  // when set, an order says it began
	ended    chan error     // when set, an order says how it ended
	linger   time.Duration  // how long a stopped order takes to end
	hands    []issuer.Which // whose record was asked for, in order
	handErr  error
	hand     func(issuer.Which) issuer.Hand // the record there is
	orders   []issuer.Yes                   // the yes each order carried
	caKey    *ecdsa.PrivateKey
	ca       *x509.Certificate
}

func newCertdFake(t *testing.T) *certdFake {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Borte test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &certdFake{terms: leTerms, status: certwire.Status{Directory: leDir}, caKey: key, ca: ca}
}

func (f *certdFake) Terms(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.terms, f.termsErr
}

func (f *certdFake) State(context.Context, issuer.Which) (certwire.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, f.stateErr
}

func (f *certdFake) Hand(_ context.Context, which issuer.Which, yes issuer.Yes, fresh bool) (issuer.Hand, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hands = append(f.hands, which)
	if f.handErr != nil {
		return issuer.Hand{}, f.handErr
	}
	if yes != leByHand || !fresh {
		return issuer.Hand{}, fmt.Errorf("asked under %+v, for a new order: %v", yes, fresh)
	}
	return f.hand(which), nil
}

func (f *certdFake) When(context.Context, issuer.Held) (issuer.Renewal, error) {
	return issuer.Renewal{}, errors.New("not asked in these tests")
}

func (f *certdFake) Issue(ctx context.Context, csr []byte, yes issuer.Yes, stage func(issuer.Stage)) (chain [][]byte, err error) {
	f.mu.Lock()
	f.orders = append(f.orders, yes)
	fail, block, started, ended, linger := f.fail, f.block, f.started, f.ended, f.linger
	f.mu.Unlock()
	if ended != nil {
		defer func() { ended <- err }()
	}
	if stage == nil {
		stage = func(issuer.Stage) {}
	}
	stage(issuer.StageRequest)
	if started != nil {
		started <- struct{}{}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			time.Sleep(linger)
			return nil, ctx.Err()
		}
	}
	if fail != nil {
		return nil, fail
	}
	for _, s := range []issuer.Stage{issuer.StageToken, issuer.StageAccount, issuer.StageOrder, issuer.StageCheck, issuer.StageFinish} {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		stage(s)
	}
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: req.DNSNames,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, f.ca, req.PublicKey, f.caKey)
	if err != nil {
		return nil, err
	}
	return [][]byte{leaf, f.ca.Raw}, nil
}

// certRoot is root's side with borte-certd faked, and the renewer that
// keeps what it issues in memory.
type certRoot struct {
	*root
	certd *certdFake
	mu    sync.Mutex
	kept  *tls.Certificate
}

func newCertRoot(t *testing.T) *certRoot {
	t.Helper()
	r, _ := newRoot(t)
	c := &certRoot{root: r, certd: newCertdFake(t)}
	r.certd = c.certd
	get := keypair.Getter{Name: r.cfg.Name, Certd: c.certd, Keep: func(_, _ []byte, cert *tls.Certificate) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.kept = cert
		return nil
	}}
	r.renewer = &renew.Renewer{
		Which: issuer.Pages, Name: r.cfg.Name, Certd: c.certd, Get: get.Get,
		Agreed: func() (issuer.Yes, error) {
			var yes issuer.Yes
			err := r.db.View(func(tx *bolt.Tx) error {
				var err error
				yes, err = renew.Agreed(tx)
				return err
			})
			return yes, err
		},
		Current: func(context.Context) (*x509.Certificate, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			return leafOf(c.kept), nil
		},
		Record: func(rec audit.Record) error {
			return r.db.Update(func(tx *bolt.Tx) error {
				_, err := audit.Append(tx, rec)
				return err
			})
		},
		Now: time.Now,
		Log: slog.New(slog.DiscardHandler),
	}
	return c
}

func (c *certRoot) agreed(t *testing.T) issuer.Yes {
	t.Helper()
	var yes issuer.Yes
	if err := c.db.View(func(tx *bolt.Tx) error {
		var err error
		yes, err = renew.Agreed(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return yes
}

// stages collects what root is told while an order runs.
type stages struct {
	mu   sync.Mutex
	told []issuer.Stage
	deaf bool // root can no longer hear
}

func (s *stages) tell(st issuer.Stage) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.told = append(s.told, st)
	return !s.deaf
}

var orderReq = rootwire.Request{Verb: rootwire.CertOrder, Terms: leTerms, Directory: leDir}

// TestRootReadsTheCAsAgreementThroughBorted: root reads the agreement the
// CA names now and which CA it is from borte-certd, through borted, and
// hears in plain words when borte-certd cannot say.
func TestRootReadsTheCAsAgreementThroughBorted(t *testing.T) {
	c := newCertRoot(t)
	ctx := context.Background()
	for _, account := range []string{"", "https://acme-v02.api.letsencrypt.org/acme/acct/7"} {
		c.certd.status.Account = account
		got := c.terms(ctx)
		if !got.OK || got.Terms != leTerms || got.Directory != leDir || got.Account != account {
			t.Fatalf("read ok %v, %q, %q, %q", got.OK, got.Terms, got.Directory, got.Account)
		}
		if _, err := rootwire.EncodeReply(rootwire.Request{Verb: rootwire.CertTerms}, got); err != nil {
			t.Errorf("the reply cannot be sent: %v", err)
		}
	}
	c.certd.termsErr = &issuer.Failure{Stage: issuer.StageAccount, Reason: issuer.ReasonCAUnreachable}
	if got := c.terms(ctx); got.OK || got.Why != "Let's Encrypt could not be reached, or failed" {
		t.Errorf("the CA unreachable: ok %v, %q", got.OK, got.Why)
	}
	c.certd.termsErr = errors.New("dial unixpacket /run/borte-certd/certd.sock: connection refused")
	if got := c.terms(ctx); got.OK || got.Why != "borte-certd did not answer; see: journalctl -u borte-certd" {
		t.Errorf("borte-certd silent: ok %v, %q", got.OK, got.Why)
	}
	c.certd.termsErr, c.certd.stateErr = nil, errors.New("timeout")
	if got := c.terms(ctx); got.OK || got.Terms != "" {
		t.Errorf("no state: ok %v, %q", got.OK, got.Why)
	}
	c.root.certd = nil
	if got := c.terms(ctx); got.OK || got.Why != noCertd {
		t.Errorf("without borte-certd: ok %v, %q", got.OK, got.Why)
	}
	if records := c.audit(t); len(records) != 0 {
		t.Errorf("reading the agreement wrote %+v", records)
	}
}

// TestRootsOrderKeepsTheYesAndTellsEachStage: root's order keeps root's
// yes with its record, tells each stage in order as it begins, and ends
// with when the new certificate ends and its fingerprint, once the pages
// serve it.
func TestRootsOrderKeepsTheYesAndTellsEachStage(t *testing.T) {
	c := newCertRoot(t)
	var s stages
	got := c.order(context.Background(), orderReq, s.tell)
	if !got.OK || c.kept == nil {
		t.Fatalf("ordered: ok %v, %q", got.OK, got.Why)
	}
	sum := sha256.Sum256(c.kept.Leaf.Raw)
	if got.Until != c.kept.Leaf.NotAfter.Unix() || !slices.Equal(got.SHA256, sum[:]) {
		t.Errorf("said until %d, %x for a certificate until %v", got.Until, got.SHA256, c.kept.Leaf.NotAfter)
	}
	if _, err := rootwire.EncodeReply(orderReq, got); err != nil {
		t.Errorf("the reply cannot be sent: %v", err)
	}
	want := []issuer.Stage{issuer.StageRequest, issuer.StageToken, issuer.StageAccount, issuer.StageOrder, issuer.StageCheck, issuer.StageFinish}
	if !slices.Equal(s.told, want) {
		t.Errorf("told %v", s.told)
	}
	if yes := c.agreed(t); yes != leYes || !slices.Equal(c.certd.orders, []issuer.Yes{leYes}) {
		t.Errorf("kept %+v, ordered under %+v", yes, c.certd.orders)
	}
	records := c.audit(t)
	if len(records) != 2 || records[1].Actor != "root" || !strings.HasPrefix(records[1].Say, "Root said yes to the subscriber agreement of Let's Encrypt") ||
		records[0].Actor != "Borte" || records[0].Outcome != audit.Done {
		t.Errorf("recorded %+v", records)
	}
}

// TestRootsOrderThatFailsSaysWhyAndKeepsTheYes: an order that fails tells
// root the step and the reason in plain words, and when Borte tries again;
// root's yes stays, so it does.
func TestRootsOrderThatFailsSaysWhyAndKeepsTheYes(t *testing.T) {
	c := newCertRoot(t)
	c.certd.fail = &issuer.Failure{Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}
	var s stages
	got := c.order(context.Background(), orderReq, s.tell)
	if got.OK || got.Why != `at the step "Checking the DNS token": no deSEC token was given yet. Borte tries again on its own in 1 hour.` {
		t.Fatalf("failed: ok %v, %q", got.OK, got.Why)
	}
	if _, err := rootwire.EncodeReply(orderReq, got); err != nil {
		t.Errorf("the reply cannot be sent: %v", err)
	}
	if c.kept != nil || c.agreed(t) != leYes {
		t.Errorf("kept %v, agreed %+v", c.kept, c.agreed(t))
	}
}

// TestRootsOrderWithoutAYesKeptOrdersNothing: an order is refused before
// anything when borted runs without borte-certd, when borte-certd does
// not answer, when it orders from another CA than the one whose agreement
// root read, or when the yes cannot be kept.
func TestRootsOrderWithoutAYesKeptOrdersNothing(t *testing.T) {
	never := func(issuer.Stage) bool { t.Error("a stage was told"); return true }
	c := newCertRoot(t)
	c.certd.stateErr = errors.New("timeout")
	if got := c.order(context.Background(), orderReq, never); got.OK || got.Why != "borte-certd did not answer; see: journalctl -u borte-certd" {
		t.Errorf("borte-certd silent: ok %v, %q", got.OK, got.Why)
	}
	c.certd.stateErr = nil
	// borte-certd moved to Let's Encrypt's staging service after root read
	// Let's Encrypt's agreement, which the staging service names too.
	c.certd.mu.Lock()
	c.certd.status.Directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	c.certd.mu.Unlock()
	got := c.order(context.Background(), orderReq, never)
	if got.OK || got.Why != "borte-certd now orders from Let's Encrypt's staging service, not from Let's Encrypt, whose agreement you read. "+
		"Nothing was kept or ordered; run it again to read its agreement" {
		t.Errorf("another CA: ok %v, %q", got.OK, got.Why)
	}
	if _, err := rootwire.EncodeReply(orderReq, got); err != nil {
		t.Errorf("the refusal cannot be sent: %v", err)
	}
	c.certd.mu.Lock()
	c.certd.status.Directory = leDir
	c.certd.mu.Unlock()
	if got := c.order(context.Background(), rootwire.Request{Verb: rootwire.CertOrder, Terms: "no-scheme", Directory: leDir}, never); got.OK ||
		!strings.HasPrefix(got.Why, "borted could not keep your yes; nothing was ordered") {
		t.Errorf("a yes not kept: ok %v, %q", got.OK, got.Why)
	}
	c.renewer = nil
	if got := c.order(context.Background(), orderReq, never); got.OK || got.Why != noCertd {
		t.Errorf("without borte-certd: ok %v, %q", got.OK, got.Why)
	}
	if c.agreed(t) != (issuer.Yes{}) || len(c.certd.orders) != 0 || len(c.audit(t)) != 0 {
		t.Errorf("agreed %+v, ordered %v, recorded %v", c.agreed(t), c.certd.orders, c.audit(t))
	}
}

var (
	leByHand = issuer.Yes{Directory: leDir, Terms: leTerms, Hand: true}
	handReq  = rootwire.Request{Verb: rootwire.CertHand, Terms: leTerms, Directory: leDir}
)

// waitingFor is the record for which.
func waitingFor(which issuer.Which) issuer.Hand {
	return issuer.Hand{At: issuer.Place{Name: "_acme-challenge.gate.example.org", Zone: "example.org"}, Servers: []string{"ns1.example.net"},
		Value: strings.Repeat(string(rune('a'+which)), 42) + "A", Until: time.Unix(1_800_000_000, 0), Seen: issuer.SeenNone}
}

// TestRootIsGivenTheRecordToWrite: borted keeps root's yes to records written by
// hand once, whatever number of looks follow, and orders nothing.
func TestRootIsGivenTheRecordToWrite(t *testing.T) {
	c := newCertRoot(t)
	c.certd.hand = waitingFor
	for range 3 {
		got := c.hand(context.Background(), handReq)
		if !got.OK || len(got.Records) != 1 || got.Records[0].Value != waitingFor(issuer.Pages).Value {
			t.Fatalf("ok %v, %q, %+v", got.OK, got.Why, got.Records)
		}
		if _, err := rootwire.EncodeReply(handReq, got); err != nil {
			t.Errorf("the reply cannot be sent: %v", err)
		}
	}
	if yes := c.agreed(t); yes != leByHand || len(c.certd.orders) != 0 {
		t.Errorf("kept %+v, ordered %v", yes, c.certd.orders)
	}
	if got := c.terms(context.Background()); !got.ByHand {
		t.Error("root is not told of the way chosen before")
	}
	// The order under the same yes is not a new one.
	req := orderReq
	req.Hand = true
	var s stages
	if got := c.order(context.Background(), req, s.tell); !got.OK || !slices.Equal(c.certd.orders, []issuer.Yes{leByHand}) {
		t.Errorf("ordered: ok %v, %q, under %+v", got.OK, got.Why, c.certd.orders)
	}
	records := c.audit(t)
	if len(records) != 2 || !strings.HasSuffix(records[1].Say, "with DNS records written by hand.") {
		t.Errorf("recorded %+v", records)
	}
	// Another way is, and then the first one again.
	if got := c.order(context.Background(), orderReq, s.tell); !got.OK || c.agreed(t) != leYes {
		t.Errorf("another way: ok %v, %q, kept %+v", got.OK, got.Why, c.agreed(t))
	}
	// Root says the yes to that way once an order, so each is recorded.
	if got := c.order(context.Background(), orderReq, s.tell); !got.OK || len(c.audit(t)) != 6 {
		t.Errorf("once more: ok %v, %q, %d records", got.OK, got.Why, len(c.audit(t)))
	}
	if got := c.hand(context.Background(), handReq); !got.OK || c.agreed(t) != leByHand || len(c.audit(t)) != 7 {
		t.Errorf("by hand again: ok %v, %q, kept %+v, %d records", got.OK, got.Why, c.agreed(t), len(c.audit(t)))
	}
}

// TestTheWebPlacesRecordIsWrittenInTheSameGo: while there is a web place, and
// after the pages', which brings the account.
func TestTheWebPlacesRecordIsWrittenInTheSameGo(t *testing.T) {
	c := newCertRoot(t)
	c.certd.hand = waitingFor
	c.placesRenewer = &renew.Renewer{Which: issuer.Places, Certd: c.certd, Now: time.Now, Log: slog.New(slog.DiscardHandler)}
	ask := func(want ...issuer.Which) rootwire.Reply {
		t.Helper()
		c.certd.hands = nil
		got := c.hand(context.Background(), handReq)
		if !slices.Equal(c.certd.hands, want) {
			t.Errorf("asked for %v, not %v", c.certd.hands, want)
		}
		return got
	}
	if got := ask(issuer.Pages); len(got.Records) != 1 {
		t.Errorf("with no web place: %+v", got)
	}
	webPlace(t, c.db, "wiki")
	if got := ask(issuer.Pages, issuer.Places); len(got.Records) != 2 || got.Records[1].Value != waitingFor(issuer.Places).Value {
		t.Errorf("with a web place: %+v", got)
	}
	// Root's yes is for both, also after a wildcard of root's own.
	if err := c.db.Update(func(tx *bolt.Tx) error { return renew.KeepPlacesOwn(tx, time.Now()) }); err != nil {
		t.Fatal(err)
	}
	if got := ask(issuer.Pages, issuer.Places); len(got.Records) != 2 {
		t.Errorf("after root's own: %+v", got)
	}
	// Shown as one errand, so they go to one place.
	c.certd.hand = func(which issuer.Which) issuer.Hand {
		h := waitingFor(which)
		h.At.Name = which.String() + ".example.org"
		return h
	}
	if got := ask(issuer.Pages, issuer.Places); got.OK || !strings.Contains(got.Why, "changed while it was read") {
		t.Errorf("in two places: %+v", got)
	}
}

// TestNoRecordIsShownThatIsNotRootsToWrite: without borte-certd, from another CA
// than the one root read of, or when the CA gives no order, root hears why.
func TestNoRecordIsShownThatIsNotRootsToWrite(t *testing.T) {
	c := newCertRoot(t)
	c.certd.hand = waitingFor
	c.certd.handErr = &issuer.Failure{Stage: issuer.StageOrder, Reason: issuer.ReasonCAUnreachable}
	if got := c.hand(context.Background(), handReq); got.OK || got.Why != "Let's Encrypt could not be reached, or failed" {
		t.Errorf("the CA unreachable: %+v", got)
	}
	if c.agreed(t) != leByHand {
		t.Errorf("the way was not kept: %+v", c.agreed(t))
	}
	n := len(c.audit(t))
	c.certd.handErr, c.certd.hands = nil, nil
	for name, tc := range map[string]struct {
		req rootwire.Request
		why string
	}{
		"another CA": {rootwire.Request{Verb: rootwire.CertHand, Terms: leTerms, Directory: "https://acme-staging-v02.api.letsencrypt.org/directory"},
			"borte-certd now orders from Let's Encrypt, not from Let's Encrypt's staging service"},
		"no agreement": {rootwire.Request{Verb: rootwire.CertHand, Terms: "no-scheme", Directory: leDir}, "borted could not keep your yes"},
	} {
		if got := c.hand(context.Background(), tc.req); got.OK || !strings.HasPrefix(got.Why, tc.why) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	c.certd.stateErr = errors.New("timeout")
	if got := c.hand(context.Background(), handReq); got.OK || !strings.HasPrefix(got.Why, "borte-certd did not answer") {
		t.Errorf("borte-certd silent: %+v", got)
	}
	c.renewer = nil
	if got := c.hand(context.Background(), handReq); got.OK || got.Why != noCertd {
		t.Errorf("without borte-certd: %+v", got)
	}
	if len(c.certd.hands) != 0 || len(c.audit(t)) != n || c.agreed(t) != leByHand {
		t.Errorf("asked %v, recorded %d, kept %+v", c.certd.hands, len(c.audit(t))-n, c.agreed(t))
	}
}

// TestRootLeavingStopsTheOrder: when root can no longer hear a stage, the
// order stops, and counts as nothing.
func TestRootLeavingStopsTheOrder(t *testing.T) {
	c := newCertRoot(t)
	c.certd.block, c.certd.ended = make(chan struct{}), make(chan error, 1)
	s := stages{deaf: true}
	got := c.order(context.Background(), orderReq, s.tell)
	if got.OK || !strings.HasPrefix(got.Why, "the order was stopped") {
		t.Fatalf("stopped: ok %v, %q", got.OK, got.Why)
	}
	if err := <-c.certd.ended; !errors.Is(err, context.Canceled) {
		t.Errorf("borte-certd's order ended with %v", err)
	}
	if c.kept != nil || len(s.told) != 1 {
		t.Errorf("kept %v, told %v", c.kept, s.told)
	}
	for _, rec := range c.audit(t) {
		if rec.Actor == "Borte" {
			t.Errorf("a stopped order was recorded: %+v", rec)
		}
	}
}

// TestRootsOrderWhileOneRuns: while Borte's own order runs, root's is
// refused, and root's yes is kept for the next.
func TestRootsOrderWhileOneRuns(t *testing.T) {
	c := newCertRoot(t)
	c.certd.block, c.certd.started = make(chan struct{}), make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := c.renewer.Order(context.Background(), leYes, nil)
		done <- err
	}()
	<-c.certd.started
	var s stages
	if got := c.order(context.Background(), orderReq, s.tell); got.OK || !strings.HasPrefix(got.Why, "Borte is ordering the certificate already") {
		t.Errorf("during an order: ok %v, %q", got.OK, got.Why)
	}
	close(c.certd.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c.agreed(t) != leYes || len(s.told) != 0 {
		t.Errorf("agreed %+v, told %v", c.agreed(t), s.told)
	}
}

// TestRootsOwnCertificateForgetsTheYes: root giving the pages a
// certificate of its own forgets the yes once no order runs, so none
// replaces it; while one does not end, nothing changes.
func TestRootsOwnCertificateForgetsTheYes(t *testing.T) {
	c := newCertRoot(t)
	var s stages
	if got := c.order(context.Background(), orderReq, s.tell); !got.OK {
		t.Fatal(got.Why)
	}
	c.certd.block, c.certd.started = make(chan struct{}), make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := c.renewer.Order(context.Background(), leYes, nil)
		done <- err
	}()
	<-c.certd.started
	short, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if got := c.handle(short, rootwire.Request{Verb: rootwire.CertForget}); got.OK || !strings.HasPrefix(got.Why, "an order is still running") {
		t.Errorf("during an order: ok %v, %q", got.OK, got.Why)
	}
	if c.agreed(t) != leYes {
		t.Fatal("the yes was forgotten while an order ran")
	}
	forgot := make(chan rootwire.Reply, 1)
	go func() { forgot <- c.handle(context.Background(), rootwire.Request{Verb: rootwire.CertForget}) }()
	close(c.certd.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := <-forgot; !got.OK {
		t.Fatalf("after the order: ok %v, %q", got.OK, got.Why)
	}
	if c.agreed(t) != (issuer.Yes{}) {
		t.Fatal("the yes was kept")
	}
	if r := c.audit(t)[0]; r.Actor != "root" || !strings.Contains(r.Say, "a certificate of their own") {
		t.Errorf("recorded %+v", r)
	}
	// With nothing to forget, or without borte-certd, it is done all the
	// same, and nothing more is written.
	n := len(c.audit(t))
	c.renewer = nil
	if got := c.handle(context.Background(), rootwire.Request{Verb: rootwire.CertForget}); !got.OK || len(c.audit(t)) != n {
		t.Errorf("nothing to forget: %q, %d records", got.Why, len(c.audit(t)))
	}
}

// TestRootsOwnWildcardWaitsUntilNoWebPlacesOrderRuns: root's own wildcard
// is noted only once no order for the web places runs, and while none can
// start; one that does not end in time leaves nothing noted and says why.
// The note keeps root's yes, so the pages' certificate is renewed as
// before, and comes with its record.
func TestRootsOwnWildcardWaitsUntilNoWebPlacesOrderRuns(t *testing.T) {
	c := newCertRoot(t)
	var s stages
	if got := c.order(context.Background(), orderReq, s.tell); !got.OK {
		t.Fatal(got.Why)
	}
	own := func() (noted bool) {
		t.Helper()
		_ = c.db.View(func(tx *bolt.Tx) error { noted = renew.PlacesOwn(tx); return nil })
		return noted
	}
	was := placesOwnWait
	placesOwnWait = 150 * time.Millisecond
	t.Cleanup(func() { placesOwnWait = was })

	// An order for the web places runs.
	c.placesRenewer = &renew.Renewer{}
	running, end, ended := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		ended <- c.placesRenewer.Idle(context.Background(), func() error { close(running); <-end; return nil })
	}()
	<-running
	n := len(c.audit(t))
	if got := c.handle(context.Background(), rootwire.Request{Verb: rootwire.CertPlacesOwn}); got.OK ||
		got.Why != "Borte is getting the web places' certificate now; try again once that ends, which the gate's page shows" {
		t.Errorf("during an order: ok %v, %q", got.OK, got.Why)
	}
	if own() || len(c.audit(t)) != n {
		t.Fatal("noted while an order for the web places ran")
	}
	noted := make(chan rootwire.Reply, 1)
	placesOwnWait = 10 * time.Second
	go func() { noted <- c.handle(context.Background(), rootwire.Request{Verb: rootwire.CertPlacesOwn}) }()
	close(end)
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if got := <-noted; !got.OK {
		t.Fatalf("after the order: %q", got.Why)
	}
	if !own() || c.agreed(t) != leYes {
		t.Fatalf("noted %v, yes kept %+v", own(), c.agreed(t))
	}
	if r := c.audit(t)[0]; r.Actor != "root" || r.Action != "certificate" ||
		!strings.Contains(r.Say, "giving the web places a certificate of their own") || !strings.Contains(r.Say, "The pages' certificate is renewed as before.") {
		t.Errorf("recorded %+v", r)
	}
	// Before borted runs the web places' renewer, it is noted at once.
	if err := c.db.Update(func(tx *bolt.Tx) error { return renew.SayYes(tx, leYes, time.Now()) }); err != nil || own() {
		t.Fatalf("root's next yes kept the note: %v", err)
	}
	c.placesRenewer = nil
	if got := c.handle(context.Background(), rootwire.Request{Verb: rootwire.CertPlacesOwn}); !got.OK || !own() {
		t.Errorf("with no web places' renewer: %q", got.Why)
	}
}

// TestRootsCertificateRequestsRunOneAtATime: root's agreement and order
// run beside root's other requests, one at a time, and borted waits for
// the one that runs before it stops. A request's turn is over before root
// has its answer, so root's next one, sent at once, is not refused for it.
func TestRootsCertificateRequestsRunOneAtATime(t *testing.T) {
	r, _ := newRoot(t)
	release, ran := make(chan struct{}), make(chan struct{})
	untold := func() {}
	if !r.beside(&r.certBusy, func() { close(ran); <-release }, untold) {
		t.Fatal("the first request did not start")
	}
	<-ran
	never := func() { t.Error("a second request ran beside the first") }
	if r.beside(&r.certBusy, never, never) {
		t.Fatal("a second request started")
	}
	// A backup's copy is of another kind: neither waits for the other.
	copied := make(chan struct{})
	if !r.beside(&r.copyBusy, untold, func() { close(copied) }) {
		t.Fatal("a copy of the store waits for the certificate")
	}
	<-copied
	waited := make(chan struct{})
	go func() { r.waitBeside(); close(waited) }()
	select {
	case <-waited:
		t.Fatal("borted stopped waiting while a request ran")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-waited
	next := make(chan bool, 1)
	if !r.beside(&r.certBusy, untold, func() { next <- r.beside(&r.certBusy, untold, untold) }) {
		t.Fatal("no request starts after the first ended")
	}
	if !<-next {
		t.Error("a request sent as the last one's answer came was refused for it")
	}
	r.waitBeside()
}
