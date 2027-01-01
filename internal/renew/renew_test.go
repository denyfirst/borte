package renew

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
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
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

const (
	gate  = "gate.example.org"
	terms = "https://letsencrypt.org/documents/LE-SA-v1.6-August-18-2025.pdf"
	dir   = "https://acme-v02.api.letsencrypt.org/directory"
)

// yes is root's yes to Let's Encrypt.
var yes = issuer.Yes{Directory: dir, Terms: terms}

var t0 = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

// testCA issues as a CA would: a root, an intermediate the root signed,
// and leaves the intermediate signs.
type testCA struct {
	root, inter       *x509.Certificate
	rootKey, interKey *ecdsa.PrivateKey
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func makeCert(t testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newCA(t testing.TB) *testCA {
	t.Helper()
	ca := &testCA{rootKey: newKey(t), interKey: newKey(t)}
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Borte test root"},
		NotBefore: t0.Add(-24 * time.Hour), NotAfter: t0.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	ca.root = makeCert(t, rootTmpl, rootTmpl, ca.rootKey.Public(), ca.rootKey)
	ca.inter = makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Borte test intermediate"},
		NotBefore: t0.Add(-24 * time.Hour), NotAfter: t0.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, ca.root, ca.interKey.Public(), ca.rootKey)
	return ca
}

// leaf issues for pub as the intermediate, after edit changes the
// template.
func (ca *testCA) leaf(t testing.TB, pub crypto.PublicKey, edit func(*x509.Certificate)) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), DNSNames: []string{gate},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(45 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if edit != nil {
		edit(tmpl)
	}
	return makeCert(t, tmpl, ca.inter, pub, ca.interKey).Raw
}

// fakeCertd answers as borte-certd would, issuing from its CA for the key
// of each request it takes.
type fakeCertd struct {
	t     testing.TB
	ca    *testCA
	which issuer.Which // the socket's certificate: Pages when zero

	mu       sync.Mutex
	renewal  issuer.Renewal
	whenErr  error
	held     []issuer.Held
	status   certwire.Status
	stateErr error
	csrs     [][]byte
	yeses    []issuer.Yes
	issue    func(pub crypto.PublicKey) ([][]byte, error)
	block    chan struct{} // when set, Issue waits for it or ctx
	started  chan struct{} // when set, Issue says it began
	then     issuer.Stage  // when set, Issue tells this stage too, before it begins
	onState  func()        // when set, State calls it first
	stopping func()        // when set, Issue calls it once ctx has ended, before it returns
	hand     issuer.Hand   // the record that waits; none while it is zero
	handErr  error
	looks    []bool // each question for the record, and whether a new order was asked for
}

func (f *fakeCertd) Hand(_ context.Context, which issuer.Which, yes issuer.Yes, fresh bool) (issuer.Hand, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.looks = append(f.looks, fresh)
	if want := max(f.which, issuer.Pages); which != want || !yes.Hand {
		f.t.Errorf("asked for the record of %v under %+v", which, yes)
	}
	if f.handErr != nil {
		return issuer.Hand{}, f.handErr
	}
	if fresh && f.hand.Zero() {
		f.hand = toWrite(issuer.SeenNone)
	}
	if f.hand.Zero() {
		return issuer.Hand{}, &issuer.Failure{Stage: issuer.StageFind, Reason: issuer.ReasonNoRecord}
	}
	return f.hand, nil
}

// wrote has the record as it is seen now; 0 is none that waits.
func (f *fakeCertd) wrote(seen issuer.Seen) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hand = issuer.Hand{}
	if seen != 0 {
		f.hand = toWrite(seen)
	}
}

// looked returns how often the record was asked for since it was called last.
func (f *fakeCertd) looked() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.looks
	f.looks = nil
	return was
}

func toWrite(seen issuer.Seen) issuer.Hand {
	return issuer.Hand{At: issuer.Place{Name: "_acme-challenge." + gate, Zone: "example.org"}, Servers: []string{"ns1.example.net"},
		Value: strings.Repeat("v", 43), Until: t0.Add(7 * 24 * time.Hour), Seen: seen}
}

func (f *fakeCertd) When(_ context.Context, h issuer.Held) (issuer.Renewal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held = append(f.held, h)
	return f.renewal, f.whenErr
}

func (f *fakeCertd) State(context.Context, issuer.Which) (certwire.Status, error) {
	f.mu.Lock()
	hook := f.onState
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, f.stateErr
}

func (f *fakeCertd) Issue(ctx context.Context, csr []byte, yes issuer.Yes, stage func(issuer.Stage)) ([][]byte, error) {
	f.mu.Lock()
	f.csrs = append(f.csrs, csr)
	f.yeses = append(f.yeses, yes)
	issue, block, started, then, stopping := f.issue, f.block, f.started, f.then, f.stopping
	f.mu.Unlock()
	which := f.which
	if which == 0 {
		which = issuer.Pages
	}
	req, err := issuer.CheckRequest(csr, which, gate)
	if err != nil {
		f.t.Errorf("the holder sent a request borte-certd refuses: %v", err)
		return nil, err
	}
	if stage != nil {
		stage(issuer.StageRequest)
		if then != 0 {
			stage(then)
		}
	}
	if started != nil {
		started <- struct{}{}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			if stopping != nil {
				stopping()
			}
			return nil, ctx.Err()
		}
	}
	if issue != nil {
		return issue(req.PublicKey)
	}
	return [][]byte{f.ca.leaf(f.t, req.PublicKey, func(c *x509.Certificate) { c.DNSNames = []string{which.Holds(gate)} }), f.ca.inter.Raw}, nil
}

func (f *fakeCertd) orders() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.csrs)
}

// world is a renewer with borted's side faked.
type world struct {
	r     *Renewer
	certd *fakeCertd

	mu        sync.Mutex
	now       time.Time
	agreed    issuer.Yes
	agreedErr error
	current   *tls.Certificate
	kept      [][2][]byte // chain and key, in PEM
	keepErr   error
	records   []audit.Record
}

func newWorld(t testing.TB) *world { return newWorldOf(t, issuer.Pages) }

// newWorldOf is a world whose renewer keeps which, with the holder of its
// key getting it as keypair.Getter does.
func newWorldOf(t testing.TB, which issuer.Which) *world {
	w := &world{now: t0, agreed: yes}
	w.certd = &fakeCertd{t: t, ca: newCA(t), which: which, status: certwire.Status{Directory: dir}}
	now := func() time.Time {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.now
	}
	get := keypair.Getter{Name: which.Holds(gate), Certd: w.certd, Now: now,
		Keep: func(chainPEM, keyPEM []byte, cert *tls.Certificate) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.keepErr != nil {
				return w.keepErr
			}
			w.kept = append(w.kept, [2][]byte{chainPEM, keyPEM})
			w.current = cert
			return nil
		}}
	w.r = &Renewer{
		Which: which, Name: which.Holds(gate), Certd: w.certd, Get: get.Get,
		Agreed: func() (issuer.Yes, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.agreed, w.agreedErr
		},
		Current: func(context.Context) (*x509.Certificate, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.current == nil {
				return nil, nil
			}
			return w.current.Leaf, nil
		},
		Record: func(r audit.Record) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.records = append(w.records, r)
			return nil
		},
		Now: now,
	}
	return w
}

func (w *world) at(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = t0.Add(d)
}

func (w *world) last() audit.Record {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.records) == 0 {
		return audit.Record{}
	}
	return w.records[len(w.records)-1]
}

func TestAnOrderKeepsTheCertificateAndSaysSo(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if wait := w.r.Step(ctx); wait != Every {
		t.Fatalf("after a certificate, the loop waits %v", wait)
	}
	if len(w.kept) != 1 || w.certd.orders() != 1 || !slices.Equal(w.certd.yeses, []issuer.Yes{yes}) {
		t.Fatalf("kept %d, ordered %d under %+v", len(w.kept), w.certd.orders(), w.certd.yeses)
	}
	chainPEM, keyPEM := w.kept[0][0], w.kept[0][1]
	cert, err := keypair.ParseCertificate(chainPEM, keyPEM, gate, t0)
	if err != nil {
		t.Fatalf("borted would not read back what it kept: %v", err)
	}
	req, err := x509.ParseCertificateRequest(w.certd.csrs[0])
	if err != nil || !cert.Leaf.PublicKey.(*ecdsa.PublicKey).Equal(req.PublicKey) {
		t.Fatal("the key kept is not the one the request was for")
	}
	if b, _ := pem.Decode(keyPEM); b == nil || b.Type != "PRIVATE KEY" || strings.Count(string(chainPEM), "BEGIN CERTIFICATE") != 2 {
		t.Errorf("kept the files as %q and %d certificates", b.Type, strings.Count(string(chainPEM), "BEGIN CERTIFICATE"))
	}
	r := w.last()
	want := "Borte got a new certificate for gate.example.org from Let's Encrypt, valid until 22 January 2027, 09:00 UTC."
	if r.Outcome != audit.Done || r.Actor != "Borte" || r.Action != "certificate" || r.Say != want || r.Time != t0.Unix() {
		t.Errorf("recorded %+v", r)
	}
	// The loop starts no second order within the hour.
	w.at(59 * time.Minute)
	if wait := w.r.Step(ctx); wait != time.Minute || w.certd.orders() != 1 {
		t.Errorf("an hour after: waits %v, ordered %d", wait, w.certd.orders())
	}
}

func TestRenewalWaitsForTheCAsTime(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.r.Step(ctx)
	w.at(2 * time.Hour)
	w.certd.renewal = issuer.Renewal{At: t0.Add(30 * 24 * time.Hour), Ask: t0.Add(8 * time.Hour), FromCA: true}
	if wait := w.r.Step(ctx); wait != 30*24*time.Hour-2*time.Hour || w.certd.orders() != 1 {
		t.Fatalf("before its time: waits %v, ordered %d", wait, w.certd.orders())
	}
	if len(w.certd.held) != 1 || w.certd.held[0] != issuer.HeldOf(w.current.Leaf) {
		t.Errorf("asked about %+v", w.certd.held)
	}
	w.certd.renewal.At = t0.Add(2 * time.Hour)
	if w.r.Step(ctx); w.certd.orders() != 2 || len(w.kept) != 2 {
		t.Fatalf("at its time: ordered %d, kept %d", w.certd.orders(), len(w.kept))
	}
	if bytes.Equal(w.kept[0][1], w.kept[1][1]) {
		t.Error("the renewed certificate kept the old key")
	}
	// borte-certd not answering is no reason to order.
	w.at(4 * time.Hour)
	w.certd.whenErr = errors.New("connection refused")
	if wait := w.r.Step(ctx); wait != Every || w.certd.orders() != 2 {
		t.Errorf("no answer: waits %v, ordered %d", wait, w.certd.orders())
	}
}

func TestAChainBortedWouldNotTakeIsRefused(t *testing.T) {
	other := newCA(t)
	for what, issue := range map[string]func(*fakeCertd, crypto.PublicKey) [][]byte{
		"for another name": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, func(c *x509.Certificate) { c.DNSNames = []string{"other.example.org"} }), f.ca.inter.Raw}
		},
		"for a second name too": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, func(c *x509.Certificate) { c.DNSNames = []string{gate, "www.example.org"} }), f.ca.inter.Raw}
		},
		"for an address too": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(10, 77, 0, 1)} }), f.ca.inter.Raw}
		},
		"for another key": func(f *fakeCertd, _ crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, newKey(t).Public(), nil), f.ca.inter.Raw}
		},
		"expired": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, func(c *x509.Certificate) { c.NotAfter = t0 }), f.ca.inter.Raw}
		},
		"not valid yet": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, func(c *x509.Certificate) { c.NotBefore = t0.Add(time.Minute) }), f.ca.inter.Raw}
		},
		"a CA's": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }), f.ca.inter.Raw}
		},
		"for clients only": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), f.ca.inter.Raw}
		},
		"the intermediate first": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.inter.Raw, f.ca.leaf(t, pub, nil)}
		},
		"an intermediate that did not sign it": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, nil), other.inter.Raw}
		},
		"a root that did not sign the intermediate": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return [][]byte{f.ca.leaf(t, pub, nil), f.ca.inter.Raw, other.root.Raw}
		},
		"not a certificate": func(*fakeCertd, crypto.PublicKey) [][]byte {
			return [][]byte{{0x30, 0x03, 0x02, 0x01, 0x01}}
		},
		"too many certificates": func(f *fakeCertd, pub crypto.PublicKey) [][]byte {
			return append([][]byte{f.ca.leaf(t, pub, nil)}, slices.Repeat([][]byte{f.ca.inter.Raw}, issuer.MaxChain)...)
		},
	} {
		w := newWorld(t)
		w.certd.issue = func(pub crypto.PublicKey) ([][]byte, error) { return issue(w.certd, pub), nil }
		cert, err := w.r.Order(context.Background(), yes, nil)
		if err == nil || cert != nil || len(w.kept) != 0 || w.current != nil {
			t.Errorf("%s: kept (%v)", what, err)
			continue
		}
		r := w.last()
		if r.Outcome != audit.Refused || !strings.HasPrefix(r.Say, "Borte refused the certificate Let's Encrypt sent for gate.example.org: ") ||
			!strings.HasSuffix(r.Say, ". The one in use stays. It tries again in 1 hour.") {
			t.Errorf("%s: recorded %+v", what, r)
		}
		if wait := w.r.wait(t0); wait != issuer.FirstBackoff {
			t.Errorf("%s: the loop waits %v", what, wait)
		}
	}
	// The whole chain, root included, is taken.
	w := newWorld(t)
	w.certd.issue = func(pub crypto.PublicKey) ([][]byte, error) {
		return [][]byte{w.certd.ca.leaf(t, pub, nil), w.certd.ca.inter.Raw, w.certd.ca.root.Raw}, nil
	}
	if _, err := w.r.Order(context.Background(), yes, nil); err != nil || len(w.kept) != 1 {
		t.Errorf("a whole chain with its root: %v", err)
	}
}

func TestFailuresWaitAnHourDoublingToADay(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	var asked time.Duration
	w.certd.issue = func(crypto.PublicKey) ([][]byte, error) {
		return nil, &issuer.Failure{Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge, Wait: asked}
	}
	var at time.Duration
	for n, want := range []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		if wait := w.r.Step(ctx); wait != want || w.certd.orders() != n+1 {
			t.Fatalf("failure %d: waits %v, ordered %d", n+1, wait, w.certd.orders())
		}
		w.at(at + want - time.Second)
		if wait := w.r.Step(ctx); wait != time.Second || w.certd.orders() != n+1 {
			t.Fatalf("failure %d: a second early, waits %v and ordered %d", n+1, wait, w.certd.orders())
		}
		at += want
		w.at(at)
	}
	r := w.last()
	want := `Borte could not get a new certificate for gate.example.org from Let's Encrypt. At the step "Let's Encrypt is checking the record": Let's Encrypt did not find the challenge record. It tries again in 24 hours.`
	if r.Outcome != audit.Failed || r.Say != want {
		t.Errorf("recorded %+v", r)
	}
	// A wait the CA asks for is kept when it is longer.
	asked = 72 * time.Hour
	if wait := w.r.Step(ctx); wait != 72*time.Hour || !strings.HasSuffix(w.last().Say, "It tries again in 3 days.") {
		t.Errorf("the CA asked three days: waits %v", wait)
	}
	at += 72 * time.Hour
	w.at(at)
	// A certificate ends the run of failures.
	w.certd.issue = nil
	if wait := w.r.Step(ctx); wait != Every || w.last().Outcome != audit.Done {
		t.Fatalf("after failures, a certificate: waits %v", wait)
	}
	w.at(at + Every)
	w.current = nil
	w.certd.issue = func(crypto.PublicKey) ([][]byte, error) {
		return nil, &issuer.Failure{Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}
	}
	if wait := w.r.Step(ctx); wait != time.Hour {
		t.Errorf("the next failure waits %v", wait)
	}
	// borte-certd going away, or answering in another form, is a failure.
	for what, err := range map[string]error{"no answer": errors.New("connection refused"), "another form": certwire.ErrMalformed} {
		w := newWorld(t)
		w.certd.issue = func(crypto.PublicKey) ([][]byte, error) { return nil, err }
		if wait := w.r.Step(ctx); wait != time.Hour || w.last().Outcome != audit.Failed {
			t.Errorf("%s: waits %v, recorded %+v", what, wait, w.last())
		}
	}
}

func TestARestartAfterAFailureStillWaits(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.certd.status.Last = certwire.Outcome{At: t0.Add(-10 * time.Minute), Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}
	w.r.resume(ctx)
	if wait := w.r.Step(ctx); wait != 50*time.Minute || w.certd.orders() != 0 {
		t.Fatalf("after a failure ten minutes ago: waits %v, ordered %d", wait, w.certd.orders())
	}
	w.at(50 * time.Minute)
	if w.r.Step(ctx); w.certd.orders() != 1 {
		t.Fatal("an hour after the failure, no order")
	}
	// After a certificate, or with no word from borte-certd, nothing waits:
	// borted may have stopped before keeping it.
	for what, f := range map[string]func(*fakeCertd){
		"issued":  func(f *fakeCertd) { f.status.Last = certwire.Outcome{At: t0.Add(-time.Minute)} },
		"no word": func(f *fakeCertd) { f.stateErr = errors.New("connection refused") },
	} {
		w := newWorld(t)
		f(w.certd)
		w.r.resume(ctx)
		if w.r.Step(ctx); w.certd.orders() != 1 {
			t.Errorf("%s: no order", what)
		}
	}
}

func TestNoOrderWithoutTheAgreement(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.agreed = issuer.Yes{}
	if wait := w.r.Step(ctx); wait != Every || w.certd.orders() != 0 {
		t.Errorf("no agreement: waits %v, ordered %d", wait, w.certd.orders())
	}
	// An error says nothing was agreed, whatever came with it.
	w.agreed, w.agreedErr = yes, ErrTerms
	if wait := w.r.Step(ctx); wait != Every || w.certd.orders() != 0 {
		t.Errorf("an agreement that cannot be read: waits %v, ordered %d", wait, w.certd.orders())
	}
	w.agreed, w.agreedErr = yes, nil
	if w.r.Step(ctx); !slices.Equal(w.certd.yeses, []issuer.Yes{yes}) {
		t.Errorf("ordered under %+v", w.certd.yeses)
	}
}

// Each certificate's log says once why nothing is ordered: a gate with no
// web place is no gate root must do something about.
func TestTheLogSaysOnceWhyNothingIsOrdered(t *testing.T) {
	for which, want := range map[issuer.Which]string{
		issuer.Pages:  `level=WARN msg="no certificate is ordered until root says yes to Let's Encrypt's subscriber agreement: sudo borte certificate --lets-encrypt"`,
		issuer.Places: `level=INFO msg="no certificate is ordered for the web places: there is none yet, root gave a wildcard of its own, or root has said yes to no CA's agreement"`,
	} {
		w := newWorldOf(t, which)
		var said bytes.Buffer
		w.agreed, w.r.Log = issuer.Yes{}, slog.New(slog.NewTextHandler(&said, nil))
		for range 3 {
			w.r.Step(context.Background())
		}
		if got := said.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, want) {
			t.Errorf("borted said:\n%s\nwant once: %s", got, want)
		}
	}
}

// A gate whose pages serve a certificate of root's own has nothing to be
// warned of: root said yes to no agreement on purpose, and borte-certd's
// sockets are off. The first dry run of a release found both warnings at
// every start of borted. A certificate that cannot be read is none in use,
// and a silent borte-certd is still told of once root has said yes, or when
// what root said cannot be read.
func TestRootsOwnCertificateIsNoWarning(t *testing.T) {
	leaf := &tls.Certificate{Leaf: &x509.Certificate{}}
	silent := `level=WARN msg="borte-certd did not say how its last order ended" error=EOF`
	for _, c := range []struct {
		what    string
		which   issuer.Which
		agreed  issuer.Yes
		readErr error // of what root said yes to
		current *tls.Certificate
		useErr  error // of the certificate in use
		want    []string
	}{
		{"the pages, root's own", issuer.Pages, issuer.Yes{}, nil, leaf, nil,
			[]string{`level=INFO msg="no certificate is ordered for the pages: root gave the one in use, so root gives the next one too"`}},
		{"the pages, none yet", issuer.Pages, issuer.Yes{}, nil, nil, nil,
			[]string{`level=WARN msg="no certificate is ordered until root says yes`}},
		{"the pages, one that cannot be read", issuer.Pages, issuer.Yes{}, nil, leaf, io.ErrUnexpectedEOF,
			[]string{`level=WARN msg="no certificate is ordered until root says yes`}},
		{"the web places, root's own", issuer.Places, issuer.Yes{}, nil, leaf, nil,
			[]string{`level=INFO msg="no certificate is ordered for the web places`}},
		{"a yes that cannot be read", issuer.Pages, issuer.Yes{}, ErrTerms, leaf, nil,
			[]string{silent, `level=ERROR msg="the subscriber agreement root said yes to cannot be read"`}},
		{"a yes, and borte-certd silent", issuer.Pages, yes, nil, leaf, nil,
			[]string{silent, `level=WARN msg="borte-certd did not say when to renew"`}},
	} {
		w := newWorldOf(t, c.which)
		var said bytes.Buffer
		w.r.Log = slog.New(slog.NewTextHandler(&said, nil))
		w.agreed, w.agreedErr, w.current = c.agreed, c.readErr, c.current
		w.certd.stateErr, w.certd.whenErr = io.EOF, io.EOF
		if c.useErr != nil {
			w.r.Current = func(context.Context) (*x509.Certificate, error) { return c.current.Leaf, c.useErr }
		}
		w.r.resume(context.Background())
		w.r.Step(context.Background())
		lines := strings.Split(strings.TrimSpace(said.String()), "\n")
		if len(lines) != len(c.want) {
			t.Errorf("%s: borted said:\n%s\nwant %q", c.what, said.String(), c.want)
			continue
		}
		for i, want := range c.want {
			if !strings.Contains(lines[i], want) {
				t.Errorf("%s: borted said:\n%s\nwant %s", c.what, lines[i], want)
			}
		}
		if n := w.certd.orders(); n != 0 {
			t.Errorf("%s: ordered %d", c.what, n)
		}
	}
}

func TestOneOrderAtATime(t *testing.T) {
	w := newWorld(t)
	w.certd.block, w.certd.started = make(chan struct{}), make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := w.r.Order(context.Background(), yes, nil)
		done <- err
	}()
	<-w.certd.started
	if _, err := w.r.Order(context.Background(), yes, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("a second order: %v", err)
	}
	if wait := w.r.Step(context.Background()); wait != time.Minute {
		t.Errorf("the loop during root's order waits %v", wait)
	}
	close(w.certd.block)
	if err := <-done; err != nil || w.certd.orders() != 1 {
		t.Errorf("the first order: %v, %d orders", err, w.certd.orders())
	}
}

func TestAStoppedOrderCountsAsNothing(t *testing.T) {
	w := newWorld(t)
	w.certd.block, w.certd.started = make(chan struct{}), make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := w.r.Order(ctx, yes, nil)
		done <- err
	}()
	<-w.certd.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped: %v", err)
	}
	if len(w.records) != 0 || w.r.wait(t0) > 0 {
		t.Errorf("a stopped order was recorded (%v) or counted", w.records)
	}
}

func TestAKeepThatFailsLeavesTheCertificateInUse(t *testing.T) {
	w := newWorld(t)
	w.keepErr = errors.New("no space left on device")
	if _, err := w.r.Order(context.Background(), yes, nil); err == nil || w.current != nil {
		t.Fatal("a certificate that was not written is in use")
	}
	r := w.last()
	if r.Outcome != audit.Failed || !strings.Contains(r.Say, "could not write it, so the one in use stays. It tries again in 1 hour.") {
		t.Errorf("recorded %+v", r)
	}
}

func TestEveryRecordFitsTheAuditLog(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// The longest name the pages take.
	long := strings.Repeat(strings.Repeat("x", 62)+".", 4)[:249] + ".org"
	if len(long) != 253 {
		t.Fatalf("a name of %d", len(long))
	}
	cas := []string{"Let's Encrypt", "Let's Encrypt's staging service", "the CA at " + strings.Repeat("x", 50) + ".test", "the CA"}
	var says []string
	// A name that looks like a key in hex.
	hexName := strings.Repeat("deadbeef", 4) + ".example.org"
	for _, name := range []string{gate, long, hexName} {
		for _, ca := range cas {
			for r := issuer.ReasonBusy; r.Valid(); r++ {
				for s := issuer.StageRequest; s.Valid(); s++ {
					says = append(says, fit(couldNot(name, "the pages", issuer.Pages, ca, &issuer.Failure{Stage: s, Reason: r}, "23 hours")))
				}
			}
			says = append(says, fit(couldNot(name, "the pages", issuer.Pages, ca, errors.New("reset"), "7 days")))
			for _, why := range []string{
				"it must name " + name + " and nothing else; it names " + strings.Repeat("y.example.org, ", 4) + "and 9 more",
				"it names a\x1b[31mred name",
				"it names a\x7fname",
				strings.Repeat("z", 300),
			} {
				says = append(says, fit(refused(name, "the pages", ca, errors.New(keypair.ErrCertificate.Error()+": "+why), "It tries again in 1 hour.")))
			}
		}
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, say := range says {
			if _, err := audit.Append(tx, audit.Record{Time: t0.Unix(), Actor: "Borte", Action: "certificate", Outcome: audit.Failed, Say: say}); err != nil {
				t.Errorf("the audit log refused %q: %v", say, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A sentence with a name in it is kept when it fits.
	if got := fit(couldNot(gate, "the pages", issuer.Pages, "Let's Encrypt", &issuer.Failure{Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}, "It tries again in 1 hour.")); !strings.Contains(got, gate) {
		t.Errorf("for the pages' name: %q", got)
	}
	if got := fit(refused(gate, "the pages", "Let's Encrypt", errors.New(keypair.ErrCertificate.Error()+": it names a\x1b[31mred name"), "It tries again in 1 hour.")); strings.Contains(got, "\x1b") {
		t.Errorf("a name from the certificate was shown as it is: %q", got)
	}
	// What cannot be shown gives way to plain words, and the sentence keeps
	// the name and the CA.
	if got, want := fit(refused(gate, "the pages", "Let's Encrypt", errors.New(keypair.ErrCertificate.Error()+": it names a\x1b[31mred name"), "It tries again in 1 hour.")),
		"Borte refused the certificate Let's Encrypt sent for gate.example.org: it is not one for this gate's name and key, or not valid now. The one in use stays. It tries again in 1 hour."; got != want {
		t.Errorf("for a certificate with a control character: %q", got)
	}
	// The longest name keeps the reason, without the step.
	noToken := &issuer.Failure{Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}
	if got, want := fit(couldNot(long, "the pages", issuer.Pages, "Let's Encrypt", noToken, "It tries again in 1 hour.")), "Borte could not get a new certificate for "+long+": no deSEC token was given yet. It tries again in 1 hour."; got != want {
		t.Errorf("for the longest name: %q", got)
	}
	// A name that looks like a key is left out.
	if got := fit(couldNot(hexName, "the pages", issuer.Pages, "Let's Encrypt", noToken, "It tries again in 1 hour.")); strings.Contains(got, "deadbeef") ||
		got != "Borte could not get a new certificate for the pages: no deSEC token was given yet. It tries again in 1 hour." {
		t.Errorf("for a name like a key: %q", got)
	}
}

func TestTheYesKeptIsOnlyOneRootCouldGive(t *testing.T) {
	db, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	read := func() (issuer.Yes, error) {
		var got issuer.Yes
		err := db.View(func(tx *bolt.Tx) error {
			var err error
			got, err = Agreed(tx)
			return err
		})
		return got, err
	}
	// put writes the store's two keys as given; "-" deletes one.
	put := func(terms, ca string) {
		_ = db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(store.Meta)
			for key, v := range map[string]string{string(keyTerms): terms, string(keyCA): ca} {
				if v == "-" {
					_ = b.Delete([]byte(key))
				} else {
					_ = b.Put([]byte(key), []byte(v))
				}
			}
			return nil
		})
	}
	if got, err := read(); got != (issuer.Yes{}) || err != nil {
		t.Fatalf("none yet: %+v, %v", got, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return Agree(tx, yes) }); err != nil {
		t.Fatal(err)
	}
	if got, err := read(); got != yes || err != nil {
		t.Fatalf("read back %+v, %v", got, err)
	}
	for what, bad := range map[string]issuer.Yes{
		"an agreement with a space":   {Directory: dir, Terms: "https://example.org/a b"},
		"an agreement with an escape": {Directory: dir, Terms: "https://example.org/\x1b[2J"},
		"an agreement not a URL":      {Directory: dir, Terms: "no-scheme"},
		"a long agreement":            {Directory: dir, Terms: strings.Repeat("h", issuer.MaxTerms+1)},
		"the agreement alone":         {Terms: terms},
		"the CA alone":                {Directory: dir},
		"a CA by plain HTTP":          {Directory: "http://acme.example.org/dir", Terms: terms},
		"a long CA":                   {Directory: "https://acme.example.org/" + strings.Repeat("d", issuer.MaxAddress), Terms: terms},
	} {
		if err := db.Update(func(tx *bolt.Tx) error { return Agree(tx, bad) }); !errors.Is(err, ErrTerms) {
			t.Errorf("%s: %v", what, err)
		}
		if got, err := read(); got != yes || err != nil {
			t.Errorf("%s: the yes kept became %+v, %v", what, got, err)
		}
		put(bad.Terms, bad.Directory)
		if got, err := read(); !errors.Is(err, ErrTerms) || got != (issuer.Yes{}) {
			t.Errorf("%s in the store was read: %+v, %v", what, got, err)
		}
		put(yes.Terms, yes.Directory)
	}
	// Half a yes in the store is none root gave.
	put(terms, "-")
	if _, err := read(); !errors.Is(err, ErrTerms) {
		t.Errorf("the agreement without its CA was read: %v", err)
	}
	put("-", dir)
	if _, err := read(); !errors.Is(err, ErrTerms) {
		t.Errorf("the CA without its agreement was read: %v", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return Agree(tx, issuer.Yes{}) }); err != nil {
		t.Fatal(err)
	}
	if got, err := read(); got != (issuer.Yes{}) || err != nil {
		t.Errorf("forgotten: %+v, %v", got, err)
	}
}

func TestTheCAAndTheWaitInPlainWords(t *testing.T) {
	for directory, want := range map[string]string{
		dir: "Let's Encrypt",
		"https://acme-staging-v02.api.letsencrypt.org/directory": "Let's Encrypt's staging service",
		"https://pebble.test:14000/dir":                          "the CA at pebble.test:14000",
		"https://10.0.0.1:14000/dir":                             "the CA",
		"https://" + strings.Repeat("x", 60) + ".test/dir":       "the CA",
		"https://EXAMPLE.org/dir":                                "the CA",
		"://":                                                    "the CA",
	} {
		if got := CAName(directory); got != want {
			t.Errorf("%s: %q", directory, got)
		}
	}
	for d, want := range map[time.Duration]string{
		30 * time.Second:                     "1 minute",
		time.Hour - time.Millisecond:         "1 hour",
		48*time.Hour - time.Millisecond:      "2 days",
		time.Minute + time.Second:            "2 minutes",
		59 * time.Minute:                     "59 minutes",
		time.Hour:                            "1 hour",
		90 * time.Minute:                     "2 hours",
		47 * time.Hour:                       "47 hours",
		48 * time.Hour:                       "2 days",
		72*time.Hour + time.Second:           "4 days",
		certwire.MaxWait:                     "7 days",
		issuer.LastBackoff:                   "24 hours",
		issuer.LastBackoff + time.Nanosecond: "25 hours",
	} {
		if got := inWords(d); got != want {
			t.Errorf("%v: %q", d, got)
		}
	}
}

func TestRunResumesAndEndsWithBorted(t *testing.T) {
	run := func(w *world) (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { w.r.Run(ctx); close(done) }()
		return func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Run went on after borted stopped")
			}
		}
	}
	w := newWorld(t)
	stop := run(w)
	for w.certd.orders() == 0 {
		time.Sleep(time.Millisecond)
	}
	stop()
	// After a failure ten minutes before borted started, Run orders
	// nothing at once.
	w = newWorld(t)
	w.certd.status.Last = certwire.Outcome{At: t0.Add(-10 * time.Minute), Stage: issuer.StageToken, Reason: issuer.ReasonNoToken}
	stop = run(w)
	time.Sleep(100 * time.Millisecond)
	stop()
	if w.certd.orders() != 0 {
		t.Error("Run hurried an order after a restart")
	}
}

// A borte-certd that does not say when to renew is pictured, with when the
// loop asks again, until it says: the gate's page then tells the admin
// Borte orders nothing, where it used to say it renews on its own.
func TestTheGatesPageHearsWhenBorteCertdDoesNotSayWhen(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.r.Step(ctx) // the first certificate: nothing to ask about yet
	if p := w.r.Picture(); !p.Untold.IsZero() {
		t.Fatalf("before any question: %+v", p)
	}
	w.at(2 * time.Hour)
	w.certd.whenErr = io.EOF
	if wait := w.r.Step(ctx); wait != Every || w.certd.orders() != 1 {
		t.Fatalf("no answer: waits %v, ordered %d", wait, w.certd.orders())
	}
	if p := w.r.Picture(); !p.Untold.Equal(t0.Add(2*time.Hour)) || !p.Next.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("no answer pictured as %+v", p)
	}
	// Asked again in vain, the picture keeps the latest question.
	w.at(3 * time.Hour)
	w.r.Step(ctx)
	if p := w.r.Picture(); !p.Untold.Equal(t0.Add(3*time.Hour)) || !p.Next.Equal(t0.Add(4*time.Hour)) {
		t.Errorf("no answer again pictured as %+v", p)
	}
	// An answer ends it, and the next try is the time borte-certd says.
	w.at(4 * time.Hour)
	w.certd.whenErr = nil
	w.certd.renewal = issuer.Renewal{At: t0.Add(30 * 24 * time.Hour), Ask: t0.Add(10 * time.Hour), FromCA: true}
	w.r.Step(ctx)
	if p := w.r.Picture(); !p.Untold.IsZero() || !p.Next.Equal(t0.Add(30*24*time.Hour)) || w.certd.orders() != 1 {
		t.Errorf("an answer pictured as %+v, ordered %d", p, w.certd.orders())
	}
	// So does an answer that the renewal is due, and the order runs.
	w.at(5 * time.Hour)
	w.certd.whenErr = io.EOF
	w.r.Step(ctx)
	w.at(6 * time.Hour)
	w.certd.whenErr = nil
	w.certd.renewal.At = t0.Add(6 * time.Hour)
	w.r.Step(ctx)
	if p := w.r.Picture(); !p.Untold.IsZero() || w.certd.orders() != 2 {
		t.Errorf("an answer that it is due pictured as %+v, ordered %d", p, w.certd.orders())
	}
}

// A new certificate, or root taking back the yes, ends what borte-certd did
// not say: it was of the certificate before, or of orders Borte no longer
// makes, so the gate's page does not say Borte cannot renew.
func TestANewCertificateOrNoYesEndsTheSilence(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.r.Step(ctx)
	w.at(2 * time.Hour)
	w.certd.whenErr = io.EOF
	w.r.Step(ctx)
	if _, err := w.r.Order(ctx, yes, nil); err != nil {
		t.Fatal(err)
	}
	if p := w.r.Picture(); !p.Untold.IsZero() || w.certd.orders() != 2 {
		t.Errorf("after a new certificate: %+v, ordered %d", p, w.certd.orders())
	}
	w.at(4 * time.Hour)
	w.r.Step(ctx)
	if p := w.r.Picture(); p.Untold.IsZero() {
		t.Fatalf("silent again: %+v", p)
	}
	w.mu.Lock()
	w.agreed = issuer.Yes{}
	w.mu.Unlock()
	if w.r.Step(ctx); !w.r.Picture().Untold.IsZero() {
		t.Errorf("with no yes: %+v", w.r.Picture())
	}
}
