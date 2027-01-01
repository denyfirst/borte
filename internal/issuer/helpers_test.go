package issuer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
	"golang.org/x/crypto/acme"
)

const gate = "gate.borte.test"

// elsewhere is a CA's directory no test reaches: an order on it gets past the
// request, and asks the CA nothing before the account.
const elsewhere = "https://ca.borte.test/dir"

// onTestCA is a yes to elsewhere.
var onTestCA = Yes{Directory: elsewhere, Terms: "https://ca.borte.test/terms.pdf"}

// testClient is a CA client for elsewhere.
func testClient() *acme.Client { return &acme.Client{DirectoryURL: elsewhere} }

// value is an ACME DNS-01 value.
const value = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// request makes a certificate request as borted does, changed by edit.
func request(t testing.TB, key crypto.Signer, edit func(*x509.CertificateRequest)) []byte {
	t.Helper()
	tmpl := &x509.CertificateRequest{DNSNames: []string{gate}}
	if edit != nil {
		edit(tmpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// issue signs a certificate for pub with parent's key, changed by edit;
// with no parent it signs itself.
func issue(t testing.TB, pub crypto.PublicKey, parent *x509.Certificate, signer crypto.Signer, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(45 * 24 * time.Hour),
		DNSNames:     []string{gate},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if edit != nil {
		edit(tmpl)
	}
	if parent == nil {
		parent = tmpl
	}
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

// testCA is an issuing certificate and its key.
func testCA(t testing.TB) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k := newKey(t)
	c := issue(t, k.Public(), nil, k, func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: "Borte test issuer"}
		c.DNSNames, c.ExtKeyUsage = nil, nil
		c.IsCA, c.BasicConstraintsValid = true, true
		c.KeyUsage = x509.KeyUsageCertSign
	})
	return c, k
}

// memJournal is a Journal in memory.
type memJournal struct {
	mu      sync.Mutex
	recs    []Record
	saveErr error
}

func (j *memJournal) Load() ([]Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.recs), nil
}

func (j *memJournal) Save(r []Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.saveErr != nil {
		return j.saveErr
	}
	j.recs = slices.Clone(r)
	return nil
}

// fakeProvider is a Provider in memory, with errors to give.
type fakeProvider struct {
	mu        sync.Mutex
	zones     []string
	values    map[string][]string // name to values
	checkErr  error
	narrowErr error
	removeErr error
	calls     []string
}

func (p *fakeProvider) call(c string) {
	p.mu.Lock()
	p.calls = append(p.calls, c)
	p.mu.Unlock()
}

func (p *fakeProvider) Check(context.Context) error { p.call("check"); return p.checkErr }

func (p *fakeProvider) Zone(_ context.Context, name string) (string, error) {
	p.call("zone " + name)
	for _, z := range p.zones {
		if _, ok := hostname.Under(name, z); ok {
			return z, nil
		}
	}
	return "", errors.New("no zone")
}

func (p *fakeProvider) Narrow(_ context.Context, zone, name string) error {
	p.call("narrow " + zone + " " + name)
	return p.narrowErr
}

func (p *fakeProvider) Add(_ context.Context, zone, name, v string) error {
	p.call("add " + name)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.values == nil {
		p.values = map[string][]string{}
	}
	p.values[name] = append(p.values[name], v)
	return nil
}

func (p *fakeProvider) Remove(ctx context.Context, zone, name, v string) error {
	p.call("remove " + name)
	// A provider asked with an ended context fails, as a real one would.
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.removeErr != nil {
		return p.removeErr
	}
	if p.values == nil {
		return nil
	}
	p.values[name] = slices.DeleteFunc(p.values[name], func(s string) bool { return s == v })
	return nil
}

func (p *fakeProvider) Calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

// fakeDNS is DNS from tables.
type fakeDNS struct {
	mu        sync.Mutex
	cnames    map[string]string
	asked     int // CNAME questions
	cnameErr  error
	servers   [][]netip.AddrPort
	serverErr error
	txt       func(server netip.AddrPort, name string) ([]string, error)
}

func (d *fakeDNS) CNAME(_ context.Context, name string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked++
	return d.cnames[name], d.cnameErr
}

func (d *fakeDNS) Servers(context.Context, string) ([][]netip.AddrPort, error) {
	return slices.Clone(d.servers), d.serverErr
}

func (d *fakeDNS) TXT(_ context.Context, server netip.AddrPort, name string) ([]string, error) {
	return d.txt(server, name)
}

func (d *fakeDNS) Where(ctx context.Context, name string) (Place, []string, error) {
	at, err := follow(ctx, d.CNAME, "_acme-challenge."+name)
	return Place{Name: at, Zone: "borte.test"}, []string{"ns1.borte.test"}, err
}

// memWaiting is a Waiting in memory.
type memWaiting struct {
	mu      sync.Mutex
	all     []Asked
	loadErr error
	saveErr error
}

func (w *memWaiting) Load() ([]Asked, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.all), w.loadErr
}

func (w *memWaiting) Save(all []Asked) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.saveErr != nil {
		return w.saveErr
	}
	w.all = slices.Clone(all)
	return nil
}
