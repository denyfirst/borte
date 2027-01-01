package issuer

// The lab runs whole orders against Pebble, Let's Encrypt's test CA, and
// its DNS test server, with a fake deSEC that writes into that server
// (ADR 0009). BORTE_PEBBLE names the directory that holds pebble and
// pebble-challtestsrv, at the versions CI pins; without it the lab is
// skipped, and CI fails a run in which any lab test was skipped.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/desec/desectest"
)

const (
	// pebbleTerms is the subscriber agreement Pebble shows.
	pebbleTerms = "data:text/plain,Do%20what%20thou%20wilt"
	// labToken is the fake deSEC's one token, and labTokenID its ID.
	labToken   = "labTokenForTheFakeDeSECOnly1"
	labTokenID = "1ab70ce0-de5e-4c00-8000-00000000000b"
	// refusedName is a name Pebble's policy refuses.
	refusedName = "refused.borte.test"
)

func TestMain(m *testing.M) {
	if config := os.Getenv("BORTE_LAB_CHILD"); config != "" {
		os.Exit(labChild(config))
	}
	os.Exit(m.Run())
}

// lab is Pebble, its DNS test server and a fake deSEC, for one test.
type lab struct {
	t         *testing.T
	directory string // the ACME directory
	manage    string // Pebble's management address
	dns       netip.AddrPort
	dnsManage string // the DNS test server's management address
	rootsPEM  []byte // the certificate Pebble serves HTTPS with
	roots     *x509.CertPool
	desec     *desectest.Fake
	mu        sync.Mutex
	mute      bool // deSEC takes changes, but DNS never sees them
}

// syncBuffer is a buffer that two processes' output can share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// labPorts is the next port freePort tries; it never hands one out twice.
var labPorts struct {
	sync.Mutex
	next int
}

// lowestEphemeral is where Linux starts choosing ports on its own: for a
// listener on port 0, and for the source of an outgoing connection.
const lowestEphemeral = 32768

// freePort finds a port, free over TCP and UDP, for one of the lab's
// processes to listen on. They listen on it only after it is free, so it
// is below the ports Linux chooses on its own: until they do, no test
// server of the lab, nor any of its connections or DNS queries, can take
// it. Once in CI, a port Linux chose took Pebble's management port before
// Pebble could listen on it.
func freePort(t *testing.T) int {
	t.Helper()
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		f := strings.Fields(string(b))
		low, err := 0, error(nil)
		if len(f) == 2 {
			low, err = strconv.Atoi(f[0])
		}
		if len(f) != 2 || err != nil || low < lowestEphemeral {
			t.Fatalf("Linux chooses ports from %q, not from %d up as the lab needs", strings.TrimSpace(string(b)), lowestEphemeral)
		}
	}
	labPorts.Lock()
	defer labPorts.Unlock()
	if labPorts.next == 0 {
		n, err := rand.Int(rand.Reader, big.NewInt(8000))
		if err != nil {
			t.Fatal(err)
		}
		labPorts.next = 20000 + int(n.Int64())
	}
	for ; labPorts.next < lowestEphemeral; labPorts.next++ {
		if portFree(labPorts.next) {
			labPorts.next++
			return labPorts.next - 1
		}
	}
	t.Fatal("no free port left below the ones Linux chooses")
	return 0
}

// portFree says whether nothing listens on port at 127.0.0.1, over TCP or
// UDP.
func portFree(port int) bool {
	at := fmt.Sprintf("127.0.0.1:%d", port)
	l, err := net.Listen("tcp4", at)
	if err != nil {
		return false
	}
	defer l.Close()
	u, err := net.ListenPacket("udp4", at)
	if err != nil {
		return false
	}
	return u.Close() == nil
}

// newLab starts the lab, with zones as the fake deSEC account's.
func newLab(t *testing.T, zones ...string) *lab {
	t.Helper()
	return startLab(t, 0, zones...)
}

// startLab starts the lab, whose Pebble gives an order an authorization of
// the same account already valid for its name reuse times in a hundred.
// Pebble 2.10.3 makes a new one only when rand.Intn(100) > reuse, so 0
// still reuses one time in a hundred, and 100 always does.
func startLab(t *testing.T, reuse int, zones ...string) *lab {
	t.Helper()
	bin := os.Getenv("BORTE_PEBBLE")
	if bin == "" {
		t.Skip("BORTE_PEBBLE is not set: the lab needs Pebble")
	}
	pebble, err := exec.LookPath(filepath.Join(bin, "pebble"))
	if err != nil {
		t.Fatal(err)
	}
	challtestsrv, err := exec.LookPath(filepath.Join(bin, "pebble-challtestsrv"))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t}
	out := &syncBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the lab's output:\n%s", out)
		}
	})
	start := func(name string, args []string, env ...string) {
		cmd := exec.Command(name, args...)
		cmd.Stdout, cmd.Stderr = out, out
		cmd.Env = append(os.Environ(), env...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}

	// The DNS test server: DNS on one port over UDP and TCP, and its
	// management on another. Nothing else it can serve is started.
	dnsPort, managePort := freePort(t), freePort(t)
	l.dns = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(dnsPort)) // #nosec G115 -- a port.
	l.dnsManage = fmt.Sprintf("http://127.0.0.1:%d", managePort)
	start(challtestsrv, []string{
		"-dnsserver", l.dns.String(), "-management", fmt.Sprintf("127.0.0.1:%d", managePort),
		"-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "",
	})

	// Pebble: HTTPS with a certificate of the lab's own, the DNS test
	// server as its resolver, tlsserver as one of its profiles, a name its
	// policy refuses, and no random refusals.
	dir := t.TempDir()
	l.rootsPEM = l.serveCertificate(dir)
	l.roots = x509.NewCertPool()
	l.roots.AppendCertsFromPEM(l.rootsPEM)
	acmePort, pebbleManage := freePort(t), freePort(t)
	config := map[string]any{"pebble": map[string]any{
		"listenAddress":                  fmt.Sprintf("127.0.0.1:%d", acmePort),
		"managementListenAddress":        fmt.Sprintf("127.0.0.1:%d", pebbleManage),
		"certificate":                    filepath.Join(dir, "pebble.crt"),
		"privateKey":                     filepath.Join(dir, "pebble.key"),
		"httpPort":                       5002,
		"tlsPort":                        5001,
		"ocspResponderURL":               "",
		"externalAccountBindingRequired": false,
		"domainBlocklist":                []string{refusedName},
		"retryAfter":                     map[string]int{"authz": 1, "order": 1},
		"keyAlgorithm":                   "ecdsa",
		"profiles": map[string]any{
			"default":   map[string]any{"description": "90 days", "validityPeriod": 7776000},
			"tlsserver": map[string]any{"description": "45 days", "validityPeriod": 3888000},
		},
	}}
	b, _ := json.Marshal(config)
	if err := os.WriteFile(filepath.Join(dir, "pebble.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	start(pebble, []string{"-config", filepath.Join(dir, "pebble.json"), "-dnsserver", l.dns.String()},
		"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", fmt.Sprintf("PEBBLE_AUTHZREUSE=%d", reuse))
	l.directory = fmt.Sprintf("https://127.0.0.1:%d/dir", acmePort)
	l.manage = fmt.Sprintf("https://127.0.0.1:%d", pebbleManage)

	// The token may write the challenge record of the lab's first zone
	// alone: the gate's own name in borte.test, or the CNAME's target in
	// a zone of its own.
	policies := desectest.Narrow(zones[0], labChallenge[zones[0]])
	l.desec = desectest.Start(t, &desectest.Fake{Token: labToken, ID: labTokenID, Zones: zones, Policies: policies, Changed: l.mirror})
	l.waitReady()
	return l
}

// serveCertificate writes the certificate and key Pebble serves HTTPS
// with, and returns the certificate.
func (l *lab) serveCertificate(dir string) []byte {
	k := newKey(l.t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Borte lab Pebble"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		l.t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		l.t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "pebble.crt"), cert, 0o600); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pebble.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600); err != nil {
		l.t.Fatal(err)
	}
	return cert
}

// waitReady waits until Pebble serves its directory and the DNS test
// server takes changes.
func (l *lab) waitReady() {
	hc := HTTPClient(l.roots)
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := hc.Get(l.directory)
		if err == nil {
			_ = resp.Body.Close()
		}
		if err == nil && resp.StatusCode == http.StatusOK && l.manageDNS("clear-txt", map[string]string{"host": "ready.test."}) == nil {
			return
		}
		if time.Now().After(deadline) {
			l.t.Fatalf("the lab did not start: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// manageDNS sends one change to the DNS test server.
func (l *lab) manageDNS(what string, body any) error {
	b, _ := json.Marshal(body)
	resp, err := http.Post(l.dnsManage+"/"+what, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %d", what, resp.StatusCode)
	}
	return nil
}

// mirror copies a change the fake deSEC took into the DNS test server.
func (l *lab) mirror(c desectest.Change) error {
	l.mu.Lock()
	mute := l.mute
	l.mu.Unlock()
	if mute {
		return nil
	}
	host := c.Zone + "."
	if c.Sub != "" {
		host = c.Sub + "." + host
	}
	if err := l.manageDNS("clear-txt", map[string]string{"host": host}); err != nil {
		return err
	}
	for _, r := range c.Records {
		if err := l.manageDNS("set-txt", map[string]string{"host": host, "value": strings.Trim(r, `"`)}); err != nil {
			return err
		}
	}
	return nil
}

func (l *lab) setMute(m bool) {
	l.mu.Lock()
	l.mute = m
	l.mu.Unlock()
}

// labDNS asks the DNS test server for everything, and takes it as the one
// name server of every zone: it answers no NS question.
type labDNS struct {
	*Resolvers
	server netip.AddrPort
}

func (d labDNS) Servers(context.Context, string) ([][]netip.AddrPort, error) {
	return [][]netip.AddrPort{{d.server}}, nil
}

func (d labDNS) Where(ctx context.Context, name string) (Place, []string, error) {
	at, err := follow(ctx, d.CNAME, "_acme-challenge."+name)
	return Place{Name: at, Zone: "borte.test"}, []string{"ns1.borte.test"}, err
}

// issuer returns an issuer of the lab with a new account key.
func (l *lab) issuer(j Journal) *Issuer {
	return l.issuerWith(newKey(l.t), j)
}

func (l *lab) issuerWith(account *ecdsa.PrivateKey, j Journal) *Issuer {
	p, err := desec.NewAt(l.desec.Endpoint(), labTokenID, labToken, l.desec.Client())
	if err != nil {
		l.t.Fatal(err)
	}
	r, err := NewResolvers([]netip.AddrPort{l.dns})
	if err != nil {
		l.t.Fatal(err)
	}
	hc := HTTPClient(l.roots)
	hc.Transport = &recorder{next: hc.Transport}
	return &Issuer{
		CA:       &acme.Client{Key: account, DirectoryURL: l.directory, HTTPClient: hc, UserAgent: "borte-certd-lab"},
		Provider: p,
		DNS:      labDNS{Resolvers: r, server: l.dns},
		Journal:  j,
		Waiting:  &memWaiting{},
		Poll:     100 * time.Millisecond,
		Patience: 30 * time.Second,
		Settle:   labSettle,
	}
}

// labSettle is the lab's wait for copies of the name servers out of sight:
// it has none, so it is short, but long enough to show.
const labSettle = 500 * time.Millisecond

// recorder keeps what each request posted to the CA says: its address and
// the payload inside its JWS.
type recorder struct {
	next  http.RoundTripper
	mu    sync.Mutex
	posts []posted
}

type posted struct {
	url     string
	payload map[string]any
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && req.Body != nil {
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		var jws struct {
			Payload string `json:"payload"`
		}
		p := posted{url: req.URL.String()}
		if json.Unmarshal(body, &jws) == nil && jws.Payload != "" {
			if raw, err := base64.RawURLEncoding.DecodeString(jws.Payload); err == nil {
				_ = json.Unmarshal(raw, &p.payload)
			}
		}
		r.mu.Lock()
		r.posts = append(r.posts, p)
		r.mu.Unlock()
	}
	return r.next.RoundTrip(req)
}

// postsTo returns the payloads i posted to address.
func postsTo(t *testing.T, i *Issuer, address string) []map[string]any {
	t.Helper()
	r, ok := i.CA.HTTPClient.Transport.(*recorder)
	if !ok {
		t.Fatal("the issuer was not made by the lab")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []map[string]any
	for _, p := range r.posts {
		if p.url == address {
			out = append(out, p.payload)
		}
	}
	return out
}

// txtAt asks the DNS test server for name's TXT values.
func (l *lab) txtAt(name string) []string {
	r, err := NewResolvers([]netip.AddrPort{l.dns})
	if err != nil {
		l.t.Fatal(err)
	}
	v, err := r.TXT(context.Background(), l.dns, name)
	if err != nil {
		l.t.Fatal(err)
	}
	return v
}

func requestFor(t *testing.T, key *ecdsa.PrivateKey, name string) []byte {
	return request(t, key, func(r *x509.CertificateRequest) { r.DNSNames = []string{name} })
}

func asFailure(t *testing.T, err error, s Stage, r Reason) {
	t.Helper()
	var f *Failure
	if !errors.As(err, &f) || f.Stage != s || f.Reason != r {
		t.Fatalf("got %v, want %v: %v", err, s, r)
	}
}

func TestLabIssuesThroughAZoneAtDeSEC(t *testing.T) {
	ctx := context.Background()
	l := newLab(t, "borte.test")
	j := &memJournal{}
	i := l.issuer(j)
	// written counts the orders that wrote the challenge record.
	written := 0
	for n := range 2 { // the second order finds the account the first made
		key := newKey(t)
		var stages []Stage
		at := map[Stage]time.Time{}
		chain, err := i.Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, key, nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, func(s Stage) { stages = append(stages, s); at[s] = time.Now() })
		if err != nil {
			t.Fatalf("order %d: %v (%v)", n+1, err, errors.Unwrap(err))
		}
		switch {
		case slices.Equal(stages, wholeOrder):
			written++
			// The lab's one name server has the record at once; the CA is
			// told only after the wait for copies out of sight.
			if gap := at[StageCheck].Sub(at[StageVisible]); gap < labSettle {
				t.Errorf("the CA was told %v after the record was written: before the copies out of sight had %v", gap, labSettle)
			}
		case n == 1 && slices.Equal(stages, authorizedOrder):
			// Pebble gave the second order the first one's authorization
			// (see startLab); TestLabCollectsAnOrderTheCAHasAuthorizedAlready
			// holds that path.
		default:
			t.Errorf("order %d: stages %v", n+1, stages)
		}
		leaf, err := x509.ParseCertificate(chain[0])
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(leaf.DNSNames, []string{gate}) || !key.PublicKey.Equal(leaf.PublicKey) {
			t.Errorf("the leaf names %v", leaf.DNSNames)
		}
		// Pebble gives the tlsserver profile 45 days.
		if life := leaf.NotAfter.Sub(leaf.NotBefore); life < 44*24*time.Hour || life > 46*24*time.Hour {
			t.Errorf("the certificate lives %v: not the tlsserver profile", life)
		}
	}
	// Pebble picks a profile at random when none is asked for, so each
	// order itself must ask for tlsserver.
	dir, err := i.CA.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	orders := postsTo(t, i, dir.OrderURL)
	if len(orders) != 2 {
		t.Fatalf("%d orders posted", len(orders))
	}
	for _, o := range orders {
		if o["profile"] != string(Profile) {
			t.Errorf("an order asked for the profile %v", o["profile"])
		}
	}
	changes := l.desec.Changes()
	if written == 0 || len(changes) != 2*written {
		t.Fatalf("%d orders wrote the record; deSEC took %d changes: %+v", written, len(changes), changes)
	}
	for n, c := range changes {
		// Each order that writes adds its value, then removes it.
		if want := 1 - n%2; c.Zone != "borte.test" || c.Sub != "_acme-challenge.gate" || len(c.Records) != want {
			t.Errorf("change %d: %+v", n, c)
		}
	}
	if v := l.txtAt("_acme-challenge." + gate); len(v) != 0 {
		t.Errorf("the record stayed: %q", v)
	}
	if recs, _ := j.Load(); len(recs) != 0 {
		t.Errorf("notes stayed: %v", recs)
	}
}

// wholeOrder is an order's stages when its name needs the challenge, and
// authorizedOrder its stages when the CA already holds a valid
// authorization for the name, as Let's Encrypt may for an account that
// proved it shortly before: nothing is written, and the certificate is
// collected at once.
var (
	wholeOrder      = []Stage{StageRequest, StageToken, StageAccount, StageOrder, StageFind, StageWrite, StageVisible, StageCheck, StageRemove, StageFinish}
	authorizedOrder = []Stage{StageRequest, StageToken, StageAccount, StageOrder, StageFinish}
)

// TestLabCollectsAnOrderTheCAHasAuthorizedAlready: an account that proved
// the name moments ago orders again, and the CA answers with that proof
// still valid. Borte writes no record, notes nothing, and collects a
// certificate for the new key.
func TestLabCollectsAnOrderTheCAHasAuthorizedAlready(t *testing.T) {
	ctx := context.Background()
	l := startLab(t, 100, "borte.test")
	j := &memJournal{}
	i := l.issuer(j)
	for n, want := range [][]Stage{wholeOrder, authorizedOrder} {
		key := newKey(t)
		var stages []Stage
		chain, err := i.Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, key, nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, func(s Stage) { stages = append(stages, s) })
		if err != nil {
			t.Fatalf("order %d: %v (%v)", n+1, err, errors.Unwrap(err))
		}
		if !slices.Equal(stages, want) {
			t.Errorf("order %d: stages %v, want %v", n+1, stages, want)
		}
		leaf, err := x509.ParseCertificate(chain[0])
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(leaf.DNSNames, []string{gate}) || !key.PublicKey.Equal(leaf.PublicKey) {
			t.Errorf("order %d: the leaf names %v, or holds another key", n+1, leaf.DNSNames)
		}
	}
	// Only the first order wrote the record, and removed it.
	if c := l.desec.Changes(); len(c) != 2 || len(c[0].Records) != 1 || len(c[1].Records) != 0 {
		t.Errorf("deSEC took %+v", c)
	}
	if v := l.txtAt("_acme-challenge." + gate); len(v) != 0 {
		t.Errorf("the record stayed: %q", v)
	}
	if recs, _ := j.Load(); len(recs) != 0 {
		t.Errorf("notes stayed: %v", recs)
	}
}

// TestLabIssuesTheWebPlacesCertificateThroughTheSameRecord: the wildcard
// under the pages' name is proved by the record the pages' name is, with the
// same narrow token, and holds the wildcard alone. Its order makes no
// account: before the pages' order has made one it stops, having asked the
// CA for none and written nothing, whatever it says of root's yes.
func TestLabIssuesTheWebPlacesCertificateThroughTheSameRecord(t *testing.T) {
	ctx := context.Background()
	l := newLab(t, "borte.test")
	j := &memJournal{}
	i := l.issuer(j)
	yes := Yes{Directory: l.directory, Terms: pebbleTerms}
	wild := "*." + gate
	key := newKey(t)
	csr := requestFor(t, key, wild)

	_, err := i.Issue(ctx, Order{Which: Places, Name: gate, Request: csr, Yes: yes}, nil)
	asFailure(t, err, StageAccount, ReasonNoAccount)
	dir, err := i.CA.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range postsTo(t, i, dir.RegURL) {
		if p["onlyReturnExisting"] != true {
			t.Errorf("the web places' order asked for an account: %v", p)
		}
	}
	if c := l.desec.Changes(); len(c) != 0 || i.Account() != "" || len(postsTo(t, i, dir.OrderURL)) != 0 {
		t.Fatalf("with no account, deSEC took %+v and the CA an order or an account %q", c, i.Account())
	}

	if _, err := i.Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: yes}, nil); err != nil {
		t.Fatal(err)
	}
	// Either certificate's request is refused in the other's order, before
	// the CA hears of it.
	for what, o := range map[string]Order{
		"the wildcard's request in the pages' order": {Which: Pages, Name: gate, Request: csr, Yes: yes},
		"the pages' request in the web places'":      {Which: Places, Name: gate, Request: request(t, newKey(t), nil), Yes: yes},
	} {
		if _, err := i.Issue(ctx, o, nil); err == nil {
			t.Errorf("%s: gave a certificate", what)
		} else {
			asFailure(t, err, StageRequest, ReasonRequest)
		}
	}
	if n := len(postsTo(t, i, dir.OrderURL)); n != 1 {
		t.Fatalf("%d orders posted", n)
	}

	var stages []Stage
	chain, err := i.Issue(ctx, Order{Which: Places, Name: gate, Request: csr, Yes: yes}, func(s Stage) { stages = append(stages, s) })
	if err != nil {
		t.Fatalf("the web places': %v (%v)", err, errors.Unwrap(err))
	}
	if !slices.Equal(stages, wholeOrder) {
		t.Errorf("stages %v", stages)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.DNSNames, []string{wild}) || !key.PublicKey.Equal(leaf.PublicKey) ||
		leaf.VerifyHostname(gate) == nil || leaf.VerifyHostname("wiki."+gate) != nil {
		t.Errorf("the leaf names %v, or holds another key", leaf.DNSNames)
	}
	orders := postsTo(t, i, dir.OrderURL)
	if ids, _ := json.Marshal(orders[len(orders)-1]["identifiers"]); string(ids) != `[{"type":"dns","value":"`+wild+`"}]` ||
		orders[len(orders)-1]["profile"] != string(Profile) {
		t.Errorf("the order asked for %s with the profile %v", ids, orders[len(orders)-1]["profile"])
	}
	changes := l.desec.Changes()
	if len(changes) != 4 {
		t.Fatalf("deSEC took %+v", changes)
	}
	for n, c := range changes {
		if want := 1 - n%2; c.Zone != "borte.test" || c.Sub != "_acme-challenge.gate" || len(c.Records) != want {
			t.Errorf("change %d: %+v", n, c)
		}
	}
	if v := l.txtAt("_acme-challenge." + gate); len(v) != 0 {
		t.Errorf("the record stayed: %q", v)
	}
	if recs, _ := j.Load(); len(recs) != 0 {
		t.Errorf("notes stayed: %v", recs)
	}
}

func TestLabIssuesThroughACNAMEIntoAZoneOfItsOwn(t *testing.T) {
	ctx := context.Background()
	// The token's only zone is a small one; the organisation's own zone
	// holds one CNAME into it, and no token for it exists.
	l := newLab(t, "acme-zone.test")
	if err := l.manageDNS("set-cname", map[string]string{"host": "_acme-challenge.gate.company.test.", "target": "gate.acme-zone.test."}); err != nil {
		t.Fatal(err)
	}
	const name = "gate.company.test"
	chain, err := l.issuer(&memJournal{}).Issue(ctx, Order{Which: Pages, Name: name, Request: requestFor(t, newKey(t), name), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if leaf, _ := x509.ParseCertificate(chain[0]); leaf == nil || !slices.Equal(leaf.DNSNames, []string{name}) {
		t.Errorf("the leaf: %v", leaf)
	}
	for _, c := range l.desec.Changes() {
		if c.Zone != "acme-zone.test" || c.Sub != "gate" {
			t.Errorf("a change outside the small zone: %+v", c)
		}
	}
	if len(l.desec.Changes()) != 2 {
		t.Errorf("changes: %+v", l.desec.Changes())
	}
}

func TestLabStopsWhenTheRecordNeverAppears(t *testing.T) {
	l := newLab(t, "borte.test")
	l.setMute(true)
	i := l.issuer(&memJournal{})
	i.Patience = 2 * time.Second
	_, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil)
	asFailure(t, err, StageVisible, ReasonNotVisible)
	if r := l.desec.Records("borte.test", "_acme-challenge.gate"); r != nil {
		t.Errorf("the record stayed at deSEC: %q", r)
	}
}

func TestLabStopsWhenTheCARefusesTheName(t *testing.T) {
	l := newLab(t, "borte.test")
	_, err := l.issuer(&memJournal{}).Issue(context.Background(), Order{Which: Pages, Name: refusedName, Request: requestFor(t, newKey(t), refusedName), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil)
	asFailure(t, err, StageOrder, ReasonCAName)
	if c := l.desec.Changes(); len(c) != 0 {
		t.Errorf("deSEC took %+v", c)
	}
}

func TestLabRefusesATokenThatCanManageTokens(t *testing.T) {
	l := newLab(t, "borte.test")
	l.desec.Power = true
	_, err := l.issuer(&memJournal{}).Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil)
	asFailure(t, err, StageToken, ReasonTokenPower)
	if c := l.desec.Changes(); len(c) != 0 {
		t.Errorf("deSEC took %+v", c)
	}
}

// TestLabRefusesATokenThatMayWriteMoreThanTheRecord: a token deSEC's web
// pages made, with no policies, may write every record set; one with a
// wrong ID cannot be checked. Either stops once the zone is found, before
// any record is written or noted.
func TestLabRefusesATokenThatMayWriteMoreThanTheRecord(t *testing.T) {
	ctx := context.Background()
	order := func(l *lab) (*memJournal, error) {
		j := &memJournal{}
		_, err := l.issuer(j).Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil)
		return j, err
	}
	l := newLab(t, "borte.test")
	l.desec.SetPolicies(nil)
	j, err := order(l)
	asFailure(t, err, StageFind, ReasonTokenWide)
	if c := l.desec.Changes(); len(c) != 0 || len(j.recs) != 0 {
		t.Errorf("deSEC took %+v; noted %v", c, j.recs)
	}
	l.desec.SetPolicies(desectest.Narrow("borte.test", "_acme-challenge.www"))
	_, err = order(l)
	asFailure(t, err, StageFind, ReasonTokenWide)
	l.desec.SetPolicies(desectest.Narrow("borte.test", "_acme-challenge.gate"))
	l.desec.SetID("00000000-0000-4000-8000-000000000000")
	_, err = order(l)
	asFailure(t, err, StageFind, ReasonTokenID)
	if c := l.desec.Changes(); len(c) != 0 {
		t.Errorf("deSEC took %+v", c)
	}
}

func TestLabMakesAnAccountOnlyUnderTheTermsRootAgreedTo(t *testing.T) {
	ctx := context.Background()
	l := newLab(t, "borte.test")
	i := l.issuer(&memJournal{})
	for _, terms := range []string{"https://letsencrypt.test/an-older-agreement.pdf", ""} {
		_, err := i.Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: l.directory, Terms: terms}}, nil)
		asFailure(t, err, StageAccount, ReasonCATerms)
	}
	if i.Account() != "" {
		t.Errorf("an account is known: %s", i.Account())
	}
	if _, err := i.CA.GetReg(ctx, ""); !errors.Is(err, acme.ErrNoAccount) {
		t.Errorf("an account was made: %v", err)
	}
	// Only looking for an existing account was posted: no request to make
	// one, which would have said no to the CA's terms.
	dir, err := i.CA.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range postsTo(t, i, dir.RegURL) {
		if p["onlyReturnExisting"] != true {
			t.Errorf("an account was asked for under other terms: %v", p)
		}
	}
	if _, err := i.Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil); err != nil {
		t.Errorf("with the CA's terms: %v", err)
	}
	if !ValidAddress(i.Account()) {
		t.Errorf("the account made is not known: %q", i.Account())
	}
}

func TestLabWritesNoRecordWithoutItsNote(t *testing.T) {
	l := newLab(t, "borte.test")
	_, err := l.issuer(&memJournal{saveErr: errors.New("disk full")}).Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil)
	asFailure(t, err, StageWrite, ReasonJournal)
	if c := l.desec.Changes(); len(c) != 0 {
		t.Errorf("deSEC took %+v", c)
	}
}

func TestLabRenewalFollowsTheCAsWindow(t *testing.T) {
	ctx := context.Background()
	l := newLab(t, "borte.test")
	i := l.issuer(&memJournal{})
	chain, err := i.Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: l.directory, Terms: pebbleTerms}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	// Pebble suggests a two-day window around two thirds of the life, and
	// asks again in six hours.
	now := time.Now()
	r := i.Renewal(ctx, HeldOf(leaf))
	mid := HeldOf(leaf).TwoThirds()
	if !r.FromCA || r.At.Before(mid.Add(-25*time.Hour)) || r.At.After(mid.Add(25*time.Hour)) {
		t.Errorf("renewal %+v, two thirds at %v", r, mid)
	}
	if d := r.Ask.Sub(now); d < 6*time.Hour-time.Minute || d > 6*time.Hour+time.Minute {
		t.Errorf("asked again in %v", d)
	}

	// The CA asking for early renewal, as before a revocation: now.
	past := window(now.Add(-2*time.Hour), now.Add(-time.Hour))
	l.setRenewalInfo(chain[0], past)
	if r := i.Renewal(ctx, HeldOf(leaf)); !r.FromCA || r.At.After(time.Now()) {
		t.Errorf("an early renewal: %+v", r)
	}
	// An answer that cannot be read keeps the time chosen last.
	l.setRenewalInfo(chain[0], "{")
	if again := i.Renewal(ctx, HeldOf(leaf)); again.At.After(time.Now()) || time.Until(again.Ask) < AskAfterError-time.Minute {
		t.Errorf("after an unreadable answer: %+v", again)
	}
}

// setRenewalInfo makes Pebble answer anything about one certificate.
func (l *lab) setRenewalInfo(der []byte, answer string) {
	body, _ := json.Marshal(map[string]string{
		"Certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"ARIResponse": answer,
	})
	resp, err := HTTPClient(l.roots).Post(l.manage+"/set-renewal-info/", "application/json", bytes.NewReader(body))
	if err != nil {
		l.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		l.t.Fatalf("set-renewal-info: %d", resp.StatusCode)
	}
}

// fileJournal is a Journal in a file, as borte-certd keeps it.
type fileJournal string

func (f fileJournal) Load() ([]Record, error) {
	b, err := os.ReadFile(string(f))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r []Record
	return r, json.Unmarshal(b, &r)
}

func (f fileJournal) Save(r []Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return os.WriteFile(string(f), b, 0o600)
}

// childConfig is what the crashing child needs to run an order.
type childConfig struct {
	Directory string
	Roots     []byte
	Endpoint  string
	DeSECRoot []byte
	DNS       string
	Journal   string
}

func TestLabRemovesTheRecordACrashLeft(t *testing.T) {
	l := newLab(t, "borte.test")
	// The fake holds its answer to the child's write until the child is
	// dead, so the child dies after the record is written and before it
	// could remove it.
	written, dead := make(chan struct{}), make(chan struct{})
	var once sync.Once
	mirror := l.desec.Changed
	l.desec.Changed = func(c desectest.Change) error {
		err := mirror(c)
		if len(c.Records) > 0 {
			once.Do(func() {
				close(written)
				select {
				case <-dead:
				case <-time.After(30 * time.Second):
				}
			})
		}
		return err
	}
	dir := t.TempDir()
	cfg := childConfig{
		Directory: l.directory,
		Roots:     l.rootsPEM,
		Endpoint:  l.desec.Endpoint(),
		DeSECRoot: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.desec.Server().Certificate().Raw}),
		DNS:       l.dns.String(),
		Journal:   filepath.Join(dir, "journal.json"),
	}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "child.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^$")
	child.Env = append(os.Environ(), "BORTE_LAB_CHILD="+filepath.Join(dir, "child.json"))
	var out syncBuffer
	child.Stdout, child.Stderr = &out, &out
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-written:
	case <-time.After(30 * time.Second):
		_ = child.Process.Kill()
		_ = child.Wait()
		t.Fatalf("the child never wrote the record:\n%s", out.String())
	}
	// The crash: the child dies between writing the record and removing it.
	_ = child.Process.Kill()
	_ = child.Wait()
	close(dead)
	for start := time.Now(); len(l.desec.Records("borte.test", "_acme-challenge.gate")) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatalf("after the crash deSEC holds %q", l.desec.Records("borte.test", "_acme-challenge.gate"))
		}
	}
	j := fileJournal(cfg.Journal)
	if recs, _ := j.Load(); len(recs) != 1 {
		t.Fatalf("after the crash the notes are %v", recs)
	}
	// borte-certd starts again.
	if err := l.issuer(j).Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := l.desec.Records("borte.test", "_acme-challenge.gate"); r != nil {
		t.Errorf("the record stayed: %q", r)
	}
	if v := l.txtAt("_acme-challenge." + gate); len(v) != 0 {
		t.Errorf("DNS still holds %q", v)
	}
	if recs, _ := j.Load(); len(recs) != 0 {
		t.Errorf("notes stayed: %v", recs)
	}
}

// labChild runs one order that the test kills before it ends.
// labChallenge is where the challenge record lives in each lab zone.
var labChallenge = map[string]string{"borte.test": "_acme-challenge.gate", "acme-zone.test": "gate"}

func labChild(config string) int {
	b, err := os.ReadFile(config) // #nosec G304 -- the test's own file.
	if err != nil {
		return 2
	}
	var cfg childConfig
	if json.Unmarshal(b, &cfg) != nil {
		return 2
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cfg.Roots)
	desecRoots := x509.NewCertPool()
	desecRoots.AppendCertsFromPEM(cfg.DeSECRoot)
	p, err := desec.NewAt(cfg.Endpoint, labTokenID, labToken, HTTPClient(desecRoots))
	if err != nil {
		return 2
	}
	server := netip.MustParseAddrPort(cfg.DNS)
	r, err := NewResolvers([]netip.AddrPort{server})
	if err != nil {
		return 2
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return 2
	}
	i := &Issuer{
		CA:       &acme.Client{Key: key, DirectoryURL: cfg.Directory, HTTPClient: HTTPClient(roots)},
		Provider: p,
		DNS:      labDNS{Resolvers: r, server: server},
		Journal:  fileJournal(cfg.Journal),
		Poll:     time.Hour, // stays in the wait until it is killed
		Patience: time.Hour,
	}
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return 2
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{gate}}, csrKey)
	if err != nil {
		return 2
	}
	_, err = i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: csr, Yes: Yes{Directory: cfg.Directory, Terms: pebbleTerms}}, nil)
	fmt.Fprintln(os.Stderr, "the child's order ended:", err)
	return 1
}
