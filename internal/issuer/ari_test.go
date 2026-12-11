package issuer

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestCertIDIsTheOneRFC9773Names(t *testing.T) {
	// The example in RFC 9773, section 4.1.
	aki, err := base64.RawURLEncoding.DecodeString("aYhba4dGQEHhs3uEe6CuLN4ByNQ")
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{AuthorityKeyId: aki, SerialNumber: big.NewInt(0x87654321)}
	if id, err := CertID(leaf); err != nil || id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Errorf("CertID = %q, %v", id, err)
	}
	// A serial whose first byte has its high bit clear gets no zero byte.
	leaf.SerialNumber = big.NewInt(0x01020304)
	if id, _ := CertID(leaf); !strings.HasSuffix(id, ".AQIDBA") {
		t.Errorf("CertID = %q", id)
	}
	for what, c := range map[string]*x509.Certificate{
		"no key identifier": {SerialNumber: big.NewInt(1)},
		"no serial":         {AuthorityKeyId: aki},
		"a negative serial": {AuthorityKeyId: aki, SerialNumber: big.NewInt(-1)},
	} {
		if _, err := CertID(c); err == nil {
			t.Errorf("%s: an identifier", what)
		}
	}
}

func TestReadWindowTakesOnlyAWindowThatEndsAfterItStarts(t *testing.T) {
	w, err := ReadWindow([]byte(`{"suggestedWindow":{"start":"2027-01-02T03:04:05Z","end":"2027-01-03T03:04:05+01:00"},"explanationURL":"https://ca.test/why"}`))
	if err != nil || !w.Start.Equal(time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)) || !w.End.Equal(time.Date(2027, 1, 3, 2, 4, 5, 0, time.UTC)) {
		t.Errorf("ReadWindow = %v, %v", w, err)
	}
	for _, body := range []string{
		`{"suggestedWindow":{"start":"2027-01-02T03:04:05Z","end":"2027-01-02T03:04:05Z"}}`,
		`{"suggestedWindow":{"start":"2027-01-03T03:04:05Z","end":"2027-01-02T03:04:05Z"}}`,
		`{"suggestedWindow":{"start":"2027-01-02","end":"2027-01-03"}}`,
		`{"suggestedWindow":{"start":"2027-01-02T03:04:05Z"}}`,
		`{"suggestedWindow":null}`,
		`{}`,
		`[`,
		``,
		`{"suggestedWindow":{"start":"2027-01-02T03:04:05Z","end":"2027-01-03T03:04:05Z"}}` + strings.Repeat(" ", maxInfo),
	} {
		if w, err := ReadWindow([]byte(body)); err == nil {
			t.Errorf("ReadWindow(%.60q) = %v", body, w)
		}
	}
}

// FuzzReadWindow holds, for any bytes: ReadWindow never panics, and a
// window it gives ends after it starts.
func FuzzReadWindow(f *testing.F) {
	f.Add([]byte(`{"suggestedWindow":{"start":"2027-01-02T03:04:05Z","end":"2027-01-03T03:04:05Z"}}`))
	f.Add([]byte(`{"suggestedWindow":{"start":"2027-01-03T03:04:05Z","end":"2027-01-02T03:04:05Z"}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		w, err := ReadWindow(body)
		if err == nil && !w.End.After(w.Start) {
			t.Fatalf("took %v", w)
		}
	})
}

func TestAskAgainIsBoundedToAnHourAndADay(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"21600":                         6 * time.Hour,
		" 7200 ":                        2 * time.Hour,
		"60":                            MinAsk,
		"0":                             MinAsk,
		"999999":                        MaxAsk,
		"Sun, 06 Dec 2026 15:00:00 GMT": 3 * time.Hour,
		"Sun, 06 Dec 2026 11:00:00 GMT": MinAsk,
	} {
		if got, ok := askAgain(v, now); !ok || got != want {
			t.Errorf("askAgain(%q) = %v, %v", v, got, ok)
		}
	}
	for _, v := range []string{"", "-1", "1.5", "soon", "99999999999"} {
		if got, ok := askAgain(v, now); ok {
			t.Errorf("askAgain(%q) = %v", v, got)
		}
	}
}

// ariCA is a CA's directory and renewal information.
type ariCA struct {
	srv       *httptest.Server
	mu        sync.Mutex
	noARI     bool
	status    int
	body      string
	retry     string
	asked     atomic.Int32
	dirAsked  atomic.Int32
	lastAsked string
}

func newARICA(t *testing.T) *ariCA {
	c := &ariCA{status: http.StatusOK, retry: "21600"}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		switch {
		case r.URL.Path == "/dir":
			c.dirAsked.Add(1)
			dir := map[string]any{"newNonce": c.srv.URL + "/nonce"}
			if !c.noARI {
				dir["renewalInfo"] = c.srv.URL + "/ari/"
			}
			_ = json.NewEncoder(w).Encode(dir)
		case strings.HasPrefix(r.URL.Path, "/ari/"):
			c.asked.Add(1)
			c.lastAsked = strings.TrimPrefix(r.URL.Path, "/ari/")
			if c.retry != "" {
				w.Header().Set("Retry-After", c.retry)
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *ariCA) set(f func(*ariCA)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c)
}

func window(start, end time.Time) string {
	return `{"suggestedWindow":{"start":"` + start.Format(time.RFC3339) + `","end":"` + end.Format(time.RFC3339) + `"}}`
}

func TestRenewalFollowsTheCAsWindowAndFallsBackToTwoThirds(t *testing.T) {
	ctx := context.Background()
	ca := newARICA(t)
	now := time.Now().UTC().Truncate(time.Second)
	key := newKey(t)
	issuerCert, issuerKey := testCA(t)
	leaf := issue(t, key.Public(), issuerCert, issuerKey, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = now.Add(-15*24*time.Hour), now.Add(30*24*time.Hour)
	})
	draws := 0
	i := &Issuer{
		CA:     &acme.Client{DirectoryURL: ca.srv.URL + "/dir", HTTPClient: ca.srv.Client()},
		now:    func() time.Time { return now },
		random: func(n int64) int64 { draws++; return n / 4 },
	}
	start, end := now.Add(10*24*time.Hour), now.Add(12*24*time.Hour)
	ca.set(func(c *ariCA) { c.body = window(start, end) })

	r := i.Renewal(ctx, HeldOf(leaf))
	if want := start.Add(12 * time.Hour); !r.At.Equal(want) || !r.Ask.Equal(now.Add(6*time.Hour)) || !r.FromCA {
		t.Errorf("in the window: %+v, want At %v", r, want)
	}
	if id, _ := CertID(leaf); ca.lastAsked != id {
		t.Errorf("the CA was asked about %q, not %q", ca.lastAsked, id)
	}
	// The same window keeps its time; the directory is read once.
	if again := i.Renewal(ctx, HeldOf(leaf)); !again.At.Equal(r.At) || draws != 1 || ca.dirAsked.Load() != 1 {
		t.Errorf("asked again: %+v after %d draws and %d directory reads", again, draws, ca.dirAsked.Load())
	}
	// A window already past means now; a CA asking too often is held to
	// an hour.
	ca.set(func(c *ariCA) { c.body, c.retry = window(now.Add(-2*time.Hour), now.Add(-time.Hour)), "5" })
	if r := i.Renewal(ctx, HeldOf(leaf)); r.At.After(now) || !r.Ask.Equal(now.Add(MinAsk)) || !r.FromCA {
		t.Errorf("a past window: %+v", r)
	}
	last := i.Renewal(ctx, HeldOf(leaf)).At

	// The CA failing keeps the last time chosen, and asks again in an hour.
	ca.set(func(c *ariCA) { c.status = http.StatusServiceUnavailable })
	if r := i.Renewal(ctx, HeldOf(leaf)); !r.At.Equal(last) || !r.Ask.Equal(now.Add(AskAfterOutage)) {
		t.Errorf("the CA failing: %+v", r)
	}
	// An answer that cannot be read is asked about again in six hours.
	ca.set(func(c *ariCA) { c.status, c.body = http.StatusOK, `{"suggestedWindow":{}}` })
	if r := i.Renewal(ctx, HeldOf(leaf)); !r.Ask.Equal(now.Add(AskAfterError)) {
		t.Errorf("an unreadable answer: %+v", r)
	}
	// A window without Retry-After is taken, and asked about in six hours.
	ca.set(func(c *ariCA) { c.body, c.retry = window(start, end), "" })
	if r := i.Renewal(ctx, HeldOf(leaf)); !r.FromCA || !r.Ask.Equal(now.Add(AskAfterError)) {
		t.Errorf("no Retry-After: %+v", r)
	}

	// Another certificate, with no word from the CA, renews at two thirds.
	other := issue(t, key.Public(), issuerCert, issuerKey, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = now.Add(-15*24*time.Hour), now.Add(30*24*time.Hour)
	})
	ca.set(func(c *ariCA) { c.status = http.StatusNotFound })
	if r := i.Renewal(ctx, HeldOf(other)); !r.At.Equal(now.Add(15*24*time.Hour)) || r.FromCA || !r.Ask.Equal(now.Add(AskAfterError)) {
		t.Errorf("no window for another certificate: %+v", r)
	}
	// A window that ends after the certificate is not taken.
	ca.set(func(c *ariCA) {
		c.status, c.body, c.retry = http.StatusOK, window(now.Add(40*24*time.Hour), now.Add(41*24*time.Hour)), "3600"
	})
	if r := i.Renewal(ctx, HeldOf(other)); r.FromCA {
		t.Errorf("a window after expiry: %+v", r)
	}
	// An expired certificate is renewed now, and the CA is not asked.
	expired := issue(t, key.Public(), issuerCert, issuerKey, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = now.Add(-50*24*time.Hour), now.Add(-time.Second)
	})
	before := ca.asked.Load()
	if r := i.Renewal(ctx, HeldOf(expired)); !r.At.Equal(now) || ca.asked.Load() != before {
		t.Errorf("an expired certificate: %+v", r)
	}

	// A CA with no renewal information: two thirds, asked about in a day.
	noARI := newARICA(t)
	noARI.set(func(c *ariCA) { c.noARI = true })
	j := &Issuer{CA: &acme.Client{DirectoryURL: noARI.srv.URL + "/dir", HTTPClient: noARI.srv.Client()}, now: func() time.Time { return now }}
	if r := j.Renewal(ctx, HeldOf(leaf)); !r.At.Equal(now.Add(15*24*time.Hour)) || r.FromCA || !r.Ask.Equal(now.Add(AskWithoutARI)) || noARI.asked.Load() != 0 {
		t.Errorf("no renewal information: %+v", r)
	}
	// A CA that cannot be reached: two thirds, asked again in an hour.
	gone := &Issuer{CA: &acme.Client{DirectoryURL: "https://127.0.0.1:1/dir", HTTPClient: HTTPClient(nil)}, now: func() time.Time { return now }}
	if r := gone.Renewal(ctx, HeldOf(other)); r.FromCA || !r.Ask.Equal(now.Add(AskAfterOutage)) {
		t.Errorf("the CA out of reach: %+v", r)
	}
}

func TestRenewalInfoIsTakenOnlyAsAPlainHTTPSAddress(t *testing.T) {
	for _, address := range []string{
		"http://ca.test/ari",
		"https://user@ca.test/ari",
		"https://ca.test/ari?x=1",
		"https://ca.test/ari#x",
		"https:ca.test",
		"/ari",
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"renewalInfo": address})
		}))
		i := &Issuer{CA: &acme.Client{DirectoryURL: srv.URL, HTTPClient: srv.Client()}}
		if got, err := i.renewalInfo(context.Background()); err == nil {
			t.Errorf("renewalInfo %q was taken as %q", address, got)
		}
		srv.Close()
	}
}

// The answer borted gets carries whole seconds alone, and a time from the
// clock, from a window or from two thirds of a life is rarely whole: such an
// answer was never sent, so borted never learned when to renew and never
// renewed (found on the lab VM, 11 December 2026). Renewal now rounds every
// way it answers: At down, never later than chosen; Ask up, never before
// the CA said.
func TestRenewalIsInWholeSecondsWhenNothingElseIs(t *testing.T) {
	ctx := context.Background()
	ca := newARICA(t)
	now := time.Unix(1_797_000_000, 987_654_321).UTC()
	key := newKey(t)
	issuerCert, issuerKey := testCA(t)
	// The live certificate's life under Let's Encrypt's tlsserver profile: 45
	// days less a second, which three does not divide.
	leaf := issue(t, key.Public(), issuerCert, issuerKey, func(c *x509.Certificate) {
		c.NotBefore = now.Truncate(time.Second).Add(-20 * 24 * time.Hour)
		c.NotAfter = c.NotBefore.Add(45*24*time.Hour - time.Second)
	})
	h := HeldOf(leaf)
	whole := func(what string, r, raw Renewal) {
		t.Helper()
		if !r.At.Equal(r.At.Truncate(time.Second)) || !r.Ask.Equal(r.Ask.Truncate(time.Second)) {
			t.Errorf("%s: %v and %v are not whole seconds", what, r.At, r.Ask)
		}
		if r.At.After(raw.At) || raw.At.Sub(r.At) >= time.Second || r.Ask.Before(raw.Ask) || r.Ask.Sub(raw.Ask) >= time.Second || r.FromCA != raw.FromCA {
			t.Errorf("%s: %+v from %+v", what, r, raw)
		}
	}
	i := &Issuer{
		CA:     &acme.Client{DirectoryURL: ca.srv.URL + "/dir", HTTPClient: ca.srv.Client()},
		now:    func() time.Time { return now },
		random: func(n int64) int64 { return n/4 + 123_456_789 },
	}
	start := now.Truncate(time.Second).Add(10 * 24 * time.Hour)
	ca.set(func(c *ariCA) { c.body, c.retry = window(start, start.Add(2*24*time.Hour)), "21600" })
	whole("in the CA's window", i.Renewal(ctx, h), Renewal{At: start.Add(12*time.Hour + 123_456_789), Ask: now.Add(6 * time.Hour), FromCA: true})
	ca.set(func(c *ariCA) { c.status = http.StatusServiceUnavailable })
	whole("the CA failing", i.Renewal(ctx, h), Renewal{At: start.Add(12*time.Hour + 123_456_789), Ask: now.Add(AskAfterOutage), FromCA: true})

	j := &Issuer{CA: &acme.Client{DirectoryURL: ca.srv.URL + "/dir", HTTPClient: ca.srv.Client()}, now: func() time.Time { return now }}
	whole("two thirds, the CA failing", j.Renewal(ctx, h), Renewal{At: h.TwoThirds(), Ask: now.Add(AskAfterOutage)})
	if h.TwoThirds().Equal(h.TwoThirds().Truncate(time.Second)) {
		t.Fatal("two thirds of this life is whole, so the case tests nothing")
	}
	noARI := newARICA(t)
	noARI.set(func(c *ariCA) { c.noARI = true })
	k := &Issuer{CA: &acme.Client{DirectoryURL: noARI.srv.URL + "/dir", HTTPClient: noARI.srv.Client()}, now: func() time.Time { return now }}
	whole("no renewal information", k.Renewal(ctx, h), Renewal{At: h.TwoThirds(), Ask: now.Add(AskWithoutARI)})
	expired := HeldOf(issue(t, key.Public(), issuerCert, issuerKey, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = now.Add(-50*24*time.Hour).Truncate(time.Second), now.Add(-time.Hour).Truncate(time.Second)
	}))
	whole("expired", k.Renewal(ctx, expired), Renewal{At: now, Ask: now.Add(AskAfterOutage)})
}

func TestWholeRoundsTheRenewalDownAndTheNextQuestionUp(t *testing.T) {
	at, ask := time.Unix(1_797_000_000, 0).UTC(), time.Unix(1_797_021_600, 0).UTC()
	for _, c := range []struct{ in, want Renewal }{
		{Renewal{At: at, Ask: ask, FromCA: true}, Renewal{At: at, Ask: ask, FromCA: true}},
		{Renewal{At: at.Add(999_999_999), Ask: ask.Add(1)}, Renewal{At: at, Ask: ask.Add(time.Second)}},
		{Renewal{At: at.Add(1), Ask: ask.Add(999_999_999), FromCA: true}, Renewal{At: at, Ask: ask.Add(time.Second), FromCA: true}},
	} {
		if got := c.in.Whole(); !got.At.Equal(c.want.At) || !got.Ask.Equal(c.want.Ask) || got.FromCA != c.want.FromCA {
			t.Errorf("Whole(%+v) = %+v, want %+v", c.in, got, c.want)
		}
	}
}
