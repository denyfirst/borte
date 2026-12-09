package desec

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/desec/desectest"
)

const token = "k2c8Xq0pRZl1N4vWj7sTyE9hBfMd"

// id is the token's ID.
const id = "3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3d"

// value is an ACME DNS-01 value: 43 characters of base64url.
const value = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"

func newFake(t *testing.T, zones ...string) (*desectest.Fake, *Client) {
	t.Helper()
	f := desectest.Start(t, &desectest.Fake{Token: token, ID: id, Zones: zones})
	c, err := NewAt(f.Endpoint(), id, token, f.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return f, c
}

func TestCheckRefusesATokenThatCanManageTokens(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "example.org")
	if err := c.Check(ctx); err != nil {
		t.Errorf("a token that cannot manage tokens: %v", err)
	}
	f.Power = true
	if err := c.Check(ctx); !errors.Is(err, ErrTokenPower) {
		t.Errorf("a token that can manage tokens: %v", err)
	}
	wrong, err := NewAt(f.Endpoint(), id, token+"x", f.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.Check(ctx); !errors.Is(err, ErrToken) {
		t.Errorf("a wrong token: %v", err)
	}
	f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(http.StatusBadGateway); return true }
	if err := c.Check(ctx); !errors.Is(err, ErrDown) {
		t.Errorf("deSEC failing: %v", err)
	}
	f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(http.StatusNotFound); return true }
	if err := c.Check(ctx); !errors.Is(err, ErrAnswer) {
		t.Errorf("an answer no token gets: %v", err)
	}
}

func TestZoneIsTheTokensZoneThatHoldsTheName(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "example.org", "acme.dedyn.io")
	for name, want := range map[string]string{
		"_acme-challenge.gate.example.org": "example.org",
		"gate.acme.dedyn.io":               "acme.dedyn.io",
		"acme.dedyn.io":                    "acme.dedyn.io",
	} {
		if z, err := c.Zone(ctx, name); err != nil || z != want {
			t.Errorf("Zone(%q) = %q, %v", name, z, err)
		}
	}
	if _, err := c.Zone(ctx, "_acme-challenge.gate.example.com"); !errors.Is(err, ErrNoZone) {
		t.Errorf("a name in no zone of the token: %v", err)
	}
	for _, name := range []string{"Gate.example.org", "gate.example.org.", "x/../y.example.org", "gate"} {
		if _, err := c.Zone(ctx, name); !errors.Is(err, ErrInput) {
			t.Errorf("Zone(%q) asked deSEC: %v", name, err)
		}
	}
	// deSEC answering with a zone that does not hold the name, or two, is
	// not believed.
	for _, body := range []string{
		`[{"name":"example.com"}]`,
		`[{"name":"ample.org"}]`,
		`[{"name":"example.org"},{"name":"org"}]`,
		`[{"name":"../example.org"}]`,
		`{"name":"example.org"}`,
		`[`,
	} {
		f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
			return true
		}
		if z, err := c.Zone(ctx, "_acme-challenge.gate.example.org"); !errors.Is(err, ErrAnswer) {
			t.Errorf("deSEC answered %s and the client took %q (%v)", body, z, err)
		}
	}
}

func TestAddAndRemoveTouchOnlyTheirOwnValue(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "example.org", "acme.dedyn.io")
	const name, sub = "_acme-challenge.gate.example.org", "_acme-challenge.gate"
	f.Put("example.org", sub, `"someone else's"`)

	if err := c.Add(ctx, "example.org", name, value); err != nil {
		t.Fatal(err)
	}
	if got := f.Records("example.org", sub); !slices.Equal(got, []string{`"someone else's"`, `"` + value + `"`}) {
		t.Errorf("after Add: %q", got)
	}
	if err := c.Add(ctx, "example.org", name, value); err != nil || len(f.Changes()) != 1 {
		t.Errorf("adding a value already there wrote again (%v, %d changes)", err, len(f.Changes()))
	}
	if err := c.Remove(ctx, "example.org", name, value); err != nil {
		t.Fatal(err)
	}
	if got := f.Records("example.org", sub); !slices.Equal(got, []string{`"someone else's"`}) {
		t.Errorf("after Remove: %q", got)
	}
	if err := c.Remove(ctx, "example.org", name, value); err != nil || len(f.Changes()) != 2 {
		t.Errorf("removing a value not there wrote (%v, %d changes)", err, len(f.Changes()))
	}

	// A new set gets the zone's shortest TTL and goes with its last value,
	// at the zone's apex too.
	for _, n := range []string{"gate.acme.dedyn.io", "acme.dedyn.io"} {
		s, _ := strings.CutSuffix(strings.TrimSuffix(n, "acme.dedyn.io"), ".")
		if err := c.Add(ctx, "acme.dedyn.io", n, value); err != nil {
			t.Fatal(err)
		}
		if got := f.Records("acme.dedyn.io", s); !slices.Equal(got, []string{`"` + value + `"`}) {
			t.Errorf("%s after Add: %q", n, got)
		}
		if err := c.Remove(ctx, "acme.dedyn.io", n, value); err != nil {
			t.Fatal(err)
		}
		if got := f.Records("acme.dedyn.io", s); got != nil {
			t.Errorf("%s after Remove: %q", n, got)
		}
	}
	last := f.Changes()[len(f.Changes())-1]
	if last.Sub != "" || len(last.Records) != 0 {
		t.Errorf("the apex set was not removed: %+v", last)
	}
}

func TestNothingIsSentForAnInvalidZoneNameOrValue(t *testing.T) {
	ctx := context.Background()
	var asked atomic.Int32
	f, c := newFake(t, "example.org")
	f.Interfere = func(http.ResponseWriter, *http.Request) bool { asked.Add(1); return false }
	for _, v := range []string{"", `a"b`, "a b", "a\nb", "a\\b", strings.Repeat("a", 256), "ä"} {
		if err := c.Add(ctx, "example.org", "_acme-challenge.example.org", v); !errors.Is(err, ErrInput) {
			t.Errorf("Add(%q): %v", v, err)
		}
	}
	for _, zn := range [][2]string{
		{"example.org", "_acme-challenge.example.com"},
		{"example.org", "_acme-challenge.badexample.org"},
		{"example.org/", "x.example.org"},
		{"Example.org", "x.example.org"},
		{"example.org", "x.example.org/rrsets"},
		{"org", "example.org?x=1"},
	} {
		if err := c.Add(ctx, zn[0], zn[1], value); !errors.Is(err, ErrInput) {
			t.Errorf("Add in %q of %q: %v", zn[0], zn[1], err)
		}
		if err := c.Remove(ctx, zn[0], zn[1], value); !errors.Is(err, ErrInput) {
			t.Errorf("Remove in %q of %q: %v", zn[0], zn[1], err)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("deSEC was asked %d times", n)
	}
}

func TestNewTakesOnlyHTTPSAndATokenThatFitsItsHeader(t *testing.T) {
	hc := &http.Client{}
	for _, e := range []string{
		"http://desec.io/api/v1/",
		"https://desec.io/api/v1",
		"https://user:pass@desec.io/api/v1/",
		"https://desec.io/api/v1/?x=1",
		"https:///api/v1/",
		"desec.io/api/v1/",
	} {
		if _, err := NewAt(e, id, token, hc); !errors.Is(err, ErrInput) {
			t.Errorf("NewAt(%q) took it", e)
		}
	}
	for _, tok := range []string{"", "a b", "a\r\nX-Evil: 1", "ä", strings.Repeat("a", MaxToken+1), "\x7f"} {
		if _, err := New(id, tok, hc); !errors.Is(err, ErrInput) {
			t.Errorf("New(%q) took it", tok)
		}
	}
	if _, err := New(id, token, nil); !errors.Is(err, ErrInput) {
		t.Error("New took no HTTP client")
	}
	c, err := New(id, token, hc)
	if err != nil || c.endpoint.String() != Endpoint {
		t.Errorf("New: %v, %v", c, err)
	}
	if hc.CheckRedirect != nil {
		t.Error("New changed the caller's client")
	}
}

func TestTheClientFollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer other.Close()
	f, c := newFake(t, "example.org")
	f.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
		return true
	}
	if err := c.Check(context.Background()); !errors.Is(err, ErrAnswer) {
		t.Errorf("a redirect: %v", err)
	}
	if elsewhere.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

func TestTheClientWaitsAsDeSECAsksButNotLong(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "example.org")
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	busy := 0
	f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
		if busy == 0 {
			return false
		}
		busy--
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	busy = 2
	if err := c.Check(ctx); err != nil || !slices.Equal(waits, []time.Duration{2 * time.Second, 2 * time.Second}) {
		t.Errorf("after two waits: %v, waited %v", err, waits)
	}
	busy, waits = 5, nil
	if err := c.Check(ctx); !errors.Is(err, ErrBusy) || len(waits) != tries-1 {
		t.Errorf("deSEC busy on every try: %v, waited %v", err, waits)
	}
	for _, after := range []string{"31", "-1", "soon", "", "1e3"} {
		waits = nil
		f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Retry-After", after)
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		if err := c.Check(ctx); !errors.Is(err, ErrBusy) || waits != nil {
			t.Errorf("Retry-After %q: %v, waited %v", after, err, waits)
		}
	}
	// A context that ends during the wait ends the request.
	f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	c.sleep = sleep
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := c.Check(cctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a context that ended during the wait: %v", err)
	}
}

func TestAnswersThatCannotBeTrustedAreRefused(t *testing.T) {
	ctx := context.Background()
	const sub = "_acme-challenge"
	for _, c := range []struct {
		what   string
		status int
		body   string
	}{
		{"too long", http.StatusOK, `{"subname":"_acme-challenge","type":"TXT","ttl":3600,"records":["` + strings.Repeat("a", maxAnswer) + `"]}`},
		{"not JSON", http.StatusOK, `{`},
		{"another set", http.StatusOK, `{"subname":"www","type":"TXT","ttl":3600,"records":["\"x\""]}`},
		{"another type", http.StatusOK, `{"subname":"_acme-challenge","type":"A","ttl":3600,"records":["192.0.2.1"]}`},
		{"no TTL", http.StatusOK, `{"subname":"_acme-challenge","type":"TXT","records":["\"x\""]}`},
		{"no records", http.StatusOK, `{"subname":"_acme-challenge","type":"TXT","ttl":3600,"records":[]}`},
		{"a status no one expects", http.StatusTeapot, ``},
		{"a refusal", http.StatusBadRequest, `{"detail":"x"}`},
		{"a failure", http.StatusInternalServerError, ``},
	} {
		f, cl := newFake(t, "example.org")
		f.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/rrsets/") {
				return false
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
			return true
		}
		err := cl.Add(ctx, "example.org", sub+".example.org", value)
		if err == nil || len(f.Changes()) != 0 {
			t.Errorf("%s: Add went on (%v)", c.what, err)
		}
	}
}

func TestNoRequestLeavesTheAPI(t *testing.T) {
	f, c := newFake(t, "example.org")
	var reached atomic.Int32
	f.Interfere = func(http.ResponseWriter, *http.Request) bool { reached.Add(1); return false }
	for _, path := range []string{
		"domains/../auth/tokens/", "domains/./", "domains//rrsets/", "../", "/domains/",
		"domains/example.org/rrsets/%2e%2e/TXT/", "domains/example.org/?x=1/", "domains/a#b/",
		`domains\..\`, "domains/example.org", "",
	} {
		if _, err := c.do(context.Background(), http.MethodGet, path, nil, nil); !errors.Is(err, ErrInput) {
			t.Errorf("%q: %v", path, err)
		}
	}
	if reached.Load() != 0 {
		t.Errorf("%d requests reached deSEC", reached.Load())
	}
	if !belowEndpoint("domains/example.org/rrsets/_acme-challenge.gate/TXT/") || !belowEndpoint("auth/tokens/") {
		t.Error("a path the client builds was refused")
	}
}

func TestAZoneAnswerThatCannotBeTrustedIsRefused(t *testing.T) {
	ctx := context.Background()
	for what, body := range map[string]string{
		"no shortest TTL":    `{"name":"example.org","minimum_ttl":0}`,
		"a TTL too long":     `{"name":"example.org","minimum_ttl":86401}`,
		"another zone":       `{"name":"example.net","minimum_ttl":3600}`,
		"not JSON":           `{`,
		"no TTL said at all": `{"name":"example.org"}`,
	} {
		f, c := newFake(t, "example.org")
		f.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/domains/example.org/") {
				return false
			}
			_, _ = w.Write([]byte(body))
			return true
		}
		if err := c.Add(ctx, "example.org", "_acme-challenge.example.org", value); !errors.Is(err, ErrAnswer) || len(f.Changes()) != 0 {
			t.Errorf("%s: Add went on (%v)", what, err)
		}
	}
}

func TestEachRefusalHasItsOwnError(t *testing.T) {
	ctx := context.Background()
	for status, want := range map[int]error{
		http.StatusUnauthorized:        ErrToken,
		http.StatusForbidden:           ErrToken,
		http.StatusBadRequest:          ErrRefused,
		http.StatusNotFound:            ErrNoZone,
		http.StatusTooManyRequests:     ErrBusy,
		http.StatusInternalServerError: ErrDown,
		http.StatusTeapot:              ErrAnswer,
	} {
		f, c := newFake(t, "example.org")
		f.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodPatch {
				return false
			}
			w.WriteHeader(status)
			return true
		}
		if err := c.Add(ctx, "example.org", "_acme-challenge.example.org", value); !errors.Is(err, want) {
			t.Errorf("%d: %v, want %v", status, err, want)
		}
	}
}

func TestNoErrorHoldsTheTokenOrDeSECsWords(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "example.org")
	const words = "the detail deSEC wrote"
	var errs []error
	for _, status := range []int{400, 401, 403, 404, 429, 500, 503} {
		f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"detail":"` + words + `"}`))
			return true
		}
		if status != http.StatusForbidden { // the answer a token without power gets
			errs = append(errs, c.Check(ctx))
		}
		errs = append(errs, c.Add(ctx, "example.org", "_acme-challenge.example.org", value))
		_, err := c.Zone(ctx, "_acme-challenge.example.org")
		errs = append(errs, err)
	}
	f.Server().Close()
	errs = append(errs, c.Check(ctx))
	for _, err := range errs {
		if err == nil {
			t.Error("a failure gave no error")
			continue
		}
		if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), words) {
			t.Errorf("an error holds the token or deSEC's words: %v", err)
		}
	}
}
