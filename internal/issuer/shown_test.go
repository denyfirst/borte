package issuer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestValidTermsTakesOnlyWhatATerminalCanShow(t *testing.T) {
	for _, s := range []string{
		"https://letsencrypt.org/documents/LE-SA-v1.6-August-18-2025.pdf",
		"data:text/plain,Do%20what%20thou%20wilt",
		"https://x.test/" + strings.Repeat("a", MaxTerms-15),
	} {
		if !ValidTerms(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{
		"",
		"agreed",
		"/terms.pdf",
		"https://x.test/a b",
		"https://x.test/\x1b[2J",
		"https://x.test/\x7f",
		"https://x.test/é",
		"https://x.test/\n",
		"https://x.test/" + strings.Repeat("a", MaxTerms-14),
		"%zz:x",
	} {
		if ValidTerms(s) {
			t.Errorf("%q taken", s)
		}
	}
}

func TestValidAddressTakesOnlyAPlainHTTPSAddress(t *testing.T) {
	for _, s := range []string{
		"https://acme-v02.api.letsencrypt.org/acme/acct/2741865306",
		"https://localhost:14000/my-account/1",
		"https://x.test/" + strings.Repeat("a", MaxAddress-15),
	} {
		if !ValidAddress(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{
		"",
		"http://acme.test/acct/1",
		"https:///acct/1",
		"https://user@acme.test/acct/1",
		"https://acme.test/acct/1#x",
		"https://acme.test/acct/ 1",
		"https://acme.test/acct/\x1b",
		"data:text/plain,x",
		"https://x.test/" + strings.Repeat("a", MaxAddress-14),
	} {
		if ValidAddress(s) {
			t.Errorf("%q taken", s)
		}
	}
}

func TestValidCertIDTakesOnlyCertIDsForm(t *testing.T) {
	for _, id := range []string{"aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", "AQ.AQ", "AQID.BA"} {
		if !ValidCertID(id) {
			t.Errorf("%q refused", id)
		}
	}
	for _, id := range []string{
		"",
		".",
		"AQ.",
		".AQ",
		"AQ",
		"AQ.AQ.AQ",
		"AR.AQ",   // a bit past the last byte
		"AQ==.AQ", // padding
		"A+.AQ",
		"A/.AQ",
		"../AQ.AQ",
		"AQ.AQ\n",
		strings.Repeat("A", MaxCertID-3) + "A.AQ",
	} {
		if ValidCertID(id) {
			t.Errorf("%q taken", id)
		}
	}
}

// TestRenewalAsksNoOneAboutWhatCannotBeACertificate: an identifier that is
// not CertID's form never reaches the CA's address, and a life that ends
// before it begins is renewed now.
func TestRenewalAsksNoOneAboutWhatCannotBeACertificate(t *testing.T) {
	asked := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { asked++ }))
	defer srv.Close()
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	i := &Issuer{CA: &acme.Client{DirectoryURL: srv.URL, HTTPClient: srv.Client()}, now: func() time.Time { return now }}
	life := Held{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(89 * time.Hour)}
	for _, id := range []string{"", "../../acme/revoke-cert", "AQ.AQ/x", "AQ.AQ?x"} {
		h := life
		h.ID = id
		if r := i.Renewal(context.Background(), h); r.FromCA || !r.At.Equal(now.Add(59*time.Hour)) {
			t.Errorf("an ID of %q: %+v", id, r)
		}
	}
	for _, h := range []Held{
		{ID: "AQ.AQ", NotBefore: now, NotAfter: now},
		{ID: "AQ.AQ", NotBefore: now.Add(time.Hour), NotAfter: now.Add(-time.Hour)},
		{ID: "AQ.AQ"},
		{ID: "AQ.AQ", NotBefore: now.Add(2 * time.Hour), NotAfter: now.Add(time.Hour)},
	} {
		if r := i.Renewal(context.Background(), h); !r.At.Equal(now) || r.FromCA {
			t.Errorf("%+v: %+v", h, r)
		}
	}
	if asked != 0 {
		t.Errorf("the CA was asked %d times", asked)
	}
}

func TestTermsAreTheDirectorysOrAPlainFailure(t *testing.T) {
	for terms, want := range map[string]Reason{
		"https://letsencrypt.test/sa-v3.pdf": 0,
		"":                                   ReasonCANoTerms,
		"https://letsencrypt.test/\x1b[2J":   ReasonCANoTerms,
		"see our website":                    ReasonCANoTerms,
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"newAccount": "https://ca.test/acct", "newOrder": "https://ca.test/order", "newNonce": "https://ca.test/nonce", "meta": map[string]string{"termsOfService": terms}})
		}))
		i := &Issuer{CA: &acme.Client{DirectoryURL: srv.URL, HTTPClient: srv.Client()}}
		got, err := i.Terms(context.Background())
		switch f := (*Failure)(nil); {
		case want == 0 && (err != nil || got != terms):
			t.Errorf("%q: %q, %v", terms, got, err)
		case want != 0 && (!errors.As(err, &f) || f.Stage != StageAccount || f.Reason != want || got != ""):
			t.Errorf("%q: %q, %v", terms, got, err)
		}
		srv.Close()
	}
	gone := &Issuer{CA: &acme.Client{DirectoryURL: "https://127.0.0.1:1/dir", HTTPClient: HTTPClient(nil)}}
	if _, err := gone.Terms(context.Background()); !isFailure(err, StageAccount, ReasonCAUnreachable) {
		t.Errorf("the CA out of reach: %v", err)
	}
}

func isFailure(err error, s Stage, r Reason) bool {
	var f *Failure
	return errors.As(err, &f) && f.Stage == s && f.Reason == r
}

func TestAnOrderWithoutATokenStopsAtTheToken(t *testing.T) {
	d := &fakeDNS{}
	j := &memJournal{}
	i := &Issuer{CA: testClient(), Journal: j, Provider: NoToken{}, DNS: d}
	var stages []Stage
	_, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: onTestCA}, func(s Stage) { stages = append(stages, s) })
	if !isFailure(err, StageToken, ReasonNoToken) || !slices.Equal(stages, []Stage{StageRequest, StageToken}) || d.asked != 0 {
		t.Errorf("%v after %v, DNS asked %d times", err, stages, d.asked)
	}
	// What a crash left stays noted until a token can remove it.
	j.recs = []Record{{Zone: "borte.test", Name: "_acme-challenge." + gate, Value: strings.Repeat("v", 43)}}
	if err := i.Recover(context.Background()); !errors.Is(err, ErrNoToken) || len(j.recs) != 1 {
		t.Errorf("recover: %v, %v", err, j.recs)
	}
}

// TestAnOrderWithATokenThatCannotBeReadStopsAtTheToken: a token kept that
// borte-certd cannot read is not used, and every order stops at the token
// with words that say to give it again; nothing is asked or written.
func TestAnOrderWithATokenThatCannotBeReadStopsAtTheToken(t *testing.T) {
	d := &fakeDNS{}
	j := &memJournal{}
	i := &Issuer{CA: testClient(), Journal: j, Provider: Unreadable{}, DNS: d}
	var stages []Stage
	_, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: onTestCA}, func(s Stage) { stages = append(stages, s) })
	if !isFailure(err, StageToken, ReasonTokenUnreadable) || !slices.Equal(stages, []Stage{StageRequest, StageToken}) || d.asked != 0 {
		t.Errorf("%v after %v, DNS asked %d times", err, stages, d.asked)
	}
	if w := ReasonTokenUnreadable.String(); !strings.Contains(w, "sudo borte certificate --lets-encrypt") {
		t.Errorf("the words do not say how to give it again: %q", w)
	}
	j.recs = []Record{{Zone: "borte.test", Name: "_acme-challenge." + gate, Value: strings.Repeat("v", 43)}}
	if err := i.Recover(context.Background()); !errors.Is(err, ErrTokenUnreadable) || len(j.recs) != 1 {
		t.Errorf("recover: %v, %v", err, j.recs)
	}
}

func TestOnlyAnHTTPSAccountAddressIsKept(t *testing.T) {
	i := &Issuer{}
	for _, uri := range []string{"", "http://acme.test/acct/1", "https://acme.test/acct/\x1b[2J", "https://u@acme.test/acct/1"} {
		i.known(uri)
		if i.Account() != "" {
			t.Errorf("%q kept", uri)
		}
	}
	i.known("https://acme.test/acct/1")
	i.known("http://acme.test/acct/2")
	if i.Account() != "https://acme.test/acct/1" {
		t.Errorf("kept %q", i.Account())
	}
}

// TestNoAccountIsMadeWhenTheCANamesNoTerms: with no terms named by the CA
// and none said yes to, nothing asks the CA to make an account.
func TestNoAccountIsMadeWhenTheCANamesNoTerms(t *testing.T) {
	var mu sync.Mutex
	var asked []map[string]any
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		switch r.URL.Path {
		case "/dir":
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/acct", "newOrder": srv.URL + "/order"})
		case "/acct":
			var jws struct{ Payload string }
			_ = json.NewDecoder(r.Body).Decode(&jws)
			raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var p map[string]any
			_ = json.Unmarshal(raw, &p)
			mu.Lock()
			asked = append(asked, p)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}`))
		}
	}))
	defer srv.Close()
	i := &Issuer{CA: &acme.Client{Key: newKey(t), DirectoryURL: srv.URL + "/dir", HTTPClient: srv.Client()},
		Provider: &fakeProvider{}, DNS: &fakeDNS{}, Journal: &memJournal{}}
	_, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: Yes{Directory: srv.URL + "/dir"}}, nil)
	if !isFailure(err, StageAccount, ReasonCATerms) {
		t.Errorf("ended %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) == 0 {
		t.Fatal("the CA was not asked for the account")
	}
	for _, p := range asked {
		if p["onlyReturnExisting"] != true {
			t.Errorf("an account was asked for: %v", p)
		}
	}
}

// TestAnAuthorizationForAnotherNameIsNotProved: the CA's authorization must
// be for the one name ordered: the pages', or the wildcard under it, which
// the CA marks so. For any other, nothing is looked up in DNS, written or
// noted.
func TestAnAuthorizationForAnotherNameIsNotProved(t *testing.T) {
	var srv *httptest.Server
	var answer string
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		switch r.URL.Path {
		case "/dir":
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/acct", "newOrder": srv.URL + "/order"})
		case "/authz":
			_, _ = w.Write([]byte(answer))
		}
	}))
	defer srv.Close()
	body := func(kind, name string, wildcard bool) string {
		b, _ := json.Marshal(map[string]any{"status": "pending", "identifier": map[string]string{"type": kind, "value": name}, "wildcard": wildcard,
			"challenges": []map[string]string{{"type": "dns-01", "url": srv.URL + "/chal", "token": "dG9rZW4", "status": "pending"}}})
		return string(b)
	}
	for what, c := range map[string]struct {
		answer        string
		pages, places bool // whether each certificate's order goes on to DNS
	}{
		"the pages' name":          {body("dns", gate, false), true, false},
		"the wildcard under it":    {body("dns", gate, true), false, true},
		"another name":             {body("dns", "other.borte.test", false), false, false},
		"a wildcard under another": {body("dns", "other.borte.test", true), false, false},
		"the wildcard spelled out": {body("dns", "*."+gate, true), false, false},
		"an address":               {body("ip", gate, false), false, false},
	} {
		answer = c.answer
		for which, want := range map[Which]bool{Pages: c.pages, Places: c.places} {
			p, j := &fakeProvider{}, &memJournal{}
			i := &Issuer{CA: &acme.Client{Key: newKey(t), KID: "https://acme.test/acct/1", DirectoryURL: srv.URL + "/dir", HTTPClient: srv.Client()},
				Provider: p, DNS: &fakeDNS{cnameErr: errors.New("no DNS here")}, Journal: j}
			var stages []Stage
			err := i.authorize(context.Background(), Order{Which: which, Name: gate}, srv.URL+"/authz", func(s Stage) { stages = append(stages, s) })
			if !want && (!isFailure(err, StageOrder, ReasonCA) || len(stages) != 0) || want && !slices.Equal(stages, []Stage{StageFind}) {
				t.Errorf("%s, for %v: ended %v after %v", what, which, err, stages)
			}
			if len(j.recs) != 0 {
				t.Errorf("%s, for %v: noted %v", what, which, j.recs)
			}
		}
	}
}
