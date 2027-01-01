package issuer

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/denyfirst/borte/internal/desec"
)

func TestStagesAndReasonsKeepTheirNumbersAndHavePlainWords(t *testing.T) {
	// The numbers are borte-certd's wire form.
	if StageRequest != 1 || StageFinish != 10 || ReasonBusy != 1 || ReasonJournal != 20 || ReasonCANoTerms != 21 || ReasonNoToken != 22 || ReasonCAOther != 23 ||
		ReasonTokenWide != 24 || ReasonTokenID != 25 || ReasonTokenUnreadable != 26 || ReasonNoAccount != 27 || ReasonTooSoon != 28 ||
		ReasonNoRecord != 29 || ReasonNotWritten != 30 || SeenNone != 1 || SeenNeedless != 5 ||
		Pages != 1 || Places != 2 {
		t.Error("a stage, reason or certificate changed its number")
	}
	for s := StageRequest; s <= StageFinish; s++ {
		if w := s.String(); w == "" || w == "An unknown step" || strings.ContainsAny(w, "\n%") {
			t.Errorf("stage %d: %q", s, w)
		}
	}
	for r := ReasonBusy; r <= ReasonNotWritten; r++ {
		if w := r.String(); w == "" || w == "an unknown reason" || strings.ContainsAny(w, "\n%") {
			t.Errorf("reason %d: %q", r, w)
		}
	}
	for _, s := range []Stage{0, StageFinish + 1, 255} {
		if s.Valid() || s.String() != "An unknown step" {
			t.Errorf("stage %d is taken", s)
		}
	}
	for _, r := range []Reason{0, ReasonNotWritten + 1, 255} {
		if r.Valid() || r.String() != "an unknown reason" {
			t.Errorf("reason %d is taken", r)
		}
	}
}

// TestTheTwoCertificatesShareNoName: one holds the pages' name alone, the
// other the wildcard under it alone, which does not cover it.
func TestTheTwoCertificatesShareNoName(t *testing.T) {
	if Pages.Holds(gate) != gate || Places.Holds(gate) != "*."+gate {
		t.Errorf("they hold %q and %q", Pages.Holds(gate), Places.Holds(gate))
	}
	for _, w := range []Which{0, 3, 255} {
		if w.Valid() || w.Holds(gate) != "" || w.String() != "an unknown certificate" {
			t.Errorf("certificate %d is taken", w)
		}
	}
	ca, caKey := testCA(t)
	key := newKey(t)
	for which, covers := range map[Which]map[string]bool{
		Pages:  {gate: true, "wiki." + gate: false, "borte.test": false},
		Places: {gate: false, "wiki." + gate: true, "a.wiki." + gate: false, "www.borte.test": false},
	} {
		leaf := issue(t, key.Public(), ca, caKey, func(c *x509.Certificate) { c.DNSNames = []string{which.Holds(gate)} })
		for name, want := range covers {
			if got := leaf.VerifyHostname(name) == nil; got != want {
				t.Errorf("%v covers %s: %v", which, name, got)
			}
		}
	}
}

func problem(kind string, status int) *acme.Error {
	return &acme.Error{StatusCode: status, ProblemType: "urn:ietf:params:acme:error:" + kind, Detail: "the CA's own words"}
}

func TestCAErrorsMapToPlainReasons(t *testing.T) {
	limited := problem("rateLimited", 429)
	limited.Header = http.Header{"Retry-After": {"120"}}
	for _, c := range []struct {
		stage Stage
		err   error
		want  Reason
	}{
		{StageOrder, limited, ReasonCALimit},
		{StageOrder, problem("rejectedIdentifier", 400), ReasonCAName},
		{StageOrder, problem("caa", 403), ReasonCAA},
		{StageAccount, problem("userActionRequired", 403), ReasonCATerms},
		{StageAccount, problem("agreementRequired", 403), ReasonCATerms},
		{StageCheck, problem("unauthorized", 403), ReasonCAChallenge},
		{StageCheck, problem("dns", 400), ReasonCAChallenge},
		{StageOrder, problem("unauthorized", 403), ReasonCA},
		{StageOrder, problem("serverInternal", 500), ReasonCAUnreachable},
		{StageOrder, problem("malformed", 400), ReasonCA},
		{StageCheck, &acme.AuthorizationError{Errors: []error{problem("dns", 400)}}, ReasonCAChallenge},
		{StageCheck, &acme.AuthorizationError{Errors: []error{problem("unauthorized", 403), problem("caa", 403)}}, ReasonCAA},
		{StageFinish, &acme.OrderError{Status: acme.StatusInvalid, Problem: problem("caa", 403)}, ReasonCAA},
		{StageFinish, &acme.OrderError{Status: acme.StatusInvalid}, ReasonCA},
		{StageOrder, errors.New("dial tcp: connection refused"), ReasonCAUnreachable},
	} {
		f := caFailure(c.stage, c.err)
		if f.Reason != c.want || f.Stage != c.stage {
			t.Errorf("%v at %v: %v, want %v", c.err, c.stage, f.Reason, c.want)
		}
		if strings.Contains(f.Error(), "the CA's own words") {
			t.Errorf("a failure holds the CA's words: %v", f)
		}
	}
	if f := caFailure(StageOrder, limited); f.Wait != 2*time.Minute {
		t.Errorf("the rate limit's wait: %v", f.Wait)
	}
}

func TestProviderErrorsMapToPlainReasons(t *testing.T) {
	for err, want := range map[error]Reason{
		desec.ErrToken:      ReasonToken,
		desec.ErrTokenPower: ReasonTokenPower,
		desec.ErrTokenWide:  ReasonTokenWide,
		desec.ErrTokenID:    ReasonTokenID,
		ErrTokenUnreadable:  ReasonTokenUnreadable,
		desec.ErrNoZone:     ReasonNoZone,
		desec.ErrBusy:       ReasonProviderBusy,
		desec.ErrDown:       ReasonProvider,
		desec.ErrRefused:    ReasonProvider,
		desec.ErrAnswer:     ReasonProvider,
	} {
		if f := providerFailure(StageWrite, err); f.Reason != want {
			t.Errorf("%v: %v", err, f.Reason)
		}
	}
}

func TestOneOrderRunsAtATime(t *testing.T) {
	i := &Issuer{Journal: &memJournal{}, Provider: &fakeProvider{}}
	i.busy.Lock()
	var f *Failure
	if _, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate}, nil); !errors.As(err, &f) || f.Reason != ReasonBusy {
		t.Errorf("a second order: %v", err)
	}
	if err := i.Recover(context.Background()); !errors.Is(err, ErrBusy) {
		t.Errorf("Recover during an order: %v", err)
	}
	i.busy.Unlock()
}

func TestARefusedRequestOrdersNothing(t *testing.T) {
	p := &fakeProvider{}
	// No CA client at all: asking it anything would panic.
	i := &Issuer{CA: testClient(), Journal: &memJournal{}, Provider: p, DNS: &fakeDNS{}}
	var stages []Stage
	csr := request(t, newKey(t), func(r *x509.CertificateRequest) { r.DNSNames = []string{"other.borte.test"} })
	var f *Failure
	if _, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: csr}, func(s Stage) { stages = append(stages, s) }); !errors.As(err, &f) ||
		f.Stage != StageRequest || f.Reason != ReasonRequest {
		t.Errorf("a request for another name: %v", err)
	}
	if !slices.Equal(stages, []Stage{StageRequest}) || len(p.Calls()) != 0 {
		t.Errorf("went on: stages %v, provider %v", stages, p.Calls())
	}
}

func TestAnOrderRunsOnlyOnTheCARootSaidYesTo(t *testing.T) {
	// Let's Encrypt's staging service names the same agreement as Let's
	// Encrypt: a yes to one is no yes to the other.
	const le = "https://acme-v02.api.letsencrypt.org/directory"
	const staging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	const terms = "https://letsencrypt.org/documents/LE-SA-v1.5-February-24-2025.pdf"
	for name, c := range map[string]struct {
		ca  *acme.Client
		yes Yes
		ok  bool
	}{
		"a yes to Let's Encrypt, on Let's Encrypt":                    {&acme.Client{DirectoryURL: le}, Yes{Directory: le, Terms: terms}, true},
		"a yes to Let's Encrypt, on its staging service":              {&acme.Client{DirectoryURL: staging}, Yes{Directory: le, Terms: terms}, false},
		"a yes to the staging service, on Let's Encrypt":              {&acme.Client{DirectoryURL: le}, Yes{Directory: staging, Terms: terms}, false},
		"a yes to another directory on the same host":                 {&acme.Client{DirectoryURL: le}, Yes{Directory: le + "/", Terms: terms}, false},
		"the agreement alone":                                         {&acme.Client{DirectoryURL: le}, Yes{Terms: terms}, false},
		"no yes":                                                      {&acme.Client{DirectoryURL: le}, Yes{}, false},
		"a yes, and no CA client":                                     {nil, Yes{Directory: le, Terms: terms}, false},
		"a yes to an empty directory, and a client without directory": {&acme.Client{}, Yes{Terms: terms}, false},
	} {
		// The provider stops an order that goes on, so no test reaches a CA.
		p, d := &fakeProvider{checkErr: desec.ErrTokenPower}, &fakeDNS{}
		left := Record{Zone: "borte.test", Name: "_acme-challenge." + gate, Value: value}
		j := &memJournal{recs: []Record{left}}
		i := &Issuer{CA: c.ca, Journal: j, Provider: p, DNS: d}
		var stages []Stage
		_, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: c.yes}, func(s Stage) { stages = append(stages, s) })
		if c.ok {
			if !isFailure(err, StageToken, ReasonTokenPower) || !slices.Equal(stages, []Stage{StageRequest, StageToken}) {
				t.Errorf("%s: %v after %v", name, err, stages)
			}
			continue
		}
		// Refused before anything: not even what an earlier order left goes.
		recs, _ := j.Load()
		if !isFailure(err, StageRequest, ReasonCAOther) || !slices.Equal(stages, []Stage{StageRequest}) || len(p.Calls()) != 0 || d.asked != 0 || len(recs) != 1 {
			t.Errorf("%s: %v after %v, provider %v, DNS asked %d, notes %v", name, err, stages, p.Calls(), d.asked, recs)
		}
	}
}

func TestATokenWithTooMuchPowerOrdersNothing(t *testing.T) {
	p := &fakeProvider{checkErr: desec.ErrTokenPower}
	i := &Issuer{CA: testClient(), Journal: &memJournal{}, Provider: p, DNS: &fakeDNS{}}
	var f *Failure
	if _, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: onTestCA}, nil); !errors.As(err, &f) ||
		f.Stage != StageToken || f.Reason != ReasonTokenPower {
		t.Errorf("a token that manages tokens: %v", err)
	}
	if !slices.Equal(p.Calls(), []string{"check"}) {
		t.Errorf("the provider was asked %v", p.Calls())
	}
}

func TestAnOrderFirstRemovesWhatAnEarlierOrderLeft(t *testing.T) {
	left := Record{Zone: "borte.test", Name: "_acme-challenge." + gate, Value: value}
	j := &memJournal{recs: []Record{left}}
	p := &fakeProvider{checkErr: desec.ErrTokenPower}
	i := &Issuer{CA: testClient(), Journal: j, Provider: p, DNS: &fakeDNS{}}
	if _, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: onTestCA}, nil); err == nil {
		t.Fatal("a token with too much power ordered")
	}
	if !slices.Equal(p.Calls(), []string{"remove _acme-challenge." + gate, "check"}) {
		t.Errorf("the provider was asked %v", p.Calls())
	}
	if recs, _ := j.Load(); len(recs) != 0 {
		t.Errorf("notes left: %v", recs)
	}
}

func TestAnOrderWhoseContextEndedSaysItWasStopped(t *testing.T) {
	p := &fakeProvider{checkErr: desec.ErrDown}
	i := &Issuer{CA: testClient(), Journal: &memJournal{}, Provider: p, DNS: &fakeDNS{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var f *Failure
	if _, err := i.Issue(ctx, Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: onTestCA}, nil); !errors.As(err, &f) ||
		f.Stage != StageToken || f.Reason != ReasonStopped {
		t.Errorf("a stopped order: %v", err)
	}
	// Without the context ending, the same failure is the provider's.
	if _, err := i.Issue(context.Background(), Order{Which: Pages, Name: gate, Request: request(t, newKey(t), nil), Yes: onTestCA}, nil); !errors.As(err, &f) ||
		f.Reason != ReasonProvider {
		t.Errorf("the provider out of reach: %v", err)
	}
}

func TestRecoverRemovesWhatAnEarlierOrderLeft(t *testing.T) {
	ctx := context.Background()
	left := Record{Zone: "borte.test", Name: "_acme-challenge." + gate, Value: value}
	bad := Record{Zone: "borte.test", Name: "_acme-challenge.gate.other.test", Value: value}
	short := Record{Zone: "borte.test", Name: "_acme-challenge." + gate, Value: value[:42]}
	j := &memJournal{recs: []Record{left, bad, short}}
	p := &fakeProvider{removeErr: desec.ErrDown}
	i := &Issuer{Journal: j, Provider: p}

	// A removal that fails keeps the note; a note that could never be
	// removed is dropped without asking the provider.
	if err := i.Recover(ctx); err == nil {
		t.Error("a failed removal gave no error")
	}
	if recs, _ := j.Load(); !slices.Equal(recs, []Record{left}) {
		t.Errorf("notes after a failed removal: %v", recs)
	}
	if !slices.Equal(p.Calls(), []string{"remove _acme-challenge." + gate}) {
		t.Errorf("the provider was asked %v", p.Calls())
	}
	p.removeErr = nil
	if err := i.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if recs, _ := j.Load(); len(recs) != 0 {
		t.Errorf("notes left: %v", recs)
	}

	// A context that has ended still lets the removal run.
	j.recs = []Record{left}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := i.Recover(cctx); err != nil {
		t.Errorf("after the context ended: %v", err)
	}
}
