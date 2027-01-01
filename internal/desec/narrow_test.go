package desec

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/denyfirst/borte/internal/desec/desectest"
)

func ptr(s string) *string { return &s }

// TestNarrowTakesOnlyATokenThatMayWriteTheRecordAlone: borte-certd keeps
// the token on the gate, so a token that may write anything but the
// challenge record is refused before anything is written. A new token has no
// policies and may write every record set; that is the easy mistake.
func TestNarrowTakesOnlyATokenThatMayWriteTheRecordAlone(t *testing.T) {
	ctx := context.Background()
	const zone, name, sub = "example.org", "_acme-challenge.gate.example.org", "_acme-challenge.gate"
	txt := ptr("TXT")
	for what, c := range map[string]struct {
		policies []desectest.Policy
		want     error
	}{
		"the record alone": {desectest.Narrow(zone, sub), nil},
		"and some it may only read": {append(desectest.Narrow(zone, sub),
			desectest.Policy{Domain: ptr(zone)}, desectest.Policy{Domain: ptr(zone), Subname: ptr("www"), Type: ptr("A")}), nil},
		"no policies, as deSEC makes it": {nil, ErrTokenWide},
		"a default policy that writes":   {[]desectest.Policy{{PermWrite: true}}, ErrTokenWide},
		"the record, and a default that writes": {[]desectest.Policy{{PermWrite: true},
			{Domain: ptr(zone), Subname: ptr(sub), Type: txt, PermWrite: true}}, ErrTokenWide},
		"the whole zone":          {[]desectest.Policy{{}, {Domain: ptr(zone), PermWrite: true}}, ErrTokenWide},
		"every TXT set in it":     {[]desectest.Policy{{}, {Domain: ptr(zone), Type: txt, PermWrite: true}}, ErrTokenWide},
		"the name, of any type":   {[]desectest.Policy{{}, {Domain: ptr(zone), Subname: ptr(sub), PermWrite: true}}, ErrTokenWide},
		"every TXT set anywhere":  {[]desectest.Policy{{}, {Type: txt, PermWrite: true}}, ErrTokenWide},
		"the name in every zone":  {[]desectest.Policy{{}, {Subname: ptr(sub), Type: txt, PermWrite: true}}, ErrTokenWide},
		"another zone's record":   {desectest.Narrow("example.net", sub), ErrTokenWide},
		"another name":            {desectest.Narrow(zone, "_acme-challenge.www"), ErrTokenWide},
		"another type":            {[]desectest.Policy{{}, {Domain: ptr(zone), Subname: ptr(sub), Type: ptr("CNAME"), PermWrite: true}}, ErrTokenWide},
		"the record and one more": {append(desectest.Narrow(zone, sub), desectest.Policy{Domain: ptr(zone), Subname: ptr("www"), Type: txt, PermWrite: true}), ErrTokenWide},
		"the record, in capitals": {desectest.Narrow("EXAMPLE.org", sub), ErrTokenWide},
		"nothing it may write":    {[]desectest.Policy{{}}, ErrToken},
		"only what it may not":    {[]desectest.Policy{{}, {Domain: ptr(zone), Subname: ptr(sub), Type: txt}}, ErrToken},
	} {
		f, cl := newFake(t, zone)
		f.SetPolicies(c.policies)
		if err := cl.Narrow(ctx, zone, name); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
		if len(f.Changes()) != 0 {
			t.Errorf("%s: Narrow wrote %v", what, f.Changes())
		}
	}
}

// TestNarrowFollowsTheCNAMERoute: with the name's zone elsewhere, the
// token is the one for the name the CNAME points to, in a zone at deSEC.
func TestNarrowFollowsTheCNAMERoute(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "acme.dedyn.io")
	f.SetPolicies(desectest.Narrow("acme.dedyn.io", "gate"))
	if err := c.Narrow(ctx, "acme.dedyn.io", "gate.acme.dedyn.io"); err != nil {
		t.Errorf("the CNAME's target: %v", err)
	}
	if err := c.Narrow(ctx, "acme.dedyn.io", "acme.dedyn.io"); !errors.Is(err, ErrTokenWide) {
		t.Errorf("the apex, with the target's policy: %v", err)
	}
	// A CNAME may point at a zone's apex; its policy then names the
	// subname "", which is neither null nor the default.
	f.SetPolicies(desectest.Narrow("acme.dedyn.io", ""))
	if err := c.Narrow(ctx, "acme.dedyn.io", "acme.dedyn.io"); err != nil {
		t.Errorf("the apex, its own policy: %v", err)
	}
	if err := c.Narrow(ctx, "acme.dedyn.io", "gate.acme.dedyn.io"); !errors.Is(err, ErrTokenWide) {
		t.Errorf("the target, with the apex's policy: %v", err)
	}
}

// TestNarrowRefusesAnIDThatIsNotTheTokens: deSEC shows a token only its own
// policies, so another token's ID is refused, and so is one deSEC has not.
func TestNarrowRefusesAnIDThatIsNotTheTokens(t *testing.T) {
	ctx := context.Background()
	f, _ := newFake(t, "example.org")
	f.SetPolicies(desectest.Narrow("example.org", "_acme-challenge.gate"))
	other, err := NewAt(f.Endpoint(), "00000000-0000-4000-8000-000000000000", token, f.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Narrow(ctx, "example.org", "_acme-challenge.gate.example.org"); !errors.Is(err, ErrTokenID) {
		t.Errorf("another ID: %v", err)
	}
	wrong, err := NewAt(f.Endpoint(), id, token+"x", f.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.Narrow(ctx, "example.org", "_acme-challenge.gate.example.org"); !errors.Is(err, ErrToken) {
		t.Errorf("a wrong token: %v", err)
	}
}

// TestNarrowTrustsNoAnswerItCannotRead: an answer that is not a list of
// policies, or one deSEC cannot give, refuses the token as surely as a
// wide one; nothing deSEC wrote reaches the error.
func TestNarrowTrustsNoAnswerItCannotRead(t *testing.T) {
	ctx := context.Background()
	const words = "the detail deSEC wrote"
	for what, c := range map[string]struct {
		status int
		body   string
		want   error
	}{
		"not JSON":                   {http.StatusOK, `[`, ErrAnswer},
		"not a list":                 {http.StatusOK, `{"domain":null,"subname":null,"type":null,"perm_write":false}`, ErrAnswer},
		"no perm_write":              {http.StatusOK, `[{"domain":null,"subname":null,"type":null}]`, ErrAnswer},
		"perm_write not a bool":      {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":"no"}]`, ErrAnswer},
		"a domain not a string":      {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":1,"subname":"x","type":"TXT","perm_write":true}]`, ErrAnswer},
		"a name that moves a screen": {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":"example.org","subname":"\u001b[2J","type":"TXT","perm_write":true}]`, ErrAnswer},
		"a name of two words":        {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":"example.org","subname":"a b","type":"TXT","perm_write":false}]`, ErrAnswer},
		"a name too long":            {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":"example.org","subname":"` + strings.Repeat("a", 254) + `","type":"TXT","perm_write":true}]`, ErrAnswer},
		"two default policies":       {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":"example.org","subname":"_acme-challenge.gate","type":"TXT","perm_write":true}]`, ErrAnswer},
		"too long":                   {http.StatusOK, `[` + strings.Repeat(`{"domain":null,"subname":null,"type":null,"perm_write":false},`, maxAnswer/60) + `{}]`, ErrAnswer},
		"refused":                    {http.StatusUnauthorized, `{"detail":"` + words + `"}`, ErrToken},
		"not found":                  {http.StatusNotFound, `{"detail":"` + words + `"}`, ErrTokenID},
		"failing":                    {http.StatusBadGateway, words, ErrDown},
		"an odd status":              {http.StatusTeapot, words, ErrAnswer},
	} {
		f, cl := newFake(t, "example.org")
		f.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
			return true
		}
		err := cl.Narrow(ctx, "example.org", "_acme-challenge.gate.example.org")
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), words) || strings.Contains(err.Error(), token)) {
			t.Errorf("%s: the error carries what deSEC wrote or the token: %v", what, err)
		}
	}
}

// TestAFaultSaysWhichPolicyIsWrong: root made the policies by hand, so Narrow
// says which of them is not as it has to be, the first one to mend first.
func TestAFaultSaysWhichPolicyIsWrong(t *testing.T) {
	ctx := context.Background()
	const zone, name, sub = "example.org", "_acme-challenge.gate.example.org", "_acme-challenge.gate"
	record := func(writes bool) desectest.Policy {
		return desectest.Policy{Domain: ptr(zone), Subname: ptr(sub), Type: ptr("TXT"), PermWrite: writes}
	}
	www := desectest.Policy{Domain: ptr(zone), Subname: ptr("www"), Type: ptr("TXT"), PermWrite: true}
	all := desectest.Policy{Domain: ptr(zone), PermWrite: true}
	for what, c := range map[string]struct {
		policies []desectest.Policy
		want     Fault
	}{
		"a new token":                        {nil, Fault{Kind: FaultNoDefault}},
		"a default that writes":              {[]desectest.Policy{{PermWrite: true}}, Fault{Kind: FaultDefaultWrites}},
		"a default that writes, and another": {[]desectest.Policy{www, {PermWrite: true}, record(true)}, Fault{Kind: FaultDefaultWrites}},
		"the default alone":                  {[]desectest.Policy{{}}, Fault{Kind: FaultNoPolicy}},
		"the default and one it may read":    {[]desectest.Policy{{}, {Domain: ptr(zone)}}, Fault{Kind: FaultNoPolicy}},
		"the record, not to be written":      {[]desectest.Policy{{}, record(false)}, Fault{Kind: FaultOff}},
		"another name":                       {[]desectest.Policy{{}, www}, Fault{Kind: FaultOther, Policy: Policy{ptr(zone), ptr("www"), ptr("TXT")}}},
		"another name, the record not to be written": {[]desectest.Policy{{}, record(false), www},
			Fault{Kind: FaultOther, Policy: Policy{ptr(zone), ptr("www"), ptr("TXT")}}},
		"another name, before the record": {[]desectest.Policy{{}, www, record(true)}, Fault{Kind: FaultOther, Policy: Policy{ptr(zone), ptr("www"), ptr("TXT")}, Beside: true}},
		"two others":                      {[]desectest.Policy{{}, record(true), all, www}, Fault{Kind: FaultOther, Policy: Policy{Domain: ptr(zone)}, Beside: true}},
	} {
		f, cl := newFake(t, zone)
		f.SetPolicies(c.policies)
		err := cl.Narrow(ctx, zone, name)
		var got *Fault
		if !errors.As(err, &got) || !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s: %+v (%v)", what, got, err)
			continue
		}
		if wide := c.want.Kind != FaultOff && c.want.Kind != FaultNoPolicy; errors.Is(err, ErrTokenWide) != wide || errors.Is(err, ErrToken) == wide {
			t.Errorf("%s is %v", what, err)
		}
	}
}

// TestATokenWithoutItsIDIsOnlyLookedAt: before root narrowed the token, Borte
// asks deSEC whether it knows it, and nothing that needs the ID.
func TestATokenWithoutItsIDIsOnlyLookedAt(t *testing.T) {
	ctx := context.Background()
	f, _ := newFake(t, "example.org")
	c, err := NewWithoutID(f.Endpoint(), token, f.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(ctx); err != nil {
		t.Errorf("Check: %v", err)
	}
	if zone, err := c.Zone(ctx, "_acme-challenge.gate.example.org"); err != nil || zone != "example.org" {
		t.Errorf("Zone: %q, %v", zone, err)
	}
	if err := c.Narrow(ctx, "example.org", "_acme-challenge.gate.example.org"); !errors.Is(err, ErrInput) {
		t.Errorf("Narrow: %v", err)
	}
	for _, bad := range []string{"", "a b", strings.Repeat("a", MaxToken+1)} {
		if _, err := NewWithoutID(f.Endpoint(), bad, f.Client()); !errors.Is(err, ErrInput) {
			t.Errorf("the token %q is taken", bad)
		}
	}
	if _, err := NewWithoutID("http://desec.io/api/v1/", token, f.Client()); !errors.Is(err, ErrInput) {
		t.Error("an address without TLS is taken")
	}
}

// TestTheIDIsReadFromThePageOfTheToken: root pastes the address of the page
// they are on, as browsers copy it.
func TestTheIDIsReadFromThePageOfTheToken(t *testing.T) {
	for _, good := range []string{
		id,
		"  " + id + "\n",
		"https://desec.io/tokens/" + id + "/policies",
		"https://desec.io/tokens/" + id + "/policies/",
		"https://desec.io/tokens/" + id + "/policies?a=b#c",
		"https://desec.io/tokens/" + id,
		"desec.io/tokens/" + id + "/policies",
	} {
		if got, ok := IDIn(good); !ok || got != id {
			t.Errorf("%q: %q, %v", good, got, ok)
		}
	}
	for _, bad := range []string{
		"",
		token,
		"https://desec.io/tokens",
		"https://desec.io/tokens/policies",
		"https://desec.io/domains/" + id,
		"https://desec.io/tokens/" + id + "/policies/" + id,
		"https://desec.io/tokens/" + strings.ToUpper(id) + "/policies",
		"https://desec.io.example.net/tokens/" + id + "/policies",
		"https://example.net/tokens/" + id + "/policies",
		"https://root@desec.io/tokens/" + id + "/policies",
		"http://desec.io/tokens/" + id + "/policies",
		"https://desec.io/tokens/../tokens/" + id,
		"https://desec.io/%zz/" + id,
	} {
		if got, ok := IDIn(bad); ok {
			t.Errorf("%q gives %q", bad, got)
		}
	}
}

func FuzzPastedID(f *testing.F) {
	f.Add("https://desec.io/tokens/" + id + "/policies")
	f.Add(id)
	f.Add("desec.io/tokens/" + id)
	f.Fuzz(func(t *testing.T, pasted string) {
		if got, ok := IDIn(pasted); ok && (!ValidID(got) || !strings.Contains(pasted, got)) {
			t.Fatalf("%q gives %q", pasted, got)
		}
	})
}

// TestNarrowSendsNothingForANameOutsideTheZone: a zone and name the client
// would not write are refused before deSEC is asked.
func TestNarrowSendsNothingForANameOutsideTheZone(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "example.org")
	var asked atomic.Int32
	f.Interfere = func(http.ResponseWriter, *http.Request) bool { asked.Add(1); return false }
	for _, zn := range [][2]string{
		{"example.org", "_acme-challenge.gate.example.net"},
		{"example.org", "example.org.evil"},
		{"", "_acme-challenge.gate.example.org"},
		{"example.org", ""},
		{"example.org/../x", "a.example.org/../x"},
		{"example.org", "a b.example.org"},
	} {
		if err := c.Narrow(ctx, zn[0], zn[1]); !errors.Is(err, ErrInput) {
			t.Errorf("Narrow(%q, %q): %v", zn[0], zn[1], err)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("deSEC was asked %d times", n)
	}
}

// TestTheFakeWritesOnlyWhereThePoliciesLet: deSEC refuses a write no
// policy allows, and the client hears a refused token.
func TestTheFakeWritesOnlyWhereThePoliciesLet(t *testing.T) {
	ctx := context.Background()
	f, c := newFake(t, "example.org")
	f.SetPolicies(desectest.Narrow("example.org", "_acme-challenge.gate"))
	if err := c.Add(ctx, "example.org", "_acme-challenge.gate.example.org", value); err != nil {
		t.Errorf("the record its policy names: %v", err)
	}
	if err := c.Add(ctx, "example.org", "_acme-challenge.www.example.org", value); !errors.Is(err, ErrToken) {
		t.Errorf("another record: %v", err)
	}
	if len(f.Changes()) != 1 {
		t.Errorf("changes: %v", f.Changes())
	}
	// The policy naming the most of the set decides, the zone counting
	// before the name and the name before the type, as deSEC orders them:
	// the zone's own policy, which may not write, wins over one for every
	// TXT set, which may.
	other := strings.Repeat("B", 43)
	f.SetPolicies([]desectest.Policy{{}, {Domain: ptr("example.org")}, {Type: ptr("TXT"), PermWrite: true}})
	if err := c.Add(ctx, "example.org", "_acme-challenge.gate.example.org", other); !errors.Is(err, ErrToken) {
		t.Errorf("the zone's policy over the type's: %v", err)
	}
	f.SetPolicies([]desectest.Policy{{}, {Domain: ptr("example.org"), PermWrite: true}, {Domain: ptr("example.org"), Subname: ptr("_acme-challenge.gate")}})
	if err := c.Add(ctx, "example.org", "_acme-challenge.gate.example.org", other); !errors.Is(err, ErrToken) {
		t.Errorf("the name's policy over the zone's: %v", err)
	}
	if len(f.Changes()) != 1 {
		t.Errorf("changes: %v", f.Changes())
	}
}

// TestAnIDGoesIntoAPathOnlyAsAUUID: the ID is the one part of a path the
// client did not build from a checked name, so it is a lower-case UUID or
// nothing is made.
func TestAnIDGoesIntoAPathOnlyAsAUUID(t *testing.T) {
	hc := &http.Client{}
	if !ValidID(id) {
		t.Fatalf("%q is an ID", id)
	}
	for _, bad := range []string{
		"",
		"3F2B7C1E-9A4D-4E6B-8C2F-1D5E7A9B0C3D",
		"3f2b7c1e9a4d4e6b8c2f1d5e7a9b0c3d",
		"3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3",
		"3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3dd",
		"3f2b7c1e-9a4d-4e6b-8c2f+1d5e7a9b0c3d",
		"3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3g",
		"../../domains/example.org/rrsets/..",
		"3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b/../",
		"3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c%2",
		"3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c?d",
	} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q)", bad)
		}
		if _, err := New(bad, token, hc); !errors.Is(err, ErrInput) {
			t.Errorf("New took the ID %q", bad)
		}
	}
}

// TestTheCredentialHoldsTheIDAndTheToken: what borte-certd keeps parts
// again into the same ID and token, and nothing else parts at all.
func TestTheCredentialHoldsTheIDAndTheToken(t *testing.T) {
	b, err := Credential(id, token)
	if err != nil || string(b) != id+" "+token {
		t.Fatalf("Credential: %q, %v", b, err)
	}
	if gotID, gotToken, err := FromCredential(b); err != nil || gotID != id || gotToken != token {
		t.Errorf("FromCredential: %q, %q, %v", gotID, gotToken, err)
	}
	for _, bad := range [][2]string{{"", token}, {id, ""}, {"ID", token}, {id, "a b"}, {strings.ToUpper(id), token}} {
		if _, err := Credential(bad[0], bad[1]); !errors.Is(err, ErrInput) {
			t.Errorf("Credential(%q, %q) took it", bad[0], bad[1])
		}
	}
	for _, bad := range []string{
		"",
		token,
		id,
		id + " ",
		" " + token,
		id + "  " + token,
		id + " " + token + "\n",
		id + " " + token + " x",
		id + "\t" + token,
		token + " " + id,
		id + " " + strings.Repeat("a", MaxToken+1),
	} {
		if _, _, err := FromCredential([]byte(bad)); !errors.Is(err, ErrInput) {
			t.Errorf("FromCredential(%q) took it", bad)
		}
	}
	if len(b) > MaxCredential || MaxCredential != 36+1+MaxToken {
		t.Errorf("MaxCredential %d", MaxCredential)
	}
}

// TestAFaultThatCannotBeIsRefused: root's side reads a fault from a process
// that read deSEC's answer, and shows what is in it.
func TestAFaultThatCannotBeIsRefused(t *testing.T) {
	p := func(s string) *string { return &s }
	for _, f := range []Fault{{Kind: FaultNoDefault}, {Kind: FaultDefaultWrites}, {Kind: FaultOff}, {Kind: FaultNoPolicy}, {Kind: FaultOther},
		{Kind: FaultOther, Policy: Policy{Domain: p("example.org"), Subname: p("www"), Type: p("A")}, Beside: true}} {
		if !f.Valid() {
			t.Errorf("%+v is refused", f)
		}
	}
	for _, f := range []Fault{{}, {Kind: "else"}, {Kind: FaultOff, Beside: true}, {Kind: FaultNoDefault, Policy: Policy{Type: p("A")}},
		{Kind: FaultOther, Policy: Policy{Domain: p("\x1b[2J")}}, {Kind: FaultOther, Policy: Policy{Subname: p(strings.Repeat("a", 300))}}} {
		if f.Valid() {
			t.Errorf("%+v is taken", f)
		}
	}
}
