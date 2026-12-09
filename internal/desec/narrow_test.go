package desec

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/denyfirst/borte/internal/desec/desectest"
)

func ptr(s string) *string { return &s }

// TestNarrowTakesOnlyATokenThatMayWriteTheRecordAlone: borte-certd keeps
// the token on the gate, so a token that may write anything but the
// challenge record is refused before anything is written. deSEC's web
// pages make only tokens without policies, which may write every record
// set; that is the easy mistake.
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
		"no policies, as deSEC's web pages make it": {nil, ErrTokenWide},
		"a default policy that writes":              {[]desectest.Policy{{PermWrite: true}}, ErrTokenWide},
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
		"not JSON":              {http.StatusOK, `[`, ErrAnswer},
		"not a list":            {http.StatusOK, `{"domain":null,"subname":null,"type":null,"perm_write":false}`, ErrAnswer},
		"no perm_write":         {http.StatusOK, `[{"domain":null,"subname":null,"type":null}]`, ErrAnswer},
		"perm_write not a bool": {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":"no"}]`, ErrAnswer},
		"a domain not a string": {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":1,"subname":"x","type":"TXT","perm_write":true}]`, ErrAnswer},
		"two default policies":  {http.StatusOK, `[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":"example.org","subname":"_acme-challenge.gate","type":"TXT","perm_write":true}]`, ErrAnswer},
		"too long":              {http.StatusOK, `[` + strings.Repeat(`{"domain":null,"subname":null,"type":null,"perm_write":false},`, maxAnswer/60) + `{}]`, ErrAnswer},
		"refused":               {http.StatusUnauthorized, `{"detail":"` + words + `"}`, ErrToken},
		"not found":             {http.StatusNotFound, `{"detail":"` + words + `"}`, ErrTokenID},
		"failing":               {http.StatusBadGateway, words, ErrDown},
		"an odd status":         {http.StatusTeapot, words, ErrAnswer},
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
