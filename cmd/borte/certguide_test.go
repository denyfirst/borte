package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/caa"
	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/desec/desectest"
	"github.com/denyfirst/borte/internal/issuer"
)

const (
	deskName   = "gate.example.org"
	deskRecord = "_acme-challenge." + deskName
	deskToken  = "k2c8Xq0pRZl1N4vWj7sTyE9hBfMd"
	deskID     = "3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3d"
	deskPage   = "https://desec.io/tokens/" + deskID + "/policies"
	mineAtCA   = "https://acme-v02.api.letsencrypt.org/acme/acct/7"
	otherAtCA  = "https://acme-v02.api.letsencrypt.org/acme/acct/1234567"
)

// errLeft is root pressing Ctrl+C.
var errLeft = errors.New("left")

// desk is root at the terminal with a browser beside it: each act is what they
// do in the browser, then what they type.
type desk struct {
	t     *testing.T
	guide *certGuide
	desec *desectest.Fake
	look  outsideAnswer   // what DNS says now
	has   map[string]bool // the domains deSEC has
	acts  []act
	shown strings.Builder
	asked []outsideAsked
	on    func(outsideAsked) (outsideAnswer, bool) // answers first
}

type act struct {
	do    func()
	types string
}

func pastes(s string) act          { return act{types: s} }
func (d *desk) then(do func()) act { return act{do: do} }
func (d *desk) screen() string     { return d.shown.String() }
func (d *desk) next() (string, error) {
	if len(d.acts) == 0 {
		return "", errLeft
	}
	a := d.acts[0]
	d.acts = d.acts[1:]
	if a.do != nil {
		a.do()
	}
	d.shown.WriteString("⏎" + "\n")
	return a.types, nil
}

func atDeSEC(name, zone string) issuer.Place {
	return issuer.Place{Name: name, Zone: zone, AtDeSEC: true}
}

// lookOf is the look at a domain at deSEC with these CAA records at a name.
func lookOf(at issuer.Place, records ...caa.Record) outsideAnswer {
	l := issuer.Look{Home: atDeSEC(deskName, "example.org"), Record: atDeSEC(deskRecord, "example.org")}
	if len(records) > 0 {
		l.CAA, l.Rules = records, at
	}
	return outsideAnswer{Look: &l, From: []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8:0:5::7")}}
}

func newDesk(t *testing.T) *desk {
	d := &desk{t: t, look: lookOf(issuer.Place{}), has: map[string]bool{"example-org.dedyn.io": true}}
	d.desec = desectest.Start(t, &desectest.Fake{Token: deskToken, ID: deskID, Zones: []string{"example.org", "example-org.dedyn.io"}})
	d.guide = &certGuide{w: &d.shown, name: deskName, ask: d.ask, line: d.next, hidden: func(prompt string) (string, error) {
		d.shown.WriteString(indented + prompt + " ")
		return d.next()
	}}
	return d
}

// ask answers as the child does, and holds every answer to what root's side
// reads.
func (d *desk) ask(q outsideAsked) (outsideAnswer, error) {
	d.asked = append(d.asked, q)
	a, done := outsideAnswer{}, false
	if d.on != nil {
		a, done = d.on(q)
	}
	switch {
	case done:
	case q.Do == askLook:
		a = d.look
	case q.Do == askDomain:
		a = outsideAnswer{Has: d.has[q.Name]}
	default:
		c, err := desec.NewWithoutID(d.desec.Endpoint(), q.Token, d.desec.Client())
		if q.ID != "" {
			c, err = desec.NewAt(d.desec.Endpoint(), q.ID, q.Token, d.desec.Client())
		}
		if err != nil {
			d.t.Fatal(err)
		}
		a = ofToken(context.Background(), c, q.Name, q.ID != "")
	}
	b, err := json.Marshal(a)
	if err != nil {
		d.t.Fatal(err)
	}
	return readOutside(b, q)
}

func (d *desk) holds(what string, words ...string) {
	d.t.Helper()
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") } // however it is wrapped
	for _, w := range words {
		if !strings.Contains(flat(d.screen()), flat(w)) {
			d.t.Errorf("%s: %q is not said:\n%s", what, w, d.screen())
		}
	}
}

// TestADomainAtDeSECNeedsNothingWritten: the common case takes no typing.
func TestADomainAtDeSECNeedsNothingWritten(t *testing.T) {
	d := newDesk(t)
	if err := d.guide.dns(); err != nil {
		t.Fatal(err)
	}
	if got, want := d.screen(), ""+
		"  fine   The DNS of example.org is at deSEC, where Borte can write the one\n"+
		"         record it needs.\n"+
		"  fine   Nothing there keeps Let's Encrypt out.\n"+
		"   You write nothing yourself. gate.example.org needs no record either: devices\n"+
		"   learn where it is through the tunnel.\n"; got != want {
		t.Errorf("shown:\n%s", got)
	}
}

// TestAnotherAccountsCAARecordIsSaidWithItsNewValue: the record of an earlier
// gate stopped the first person who tried this, and nothing said so.
func TestAnotherAccountsCAARecordIsSaidWithItsNewValue(t *testing.T) {
	d := newDesk(t)
	at := atDeSEC(deskName, "example.org")
	d.look = lookOf(at, caa.Record{Tag: "issue", Value: "letsencrypt.org; accounturi=" + otherAtCA})
	d.acts = []act{d.then(func() { d.look = lookOf(at, caa.Record{Tag: "issue", Value: caa.Opens}) })}
	if err := d.guide.dns(); err != nil {
		t.Fatal(err)
	}
	if got, want := d.screen(), ""+
		"  fine   The DNS of example.org is at deSEC, where Borte can write the one\n"+
		"         record it needs.\n"+
		"  look   A CAA record at gate.example.org lets in one account at Let's Encrypt\n"+
		"         alone. This gate has none yet, so that one is another's: an earlier\n"+
		"         gate's, perhaps.\n"+
		"         Change that record. At https://desec.io/domains, open example.org:\n"+
		"            Type      CAA\n"+
		"            Subname   gate\n"+
		"         Its value now:\n"+
		"            0 issue \"letsencrypt.org; accounturi="+otherAtCA+"\"\n"+
		"         Its new value:\n"+
		"            0 issue \"letsencrypt.org; validationmethods=dns-01\"\n"+
		"   Enter: look again.   Ctrl+C: stop; nothing changes. ⏎\n"+
		"  fine   Nothing there keeps Let's Encrypt out.\n"+
		"   gate.example.org needs no record of its own: devices learn where it is\n"+
		"   through the tunnel.\n"; got != want {
		t.Errorf("shown:\n%s", got)
	}
}

func TestEveryCAARecordInTheWayIsNamed(t *testing.T) {
	issue := func(v string) caa.Record { return caa.Record{Tag: "issue", Value: v} }
	own, domain := atDeSEC(deskName, "example.org"), atDeSEC("example.org", "example.org")
	led := func(at issuer.Place) outsideAnswer { // the domain is elsewhere, and its record leads to deSEC
		return outsideAnswer{Look: &issuer.Look{Home: issuer.Place{Name: deskName, Zone: "example.org"}, Servers: []string{"ns1.example.net"},
			Record: atDeSEC("_acme-challenge.gate.example-org.dedyn.io", "example-org.dedyn.io"), Rules: at, CAA: []caa.Record{issue("ca.example.net")}}}
	}
	for name, tc := range map[string]struct {
		look    outsideAnswer
		account string
		says    []string
		not     string
	}{
		"another account, and this gate has one": {lookOf(own, issue("letsencrypt.org; accounturi="+otherAtCA)), mineAtCA,
			[]string{"alone, and it is not this gate's.", "Change that record."}, "earlier"},
		"another CA alone": {lookOf(own, issue("ca.example.net")), "",
			[]string{"The CAA records at gate.example.org do not let Let's Encrypt in.", "Its value now:\n            0 issue \"ca.example.net\"\n",
				"Their new values:\n            0 issue \"ca.example.net\"\n            0 issue \"" + caa.Opens + "\"\n"}, "account"},
		"at the domain": {lookOf(domain, issue("ca.example.net")), "",
			[]string{"The CAA records at example.org do not", "Add a record of the gate's own.", "Subname   gate\n", "Its value:\n            0 issue \"" + caa.Opens + "\"\n"}, "ca.example.net"},
		"the names under it": {lookOf(own, issue("letsencrypt.org"), caa.Record{Tag: "issuewild", Value: ";"}), "",
			[]string{"keep Let's Encrypt from the names under gate.example.org, which web places need.", "Change those records.", "Their values now:", "0 issuewild \";\"",
				"Its new value:\n            0 issue \"" + caa.Opens + "\"\n"}, "do not let"},
		"its own account's, and the names under it": {lookOf(own, issue("letsencrypt.org; accounturi="+mineAtCA), caa.Record{Tag: "issuewild", Value: ";"}), mineAtCA,
			[]string{"keep Let's Encrypt from the names under gate.example.org"}, "it is not this gate's"},
		"where its CNAME leads": {lookOf(issuer.Place{Name: "www.example.net", Zone: "example.net"}, issue("ca.example.net")), "",
			[]string{"Where the DNS of example.net is kept:", "Name   www\n"}, "https://desec.io"},
		"where its CNAME leads, a domain itself": {lookOf(issuer.Place{Name: "example.net", Zone: "example.net"}, issue("ca.example.net")), "",
			[]string{"Name   example.net itself, which some write @\n"}, "https://desec.io"},
		"a gate that is a domain of its own": {lookOf(atDeSEC(deskName, deskName), issue("ca.example.net")), "",
			[]string{"open gate.example.org:", "Subname   (leave it empty)\n"}, "kept:"},
		"at a DNS host elsewhere": {led(issuer.Place{Name: deskName, Zone: "example.org"}), "",
			[]string{"Where the DNS of example.org is kept, at ns1.example.net:", "Name   gate\n"}, "https://desec.io"},
		"in another domain than the gate's": {led(issuer.Place{Name: "www.example.com", Zone: "example.com"}), "",
			[]string{"Where the DNS of example.com is kept:"}, "ns1.example.net"},
	} {
		d := newDesk(t)
		d.look, d.guide.account = tc.look, tc.account
		if err := d.guide.dns(); !errors.Is(err, errLeft) {
			t.Errorf("%s: %v", name, err)
		}
		d.holds(name, tc.says...)
		if strings.Contains(d.screen(), tc.not) {
			t.Errorf("%s: %q is said:\n%s", name, tc.not, d.screen())
		}
	}
	// The gate's own account's record is no fault.
	d := newDesk(t)
	d.look, d.guide.account = lookOf(own, issue("letsencrypt.org; validationmethods=dns-01; accounturi="+mineAtCA)), mineAtCA
	if err := d.guide.dns(); err != nil {
		t.Errorf("the gate's own record: %v\n%s", err, d.screen())
	}
}

// TestRootMayGoOnFromTheSecondLook: Borte may be wrong about a CAA record, so
// after one more look root can go on. Anything else they type is no yes.
func TestRootMayGoOnFromTheSecondLook(t *testing.T) {
	d := newDesk(t)
	d.look = lookOf(atDeSEC(deskName, "example.org"), caa.Record{Tag: "issue", Value: "ca.example.net"})
	d.acts = []act{pastes("go"), pastes(""), pastes("no"), pastes("GO ")}
	if err := d.guide.dns(); err != nil || len(d.acts) != 0 {
		t.Fatalf("%v, %d not read\n%s", err, len(d.acts), d.screen())
	}
	if n := strings.Count(d.screen(), "go: go on all the same."); n != 2 {
		t.Errorf("offered %d times:\n%s", n, d.screen())
	}
	if n := len(d.asked); n != 2 {
		t.Errorf("DNS was asked %d times", n)
	}
	d.holds("the second look", "It is as before.")
}

// TestADomainElsewhereIsLedToDeSEC: with the domain's DNS at another host, one
// CNAME there is all root writes.
func TestADomainElsewhereIsLedToDeSEC(t *testing.T) {
	d := newDesk(t)
	away := outsideAnswer{Look: &issuer.Look{Home: issuer.Place{Name: deskName, Zone: "example.org"}, Servers: []string{"ns1.example.net", "ns2.example.net"},
		Record: issuer.Place{Name: deskRecord, Zone: "example.org"}}}
	led := outsideAnswer{Look: &issuer.Look{Home: away.Look.Home, Record: atDeSEC("_acme-challenge.gate.example-org.dedyn.io", "example-org.dedyn.io")}}
	d.look = away
	d.acts = []act{pastes(""), pastes("not a domain"), pastes("example.org"), pastes("new.dedyn.io"), pastes(" Example-Org.dedyn.io. "), pastes(""), d.then(func() { d.look = led })}
	if err := d.guide.dns(); err != nil {
		t.Fatalf("%v\n%s", err, d.screen())
	}
	if got, want := d.screen(), ""+
		"   Let's Encrypt has to see a record in the DNS of example.org. That is kept at\n"+
		"   ns1.example.net and ns2.example.net.\n"+
		"\n"+
		"   How should the record get there?\n"+
		"   1   By itself, through deSEC   recommended\n"+
		"       You add one record at your DNS host, once. It needs an account at deSEC,\n"+
		"       which costs nothing.\n"+
		"   2   By hand\n"+
		"       No account and no key. You write a record now, and again about every\n"+
		"       seven weeks. The gate's page tells you when. If you miss it, browsers\n"+
		"       refuse the pages until you have.\n"+
		"   Enter: 1.   Or type 2: ⏎\n"+
		"  also   One record in the DNS of example.org leads to a domain of yours at\n"+
		"         deSEC, where Borte can write. Nothing else of example.org moves.\n"+
		"         An account there and such a domain cost nothing. Its name ends in\n"+
		"         .dedyn.io: open https://desec.io/domains and press +.\n"+
		"   Your domain at deSEC: ⏎\n"+
		"  look   That is not a domain to lead to. It is one you have at deSEC, and not\n"+
		"         the one the gate's name is in.\n"+
		"   Your domain at deSEC: ⏎\n"+
		"  look   That is not a domain to lead to. It is one you have at deSEC, and not\n"+
		"         the one the gate's name is in.\n"+
		"   Your domain at deSEC: ⏎\n"+
		"  look   new.dedyn.io is not at deSEC, or not yet: a new one takes a minute.\n"+
		"   Your domain at deSEC: ⏎\n"+
		"\n"+
		"         Add this record where the DNS of example.org is kept. It stays there:\n"+
		"            Type    CNAME\n"+
		"            Name    _acme-challenge.gate\n"+
		"            Value   _acme-challenge.gate.example-org.dedyn.io.\n"+
		"   Enter: look again.   Ctrl+C: stop; nothing changes. ⏎\n"+
		"  look   That record is not there yet. With some DNS hosts it takes a few\n"+
		"         minutes.\n"+
		"   Enter: look again.   Ctrl+C: stop; nothing changes. ⏎\n"+
		"  fine   _acme-challenge.gate.example.org leads to\n"+
		"         _acme-challenge.gate.example-org.dedyn.io at deSEC, where Borte can\n"+
		"         write.\n"+
		"  fine   Nothing there keeps Let's Encrypt out.\n"+
		"   gate.example.org needs no record of its own: devices learn where it is\n"+
		"   through the tunnel.\n"; got != want {
		t.Errorf("shown:\n%s", got)
	}
}

// TestCloudflaresOwnSettingIsSaid: Cloudflare answers for a CNAME record with its
// own addresses unless root turns that off, and then Borte never sees the record.
func TestCloudflaresOwnSettingIsSaid(t *testing.T) {
	const hides = "Cloudflare hides it while its Proxy status is not DNS only, or while Flatten is on."
	for servers, at := range map[string]bool{"ada.ns.cloudflare.com": true, "ns1.example.net": false, "ns.cloudflare.com.example.net": false, "": false} {
		d := newDesk(t)
		l := &issuer.Look{Home: issuer.Place{Name: deskName, Zone: "example.org"}, Record: issuer.Place{Name: deskRecord, Zone: "example.org"}}
		if servers != "" {
			l.Servers = []string{servers}
		}
		d.look, d.acts = outsideAnswer{Look: l}, []act{pastes("1"), pastes("example-org.dedyn.io"), pastes("")}
		if err := d.guide.dns(); !errors.Is(err, errLeft) {
			t.Fatalf("%s: %v", servers, err)
		}
		flat := strings.Join(strings.Fields(d.screen()), " ")
		if strings.Contains(flat, "Value _acme-challenge.gate.example-org.dedyn.io. Proxy status DNS only Enter:") != at || strings.Contains(flat, hides) != at {
			t.Errorf("%q:\n%s", servers, d.screen())
		}
		if strings.Contains(flat, "That is kept at") != (servers != "") {
			t.Errorf("%q, where the DNS is kept:\n%s", servers, d.screen())
		}
	}
}

func TestEveryOtherPlaceOfTheRecordIsSaid(t *testing.T) {
	place := func(record issuer.Place) outsideAnswer {
		return outsideAnswer{Look: &issuer.Look{Home: issuer.Place{Name: deskName, Zone: "example.org"}, Record: record}}
	}
	for name, tc := range map[string]struct {
		look outsideAnswer
		acts []act
		says []string
	}{
		"a CNAME to another host": {place(issuer.Place{Name: "x.example.net", Zone: "example.net"}), []act{pastes(""), pastes("example-org.dedyn.io"), pastes("")},
			[]string{"leads to\n         x.example.net, which is not at deSEC", "Change this record where", "That record still leads to x.example.net."}},
		"a CNAME to nowhere": {place(issuer.Place{Name: "x.nobodys.example"}), []act{pastes("example-org.dedyn.io")},
			[]string{"x.nobodys.example, which is not at deSEC", "Change this record where"}},
		"a CNAME to a whole domain": {place(atDeSEC("example-org.dedyn.io", "example-org.dedyn.io")), []act{pastes("example-org.dedyn.io")},
			[]string{"which is a whole domain. A token at", "Change this record where"}},
		"a domain of its own": {place(atDeSEC(deskRecord, deskRecord)), nil,
			[]string{"is a domain of its own at deSEC.", "Delete that domain at https://desec.io/domains."}},
		"nobody's domain": {outsideAnswer{Why: whyNobodys}, nil, []string{"No name server on the internet knows the domain of", "sudo borte certificate --chain FILE --key FILE"}},
		"a circle":        {outsideAnswer{Why: whyCircle}, nil, []string{"go round in a circle"}},
		"no answer":       {outsideAnswer{Why: whyNoDNS}, []act{pastes("")}, []string{"DNS did not answer: the resolvers of this server"}},
	} {
		d := newDesk(t)
		d.look, d.acts = tc.look, tc.acts
		if err := d.guide.dns(); !errors.Is(err, errLeft) || len(d.acts) != 0 {
			t.Errorf("%s: %v, %d not read", name, err, len(d.acts))
		}
		d.holds(name, tc.says...)
	}
}

// TestTheTokenIsMadeAndNarrowedInTheBrowser: every value is this gate's own, and
// nothing root pastes shows.
func TestTheTokenIsMadeAndNarrowedInTheBrowser(t *testing.T) {
	d := newDesk(t)
	d.acts = []act{pastes(deskToken), {func() { d.desec.SetPolicies(desectest.Narrow("example.org", "_acme-challenge.gate")) }, deskPage}}
	if err := d.guide.dns(); err != nil {
		t.Fatal(err)
	}
	d.shown.Reset()
	id, token, err := d.guide.token()
	if err != nil || id != deskID || token != deskToken {
		t.Fatalf("%s %s %v\n%s", id, token, err, d.screen())
	}
	if got, want := d.screen(), ""+
		"   Make it. Open https://desec.io/tokens in your browser and press + there.\n"+
		"      Token name               borte gate.example.org\n"+
		"      Allowed client subnets   203.0.113.7\n"+
		"                               2001:db8:0:5::/64\n"+
		"   \"Allowed client subnets\" stands under \"Advanced settings\". With it, the token\n"+
		"   works from this server alone.\n"+
		"   Press Save. The page shows the token's secret value, this once.\n"+
		"   Paste the secret value here (it stays hidden): ⏎\n"+
		"  fine   deSEC knows it. Borte does not keep it yet: so far it may write\n"+
		"         everything.\n"+
		"\n"+
		"   Narrow it. Close that window, and press the shield beside the new token.\n"+
		"   Press +, fill in nothing, and press Save. Now it may write nothing.\n"+
		"   Press + again, fill in these four, and press Save:\n"+
		"      Domain            example.org\n"+
		"      Subname           _acme-challenge.gate\n"+
		"      Record Set Type   TXT\n"+
		"      Can write         on\n"+
		"   Paste the address of that page, from the browser's address bar: ⏎\n"; got != want {
		t.Errorf("shown:\n%s", got)
	}
	if len(d.desec.Changes()) != 0 {
		t.Errorf("something was written: %v", d.desec.Changes())
	}
}

// TestWhatIsPastedInTheWrongPlaceIsSaid: neither the secret nor the address is
// taken for the other, and no secret shows.
func TestWhatIsPastedInTheWrongPlaceIsSaid(t *testing.T) {
	d := newDesk(t)
	d.guide.look = *d.look.Look
	d.desec.SetPolicies(desectest.Narrow("example.org", "_acme-challenge.gate"))
	other := "00000000-0000-4000-8000-000000000000"
	d.acts = []act{pastes(""), pastes(deskPage), pastes(deskID), pastes("https://desec.io/tokens"), pastes("two words"), pastes("wrong" + deskToken), pastes(" " + deskToken + " "),
		pastes(""), pastes(deskToken), pastes("https://desec.io/tokens"), pastes("https://desec.io/tokens/" + other + "/policies"), pastes(deskID)}
	id, token, err := d.guide.token()
	if err != nil || id != deskID || token != deskToken || len(d.acts) != 0 {
		t.Fatalf("%q %v, %d not read\n%s", id, err, len(d.acts), d.screen())
	}
	if n := strings.Count(d.screen(), "That is a page's address, not the secret value."); n != 3 {
		t.Errorf("an address for the secret was said %d times:\n%s", n, d.screen())
	}
	d.holds("in the wrong place", "That is not a secret value", "deSEC does not take it. Is it the whole secret value", "If\n         \"Allowed client subnets\" is filled in",
		"That is the secret value. Now it is the page's address", "That is not the page's address. Press the shield beside borte\n         gate.example.org",
		"That page is another token's.")
	if strings.Contains(d.screen(), deskToken) || strings.Contains(d.screen(), deskID) {
		t.Errorf("what was pasted shows:\n%s", d.screen())
	}
	// Nothing was asked of deSEC that could not be a token.
	for _, q := range d.asked {
		if !desec.ValidToken(q.Token) || strings.Contains(q.Token, deskID) || q.ID != "" && !desec.ValidID(q.ID) {
			t.Errorf("deSEC was asked about %q %q", q.Token, q.ID)
		}
	}
}

// TestWhatWasMissedAtDeSECIsSaidAndNothingIsPastedAgain: root mends it in the
// browser and presses Enter.
func TestWhatWasMissedAtDeSECIsSaidAndNothingIsPastedAgain(t *testing.T) {
	p := func(s string) *string { return &s }
	line := func(domain, sub, typ *string, writes bool) desectest.Policy {
		return desectest.Policy{Domain: domain, Subname: sub, Type: typ, PermWrite: writes}
	}
	zone, sub, txt := p("example.org"), p("_acme-challenge.gate"), p("TXT")
	d := newDesk(t)
	d.guide.look = *d.look.Look
	set := func(ps ...desectest.Policy) act { return d.then(func() { d.desec.SetPolicies(ps) }) }
	d.acts = []act{pastes(deskToken), pastes(deskPage),
		set(desectest.Policy{PermWrite: true}),
		set(desectest.Policy{}),
		set(desectest.Policy{}, line(zone, sub, txt, false)),
		set(desectest.Policy{}, line(zone, p("_acme-challenge"), txt, true)),
		set(desectest.Policy{}, line(zone, nil, nil, true)),
		set(desectest.Policy{}, line(zone, p("www"), txt, true), line(zone, sub, txt, true)),
		set(desectest.Narrow("example.org", "_acme-challenge.gate")...),
	}
	if id, token, err := d.guide.token(); err != nil || id != deskID || token != deskToken || len(d.acts) != 0 {
		t.Fatalf("%q %v, %d not read\n%s", id, err, len(d.acts), d.screen())
	}
	_, got, _ := strings.Cut(d.screen(), "address bar: ⏎\n")
	const again = "   Enter: ask deSEC again.   Ctrl+C: stop; Borte keeps no token. ⏎\n"
	if want := "" +
		"  look   It may still write every record. The policy with nothing filled in is\n" +
		"         missing: press +, fill in nothing, and press Save.\n" + again +
		"  look   It may still write every record. Turn \"Can write\" off in the line\n" +
		"         called Default policy, and press Save beside it.\n" + again +
		"  look   It may write nothing yet. Press +, fill in these four, and press Save:\n" +
		"            Domain            example.org\n" +
		"            Subname           _acme-challenge.gate\n" +
		"            Record Set Type   TXT\n" +
		"            Can write         on\n" + again +
		"  look   It may not write the record yet. Turn \"Can write\" on in the line with\n" +
		"         the Subname _acme-challenge.gate, and press Save beside it.\n" + again +
		"  look   It may write another record than the one Borte needs. The Subname there\n" +
		"         is _acme-challenge, and has to be _acme-challenge.gate.\n" +
		"         Delete that line, and add it again: press +.\n" + again +
		"  look   It may write another record than the one Borte needs. The Subname there\n" +
		"         is empty, and has to be _acme-challenge.gate. The Record Set Type there\n" +
		"         is empty, and has to be TXT.\n" +
		"         Delete that line, and add it again: press +.\n" + again +
		"  look   It may write more than that one record. Delete this line there: Domain\n" +
		"         example.org, Subname www, Record Set Type TXT.\n" + again; got != want {
		t.Errorf("shown:\n%s", got)
	}
}

func TestAPowerfulTokenIsNeverTaken(t *testing.T) {
	d := newDesk(t)
	d.guide.look = *d.look.Look
	d.desec.Power = true
	d.acts = []act{pastes(deskToken), pastes(""), pastes("")}
	if _, _, err := d.guide.token(); !errors.Is(err, errLeft) || len(d.acts) != 0 {
		t.Fatalf("%v, %d not read", err, len(d.acts))
	}
	if n := strings.Count(d.screen(), `"Can manage tokens" is on for this token`); n != 3 {
		t.Errorf("said %d times:\n%s", n, d.screen())
	}
	// Turned on once the token was known.
	d = newDesk(t)
	d.guide.look = *d.look.Look
	d.acts = []act{pastes(deskToken), {func() { d.desec.Power = true }, deskPage}}
	if _, _, err := d.guide.token(); !errors.Is(err, errLeft) {
		t.Fatal(err)
	}
	d.holds("turned on later", `"Can manage tokens" is on for this token now.`)
}

func TestDeSECsOtherAnswersAreSaid(t *testing.T) {
	for name, tc := range map[string]struct {
		why   outsideWhy
		named bool // once the ID is known
		says  string
	}{
		"another account's":        {whyNoZone, false, "does not have the\n         domain of " + deskRecord},
		"it asks to wait":          {whyBusy, false, "deSEC asks to wait. Try again in a minute."},
		"no answer":                {whyDown, false, "deSEC does not answer, or not as it should."},
		"later: another account's": {whyNoZone, true, "does not have example.org any more."},
		"later: not taken":         {whyRefused, true, "deSEC does not take the token any more."},
		"later: no answer":         {whyDown, true, "deSEC does not answer, or not as it should."},
	} {
		d := newDesk(t)
		d.guide.look = *d.look.Look
		d.on = func(q outsideAsked) (outsideAnswer, bool) {
			return outsideAnswer{Why: tc.why}, q.Do == askToken && (q.ID != "") == tc.named
		}
		d.acts = []act{pastes(deskToken), pastes(deskPage)}
		if _, _, err := d.guide.token(); !errors.Is(err, errLeft) {
			t.Errorf("%s: %v", name, err)
		}
		d.holds(name, tc.says)
	}
}

// TestATokenKeptIsUsedAgainWhileItIsNarrow: root types nothing to get the next
// certificate, and a token that is not as narrow any more is not used.
func TestATokenKeptIsUsedAgainWhileItIsNarrow(t *testing.T) {
	narrow := desectest.Narrow("example.org", "_acme-challenge.gate")
	for name, tc := range map[string]struct {
		token    string
		policies []desectest.Policy
		zones    []string
		keeps    bool
		says     string
	}{
		"narrow":             {deskToken, narrow, []string{"example.org"}, true, "The token Borte keeps may write that one record and nothing else."},
		"wide now":           {deskToken, []desectest.Policy{{PermWrite: true}}, []string{"example.org"}, false, "Delete the old one at"},
		"deleted":            {"gone" + deskToken, narrow, []string{"example.org"}, false, "does not take the token Borte keeps any more."},
		"for another domain": {deskToken, narrow, []string{"example.net"}, false, "without this domain."},
	} {
		d := newDesk(t)
		d.guide.look = *d.look.Look
		d.desec.Zones = tc.zones
		d.desec.SetPolicies(tc.policies)
		if keeps, err := d.guide.kept(deskID, tc.token); err != nil || keeps != tc.keeps {
			t.Errorf("%s: %v, %v", name, keeps, err)
		}
		d.holds(name, tc.says)
	}
	// While deSEC is away nothing is known, so it is asked again.
	d := newDesk(t)
	d.guide.look = *d.look.Look
	d.desec.SetPolicies(narrow)
	away := true
	d.on = func(outsideAsked) (outsideAnswer, bool) { return outsideAnswer{Why: whyDown}, away }
	d.acts = []act{d.then(func() { away = false })}
	if keeps, err := d.guide.kept(deskID, deskToken); err != nil || !keeps {
		t.Errorf("once deSEC is back: %v, %v", keeps, err)
	}
	away = true
	if keeps, err := d.guide.kept(deskID, deskToken); keeps || !errors.Is(err, errLeft) {
		t.Errorf("stopped while it is away: %v, %v", keeps, err)
	}
}

// TestAnAnswerFromOutsideIsReadStrictly: the process that asked read what the
// network said, so root's side takes nothing from it but what has its form.
func TestAnAnswerFromOutsideIsReadStrictly(t *testing.T) {
	look, domain := outsideAsked{Do: askLook, Name: deskName}, outsideAsked{Do: askDomain, Name: "example-org.dedyn.io"}
	token := outsideAsked{Do: askToken, Name: deskRecord}
	const good = `"look":{"home":{"name":"gate.example.org","zone":"example.org"},"record":{"name":"_acme-challenge.gate.example.org","zone":"example.org"}}`
	for _, tc := range []struct {
		q  outsideAsked
		in string
	}{
		{look, `{` + good + `}`}, {look, `{` + good + `,"from":["203.0.113.7","2001:db8::7"]}`}, {look, `{"why":"nobodys"}`},
		{domain, `{}`}, {domain, `{"has":true}`}, {domain, `{"why":"no-dns"}`},
		{token, `{"zone":"example.org"}`}, {token, `{"why":"policies","fault":{"kind":"no default"}}`}, {token, `{"why":"down"}`},
	} {
		if a, err := readOutside([]byte(tc.in), tc.q); err != nil {
			t.Errorf("%s: %s: %v", tc.q.Do, tc.in, err)
		} else if b, err := json.Marshal(a); err != nil {
			t.Error(err)
		} else if again, err := readOutside(b, tc.q); err != nil || !reflect.DeepEqual(again, a) {
			t.Errorf("%s does not come back whole: %s", tc.in, b)
		}
	}
	for _, tc := range []struct {
		q  outsideAsked
		in string
	}{
		{look, ``}, {look, `null x`}, {look, `{}`}, {look, `{` + good + `}{}`}, {look, `{` + good + `,"more":1}`},
		{look, `{"why":"refused"}`}, {look, `{"why":"no-dns",` + good + `}`}, {look, `{` + good + `,"has":true}`}, {look, `{` + good + `,"zone":"example.org"}`},
		{look, `{` + good + `,"from":["10.0.0.7"]}`}, {look, `{` + good + `,"from":["fe80::1%eth0"]}`}, {look, `{` + good + `,"from":["2001:db8::1%\u001b[2J"]}`},
		{look, `{` + good + `,"from":["203.0.113.1","203.0.113.2","203.0.113.3"]}`},
		{look, strings.Replace(`{`+good+`}`, `"zone":"example.org"},"record"`, `"zone":"example.net"},"record"`, 1)},
		{look, strings.Replace(`{`+good+`}`, `_acme-challenge.gate.example.org`, `\u001b[2J.example.org`, 1)},
		{outsideAsked{Do: askLook, Name: "gate.example.net"}, `{` + good + `}`},
		{domain, `{"why":"nobodys"}`}, {domain, `{"has":true,"why":"no-dns"}`}, {domain, `{"zone":"example.org"}`}, {domain, `{` + good + `}`},
		{token, `{}`}, {token, `{"zone":"example.net"}`}, {token, `{"zone":""}`}, {token, `{"zone":"\u001b[2J"}`}, {token, `{"why":"no-dns"}`}, {token, `{"why":"else"}`},
		{token, `{"why":"policies"}`}, {token, `{"why":"down","fault":{"kind":"no default"}}`}, {token, `{"why":"policies","fault":{"kind":"else"}}`},
		{token, `{"why":"policies","zone":"example.org","fault":{"kind":"no default"}}`},
		{token, `{"why":"policies","fault":{"kind":"other","policy":{"domain":null,"subname":"\u001b[2J","type":null}}}`},
		{outsideAsked{Do: "else"}, `{}`},
	} {
		if a, err := readOutside([]byte(tc.in), tc.q); err == nil {
			t.Errorf("%s: %s is read as %+v", tc.q.Do, tc.in, a)
		}
	}
	many := make([]caa.Record, maxCAA+1)
	for i := range many {
		many[i] = caa.Record{Tag: "issue", Value: "letsencrypt.org"}
	}
	for n, want := range map[int]bool{maxCAA: true, maxCAA + 1: false} {
		b, err := json.Marshal(lookOf(atDeSEC(deskName, "example.org"), many[:n]...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readOutside(b, look); (err == nil) != want {
			t.Errorf("%d CAA records: %v", n, err)
		}
	}
}

func FuzzOutsideAnswer(f *testing.F) {
	for i, a := range []outsideAnswer{lookOf(atDeSEC(deskName, "example.org"), caa.Record{Tag: "issue", Value: caa.Opens}), {Has: true}, {Zone: "example.org"}, {Why: whyPolicies, Fault: &desec.Fault{Kind: desec.FaultOther}}} {
		b, err := json.Marshal(a)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b, byte(i))
	}
	f.Fuzz(func(t *testing.T, b []byte, do byte) {
		q := outsideAsked{Do: []outsideDo{askLook, askDomain, askToken}[int(do)%3], Name: deskName}
		a, err := readOutside(b, q)
		if err != nil {
			return
		}
		// Whatever is taken, what root is shown of it moves no screen.
		d := &desk{t: t}
		g := &certGuide{w: &d.shown, name: deskName, line: d.next, ask: func(outsideAsked) (outsideAnswer, error) { return a, nil }}
		if q.Do == askLook {
			_ = g.dns()
		}
		if a.Fault != nil {
			g.wrong(*a.Fault, "example.org", "_acme-challenge.gate")
		}
		if strings.ContainsFunc(d.screen(), func(r rune) bool { return r < ' ' && r != '\n' || r == 0x7f }) {
			t.Fatalf("shown: %q", d.screen())
		}
	})
}

// TestRootsCommandAsksWhomBorteCertdAsks: what root's command finds holds for
// the order only when both ask the same resolvers and the same deSEC.
func TestRootsCommandAsksWhomBorteCertdAsks(t *testing.T) {
	at := netip.MustParseAddrPort
	const unit = "{ path=/usr/local/bin/borte-certd ; argv[]=/usr/local/bin/borte-certd -name gate.example.org -resolver 127.0.0.53:53 -resolver [2001:db8::53]:53 -state-dir /var/lib/borte-certd"
	for name, tc := range map[string]struct {
		shown string
		want  outsideAsked
	}{
		"as installed": {unit + " ; ignore_errors=no ; start_time=[n/a] }", outsideAsked{Resolvers: []netip.AddrPort{at("127.0.0.53:53"), at("[2001:db8::53]:53")}, API: desec.Endpoint}},
		"in a lab": {unit + " -desec https://desec.test/api/v1/ -lab-roots /etc/lab.pem ; ignore_errors=no }",
			outsideAsked{Resolvers: []netip.AddrPort{at("127.0.0.53:53"), at("[2001:db8::53]:53")}, API: "https://desec.test/api/v1/", Roots: "/etc/lab.pem"}},
		"nothing":     {"", outsideAsked{API: desec.Endpoint}},
		"no value":    {"borte-certd -desec", outsideAsked{API: desec.Endpoint}},
		"no resolver": {"borte-certd -resolver one", outsideAsked{API: desec.Endpoint}},
	} {
		if got := certdAsks(tc.shown); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestRootReadsOnlyTheStagesThatTakeTime: the whole order is three lines.
func TestRootReadsOnlyTheStagesThatTakeTime(t *testing.T) {
	var said []string
	for s := issuer.StageRequest; s.Valid(); s++ {
		if w := stageSaid(s); w != "" {
			said = append(said, w)
		}
	}
	if want := []string{"the record is written; then five minutes for deSEC's copies of it", "Let's Encrypt looks", "Let's Encrypt has seen it, and the record is gone again"}; !reflect.DeepEqual(said, want) {
		t.Errorf("said %q", said)
	}
}
