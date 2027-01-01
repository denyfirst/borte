package issuer

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/caa"
	"github.com/denyfirst/borte/internal/dnswire"
)

// internet is a small one: zones on their own name servers, and a resolver that
// keeps what it heard, a name that is not there as well.
type internet struct {
	zones map[string]*fakeZone
	kept  map[string]heard // what the resolver heard
	down  map[string]bool  // name servers that do not answer, and questions nobody does
	asked []string         // "server name type"
}

type fakeZone struct {
	ns      []string
	records map[string][]dnsmessage.ResourceBody // "name type"
}

type heard struct {
	answers, authority []dnsmessage.Resource
	rcode              dnsmessage.RCode
}

const resolverAt = "198.18.0.53:53"

// The name servers there are, by address.
var nameServers = map[string]string{
	"ns1.desec.io": "45.54.76.1", "ns2.desec.org": "157.53.224.1", "ns1.host.example": "198.18.1.1", "ns2.host.example": "198.18.1.2",
	"ns.top.example": "198.18.2.1", "ns.inside.example": "10.0.0.53",
}

func newInternet() *internet {
	n := &internet{zones: map[string]*fakeZone{}, kept: map[string]heard{}, down: map[string]bool{}}
	n.zone("org", "ns.top.example")
	n.zone("jp", "ns.top.example")
	n.zone("dedyn.io", "ns1.desec.io", "ns2.desec.org")
	return n
}

func (n *internet) zone(name string, ns ...string) *internet {
	n.zones[name] = &fakeZone{ns: ns, records: map[string][]dnsmessage.ResourceBody{}}
	return n
}

// put adds a record to the zone its name lies in.
func (n *internet) put(name string, typ dnsmessage.Type, bodies ...dnsmessage.ResourceBody) *internet {
	z := n.zones[n.deepest(name, func(*fakeZone) bool { return true })]
	z.records[name+" "+typ.String()] = append(z.records[name+" "+typ.String()], bodies...)
	return n
}

func (n *internet) alias(name, to string) *internet {
	return n.put(name, dnsmessage.TypeCNAME, cname(to))
}

func (n *internet) lets(name string, values ...string) *internet {
	for _, v := range values {
		tag, value, _ := strings.Cut(v, " ")
		n.put(name, caa.Type, &dnsmessage.UnknownResource{Type: caa.Type, Data: append([]byte{0, byte(len(tag))}, tag+value...)})
	}
	return n
}

// deepest is the longest name of a zone that holds name, among those that fit.
func (n *internet) deepest(name string, fits func(*fakeZone) bool) string {
	best := ""
	for z, at := range n.zones {
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(best) && fits(at) {
			best = z
		}
	}
	return best
}

func (n *internet) says(zone, name string, typ dnsmessage.Type) heard {
	z, h := n.zones[zone], heard{}
	for _, b := range z.records[name+" "+typ.String()] {
		h.answers = append(h.answers, resource(name, b))
	}
	if typ == dnsmessage.TypeNS && name == zone {
		for _, ns := range z.ns {
			h.answers = append(h.answers, resource(name, &dnsmessage.NSResource{NS: dnsmessage.MustNewName(ns + ".")}))
		}
	}
	// A name with something below it is there, if with no records of its own.
	there := slices.ContainsFunc(slices.Concat(slices.Collect(maps.Keys(z.records)), slices.Collect(maps.Keys(n.zones))), func(k string) bool {
		owner, _, _ := strings.Cut(k, " ")
		return owner == name || strings.HasSuffix(owner, "."+name)
	})
	if !there && name != zone {
		h.rcode = dnsmessage.RCodeNameError
	}
	return h
}

func resource(name string, b dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: 60}, Body: b}
}

func (n *internet) ask(_ context.Context, server netip.AddrPort, q dnswire.Query, _ bool) ([]byte, error) {
	name, typ := strings.ToLower(strings.TrimSuffix(q.Question.Name.String(), ".")), q.Question.Type
	n.asked = append(n.asked, server.String()+" "+name+" "+typ.String())
	if n.down[name+" "+typ.String()] {
		return nil, errors.New("no answer")
	}
	var h heard
	if server.String() == resolverAt {
		k, ok := n.kept[name+" "+typ.String()]
		if at, own := nameServers[name]; own && typ == dnsmessage.TypeA {
			k, ok = heard{answers: []dnsmessage.Resource{resource(name, &dnsmessage.AResource{A: netip.MustParseAddr(at).As4()})}}, true
		}
		for above := name; !ok && above != ""; _, above, _ = strings.Cut(above, ".") {
			// Nothing is below a name that is not there.
			if k, ok = n.kept[above+" none"]; ok {
				break
			}
		}
		if !ok {
			zone := n.deepest(name, func(*fakeZone) bool { return true })
			if zone == "" {
				k.rcode = dnsmessage.RCodeNameError
			} else {
				k = n.says(zone, name, typ)
			}
			n.kept[name+" "+typ.String()] = k
			if k.rcode == dnsmessage.RCodeNameError {
				n.kept[name+" none"] = k
			}
		}
		h = k
	} else {
		mine := func(z *fakeZone) bool {
			return slices.ContainsFunc(z.ns, func(ns string) bool { return nameServers[ns]+":53" == server.String() })
		}
		zone := n.deepest(name, mine)
		if n.down[server.String()] || zone == "" {
			return nil, errors.New("no answer")
		}
		if real := n.deepest(name, func(*fakeZone) bool { return true }); real != zone {
			// Not here: the zone below has servers of its own.
			h.authority = n.says(real, real, dnsmessage.TypeNS).answers
		} else {
			h = n.says(zone, name, typ)
		}
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: h.rcode}, Questions: []dnsmessage.Question{q.Question}, Answers: h.answers, Authorities: h.authority}
	return m.Pack()
}

func (n *internet) resolvers() *Resolvers {
	return &Resolvers{upstreams: []netip.AddrPort{netip.MustParseAddrPort(resolverAt)}, ask: n.ask}
}

func isIssue(values ...string) (r []caa.Record) {
	for _, v := range values {
		r = append(r, caa.Record{Tag: "issue", Value: v})
	}
	return r
}

const pagesAt = "gate.example.org"

// The pages' name in a domain at deSEC, and in one at another host.
var (
	atDeSEC = Place{pagesAt, "example.org", true}
	another = Place{pagesAt, "example.org", false}
)

func TestLookSaysWhereTheRecordGoesAndWhomTheDomainLetsIssue(t *testing.T) {
	const record = "_acme-challenge." + pagesAt
	for name, tc := range map[string]struct {
		n    *internet
		want Look
	}{
		"the domain at deSEC": {newInternet().zone("example.org", "ns1.desec.io", "ns2.desec.org"),
			Look{Home: atDeSEC, Record: Place{record, "example.org", true}}},
		"the domain somewhere else": {newInternet().zone("example.org", "ns3.host.example", "ns1.host.example", "ns2.host.example"),
			Look{Home: another, Servers: []string{"ns1.host.example", "ns2.host.example"}, Record: Place{record, "example.org", false}}},
		"a name server nobody can show": {newInternet().zone("example.org", "a b.host.example", "ns1.host.example"),
			Look{Home: another, Servers: []string{"ns1.host.example"}, Record: Place{record, "example.org", false}}},
		"a CNAME to a domain at deSEC": {newInternet().zone("example.org", "ns1.host.example").zone("ours.dedyn.io", "ns1.desec.io").alias(record, "gate.ours.dedyn.io"),
			Look{Home: another, Servers: []string{"ns1.host.example"}, Record: Place{"gate.ours.dedyn.io", "ours.dedyn.io", true}}},
		"a CNAME to such a domain itself": {newInternet().zone("example.org", "ns1.host.example").zone("ours.dedyn.io", "ns1.desec.io").alias(record, "ours.dedyn.io"),
			Look{Home: another, Servers: []string{"ns1.host.example"}, Record: Place{"ours.dedyn.io", "ours.dedyn.io", true}}},
		"two CNAMEs": {newInternet().zone("example.org", "ns1.host.example").zone("ours.dedyn.io", "ns1.desec.io").alias(record, "a.example.org").alias("a.example.org", "b.ours.dedyn.io"),
			Look{Home: another, Servers: []string{"ns1.host.example"}, Record: Place{"b.ours.dedyn.io", "ours.dedyn.io", true}}},
		"a CNAME to nowhere": {newInternet().zone("example.org", "ns1.host.example").alias(record, "gate.ours.example"),
			Look{Home: another, Servers: []string{"ns1.host.example"}, Record: Place{Name: "gate.ours.example"}}},
		"the gate's name a zone at deSEC": {newInternet().zone("example.org", "ns1.host.example").zone(pagesAt, "ns1.desec.io", "ns2.desec.org"),
			Look{Home: Place{pagesAt, pagesAt, true}, Record: Place{record, pagesAt, true}}},
		"the record's name a zone at deSEC": {newInternet().zone("example.org", "ns1.host.example").zone(record, "ns1.desec.io"),
			Look{Home: another, Servers: []string{"ns1.host.example"}, Record: Place{record, record, true}}},
		"records at the name": {newInternet().zone("example.org", "ns1.desec.io").lets("example.org", "issue ca.example.net").lets(pagesAt, "issue letsencrypt.org", "iodef mailto:it@example.org"),
			Look{Home: atDeSEC, Record: Place{record, "example.org", true}, Rules: Place{pagesAt, "example.org", true},
				CAA: append(isIssue("letsencrypt.org"), caa.Record{Tag: "iodef", Value: "mailto:it@example.org"})}},
		"records at the domain": {newInternet().zone("example.org", "ns1.desec.io").lets("example.org", "issue ca.example.net", "issue letsencrypt.org"),
			Look{Home: atDeSEC, Record: Place{record, "example.org", true}, Rules: Place{"example.org", "example.org", true}, CAA: isIssue("ca.example.net", "letsencrypt.org")}},
		"records at the zone above the gate's": {newInternet().zone("example.org", "ns1.host.example").zone(pagesAt, "ns1.desec.io").lets("example.org", "issue ca.example.net"),
			Look{Home: Place{pagesAt, pagesAt, true}, Record: Place{record, pagesAt, true}, Rules: Place{"example.org", "example.org", false}, CAA: isIssue("ca.example.net")}},
		"records where the name's CNAME leads": {newInternet().zone("example.org", "ns1.desec.io").alias(pagesAt, "www.example.org").lets("www.example.org", "issue ca.example.net").lets("example.org", "issue letsencrypt.org"),
			Look{Home: atDeSEC, Record: Place{record, "example.org", true}, Rules: Place{"www.example.org", "example.org", true}, CAA: isIssue("ca.example.net")}},
	} {
		got, err := tc.n.resolvers().Look(context.Background(), pagesAt)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v (%v)", name, got, err)
		}
	}
	// A name whose CNAME leads nowhere has no records of its own.
	lost := newInternet().zone("example.org", "ns1.desec.io").alias(pagesAt, "gone.example").lets("example.org", "issue ca.example.net")
	if got, err := lost.resolvers().Look(context.Background(), pagesAt); err != nil || got.Rules != (Place{"example.org", "example.org", true}) {
		t.Errorf("a name that leads nowhere: %+v (%v)", got, err)
	}
	// Not every top-level domain gives out names right below it.
	jp := newInternet().zone("example.co.jp", "ns1.desec.io")
	if got, err := jp.resolvers().Look(context.Background(), "gate.example.co.jp"); err != nil || got.Home.Zone != "example.co.jp" || !got.Record.AtDeSEC {
		t.Errorf("a name in Japan: %+v (%v)", got, err)
	}
}

// TestALookLeavesNoNameUnknownAtTheResolvers: whoever asks the host's resolvers
// for a name that is not there yet has them say so for a while, to the order
// too. So nothing that root may still add is asked of them.
func TestALookLeavesNoNameUnknownAtTheResolvers(t *testing.T) {
	ctx := context.Background()
	const record, ours = "_acme-challenge." + pagesAt, "ours.dedyn.io"
	n := newInternet().zone("example.org", "ns1.host.example")
	r := n.resolvers()
	if l, err := r.Look(ctx, pagesAt); err != nil || l.Record.AtDeSEC {
		t.Fatalf("before: %+v (%v)", l, err)
	}
	if has, err := r.HasDeSEC(ctx, ours); err != nil || has {
		t.Fatalf("deSEC has %s before it was added (%v)", ours, err)
	}
	n.zone(ours, "ns1.desec.io", "ns2.desec.org")
	if has, err := r.HasDeSEC(ctx, ours); err != nil || !has {
		t.Errorf("deSEC does not have %s after it was added (%v)", ours, err)
	}
	n.alias(record, record+"."+ours).lets(pagesAt, "issue "+caa.Opens)
	if l, err := r.Look(ctx, pagesAt); err != nil || l.Record != (Place{record + "." + ours, ours, true}) || l.Rules != (Place{pagesAt, "example.org", false}) {
		t.Errorf("after: %+v (%v)", l, err)
	}
	// And so the order finds it.
	if got, err := follow(ctx, r.CNAME, record); err != nil || got != record+"."+ours {
		t.Errorf("the order is led to %s (%v)", got, err)
	}
	for _, a := range n.asked {
		if name := strings.Fields(a)[1]; strings.HasPrefix(a, resolverAt) && name == pagesAt {
			t.Errorf("the resolver was asked: %s", a)
		}
	}
}

func TestALookThatFailsSaysSo(t *testing.T) {
	ctx := context.Background()
	at := func(ns string) string { return nameServers[ns] + ":53" }
	here := func() *internet { return newInternet().zone("example.org", "ns1.host.example", "ns2.host.example") }

	one := here()
	one.down[at("ns1.host.example")] = true
	if l, err := one.resolvers().Look(ctx, pagesAt); err != nil || l.Home.Zone != "example.org" {
		t.Errorf("with one name server away: %+v (%v)", l, err)
	}
	both := here()
	both.down[at("ns1.host.example")], both.down[at("ns2.host.example")] = true, true
	inside := newInternet().zone("example.org", "ns.inside.example")
	twice := here()
	twice.alias("_acme-challenge."+pagesAt, "a.example.org").alias("_acme-challenge."+pagesAt, "b.example.org")
	unread := here()
	unread.put(pagesAt, caa.Type, &dnsmessage.UnknownResource{Type: caa.Type, Data: []byte{0, 200, 'x'}})
	for name, n := range map[string]*internet{"with no name server": both, "with name servers inside alone": inside, "with two CNAMEs at one name": twice, "with a record nobody can read": unread} {
		if l, err := n.resolvers().Look(ctx, pagesAt); err == nil || errors.Is(err, ErrNoDomain) {
			t.Errorf("%s: %+v (%v)", name, l, err)
		}
	}
	circle := here().alias("_acme-challenge."+pagesAt, "a.example.org").alias("a.example.org", "_acme-challenge."+pagesAt)
	var f *Failure
	if _, err := circle.resolvers().Look(ctx, pagesAt); !errors.As(err, &f) || f.Reason != ReasonCNAME {
		t.Errorf("a circle of CNAMEs: %v", err)
	}
	for _, name := range []string{pagesAt, "gate.example.internal", "gate", "Gate.example.org", ""} {
		if _, err := newInternet().resolvers().Look(ctx, name); !errors.Is(err, ErrNoDomain) {
			t.Errorf("%q, whose domain nobody has: %v", name, err)
		}
	}
	silent := &Resolvers{upstreams: []netip.AddrPort{netip.MustParseAddrPort(resolverAt)}, ask: func(context.Context, netip.AddrPort, dnswire.Query, bool) ([]byte, error) {
		return nil, errors.New("no answer")
	}}
	if _, err := silent.Look(ctx, pagesAt); err == nil || errors.Is(err, ErrNoDomain) {
		t.Errorf("with no resolver: %v", err)
	}
	if has, err := silent.HasDeSEC(ctx, "ours.dedyn.io"); err == nil || has {
		t.Errorf("with no resolver deSEC has it: %v, %v", has, err)
	}
	ended, stop := context.WithCancel(ctx)
	stop()
	n := here()
	if _, err := n.resolvers().Look(ended, pagesAt); err == nil || len(n.asked) != 0 {
		t.Errorf("after its end it asked %d times (%v)", len(n.asked), err)
	}
}

// TestNoAnswerIsNeverTakenForNoRecord: were a question that nobody answered read
// as "there is no such record", root would be told that nothing keeps Let's
// Encrypt out while something may.
func TestNoAnswerIsNeverTakenForNoRecord(t *testing.T) {
	ctx := context.Background()
	here := func() *internet {
		return newInternet().zone("example.org", "ns1.host.example", "ns2.host.example").zone("ours.dedyn.io", "ns1.desec.io").
			alias("_acme-challenge."+pagesAt, "gate.ours.dedyn.io").alias(pagesAt, "www.example.org").lets("example.org", "issue ca.example.net")
	}
	n := here()
	if l, err := n.resolvers().Look(ctx, pagesAt); err != nil || l.Rules.Name != "example.org" || l.Record.Zone != "ours.dedyn.io" {
		t.Fatalf("%+v (%v)", l, err)
	}
	questions := map[string]bool{}
	for _, a := range n.asked {
		if _, q, _ := strings.Cut(a, " "); !strings.HasSuffix(q, " TypeA") && !strings.HasSuffix(q, " TypeAAAA") {
			questions[q] = true
		}
	}
	if len(questions) < 10 {
		t.Fatalf("only %d questions: %v", len(questions), questions)
	}
	for q := range questions {
		n := here()
		n.down[q] = true
		if l, err := n.resolvers().Look(ctx, pagesAt); err == nil {
			t.Errorf("with no answer to %s: %+v", q, l)
		}
		// Once time is up no other server is asked.
		ended, stop := context.WithCancel(ctx)
		n = here()
		r := n.resolvers()
		r.ask = func(ctx context.Context, server netip.AddrPort, asked dnswire.Query, tcp bool) ([]byte, error) {
			if ctx.Err() != nil {
				t.Errorf("after the end %s was asked about %s", server, asked.Question.Name)
			}
			b, err := n.ask(ctx, server, asked, tcp)
			if strings.HasSuffix(n.asked[len(n.asked)-1], " "+q) {
				stop()
				return nil, errors.New("no answer")
			}
			return b, err
		}
		if l, err := r.Look(ended, pagesAt); err == nil {
			t.Errorf("stopped at %s: %+v", q, l)
		}
		stop()
	}
}

func TestOnlyAZoneOfItsOwnIsAtDeSEC(t *testing.T) {
	n := newInternet().zone("ours.dedyn.io", "ns1.desec.io").zone("example.org", "ns1.host.example").zone("mixed.org", "ns1.host.example", "ns2.desec.org")
	for domain, want := range map[string]bool{"ours.dedyn.io": true, "a.ours.dedyn.io": false, "theirs.dedyn.io": false, "example.org": false, "mixed.org": true, "nobodys.example": false} {
		if has, err := n.resolvers().HasDeSEC(context.Background(), domain); err != nil || has != want {
			t.Errorf("%s: %v (%v)", domain, has, err)
		}
	}
}

// TestALookFitsOnlyItsName: root's side reads a look from a process that read
// what DNS said, and shows every name and record in it.
func TestALookFitsOnlyItsName(t *testing.T) {
	record := Place{"_acme-challenge." + pagesAt, "example.org", true}
	for name, l := range map[string]Look{
		"at deSEC":                {Home: atDeSEC, Record: record},
		"with records":            {Home: another, Record: record, Rules: Place{"example.org", "example.org", false}, CAA: isIssue("ca.example.net")},
		"a CNAME to nowhere":      {Home: another, Record: Place{Name: "gate.ours.example"}},
		"the zone itself":         {Home: Place{pagesAt, pagesAt, true}, Record: Place{record.Name, pagesAt, true}},
		"with name servers":       {Home: another, Servers: []string{"ns1.host.example", "ns2.host.example"}, Record: record},
		"a record that is a zone": {Home: another, Record: Place{record.Name, record.Name, true}},
	} {
		if !l.Fits(pagesAt) {
			t.Errorf("%s: refused", name)
		}
	}
	for name, l := range map[string]Look{
		"nothing":                    {},
		"another name":               {Home: Place{"www.example.org", "example.org", true}, Record: record},
		"no zone":                    {Home: Place{Name: pagesAt}, Record: record},
		"another's zone":             {Home: Place{pagesAt, "example.net", true}, Record: record},
		"a record in another's zone": {Home: atDeSEC, Record: Place{record.Name, "example.net", true}},
		"no zone, and at deSEC":      {Home: atDeSEC, Record: Place{Name: record.Name, AtDeSEC: true}},
		"a name that is none":        {Home: atDeSEC, Record: Place{"\x1b[2J.example.org", "example.org", true}},
		"a zone that is none":        {Home: atDeSEC, Record: Place{Name: "a b"}},
		"records from nowhere":       {Home: atDeSEC, Record: record, CAA: isIssue("ca.example.net")},
		"a place without records":    {Home: atDeSEC, Record: record, Rules: atDeSEC},
		"three name servers":         {Home: another, Servers: []string{"ns1.host.example", "ns2.host.example", "ns3.host.example"}, Record: record},
		"a name server that is none": {Home: another, Servers: []string{"\x1b[2J.host.example"}, Record: record},
		"deSEC by another name":      {Home: atDeSEC, Servers: []string{"ns1.host.example"}, Record: record},
		"a record nobody can show":   {Home: atDeSEC, Record: record, Rules: atDeSEC, CAA: isIssue("\x1b[2J")},
	} {
		if l.Fits(pagesAt) {
			t.Errorf("%s: taken", name)
		}
	}
}
