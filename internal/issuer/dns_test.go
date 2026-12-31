package issuer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/caa"
	"github.com/denyfirst/borte/internal/dnswire"
	"github.com/denyfirst/borte/internal/hostname"
)

// zoneData answers questions from a table, as a server would.
type zoneData struct {
	mu       sync.Mutex
	records  map[string][]dnsmessage.Resource // "name type" to answers
	rcode    map[string]dnsmessage.RCode
	cut      map[string]bool // answered truncated over UDP
	asked    []string        // "server name type tcp"
	failFrom map[netip.AddrPort]bool
}

func key(name string, typ dnsmessage.Type) string { return strings.ToLower(name) + " " + typ.String() }

func (z *zoneData) add(name string, body dnsmessage.ResourceBody) {
	if z.records == nil {
		z.records = map[string][]dnsmessage.Resource{}
	}
	h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: 60}
	k := key(name, typeOf(body))
	z.records[k] = append(z.records[k], dnsmessage.Resource{Header: h, Body: body})
}

func typeOf(b dnsmessage.ResourceBody) dnsmessage.Type {
	switch b.(type) {
	case *dnsmessage.CNAMEResource:
		return dnsmessage.TypeCNAME
	case *dnsmessage.NSResource:
		return dnsmessage.TypeNS
	case *dnsmessage.AResource:
		return dnsmessage.TypeA
	case *dnsmessage.AAAAResource:
		return dnsmessage.TypeAAAA
	}
	return dnsmessage.TypeTXT
}

func (z *zoneData) ask(_ context.Context, server netip.AddrPort, q dnswire.Query, tcp bool) ([]byte, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	name := strings.TrimSuffix(q.Question.Name.String(), ".")
	z.asked = append(z.asked, strings.Join([]string{server.String(), name, q.Question.Type.String(), map[bool]string{true: "tcp", false: "udp"}[tcp]}, " "))
	if z.failFrom[server] {
		return nil, errors.New("no answer")
	}
	k := key(name, q.Question.Type)
	h := dnsmessage.Header{ID: q.ID, Response: true, RCode: z.rcode[k]}
	if z.cut[k] && !tcp {
		h.Truncated = true
	}
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartQuestions()
	_ = b.Question(q.Question)
	_ = b.StartAnswers()
	if !h.Truncated {
		for _, r := range z.records[k] {
			switch body := r.Body.(type) {
			case *dnsmessage.CNAMEResource:
				_ = b.CNAMEResource(r.Header, *body)
			case *dnsmessage.NSResource:
				_ = b.NSResource(r.Header, *body)
			case *dnsmessage.AResource:
				_ = b.AResource(r.Header, *body)
			case *dnsmessage.AAAAResource:
				_ = b.AAAAResource(r.Header, *body)
			case *dnsmessage.TXTResource:
				_ = b.TXTResource(r.Header, *body)
			}
		}
	}
	return b.Finish()
}

func newTestResolvers(z *zoneData, upstreams ...string) *Resolvers {
	var ups []netip.AddrPort
	for _, u := range upstreams {
		ups = append(ups, netip.MustParseAddrPort(u))
	}
	return &Resolvers{upstreams: ups, ask: z.ask}
}

func cname(to string) *dnsmessage.CNAMEResource {
	return &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to + ".")}
}

func TestResolversFollowACNAMEAndFindTheNameServers(t *testing.T) {
	ctx := context.Background()
	z := &zoneData{}
	z.add("_acme-challenge.gate.company.test", cname("Gate.ACME.dedyn.io"))
	z.add("acme.dedyn.io", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("NS1.desec.io.")})
	z.add("acme.dedyn.io", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns1.desec.io.")})
	z.add("acme.dedyn.io", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns2.desec.org.")})
	z.add("acme.dedyn.io", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns.inside.test.")})
	z.add("ns1.desec.io", &dnsmessage.AResource{A: [4]byte{45, 54, 76, 1}})
	z.add("ns1.desec.io", &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2607:f740:e633:deec::2").As16()})
	z.add("ns2.desec.org", &dnsmessage.AResource{A: [4]byte{157, 53, 224, 1}})
	z.add("ns2.desec.org", &dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}}) // not on the internet
	z.add("ns.inside.test", &dnsmessage.AResource{A: [4]byte{192, 168, 1, 1}})
	z.add("ns.inside.test", &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
	// A name server's name the gate would not write is not asked, wherever
	// it points.
	z.add("acme.dedyn.io", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns*.desec.io.")})
	z.add("ns*.desec.io", &dnsmessage.AResource{A: [4]byte{45, 54, 76, 9}})
	z.rcode = map[string]dnsmessage.RCode{key("gate.acme.dedyn.io", dnsmessage.TypeCNAME): dnsmessage.RCodeNameError}
	r := newTestResolvers(z, "192.0.2.53:53")

	if got, err := r.CNAME(ctx, "_acme-challenge.gate.company.test"); err != nil || got != "gate.acme.dedyn.io" {
		t.Errorf("CNAME = %q, %v", got, err)
	}
	if got, err := r.CNAME(ctx, "gate.acme.dedyn.io"); err != nil || got != "" {
		t.Errorf("a name with no CNAME: %q, %v", got, err)
	}
	servers, err := r.Servers(ctx, "acme.dedyn.io")
	if err != nil {
		t.Fatal(err)
	}
	want := [][]netip.AddrPort{
		{netip.MustParseAddrPort("45.54.76.1:53"), netip.MustParseAddrPort("[2607:f740:e633:deec::2]:53")},
		{netip.MustParseAddrPort("157.53.224.1:53")},
	}
	if !slices.EqualFunc(servers, want, slices.Equal) {
		t.Errorf("Servers = %v", servers)
	}
}

// TestAddrsAreThoseAtTheEndOfTheCNAMEs: where a gate's name leads, whichever
// kind of address it has, and what is not known is told from what is nowhere.
func TestAddrsAreThoseAtTheEndOfTheCNAMEs(t *testing.T) {
	z := &zoneData{failFrom: map[netip.AddrPort]bool{netip.MustParseAddrPort("192.0.2.9:53"): true}}
	z.add("gate.example.org", cname("host.example.net"))
	z.add("host.example.net", cname("server.example.net"))
	z.add("server.example.net", &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}})
	z.add("server.example.net", &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::9").As16()})
	z.add("plain.example.org", &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}})
	z.add("round.example.org", cname("round.example.org"))
	r := newTestResolvers(z, "192.0.2.9:53", "192.0.2.53:53")
	for name, want := range map[string]string{
		"gate.example.org":    "[203.0.113.9 2001:db8::9]",
		"plain.example.org":   "[203.0.113.7]",
		"nowhere.example.org": "[]",
		"round.example.org":   "[]",
	} {
		if got, err := r.Addrs(t.Context(), name); err != nil || fmt.Sprint(got) != want {
			t.Errorf("%s leads to %v, %v", name, got, err)
		}
	}
	if len(z.asked) > 100 {
		t.Errorf("%d questions were asked", len(z.asked))
	}
	if got, err := newTestResolvers(z, "192.0.2.9:53").Addrs(t.Context(), "plain.example.org"); err == nil || got != nil {
		t.Errorf("with no answer: %v, %v", got, err)
	}
}

func TestResolversTakeOnlyTheAnswerToTheirQuestion(t *testing.T) {
	ctx := context.Background()
	z := &zoneData{}
	// Records for other names, or of other types, in the answer are passed
	// over.
	z.records = map[string][]dnsmessage.Resource{
		key("_acme-challenge.gate.borte.test", dnsmessage.TypeCNAME): {
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("elsewhere.test."), Class: dnsmessage.ClassINET}, Body: cname("evil.test")},
		},
	}
	r := newTestResolvers(z, "192.0.2.53:53")
	if got, err := r.CNAME(ctx, "_acme-challenge.gate.borte.test"); err != nil || got != "" {
		t.Errorf("a CNAME for another name was taken: %q, %v", got, err)
	}
	// Two CNAMEs for one name cannot be.
	z.add("two.borte.test", cname("a.test"))
	z.add("two.borte.test", cname("b.test"))
	if _, err := r.CNAME(ctx, "two.borte.test"); err == nil {
		t.Error("two CNAMEs were taken")
	}
	// A resolver that fails or refuses is passed over for the next.
	z.rcode = map[string]dnsmessage.RCode{key("x.borte.test", dnsmessage.TypeCNAME): dnsmessage.RCodeServerFailure}
	if _, err := r.CNAME(ctx, "x.borte.test"); !errors.Is(err, errDNS) {
		t.Errorf("SERVFAIL from every resolver: %v", err)
	}
	z.failFrom = map[netip.AddrPort]bool{netip.MustParseAddrPort("192.0.2.53:53"): true}
	z.add("y.borte.test", cname("z.borte.test"))
	r2 := newTestResolvers(z, "192.0.2.53:53", "192.0.2.54:53")
	if got, err := r2.CNAME(ctx, "y.borte.test"); err != nil || got != "z.borte.test" {
		t.Errorf("the next resolver was not asked: %q, %v", got, err)
	}
	// An answer cut short over UDP is asked again over TCP.
	z.add("cut.borte.test", &dnsmessage.TXTResource{TXT: []string{"a", "b"}})
	z.cut = map[string]bool{key("cut.borte.test", dnsmessage.TypeTXT): true}
	got, err := r2.TXT(ctx, netip.MustParseAddrPort("192.0.2.54:53"), "cut.borte.test")
	if err != nil || !slices.Equal(got, []string{"ab"}) {
		t.Errorf("TXT after a cut answer = %q, %v", got, err)
	}
	if last := z.asked[len(z.asked)-2:]; !strings.HasSuffix(last[0], "udp") || !strings.HasSuffix(last[1], "tcp") {
		t.Errorf("asked %q", last)
	}
	// A zone with no name server on the internet cannot be waited for.
	z.add("inside.test", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns.inside.test.")})
	z.add("ns.inside.test", &dnsmessage.AResource{A: [4]byte{10, 1, 1, 1}})
	if _, err := r2.Servers(ctx, "inside.test"); !errors.Is(err, errDNS) {
		t.Errorf("Servers with none on the internet: %v", err)
	}
	// At most eight name servers are asked, the first eight by name.
	for n := range maxServers + 1 {
		ns := fmt.Sprintf("ns%d.many.test", n)
		z.add("many.test", &dnsmessage.NSResource{NS: dnsmessage.MustNewName(ns + ".")})
		z.add(ns, &dnsmessage.AResource{A: [4]byte{45, 54, 77, byte(n + 1)}})
	}
	if s, err := r2.Servers(ctx, "many.test"); err != nil || len(s) != maxServers || s[0][0] != netip.MustParseAddrPort("45.54.77.1:53") {
		t.Errorf("Servers of nine: %v, %v", s, err)
	}
	// A name server that knows no such name says so, and that is no error;
	// one that fails is.
	z.rcode[key("gone.borte.test", dnsmessage.TypeTXT)] = dnsmessage.RCodeNameError
	z.rcode[key("broken.borte.test", dnsmessage.TypeTXT)] = dnsmessage.RCodeServerFailure
	if got, err := r2.TXT(ctx, netip.MustParseAddrPort("192.0.2.54:53"), "gone.borte.test"); err != nil || got != nil {
		t.Errorf("TXT of no such name = %q, %v", got, err)
	}
	if _, err := r2.TXT(ctx, netip.MustParseAddrPort("192.0.2.54:53"), "broken.borte.test"); !errors.Is(err, errDNS) {
		t.Errorf("TXT from a failing name server: %v", err)
	}

	// An answer to another question, or a message that is no answer,
	// counts for nothing, whatever records it holds.
	asked := dnsmessage.Question{Name: dnsmessage.MustNewName("_acme-challenge.gate.borte.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	build := func(h dnsmessage.Header, q dnsmessage.Question) []byte {
		b := dnsmessage.NewBuilder(nil, h)
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		_ = b.TXTResource(dnsmessage.ResourceHeader{Name: asked.Name, Class: dnsmessage.ClassINET}, dnsmessage.TXTResource{TXT: []string{value}})
		msg, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	if a, err := readAnswer(build(dnsmessage.Header{Response: true}, asked), asked); err != nil || !slices.Equal(a.values, []string{value}) {
		t.Errorf("the answer itself: %q, %v", a.values, err)
	}
	other := asked
	other.Name = dnsmessage.MustNewName("gate.borte.test.")
	for what, msg := range map[string][]byte{
		"an answer to another question": build(dnsmessage.Header{Response: true}, other),
		"a question":                    build(dnsmessage.Header{}, asked),
	} {
		if _, err := readAnswer(msg, asked); !errors.Is(err, errDNS) {
			t.Errorf("%s was taken", what)
		}
	}

	if _, err := NewResolvers(nil); err == nil {
		t.Error("NewResolvers took no resolver")
	}
	if _, err := NewResolvers([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")}); err == nil {
		t.Error("NewResolvers took an unspecified address")
	}
}

// FuzzReadAnswer holds, for any bytes: readAnswer never panics, and the
// names it gives have no capital letter and no final dot. Bytes beyond
// ASCII come through as they are, in a name the gate never takes.
// TestOnlyTheNameAskedIsReferred: a server that does not have a name points to
// others above it, and those are not the name's own.
func TestOnlyTheNameAskedIsReferred(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("gate.example.org."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}
	ns := func(owner string) dnsmessage.Resource {
		return resource(owner, &dnsmessage.NSResource{NS: dnsmessage.MustNewName("NS1.desec.io.")})
	}
	for what, c := range map[string]struct {
		answers, authority []dnsmessage.Resource
		want               []string
	}{
		"its own":              {nil, []dnsmessage.Resource{ns("gate.example.org")}, []string{"ns1.desec.io"}},
		"those above it":       {nil, []dnsmessage.Resource{ns("example.org"), ns("org")}, nil},
		"both":                 {nil, []dnsmessage.Resource{ns("example.org"), ns("Gate.Example.org")}, []string{"ns1.desec.io"}},
		"those of its answers": {[]dnsmessage.Resource{ns("gate.example.org")}, []dnsmessage.Resource{ns("gate.example.org")}, nil},
	} {
		m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}, Answers: c.answers, Authorities: c.authority}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if a, err := readAnswer(b, q); err != nil || !slices.Equal(a.below, c.want) || len(a.names) != len(c.answers) {
			t.Errorf("%s: %+v (%v)", what, a, err)
		}
		if len(c.authority) > 0 {
			if a, err := readAnswer(b[:len(b)-3], q); err == nil && len(c.answers) == 0 {
				t.Errorf("%s, cut short: %+v", what, a)
			}
		}
	}
}

func FuzzReadAnswer(f *testing.F) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("_acme-challenge.gate.borte.test."), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}
	kinds := []dnsmessage.Type{dnsmessage.TypeCNAME, dnsmessage.TypeNS, dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeTXT, caa.Type}
	z := &zoneData{}
	z.add("_acme-challenge.gate.borte.test", cname("Gate.ACME.dedyn.io"))
	seed, _ := z.ask(context.Background(), netip.MustParseAddrPort("192.0.2.1:53"), dnswire.Query{Question: q, HasQuestion: true}, false)
	f.Add(seed, byte(0))
	f.Add([]byte{}, byte(0))
	n := newInternet().zone("borte.test", "ns1.host.example").zone(q.Name.String()[:q.Name.Length-1], "ns1.desec.io").lets("borte.test", "issue "+caa.Opens)
	for kind, name := range map[byte]string{1: q.Name.String(), 5: "borte.test."} {
		asked := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: kinds[kind], Class: dnsmessage.ClassINET}
		seed, err := n.ask(context.Background(), netip.MustParseAddrPort(nameServers["ns1.host.example"]+":53"), dnswire.Query{Question: asked, HasQuestion: true}, false)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(seed, kind)
	}
	f.Fuzz(func(t *testing.T, resp []byte, kind byte) {
		q := q
		q.Type = kinds[int(kind)%len(kinds)]
		a, err := readAnswer(resp, q)
		if err != nil {
			return
		}
		for _, r := range a.caa {
			if q.Type != caa.Type || !r.Valid() {
				t.Fatalf("gave the CAA record %q", r)
			}
		}
		if len(a.below) > 0 && (q.Type != dnsmessage.TypeNS || len(a.names) > 0) {
			t.Fatalf("gave %q from below %s", a.below, q.Type)
		}
		for _, n := range slices.Concat(a.names, a.below) {
			if strings.ContainsFunc(n, func(r rune) bool { return r >= 'A' && r <= 'Z' }) || strings.HasSuffix(n, ".") {
				t.Fatalf("gave %q", n)
			}
			if strings.ContainsFunc(n, func(r rune) bool { return r > '~' }) && hostname.ValidRecord(n) {
				t.Fatalf("gave %q, which the gate would take", n)
			}
		}
	})
}

func TestFollowStopsAfterEightCNAMEsOrACircle(t *testing.T) {
	ctx := context.Background()
	chain := func(n int) map[string]string {
		m := map[string]string{}
		from := "_acme-challenge." + gate
		for i := range n {
			to := "hop" + string(rune('a'+i)) + ".borte.test"
			m[from], from = to, to
		}
		return m
	}
	if got, err := follow(ctx, (&fakeDNS{cnames: chain(MaxCNAMEs)}).CNAME, "_acme-challenge."+gate); err != nil || got != "hoph.borte.test" {
		t.Errorf("eight CNAMEs: %q, %v", got, err)
	}
	if got, err := follow(ctx, (&fakeDNS{}).CNAME, "_acme-challenge."+gate); err != nil || got != "_acme-challenge."+gate {
		t.Errorf("no CNAME: %q, %v", got, err)
	}
	for what, d := range map[string]*fakeDNS{
		"nine CNAMEs": {cnames: chain(MaxCNAMEs + 1)},
		"a circle":    {cnames: map[string]string{"_acme-challenge." + gate: "a.borte.test", "a.borte.test": "_acme-challenge." + gate}},
		"itself":      {cnames: map[string]string{"_acme-challenge." + gate: "_acme-challenge." + gate}},
		"a bad name":  {cnames: map[string]string{"_acme-challenge." + gate: "a/b.borte.test"}},
	} {
		var f *Failure
		if _, err := follow(ctx, d.CNAME, "_acme-challenge."+gate); !errors.As(err, &f) || f.Reason != ReasonCNAME || f.Stage != StageFind {
			t.Errorf("%s: %v", what, err)
		}
	}
	var f *Failure
	if _, err := follow(ctx, (&fakeDNS{cnameErr: errDNS}).CNAME, "_acme-challenge."+gate); !errors.As(err, &f) || f.Reason != ReasonDNS {
		t.Errorf("DNS failing: %v", err)
	}
	// A circle ends where it closes, not after eight CNAMEs.
	circle := &fakeDNS{cnames: map[string]string{"_acme-challenge." + gate: "a.borte.test", "a.borte.test": "_acme-challenge." + gate}}
	if _, err := follow(ctx, circle.CNAME, "_acme-challenge."+gate); err == nil || circle.asked != 2 {
		t.Errorf("a circle of two was asked about %d times", circle.asked)
	}
}

// deSEC's name servers are anycast, and this host sees only the nearest copy
// of each: the first order on a live server failed when Let's Encrypt,
// looking from elsewhere, met a copy that did not have the record yet.
func TestTheCAIsToldOnlyOnceTheCopiesOutOfSightHadTimeToCatchUp(t *testing.T) {
	// The default outlasts the slowest copies measured, about three
	// minutes, and the five minutes for which deSEC's zones let a resolver
	// keep "no such name".
	if _, _, settle := (&Issuer{}).timing(); settle != DefaultSettle || DefaultSettle < 5*time.Minute {
		t.Errorf("the wait for unseen copies is %v, the default %v", settle, DefaultSettle)
	}
	a, b := netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53")
	var mu sync.Mutex
	var looks int
	d := &fakeDNS{servers: [][]netip.AddrPort{{a}, {b}}}
	d.txt = func(netip.AddrPort, string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		looks++
		return []string{value}, nil
	}
	const settle = 300 * time.Millisecond
	i := &Issuer{DNS: d, Poll: 10 * time.Millisecond, Patience: 5 * time.Second, Settle: settle}
	start := time.Now()
	if err := i.visible(context.Background(), "borte.test", "_acme-challenge."+gate, value); err != nil {
		t.Fatal(err)
	}
	// Both servers answered at the first look, and still the wait went on.
	if took := time.Since(start); took < settle || looks != 2 {
		t.Errorf("visible after %v and %d looks; the copies out of sight need %v", took, looks, settle)
	}

	// An order stopped in that wait ends at once, at the same stage.
	i.Settle = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start = time.Now()
	var f *Failure
	if err := i.visible(ctx, "borte.test", "_acme-challenge."+gate, value); !errors.As(err, &f) || f.Stage != StageVisible {
		t.Errorf("stopped while waiting for the copies: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("a stopped order still waited %v", took)
	}
}

func TestVisibleWaitsForEveryNameServer(t *testing.T) {
	ctx := context.Background()
	a, b1, b2 := netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53"), netip.MustParseAddrPort("192.0.2.3:53")
	var mu sync.Mutex
	looks := map[netip.AddrPort]int{}
	d := &fakeDNS{servers: [][]netip.AddrPort{{a}, {b1, b2}}}
	d.txt = func(s netip.AddrPort, name string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		looks[s]++
		switch {
		case name != "_acme-challenge."+gate:
			return nil, errors.New("asked for another name")
		case s == a:
			return []string{"other", value}, nil
		case s == b1:
			return nil, errors.New("no answer")
		case looks[s] >= 3:
			return []string{value}, nil
		}
		return []string{"other"}, nil
	}
	i := &Issuer{DNS: d, Poll: 10 * time.Millisecond, Patience: 5 * time.Second, Settle: time.Millisecond}
	if err := i.visible(ctx, "borte.test", "_acme-challenge."+gate, value); err != nil {
		t.Fatal(err)
	}
	if looks[a] != 1 || looks[b2] != 3 {
		t.Errorf("looked %v times", looks)
	}

	// A server that never has it ends the wait at its patience.
	d.txt = func(netip.AddrPort, string) ([]string, error) { return nil, nil }
	i.Patience = 100 * time.Millisecond
	start := time.Now()
	var f *Failure
	if err := i.visible(ctx, "borte.test", "_acme-challenge."+gate, value); !errors.As(err, &f) || f.Reason != ReasonNotVisible || f.Stage != StageVisible {
		t.Errorf("never visible: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("the wait outlived its patience: %v", time.Since(start))
	}
	d.serverErr = errDNS
	if err := i.visible(ctx, "borte.test", "_acme-challenge."+gate, value); !errors.As(err, &f) || f.Reason != ReasonDNS {
		t.Errorf("name servers not found: %v", err)
	}
	d.servers, d.serverErr = nil, nil
	if err := i.visible(ctx, "borte.test", "_acme-challenge."+gate, value); !errors.As(err, &f) || f.Reason != ReasonDNS {
		t.Errorf("no name servers: %v", err)
	}
}
