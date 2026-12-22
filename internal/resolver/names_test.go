package resolver

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

var testNames = Names{
	Name:   "gate.borte.test",
	Block:  netip.MustParsePrefix("10.229.120.0/24"),
	Pages:  netip.MustParseAddr("10.229.120.1"),
	Admin:  netip.MustParseAddr("10.229.120.2"),
	Places: netip.MustParseAddr("10.229.120.3"),
}

func testTable(t testing.TB, n Names) table {
	t.Helper()
	tb, err := newTable(n)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// ask builds a query from a device's resolver.
func ask(t testing.TB, name string, typ dnsmessage.Type, rd bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: rd})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// read returns an answer's header and the addresses it holds.
func read(t testing.TB, msg []byte) (dnsmessage.Header, []netip.Addr) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	var addrs []netip.Addr
	for _, a := range answers {
		switch r := a.Body.(type) {
		case *dnsmessage.AResource:
			addrs = append(addrs, netip.AddrFrom4(r.A))
		case *dnsmessage.AAAAResource:
			addrs = append(addrs, netip.AddrFrom16(r.AAAA))
		}
	}
	return h, addrs
}

func TestThePagesNameLeadsOnlyAdminDevicesToTheAdminAddress(t *testing.T) {
	tb := testTable(t, testNames)
	for _, tc := range []struct {
		name  string
		admin bool
		want  netip.Addr
	}{
		{"gate.borte.test.", false, testNames.Pages},
		{"gate.borte.test.", true, testNames.Admin},
		{"GATE.Borte.Test.", true, testNames.Admin},
		{"Gate.borte.test.", false, testNames.Pages},
	} {
		act, _, out := tb.decide(ask(t, tc.name, dnsmessage.TypeA, true), tc.admin)
		if act != reply {
			t.Fatalf("%s (admin %v): action %v", tc.name, tc.admin, act)
		}
		h, addrs := read(t, out)
		if h.RCode != dnsmessage.RCodeSuccess || !h.Authoritative || len(addrs) != 1 || addrs[0] != tc.want {
			t.Errorf("%s (admin %v): got %v %v, want %v", tc.name, tc.admin, h.RCode, addrs, tc.want)
		}
	}
}

func TestNamesUnderThePagesNameLeadToThePlaces(t *testing.T) {
	tb := testTable(t, testNames)
	for _, name := range []string{"wiki.gate.borte.test.", "a.b.c.gate.borte.test.", "WIKI.GATE.BORTE.TEST.", "_x.gate.borte.test."} {
		for _, admin := range []bool{false, true} {
			act, _, out := tb.decide(ask(t, name, dnsmessage.TypeA, true), admin)
			if act != reply {
				t.Fatalf("%s: action %v", name, act)
			}
			if _, addrs := read(t, out); len(addrs) != 1 || addrs[0] != testNames.Places {
				t.Errorf("%s: got %v", name, addrs)
			}
		}
	}
	for _, name := range []string{"xgate.borte.test.", "borte.test.", "gate.borte.test.example.", "gate-borte.test."} {
		if act, _, _ := tb.decide(ask(t, name, dnsmessage.TypeA, true), true); act != pass {
			t.Errorf("%s is not Borte's, but was answered (%v)", name, act)
		}
	}
}

// The resolver answers a web place's name as it does any other under the
// pages' name, byte for byte but for the name, whatever is asked: it holds
// no list of them.
func TestAWebPlacesNameIsAnsweredLikeNone(t *testing.T) {
	tb := testTable(t, testNames)
	for typ := range dnsmessage.Type(300) {
		for _, admin := range []bool{false, true} {
			var got [2]string
			for i, label := range []string{"wiki", "none"} {
				act, _, out := tb.decide(ask(t, label+"."+testNames.Name+".", typ, true), admin)
				if act == pass || !bytes.Contains(out, []byte(label)) {
					t.Fatalf("%s, type %d: action %v, %q", label, typ, act, out)
				}
				got[i] = fmt.Sprint(act, strings.ReplaceAll(string(out), label, "name"))
			}
			if got[0] != got[1] {
				t.Errorf("type %d, admin %v: %q and %q", typ, admin, got[0], got[1])
			}
		}
	}
}

func TestOnlyTheTunnelsFamilyIsAnswered(t *testing.T) {
	tb := testTable(t, testNames)
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS, dnsmessage.TypeMX, dnsmessage.TypeALL} {
		for _, name := range []string{"gate.borte.test.", "wiki.gate.borte.test."} {
			act, _, out := tb.decide(ask(t, name, typ, true), false)
			if act != reply {
				t.Fatalf("%s %v: action %v", name, typ, act)
			}
			if h, addrs := read(t, out); h.RCode != dnsmessage.RCodeSuccess || len(addrs) != 0 {
				t.Errorf("%s %v: got %v %v, want an empty answer", name, typ, h.RCode, addrs)
			}
		}
	}

	v6 := Names{Name: "gate.borte.test", Block: netip.MustParsePrefix("fd00:4::/64"),
		Pages: netip.MustParseAddr("fd00:4::1"), Admin: netip.MustParseAddr("fd00:4::2"), Places: netip.MustParseAddr("fd00:4::3")}
	tb6 := testTable(t, v6)
	_, _, out := tb6.decide(ask(t, "gate.borte.test.", dnsmessage.TypeAAAA, true), true)
	if _, addrs := read(t, out); len(addrs) != 1 || addrs[0] != v6.Admin {
		t.Errorf("AAAA on an IPv6 tunnel: got %v", addrs)
	}
	_, _, out = tb6.decide(ask(t, "gate.borte.test.", dnsmessage.TypeA, true), true)
	if _, addrs := read(t, out); len(addrs) != 0 {
		t.Errorf("A on an IPv6 tunnel: got %v", addrs)
	}
}

func TestTheHostsOwnNamesHaveNoAddress(t *testing.T) {
	tb := testTable(t, testNames)
	for _, name := range []string{"_gateway.", "_outbound.", "_localdnsstub.", "_localdnsproxy.", "borte-gate.", "localhost.",
		"LOCALHOST.", "x.localhost.", "localhost.localdomain.", "localdomain.", "ip6-localhost.", "com.", "."} {
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeALL} {
			act, _, out := tb.decide(ask(t, name, typ, true), true)
			if act != reply {
				t.Fatalf("%s %v was passed on", name, typ)
			}
			if h, addrs := read(t, out); h.RCode != dnsmessage.RCodeSuccess || len(addrs) != 0 {
				t.Errorf("%s %v: got %v %v", name, typ, h.RCode, addrs)
			}
		}
	}
	// Other types are not made up from the host, and DNSSEC needs them.
	for _, tc := range []struct {
		name string
		typ  dnsmessage.Type
	}{{"com.", dnsmessage.TypeNS}, {".", dnsmessage.TypeNS}, {"org.", dnsmessage.TypeSOA}, {"_gateway.", dnsmessage.TypeMX}} {
		if act, _, _ := tb.decide(ask(t, tc.name, tc.typ, true), false); act != pass {
			t.Errorf("%s %v was not passed on", tc.name, tc.typ)
		}
	}
	for _, name := range []string{"localhost.example.org.", "example.org.", "notlocalhost.example.", "xlocalhost.example."} {
		if hostOwn(name) {
			t.Errorf("%s is taken for the host's own", name)
		}
	}
}

func TestQueriesWithoutRecursionAreRefused(t *testing.T) {
	tb := testTable(t, testNames)
	act, _, out := tb.decide(ask(t, "example.org.", dnsmessage.TypeA, false), false)
	if act != reply {
		t.Fatalf("a query without recursion was %v", act)
	}
	if h, _ := read(t, out); h.RCode != dnsmessage.RCodeRefused {
		t.Errorf("got %v", h.RCode)
	}
	if act, _, out := tb.decide(ask(t, "gate.borte.test.", dnsmessage.TypeA, false), false); act != reply {
		t.Errorf("the pages' name without recursion was %v", act)
	} else if _, addrs := read(t, out); len(addrs) != 1 {
		t.Errorf("the pages' name without recursion: %v", addrs)
	}
	if act, q, _ := tb.decide(ask(t, "Example.org.", dnsmessage.TypeA, true), false); act != pass || q.Question.Name.String() != "Example.org." {
		t.Errorf("a plain query was %v", act)
	}
}

func TestMalformedQueriesAreRefusedNotPassed(t *testing.T) {
	tb := testTable(t, testNames)
	good := ask(t, "example.org.", dnsmessage.TypeA, true)
	response := append([]byte(nil), good...)
	response[2] |= 0x80
	if act, _, out := tb.decide(response, false); act != drop || out != nil {
		t.Errorf("a response got %v", act)
	}
	if act, _, _ := tb.decide(good[:8], false); act != drop {
		t.Errorf("half a header got %v", act)
	}
	twice := append([]byte(nil), good...)
	twice[5] = 2
	if act, _, out := tb.decide(twice, false); act != reply {
		t.Errorf("two questions got %v", act)
	} else if h, _ := read(t, out); h.RCode != dnsmessage.RCodeFormatError {
		t.Errorf("two questions got %v", h.RCode)
	}
}

func TestNamesRefuseWhatWouldMisdirect(t *testing.T) {
	for why, f := range map[string]func(*Names){
		"no name":                    func(n *Names) { n.Name = "" },
		"a name with a final dot":    func(n *Names) { n.Name = "gate.borte.test." },
		"a name in capitals":         func(n *Names) { n.Name = "Gate.borte.test" },
		"a block not masked":         func(n *Names) { n.Block = netip.MustParsePrefix("10.229.120.5/24") },
		"no block":                   func(n *Names) { n.Block = netip.Prefix{} },
		"the pages outside":          func(n *Names) { n.Pages = netip.MustParseAddr("10.229.121.1") },
		"the admin outside":          func(n *Names) { n.Admin = netip.MustParseAddr("192.0.2.1") },
		"the places outside":         func(n *Names) { n.Places = netip.MustParseAddr("10.229.121.3") },
		"no admin address":           func(n *Names) { n.Admin = netip.Addr{} },
		"the admin on the pages":     func(n *Names) { n.Admin = n.Pages },
		"the places on the admin":    func(n *Names) { n.Places = n.Admin },
		"the places on the pages":    func(n *Names) { n.Places = n.Pages },
		"an IPv6 address on IPv4":    func(n *Names) { n.Places = netip.MustParseAddr("fd00::3") },
		"a mapped address":           func(n *Names) { n.Pages = netip.MustParseAddr("::ffff:10.229.120.1") },
		"an address with a zone":     func(n *Names) { n.Pages = netip.MustParseAddr("fe80::1%wg0") },
		"a v4 block, a v6 admin too": func(n *Names) { n.Admin = netip.MustParseAddr("::2") },
	} {
		n := testNames
		f(&n)
		if _, err := newTable(n); err == nil {
			t.Errorf("%s: taken", why)
		}
	}
}

// FuzzDecideQuery holds, for any message: decide never panics, never answers a
// message that is itself a response, answers with the query's ID, and
// passes on only a query for a name that is not Borte's.
func FuzzDecideQuery(f *testing.F) {
	f.Add(ask(f, "gate.borte.test.", dnsmessage.TypeA, true), true)
	f.Add(ask(f, "wiki.gate.borte.test.", dnsmessage.TypeAAAA, false), false)
	f.Add(ask(f, "example.org.", dnsmessage.TypeA, true), false)
	f.Add(ask(f, "_gateway.", dnsmessage.TypeA, true), false)
	tb := testTable(f, testNames)
	f.Fuzz(func(t *testing.T, msg []byte, admin bool) {
		act, q, out := tb.decide(msg, admin)
		switch act {
		case drop:
			if out != nil {
				t.Fatal("drop with an answer")
			}
		case reply:
			if len(msg) >= 12 && msg[2]&0x80 != 0 {
				t.Fatal("answered a response")
			}
			var p dnsmessage.Parser
			h, err := p.Start(out)
			if err != nil || !h.Response || h.ID != q.ID {
				t.Fatalf("the answer %x is not one", out)
			}
		case pass:
			name := q.Question.Name.String()
			if !q.Recursion || out != nil || tb.name == lowerASCII(name) || strings.HasSuffix(lowerASCII(name), tb.under) || hostOwn(lowerASCII(name)) && addressQuestion(q.Question.Type) {
				t.Fatalf("passed on %q", name)
			}
		default:
			t.Fatalf("action %v", act)
		}
	})
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
