package dnswire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// q describes a query to build.
type q struct {
	id         uint16
	name       string
	typ        dnsmessage.Type
	class      dnsmessage.Class
	rd, cd, ad bool
	edns       bool
	udp        int
	do         bool
	version    uint8
	options    []dnsmessage.Option
}

// plain is a query a device's resolver sends: one A question, asking for
// recursion.
func plain(name string) q {
	return q{id: 0x4b1d, name: name, typ: dnsmessage.TypeA, class: dnsmessage.ClassINET, rd: true}
}

func (o q) with(f func(*q)) q { f(&o); return o }

func build(t testing.TB, o q) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: o.id, RecursionDesired: o.rd, CheckingDisabled: o.cd, AuthenticData: o.ad})
	must(t, b.StartQuestions())
	must(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(fqdn(o.name)), Type: o.typ, Class: o.class}))
	if o.edns {
		must(t, b.StartAdditionals())
		var rh dnsmessage.ResourceHeader
		must(t, rh.SetEDNS0(o.udp, dnsmessage.RCodeSuccess, o.do))
		rh.TTL |= uint32(o.version) << 16
		must(t, b.OPTResource(rh, dnsmessage.OPTResource{Options: o.options}))
	}
	msg, err := b.Finish()
	must(t, err)
	return msg
}

// fqdn adds the final dot a name in a message always has.
func fqdn(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// edit returns a copy of msg changed by f.
func edit(msg []byte, f func([]byte) []byte) []byte {
	return f(append([]byte(nil), msg...))
}

func setCount(at int, n uint16) func([]byte) []byte {
	return func(m []byte) []byte { binary.BigEndian.PutUint16(m[at:], n); return m }
}

// parsed reads an answer the gate built.
func parsed(t *testing.T, msg []byte) (dnsmessage.Header, []dnsmessage.Question, []dnsmessage.Resource, []dnsmessage.Resource) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	must(t, err)
	qs, err := p.AllQuestions()
	must(t, err)
	ans, err := p.AllAnswers()
	must(t, err)
	must(t, p.SkipAllAuthorities())
	add, err := p.AllAdditionals()
	must(t, err)
	return h, qs, ans, add
}

func TestParseTakesOnePlainQuestion(t *testing.T) {
	for _, tc := range []struct {
		why  string
		in   q
		edns bool
		size int
	}{
		{"no EDNS", plain("Example.org"), false, MinUDP},
		{"EDNS with a cookie and padding", plain("example.org").with(func(o *q) {
			o.edns, o.udp, o.do, o.cd, o.ad = true, 4096, true, true, true
			o.options = []dnsmessage.Option{{Code: 10, Data: []byte("12345678")}, {Code: 12, Data: make([]byte, 40)}}
		}), true, MaxUDP},
		{"EDNS asking for less than 512", plain("example.org").with(func(o *q) { o.edns, o.udp = true, 100 }), true, MinUDP},
		{"EDNS asking for 1000", plain("example.org").with(func(o *q) { o.edns, o.udp = true, 1000 }), true, 1000},
		{"the root", plain(".").with(func(o *q) { o.typ = dnsmessage.TypeNS }), false, MinUDP},
		{"HTTPS", plain("example.org").with(func(o *q) { o.typ = dnsmessage.TypeHTTPS }), false, MinUDP},
	} {
		got, err := Parse(build(t, tc.in))
		if err != nil {
			t.Fatalf("%s: %v", tc.why, err)
		}
		if got.ID != tc.in.id || got.Question.Name.String() != fqdn(tc.in.name) ||
			got.Question.Type != tc.in.typ || !got.HasQuestion || !got.Recursion || got.CheckingDisabled != tc.in.cd ||
			got.AuthenticData != tc.in.ad || got.EDNS != tc.edns || got.DNSSECOK != tc.in.do || got.UDPLimit() != tc.size {
			t.Errorf("%s: read %+v", tc.why, got)
		}
	}
}

func TestParseRefusesWhatIsNotOnePlainQuery(t *testing.T) {
	good := build(t, plain("example.org"))
	withOPT := build(t, plain("example.org").with(func(o *q) { o.edns, o.udp = true, 1232 }))
	opt := withOPT[len(good):] // the OPT record alone
	for _, tc := range []struct {
		why  string
		msg  []byte
		want error
	}{
		{"nothing", nil, ErrNotQuery},
		{"shorter than a header", good[:11], ErrNotQuery},
		{"longer than MaxQuery", append(append([]byte(nil), good...), make([]byte, MaxQuery)...), ErrNotQuery},
		{"a response", edit(good, func(m []byte) []byte { m[2] |= 0x80; return m }), ErrNotQuery},
		{"an inverse query", edit(good, func(m []byte) []byte { m[2] |= 1 << 3; return m }), ErrOpCode},
		{"a status query", edit(good, func(m []byte) []byte { m[2] |= 2 << 3; return m }), ErrOpCode},
		{"an update", edit(good, func(m []byte) []byte { m[2] |= 5 << 3; return m }), ErrOpCode},
		{"no question", setCount(4, 0)(append([]byte(nil), good[:12]...)), ErrFormat},
		{"two questions", edit(good, func(m []byte) []byte {
			return append(setCount(4, 2)(m), m[12:]...)
		}), ErrFormat},
		{"an answer in a query", setCount(6, 1)(append([]byte(nil), good...)), ErrFormat},
		{"an authority in a query", setCount(8, 1)(append([]byte(nil), good...)), ErrFormat},
		{"a whole answer record in a query", edit(good, func(m []byte) []byte {
			return append(setCount(6, 1)(m), 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1)
		}), ErrFormat},
		{"a whole authority record in a query", edit(good, func(m []byte) []byte {
			return append(setCount(8, 1)(m), 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1)
		}), ErrFormat},
		{"two OPT records", edit(withOPT, func(m []byte) []byte { return append(setCount(10, 2)(m), opt...) }), ErrFormat},
		{"a record that is not OPT", edit(good, func(m []byte) []byte {
			return append(setCount(10, 1)(m), 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1)
		}), ErrFormat},
		{"an OPT record with a name", edit(good, func(m []byte) []byte {
			return append(setCount(10, 1)(m), 1, 'x', 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
		}), ErrFormat},
		{"a damaged OPT record", withOPT[:len(withOPT)-1], ErrFormat},
		{"a truncated query", edit(good, func(m []byte) []byte { m[2] |= 0x02; return m }), ErrFormat},
		{"an RCODE in a query", edit(good, func(m []byte) []byte { m[3] |= 3; return m }), ErrFormat},
		{"a question cut short", good[:len(good)-2], ErrFormat},
		{"a dot inside a label", edit(good, func(m []byte) []byte { m[13+3] = '.'; return m }), ErrFormat},
		{"a name pointing at itself", edit(good[:12], func(m []byte) []byte {
			return append(m, 0xc0, 12, 0, 1, 0, 1)
		}), ErrFormat},
		{"EDNS version 1", build(t, plain("example.org").with(func(o *q) { o.edns, o.version = true, 1 })), ErrVersion},
		{"class CHAOS", build(t, plain("version.bind").with(func(o *q) { o.class = dnsmessage.ClassCHAOS })), ErrRefused},
		{"class ANY", build(t, plain("example.org").with(func(o *q) { o.class = dnsmessage.ClassANY })), ErrRefused},
		{"a zone transfer", build(t, plain("example.org").with(func(o *q) { o.typ = dnsmessage.TypeAXFR })), ErrRefused},
		{"an incremental transfer", build(t, plain("example.org").with(func(o *q) { o.typ = typeIXFR })), ErrRefused},
		{"OPT as a question", build(t, plain("example.org").with(func(o *q) { o.typ = dnsmessage.TypeOPT })), ErrRefused},
		{"TSIG as a question", build(t, plain("example.org").with(func(o *q) { o.typ = typeTSIG })), ErrRefused},
		{"TKEY as a question", build(t, plain("example.org").with(func(o *q) { o.typ = typeTKEY })), ErrRefused},
	} {
		if _, err := Parse(tc.msg); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.why, err, tc.want)
		}
	}
}

func TestEachRefusalGetsItsOwnAnswer(t *testing.T) {
	good := build(t, plain("example.org"))
	for _, tc := range []struct {
		why   string
		msg   []byte
		rcode dnsmessage.RCode
		opt   bool
	}{
		{"another operation", edit(good, func(m []byte) []byte { m[2] |= 2 << 3; return m }), dnsmessage.RCodeNotImplemented, false},
		{"two questions", setCount(4, 2)(append([]byte(nil), good...)), dnsmessage.RCodeFormatError, false},
		{"class CHAOS", build(t, plain("version.bind").with(func(o *q) { o.class = dnsmessage.ClassCHAOS })), dnsmessage.RCodeRefused, false},
		{"EDNS version 1", build(t, plain("example.org").with(func(o *q) { o.edns, o.version, o.udp = true, 1, 1232 })), rcodeBadVersion, true},
	} {
		query, err := Parse(tc.msg)
		out := Refusal(query, err)
		if out == nil {
			t.Fatalf("%s: no answer", tc.why)
		}
		h, _, ans, add := parsed(t, out)
		rcode := h.RCode
		if len(add) == 1 {
			rcode = add[0].Header.ExtendedRCode(h.RCode)
		}
		if !h.Response || h.CheckingDisabled || h.ID != 0x4b1d || rcode != tc.rcode || len(ans) != 0 || (len(add) == 1) != tc.opt {
			t.Errorf("%s: answered %+v, rcode %v, %d answers, %d additional", tc.why, h, rcode, len(ans), len(add))
		}
		if tc.opt && add[0].Header.TTL>>16&0xff != 0 {
			t.Errorf("%s: the answer's OPT record is not version 0", tc.why)
		}
	}
	for _, msg := range [][]byte{nil, good[:5], edit(good, func(m []byte) []byte { m[2] |= 0x80; return m })} {
		query, err := Parse(msg)
		if out := Refusal(query, err); out != nil {
			t.Errorf("a message that is not a query got an answer: %x", out)
		}
	}
}

func TestAnswerGivesOneRecordOfTheTypeAsked(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.229.120.1"), netip.MustParseAddr("fd00:4::1")
	for _, tc := range []struct {
		why  string
		typ  dnsmessage.Type
		addr netip.Addr
		want netip.Addr
	}{
		{"A for an IPv4 address", dnsmessage.TypeA, v4, v4},
		{"AAAA for an IPv6 address", dnsmessage.TypeAAAA, v6, v6},
		{"AAAA for an IPv4 address", dnsmessage.TypeAAAA, v4, netip.Addr{}},
		{"A for an IPv6 address", dnsmessage.TypeA, v6, netip.Addr{}},
		{"HTTPS", dnsmessage.TypeHTTPS, v4, netip.Addr{}},
		{"ANY", dnsmessage.TypeALL, v4, netip.Addr{}},
		{"A with no address", dnsmessage.TypeA, netip.Addr{}, netip.Addr{}},
	} {
		query, err := Parse(build(t, plain("Gate.Example.org").with(func(o *q) { o.typ, o.edns, o.udp, o.do = tc.typ, true, 4096, true })))
		must(t, err)
		h, qs, ans, add := parsed(t, query.Answer(tc.addr))
		if !h.Response || !h.Authoritative || h.RCode != dnsmessage.RCodeSuccess || h.ID != 0x4b1d || !h.RecursionDesired ||
			len(qs) != 1 || qs[0] != query.Question || len(add) != 1 || !add[0].Header.DNSSECAllowed() {
			t.Fatalf("%s: answered %+v %v %v", tc.why, h, qs, add)
		}
		if !tc.want.IsValid() {
			if len(ans) != 0 {
				t.Errorf("%s: wanted no record, got %v", tc.why, ans)
			}
			continue
		}
		if len(ans) != 1 || ans[0].Header.TTL != TTL || ans[0].Header.Name.String() != "Gate.Example.org." {
			t.Fatalf("%s: got %v", tc.why, ans)
		}
		var got netip.Addr
		switch r := ans[0].Body.(type) {
		case *dnsmessage.AResource:
			got = netip.AddrFrom4(r.A)
		case *dnsmessage.AAAAResource:
			got = netip.AddrFrom16(r.AAAA)
		}
		if got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.why, got, tc.want)
		}
	}
}

func TestPackPassesOnOnlyTheQuestion(t *testing.T) {
	device := build(t, plain("Example.org").with(func(o *q) {
		o.rd, o.edns, o.udp, o.do, o.cd = false, true, 4096, true, true
		o.options = []dnsmessage.Option{{Code: 8, Data: []byte{0, 1, 24, 0, 192, 0, 2}}, {Code: 10, Data: []byte("cookie!!")}}
	}))
	query, err := Parse(device)
	must(t, err)
	out, err := query.Pack(0x7777)
	must(t, err)
	h, qs, ans, add := parsed(t, out)
	if h.ID != 0x7777 || h.Response || !h.RecursionDesired || !h.CheckingDisabled || len(qs) != 1 || qs[0] != query.Question || len(ans) != 0 {
		t.Fatalf("packed %+v %v", h, qs)
	}
	if len(add) != 1 || add[0].Header.Class != MaxUDP || !add[0].Header.DNSSECAllowed() || len(add[0].Body.(*dnsmessage.OPTResource).Options) != 0 {
		t.Fatalf("the OPT record passed on is %+v", add)
	}
	if bytes.Contains(out, []byte("cookie!!")) || bytes.Contains(out, []byte{192, 0, 2}) {
		t.Error("an option the device sent was passed on")
	}
	again, err := Parse(out)
	must(t, err)
	if repacked, _ := again.Pack(0x7777); !bytes.Equal(repacked, out) {
		t.Error("a packed query does not pack again the same")
	}

	noEDNS, err := Parse(build(t, plain("example.org")))
	must(t, err)
	out, err = noEDNS.Pack(1)
	must(t, err)
	if _, _, _, add := parsed(t, out); len(add) != 0 {
		t.Error("an OPT record was added to a query that had none")
	}
	if _, err := (Query{}).Pack(1); err == nil {
		t.Error("a query without a question was packed")
	}
}

func TestAnswersMatchOnlyTheQuestionAsked(t *testing.T) {
	query, err := Parse(build(t, plain("example.org")))
	must(t, err)
	resp := func(f func(*dnsmessage.Header, *dnsmessage.Question)) []byte {
		h := dnsmessage.Header{ID: 9, Response: true, RecursionDesired: true, RecursionAvailable: true}
		question := query.Question
		f(&h, &question)
		b := dnsmessage.NewBuilder(nil, h)
		must(t, b.StartQuestions())
		must(t, b.Question(question))
		out, err := b.Finish()
		must(t, err)
		return out
	}
	same := func(*dnsmessage.Header, *dnsmessage.Question) {}
	if !query.Answers(9, resp(same)) {
		t.Fatal("the answer to the question was not taken")
	}
	if !query.Answers(9, resp(func(_ *dnsmessage.Header, q *dnsmessage.Question) { q.Name = dnsmessage.MustNewName("EXAMPLE.org.") })) {
		t.Error("an answer differing only in case was not taken")
	}
	for why, msg := range map[string][]byte{
		"another ID":     resp(func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.ID = 10 }),
		"not a response": resp(func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.Response = false }),
		"another opcode": resp(func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.OpCode = 2 }),
		"another name":   resp(func(_ *dnsmessage.Header, q *dnsmessage.Question) { q.Name = dnsmessage.MustNewName("example.com.") }),
		"another type":   resp(func(_ *dnsmessage.Header, q *dnsmessage.Question) { q.Type = dnsmessage.TypeAAAA }),
		"another class":  resp(func(_ *dnsmessage.Header, q *dnsmessage.Question) { q.Class = dnsmessage.ClassCHAOS }),
		"no question":    setCount(4, 0)(resp(same)[:12]),
		"two questions":  setCount(4, 2)(resp(same)),
		"a cut header":   resp(same)[:11],
		"a damaged name": resp(same)[:15],
		"a longer name": resp(func(_ *dnsmessage.Header, q *dnsmessage.Question) {
			q.Name = dnsmessage.MustNewName("example.org.example.")
		}),
		"nothing":          nil,
		"over 64 KiB long": append(resp(same), make([]byte, MaxTCP)...),
	} {
		if query.Answers(9, msg) {
			t.Errorf("%s: taken as the answer", why)
		}
	}
	if (Query{}).Answers(0, resp(same)) {
		t.Error("an answer was taken for a query without a question")
	}
}

// record is one record of a response to build.
type record struct {
	section int // 0 answer, 1 authority, 2 additional
	addr    netip.Addr
	txt     string
}

func response(t *testing.T, query Query, truncated bool, records ...record) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: query.ID, Response: true, Truncated: truncated, RecursionDesired: true, RecursionAvailable: true})
	must(t, b.StartQuestions())
	must(t, b.Question(query.Question))
	for section, start := range []func() error{b.StartAnswers, b.StartAuthorities, b.StartAdditionals} {
		must(t, start())
		for _, r := range records {
			if r.section != section {
				continue
			}
			rh := dnsmessage.ResourceHeader{Name: query.Question.Name, Class: dnsmessage.ClassINET, TTL: 300}
			switch {
			case r.addr.Is4():
				must(t, b.AResource(rh, dnsmessage.AResource{A: r.addr.As4()}))
			case r.addr.Is6():
				must(t, b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: r.addr.As16()}))
			default:
				must(t, b.TXTResource(rh, dnsmessage.TXTResource{TXT: []string{r.txt}}))
			}
		}
	}
	out, err := b.Finish()
	must(t, err)
	return out
}

func TestPassedRefusesAnswersThatLeadIntoTheGate(t *testing.T) {
	block := netip.MustParsePrefix("10.229.120.0/24")
	query, err := Parse(build(t, plain("example.org")))
	must(t, err)
	outside := record{addr: netip.MustParseAddr("192.0.2.7")}
	ok := response(t, query, false, outside, record{section: 1, txt: "x"}, record{section: 2, addr: netip.MustParseAddr("2001:db8::1")})
	if got, err := query.Passed(ok, block, true); err != nil || !bytes.Equal(got, ok) {
		t.Fatalf("a plain answer was not passed: %v", err)
	}
	for why, resp := range map[string][]byte{
		"an answer into the block":       response(t, query, false, outside, record{addr: netip.MustParseAddr("10.229.120.2")}),
		"an authority into the block":    response(t, query, false, record{section: 1, addr: netip.MustParseAddr("10.229.120.1")}),
		"an additional into the block":   response(t, query, false, record{section: 2, addr: netip.MustParseAddr("10.229.120.200")}),
		"a mapped IPv6 address into it":  response(t, query, false, record{addr: netip.MustParseAddr("::ffff:10.229.120.3")}),
		"an answer with another ID":      edit(ok, func(m []byte) []byte { m[1] ^= 1; return m }),
		"an answer to another question":  response(t, Query{ID: query.ID, Question: dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, HasQuestion: true}, false, outside),
		"a record cut short":             ok[:len(ok)-3],
		"a count beyond the records":     setCount(6, 3)(append([]byte(nil), ok...)),
		"a response that is not one":     edit(ok, func(m []byte) []byte { m[2] &^= 0x80; return m }),
		"a record with a damaged length": edit(response(t, query, false, outside), func(m []byte) []byte { m[len(m)-5] = 9; return m }),
		"an address two bytes long":      edit(response(t, query, false, outside), func(m []byte) []byte { m[len(m)-5] = 2; return m }),
		"an IPv6 address four bytes long": edit(response(t, query, false, record{addr: netip.MustParseAddr("2001:db8::1")}), func(m []byte) []byte {
			m[len(m)-17] = 4
			return m
		}),
	} {
		if _, err := query.Passed(resp, block, false); !errors.Is(err, ErrAnswer) {
			t.Errorf("%s: passed (%v)", why, err)
		}
	}
}

func TestPassedSendsLongAnswersToTCP(t *testing.T) {
	block := netip.MustParsePrefix("10.229.120.0/24")
	query, err := Parse(build(t, plain("example.org")))
	must(t, err)
	long := response(t, query, false, record{txt: strings.Repeat("x", 250)}, record{txt: strings.Repeat("y", 250)}, record{txt: "z"})
	if len(long) <= MinUDP {
		t.Fatalf("the long answer is only %d bytes", len(long))
	}
	check := func(why string, out []byte) {
		t.Helper()
		h, qs, ans, _ := parsed(t, out)
		if !h.Truncated || h.ID != query.ID || len(qs) != 1 || qs[0] != query.Question || len(ans) != 0 {
			t.Errorf("%s: got %+v %v %v", why, h, qs, ans)
		}
	}
	out, err := query.Passed(long, block, true)
	must(t, err)
	check("too long for UDP", out)
	if out, err := query.Passed(long, block, false); err != nil || !bytes.Equal(out, long) {
		t.Errorf("a long answer over TCP was changed: %v", err)
	}
	cut := response(t, query, true, record{txt: "partial"})
	out, err = query.Passed(cut, block, true)
	must(t, err)
	check("truncated by the resolver", out)

	big, err := Parse(build(t, plain("example.org").with(func(o *q) { o.edns, o.udp = true, 1232 })))
	must(t, err)
	if out, err := big.Passed(response(t, big, false, record{txt: strings.Repeat("x", 250)}, record{txt: strings.Repeat("y", 250)}, record{txt: "z"}), block, true); err != nil || len(out) <= MinUDP {
		t.Errorf("an answer within the device's EDNS size was cut: %v", err)
	}
}

func TestSameNameIgnoresOnlyASCIICase(t *testing.T) {
	n := func(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }
	if !SameName(n("Example.ORG."), n("example.org.")) {
		t.Error("names differing in case are not the same")
	}
	for _, pair := range [][2]string{{"example.org.", "example.com."}, {"example.org.", "example.org.x."}, {"\xc4.", "\xe4."}} {
		if SameName(n(pair[0]), n(pair[1])) {
			t.Errorf("%q and %q are the same", pair[0], pair[1])
		}
	}
	if got := Lower(n("GaTe.\xc4X.")); got != "gate.\xc4x." {
		t.Errorf("Lower gave %q", got)
	}
}
