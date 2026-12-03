package dnswire

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// FuzzParseQuery holds, for any message: Parse never panics; a message that is
// itself a response never gets an answer; a refusal's answer is a response
// with the query's ID; and a query taken packs into a query Parse takes
// again, the same.
func FuzzParseQuery(f *testing.F) {
	for _, o := range []q{
		plain("example.org"),
		plain("Gate.Example.org").with(func(o *q) { o.edns, o.udp, o.do = true, 4096, true }),
		plain("example.org").with(func(o *q) { o.edns, o.version = true, 1 }),
		plain("version.bind").with(func(o *q) { o.class = dnsmessage.ClassCHAOS }),
		plain("example.org").with(func(o *q) { o.options = []dnsmessage.Option{{Code: 10, Data: []byte("cookie!!")}}; o.edns = true }),
	} {
		f.Add(build(f, o))
	}
	f.Add([]byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0, 1, 0x10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, msg []byte) {
		query, err := Parse(msg)
		if err != nil {
			out := Refusal(query, err)
			if len(msg) >= headerLen && msg[2]&0x80 != 0 && out != nil {
				t.Fatal("a response got an answer")
			}
			if out == nil {
				if !errors.Is(err, ErrNotQuery) {
					t.Fatalf("no answer for %v", err)
				}
				return
			}
			var p dnsmessage.Parser
			h, perr := p.Start(out)
			if perr != nil || !h.Response || h.ID != query.ID {
				t.Fatalf("the refusal %x is not an answer to the query", out)
			}
			return
		}
		packed, err := query.Pack(query.ID)
		if err != nil {
			t.Fatalf("a query taken does not pack: %v", err)
		}
		again, err := Parse(packed)
		if err != nil || again.Question != query.Question || again.ID != query.ID || again.EDNS != query.EDNS ||
			again.DNSSECOK != query.DNSSECOK || again.UDPLimit() != query.UDPLimit() || !again.Recursion {
			t.Fatalf("packed %x reads back as %+v (%v), not %+v", packed, again, err, query)
		}
		if repacked, _ := again.Pack(query.ID); !bytes.Equal(repacked, packed) {
			t.Fatal("packing is not stable")
		}
	})
}

// FuzzPassedAnswer holds, for any answer from elsewhere: Passed never panics,
// what it lets through answers the question, and nothing that holds an
// address inside the block reaches the device.
func FuzzPassedAnswer(f *testing.F) {
	query, err := Parse(build(f, plain("example.org")))
	if err != nil {
		f.Fatal(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: query.ID, Response: true})
	_ = b.StartQuestions()
	_ = b.Question(query.Question)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: query.Question.Name, Class: dnsmessage.ClassINET}, dnsmessage.AResource{A: [4]byte{10, 229, 120, 2}})
	into, _ := b.Finish()
	f.Add(into, false)
	f.Add(into[:len(into)-4], true)
	block := netip.MustParsePrefix("10.229.120.0/24")
	f.Fuzz(func(t *testing.T, resp []byte, overUDP bool) {
		out, err := query.Passed(resp, block, overUDP)
		if err != nil {
			return
		}
		if !query.Answers(query.ID, out) {
			t.Fatal("passed an answer to another question")
		}
		if overUDP && len(out) > query.UDPLimit() {
			t.Fatal("passed an answer too long for UDP")
		}
		var p dnsmessage.Parser
		if _, err := p.Start(out); err != nil {
			t.Fatal(err)
		}
		_ = p.SkipAllQuestions()
		if in, err := leadsInto(&p, block); err != nil || in {
			t.Fatalf("passed an answer that leads into the gate (%v)", err)
		}
	})
}
