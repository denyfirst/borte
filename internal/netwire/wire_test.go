package netwire

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/denyfirst/borte/internal/ceiling"
)

var key = [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

var device = netip.MustParseAddr("10.77.0.5")

// samples holds one valid request per verb, with the length it encodes to.
var samples = []struct {
	r    Request
	size int
}{
	{Request{Verb: AddPeer, Key: key, Addr: device, Until: 1893456000, WithPSK: true}, 2 + 32 + 5 + 8 + 1},
	{Request{Verb: AddPeer, Key: key, Addr: netip.MustParseAddr("fd77::5")}, 2 + 32 + 17 + 8 + 1},
	{Request{Verb: RemovePeer, Key: key}, 2 + 32},
	{Request{Verb: SetExpiry, Key: key, Until: 1893456000}, 2 + 32 + 8},
	{Request{Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/16"),
		Ports: []ceiling.PortRange{{First: 22, Last: 22}, {First: 8000, Last: 8099}}, NeedsUnlock: true}, 2 + 5 + 1 + 6 + 1 + 8 + 8 + 1},
	{Request{Verb: RevokeGrant, Addr: device, Proto: ceiling.UDP, Network: netip.MustParsePrefix("fd20:1::/64")}, 2 + 5 + 1 + 18},
	{Request{Verb: Unlock, Addr: device, Until: 1893456000}, 2 + 5 + 8},
	{Request{Verb: Lock, Addr: device}, 2 + 5},
	{Request{Verb: RotateServerKey}, 2},
	{Request{Verb: AddWebPlace, Place: 7, Backend: netip.MustParseAddrPort("10.20.5.10:8080")}, 2 + 4 + 5 + 2},
	{Request{Verb: RemoveWebPlace, Place: 7}, 2 + 4},
	{Request{Verb: GrantWebPlace, Addr: device, Place: 7, Until: 1893456000}, 2 + 5 + 4 + 8},
	{Request{Verb: RevokeWebPlace, Addr: device, Place: 7}, 2 + 5 + 4},
	{Request{Verb: May, Addr: device, Place: 7}, 2 + 5 + 4},
}

func mustEncode(t *testing.T, r Request) []byte {
	t.Helper()
	b, err := Encode(r)
	if err != nil {
		t.Fatalf("Encode(%+v): %v", r, err)
	}
	return b
}

func TestRequestsRoundTripInOneCanonicalForm(t *testing.T) {
	seen := map[Verb]bool{}
	for _, s := range samples {
		b := mustEncode(t, s.r)
		if len(b) != s.size {
			t.Errorf("verb %d: %d bytes, want %d", s.r.Verb, len(b), s.size)
		}
		got, err := Decode(b)
		if err != nil || !reflect.DeepEqual(got, s.r) {
			t.Fatalf("verb %d: Decode = %+v, %v; want %+v", s.r.Verb, got, err, s.r)
		}
		if again := mustEncode(t, got); !bytes.Equal(again, b) {
			t.Fatalf("verb %d: not one canonical form", s.r.Verb)
		}
		seen[s.r.Verb] = true
	}
	for v := range schema {
		if !seen[v] {
			t.Errorf("verb %d has no sample", v)
		}
	}
}

func TestDecodeRequestRefusesMalformedInput(t *testing.T) {
	refuse := func(name string, b []byte) {
		t.Helper()
		if r, err := Decode(b); !errors.Is(err, ErrMalformed) || !reflect.DeepEqual(r, Request{}) {
			t.Errorf("%s: got %+v, %v; want refused", name, r, err)
		}
	}
	// Every sample cut short at every length, and with one byte too many.
	for _, s := range samples {
		b := mustEncode(t, s.r)
		for n := range len(b) {
			refuse("truncated", b[:n])
		}
		refuse("trailing byte", append(bytes.Clone(b), 0))
	}
	refuse("empty", nil)
	refuse("oversized", append([]byte{Version, byte(RotateServerKey)}, make([]byte, MaxMessage)...))
	refuse("wrong version", []byte{2, byte(RotateServerKey)})
	for _, v := range []byte{0, 13, 31, 33, 255} {
		refuse("unknown verb", []byte{Version, v})
	}

	// Lock carries one address: family byte, then the address.
	lock := func(addr ...byte) []byte { return append([]byte{Version, byte(Lock)}, addr...) }
	refuse("family 5", lock(5, 10, 77, 0, 5))
	refuse("IPv4 written as IPv6", lock(append([]byte{6}, netip.MustParseAddr("::ffff:10.77.0.5").AsSlice()...)...))
	for _, a := range []string{"0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "ff02::1"} {
		addr := netip.MustParseAddr(a)
		family := byte(4)
		if addr.Is6() {
			family = 6
		}
		refuse("device address "+a, lock(append([]byte{family}, addr.AsSlice()...)...))
	}

	// A zero key, an unknown protocol, a non-canonical network, bad ports.
	refuse("zero key", append([]byte{Version, byte(RemovePeer)}, make([]byte, 32)...))
	grant := mustEncode(t, samples[4].r) // 10.77.0.5, tcp, 10.20.0.0/16, 22 and 8000-8099, no end
	mutate := func(name string, at int, value byte) {
		t.Helper()
		b := bytes.Clone(grant)
		b[at] = value
		refuse(name, b)
	}
	// Offsets: 2-6 address, 7 protocol, 8-12 network, 13 bits, 14 range
	// count, 15-18 and 19-22 the two ranges, 23-30 the end time, 31 NeedsUnlock.
	mutate("protocol icmp", 7, 1)
	mutate("network host bits", 11, 1) // 10.20.1.0/16
	mutate("network bits 33", 13, 33)
	mutate("no port ranges", 14, 0)
	mutate("port zero", 16, 0)       // first range 0-22
	mutate("range reversed", 18, 21) // first range 22-21
	mutate("until past 2100", 23, 0xff)
	mutate("NeedsUnlock 2", 31, 2)
	overlap := bytes.Clone(grant)
	overlap[19], overlap[20] = 0, 20 // second range 20-8099, starting inside the first
	refuse("ranges overlap", overlap)
	refuse("too many port ranges", func() []byte {
		b := append([]byte{}, grant[:14]...)
		b = append(b, maxPorts+1)
		for i := range maxPorts + 1 {
			p := uint16(1000 + 2*i)
			b = append(b, byte(p>>8), byte(p), byte(p>>8), byte(p))
		}
		return append(b, make([]byte, 9)...)
	}())

	refuse("unlock without an end", append(mustEncode(t, samples[6].r)[:7], make([]byte, 8)...))
	addPeer := mustEncode(t, samples[0].r)
	addPeer[len(addPeer)-1] = 2
	refuse("WithPSK 2", addPeer)
	refuse("place 0", []byte{Version, byte(RemoveWebPlace), 0, 0, 0, 0})
	webPlace := mustEncode(t, samples[9].r)
	webPlace[len(webPlace)-1], webPlace[len(webPlace)-2] = 0, 0
	refuse("backend port 0", webPlace)
}

func TestEncodeRequestRefusesFieldsTheVerbDoesNotTake(t *testing.T) {
	for name, r := range map[string]Request{
		"RemovePeer with an address":    {Verb: RemovePeer, Key: key, Addr: device},
		"Lock with an end time":         {Verb: Lock, Addr: device, Until: 1893456000},
		"May with a key":                {Verb: May, Addr: device, Place: 7, Key: key},
		"May with an end time":          {Verb: May, Addr: device, Place: 7, Until: 1},
		"AddWebPlace with ports":        {Verb: AddWebPlace, Place: 7, Backend: netip.MustParseAddrPort("10.20.5.10:8080"), Ports: []ceiling.PortRange{{First: 1, Last: 1}}},
		"Grant asking for a PSK":        {Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/16"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}, WithPSK: true},
		"RotateServerKey with a place":  {Verb: RotateServerKey, Place: 1},
		"Lock needing an unlock":        {Verb: Lock, Addr: device, NeedsUnlock: true},
		"Lock with an empty port list":  {Verb: Lock, Addr: device, Ports: []ceiling.PortRange{}},
		"unknown verb":                  {Verb: 99},
		"AddPeer without a key":         {Verb: AddPeer, Addr: device},
		"Unlock without an end":         {Verb: Unlock, Addr: device},
		"SetExpiry before 1970":         {Verb: SetExpiry, Key: key, Until: -1},
		"Grant with descending ports":   {Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/16"), Ports: []ceiling.PortRange{{First: 443, Last: 443}, {First: 22, Last: 22}}},
		"Grant with host bits":          {Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.PrefixFrom(netip.MustParseAddr("10.20.0.5"), 16), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"Grant with a mapped network":   {Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("::ffff:10.20.0.0/112"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"Grant with no network":         {Verb: Grant, Addr: device, Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"AddPeer with a mapped address": {Verb: AddPeer, Key: key, Addr: netip.MustParseAddr("::ffff:10.77.0.5")},
	} {
		if b, err := Encode(r); !errors.Is(err, ErrMalformed) || b != nil {
			t.Errorf("%s: encoded %x, %v", name, b, err)
		}
	}
}

func TestOnlyTheQuestionBelongsToTheQuestionSocket(t *testing.T) {
	for v := range 256 {
		verb := Verb(v)
		_, known := schema[verb]
		switch s := verb.Socket(); {
		case !known && s != 0:
			t.Errorf("verb %d has no schema but a socket", v)
		case known && s == 0:
			t.Errorf("verb %d has a schema but no socket", v)
		case s == QuestionSocket && verb != May:
			t.Errorf("verb %d reaches the proxy's question socket", v)
		case verb == May && s != QuestionSocket:
			t.Error("the proxy's question is not on its own socket")
		}
	}
}

func TestReplyCarriesOnlyWhatItsVerbNeeds(t *testing.T) {
	server, psk := key, [32]byte{0xaa, 1}
	addPSK, addPlain := samples[0].r, samples[1].r
	rotate, may, remove := samples[8].r, samples[13].r, samples[2].r
	good := []struct {
		req  Request
		r    Reply
		size int
	}{
		{addPSK, Reply{Status: OK, ServerKey: server, PSK: psk}, 3 + 64},
		{addPlain, Reply{Status: OK, ServerKey: server}, 3 + 32},
		{addPSK, Reply{Status: Refused}, 3},
		{rotate, Reply{Status: OK, ServerKey: server}, 3 + 32},
		{may, Reply{Status: OK, Until: 1893456000}, 3 + 8},
		{may, Reply{Status: OK}, 3 + 8},
		{may, Reply{Status: Refused}, 3},
		{remove, Reply{Status: NotFound}, 3},
		{remove, Reply{Status: OK}, 3},
	}
	for _, g := range good {
		b, err := EncodeReply(g.req, g.r)
		if err != nil || len(b) != g.size {
			t.Fatalf("EncodeReply(%d, %+v) = %d bytes, %v", g.req.Verb, g.r, len(b), err)
		}
		got, err := DecodeReply(g.req, b)
		if err != nil || got != g.r {
			t.Fatalf("DecodeReply(%d) = %+v, %v; want %+v", g.req.Verb, got, err, g.r)
		}
		for n := range len(b) {
			if _, err := DecodeReply(g.req, b[:n]); err == nil {
				t.Fatalf("verb %d: a reply cut to %d bytes was read", g.req.Verb, n)
			}
		}
		if _, err := DecodeReply(g.req, append(b, 0)); err == nil {
			t.Fatalf("verb %d: a trailing byte was read", g.req.Verb)
		}
	}
	for name, bad := range map[string]struct {
		req Request
		r   Reply
	}{
		"a PSK nobody asked for":       {addPlain, Reply{Status: OK, ServerKey: server, PSK: psk}},
		"a PSK on a refusal":           {addPSK, Reply{Status: Refused, PSK: psk}},
		"a server key on a refusal":    {rotate, Reply{Status: Failed, ServerKey: server}},
		"a PSK on RemovePeer":          {remove, Reply{Status: OK, PSK: psk}},
		"an accepted AddPeer, no key":  {addPSK, Reply{Status: OK, PSK: psk}},
		"an accepted AddPeer, no PSK":  {addPSK, Reply{Status: OK, ServerKey: server}},
		"May telling NotFound":         {may, Reply{Status: NotFound}},
		"May telling Invalid":          {may, Reply{Status: Invalid}},
		"an end time on a refused May": {may, Reply{Status: Refused, Until: 5}},
		"an end time on RemovePeer":    {remove, Reply{Status: OK, Until: 5}},
		"an unknown status":            {remove, Reply{Status: 5}},
		"an unknown verb":              {Request{Verb: 99}, Reply{Status: OK}},
	} {
		if b, err := EncodeReply(bad.req, bad.r); !errors.Is(err, ErrMalformed) || b != nil {
			t.Errorf("%s: encoded %x, %v", name, b, err)
		}
	}
	// A reply to another verb, or with a status May may not give, is refused.
	b, _ := EncodeReply(remove, Reply{Status: OK})
	if _, err := DecodeReply(samples[3].r, b); !errors.Is(err, ErrMalformed) {
		t.Fatal("a reply to another verb was read")
	}
	if _, err := DecodeReply(may, []byte{Version, byte(May), byte(NotFound)}); !errors.Is(err, ErrMalformed) {
		t.Fatal("May's reply told an unknown place apart")
	}
	if _, err := DecodeReply(may, []byte{2, byte(May), byte(Refused)}); !errors.Is(err, ErrMalformed) {
		t.Fatal("a reply of another version was read")
	}
}
