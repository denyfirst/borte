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
	{Request{Verb: RevokeGrant, Addr: device, Proto: ceiling.UDP, Network: netip.MustParsePrefix("fd20:1::/64")}, 2 + 5 + 1 + 18 + 1},
	{Request{Verb: Unlock, Key: key, Addr: device, Until: 1893456000}, 2 + 32 + 5 + 8},
	{Request{Verb: Lock, Addr: device}, 2 + 5},
	{Request{Verb: RotateServerKey}, 2},
	{Request{Verb: AddWebPlace, Place: 7, Backend: netip.MustParseAddrPort("10.20.5.10:8080")}, 2 + 4 + 5 + 2},
	{Request{Verb: RemoveWebPlace, Place: 7}, 2 + 4},
	{Request{Verb: GrantWebPlace, Addr: device, Place: 7, Until: 1893456000}, 2 + 5 + 4 + 8},
	{Request{Verb: RevokeWebPlace, Addr: device, Place: 7}, 2 + 5 + 4},
	{Request{Verb: May, Addr: device, Place: 7}, 2 + 5 + 4},
	{Request{Verb: AddAdmin, Addr: device}, 2 + 5},
	{Request{Verb: RemoveAdmin, Addr: netip.MustParseAddr("fd77::5")}, 2 + 17},
	{Request{Verb: Peers}, 2 + 1},
	{Request{Verb: Peers, After: device}, 2 + 5},
	{Request{Verb: Look, Backend: netip.MustParseAddrPort("10.20.5.10:443")}, 2 + 5 + 2},
	{Request{Verb: Look, Backend: netip.MustParseAddrPort("[fd20:1::5]:8443")}, 2 + 17 + 2},
	{Request{Verb: RevokeGrant, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/16"), NeedsUnlock: true}, 2 + 5 + 1 + 6 + 1},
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
	for _, v := range []byte{0, 17, 31, 33, 255} {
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

	refuse("unlock without an end", append(mustEncode(t, samples[6].r)[:39], make([]byte, 8)...))
	revoke := mustEncode(t, samples[len(samples)-1].r) // 10.77.0.5, tcp, 10.20.0.0/16, needing an unlock
	revoke[len(revoke)-1] = 2
	refuse("RevokeGrant NeedsUnlock 2", revoke)
	refuse("RevokeGrant without NeedsUnlock", revoke[:len(revoke)-1])
	addPeer := mustEncode(t, samples[0].r)
	addPeer[len(addPeer)-1] = 2
	refuse("WithPSK 2", addPeer)
	refuse("place 0", []byte{Version, byte(RemoveWebPlace), 0, 0, 0, 0})
	webPlace := mustEncode(t, samples[9].r)
	webPlace[len(webPlace)-1], webPlace[len(webPlace)-2] = 0, 0
	refuse("backend port 0", webPlace)

	// Look carries one app address and its port, nothing else.
	look := func(b ...byte) []byte { return append([]byte{Version, byte(Look)}, b...) }
	refuse("Look with no address", look())
	refuse("Look at port 0", look(4, 10, 20, 5, 10, 0, 0))
	refuse("Look with no port", look(4, 10, 20, 5, 10))
	refuse("Look at family 5", look(5, 10, 20, 5, 10, 1, 187))
	refuse("Look at a mapped address", look(append(append([]byte{6}, netip.MustParseAddr("::ffff:10.20.5.10").AsSlice()...), 1, 187)...))
	refuse("Look at a loopback address", look(4, 127, 0, 0, 1, 1, 187))
	refuse("Look at a link address", look(append(append([]byte{6}, netip.MustParseAddr("fe80::1").AsSlice()...), 1, 187)...))
	refuse("Look with a place before it", look(0, 0, 0, 7, 4, 10, 20, 5, 10, 1, 187))

	// Peers starts after nothing (0) or after a device address.
	peers := func(after ...byte) []byte { return append([]byte{Version, byte(Peers)}, after...) }
	refuse("Peers with no start", peers())
	refuse("Peers after family 5", peers(5, 10, 77, 0, 5))
	refuse("Peers after a loopback address", peers(4, 127, 0, 0, 1))
	refuse("Peers after a mapped address", peers(append([]byte{6}, netip.MustParseAddr("::ffff:10.77.0.5").AsSlice()...)...))
	refuse("Peers after nothing, then more", peers(0, 0))
	refuse("AddAdmin with no address", []byte{Version, byte(AddAdmin), 0})
	refuse("RemoveAdmin after a key", append([]byte{Version, byte(RemoveAdmin)}, key[:]...))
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
		"Unlock without a key":          {Verb: Unlock, Addr: device, Until: 1893456000},
		"SetExpiry before 1970":         {Verb: SetExpiry, Key: key, Until: -1},
		"Grant with descending ports":   {Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("10.20.0.0/16"), Ports: []ceiling.PortRange{{First: 443, Last: 443}, {First: 22, Last: 22}}},
		"Grant with host bits":          {Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.PrefixFrom(netip.MustParseAddr("10.20.0.5"), 16), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"Grant with a mapped network":   {Verb: Grant, Addr: device, Proto: ceiling.TCP, Network: netip.MustParsePrefix("::ffff:10.20.0.0/112"), Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"Grant with no network":         {Verb: Grant, Addr: device, Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 22, Last: 22}}},
		"AddPeer with a mapped address": {Verb: AddPeer, Key: key, Addr: netip.MustParseAddr("::ffff:10.77.0.5")},
		"Peers with an address":         {Verb: Peers, Addr: device},
		"Peers with a key":              {Verb: Peers, Key: key},
		"Peers after a mapped address":  {Verb: Peers, After: netip.MustParseAddr("::ffff:10.77.0.5")},
		"Peers after a link address":    {Verb: Peers, After: netip.MustParseAddr("fe80::1")},
		"AddAdmin with a start":         {Verb: AddAdmin, Addr: device, After: device},
		"AddAdmin with an end time":     {Verb: AddAdmin, Addr: device, Until: 1893456000},
		"AddAdmin without an address":   {Verb: AddAdmin},
		"RemoveAdmin with a key":        {Verb: RemoveAdmin, Addr: device, Key: key},
		"Lock with a start":             {Verb: Lock, Addr: device, After: device},
		"Look with a place":             {Verb: Look, Place: 7, Backend: netip.MustParseAddrPort("10.20.5.10:443")},
		"Look for a device":             {Verb: Look, Addr: device, Backend: netip.MustParseAddrPort("10.20.5.10:443")},
		"Look with an end time":         {Verb: Look, Backend: netip.MustParseAddrPort("10.20.5.10:443"), Until: 1893456000},
		"Look at no address":            {Verb: Look},
		"Look at port 0":                {Verb: Look, Backend: netip.MustParseAddrPort("10.20.5.10:0")},
		"Look at a mapped address":      {Verb: Look, Backend: netip.MustParseAddrPort("[::ffff:10.20.5.10]:443")},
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
		{may, Reply{Status: Locked}, 3},
		{remove, Reply{Status: NotFound}, 3},
		{remove, Reply{Status: OK}, 3},
		{samples[18].r, Reply{Status: OK}, 3},
		{samples[18].r, Reply{Status: Refused}, 3},
		{samples[18].r, Reply{Status: Invalid}, 3},
		{samples[18].r, Reply{Status: Failed}, 3},
	}
	for _, g := range good {
		b, err := EncodeReply(g.req, g.r)
		if err != nil || len(b) != g.size {
			t.Fatalf("EncodeReply(%d, %+v) = %d bytes, %v", g.req.Verb, g.r, len(b), err)
		}
		got, err := DecodeReply(g.req, b)
		if err != nil || !reflect.DeepEqual(got, g.r) {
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
		"a PSK nobody asked for":        {addPlain, Reply{Status: OK, ServerKey: server, PSK: psk}},
		"a PSK on a refusal":            {addPSK, Reply{Status: Refused, PSK: psk}},
		"a server key on a refusal":     {rotate, Reply{Status: Failed, ServerKey: server}},
		"a PSK on RemovePeer":           {remove, Reply{Status: OK, PSK: psk}},
		"an accepted AddPeer, no key":   {addPSK, Reply{Status: OK, PSK: psk}},
		"an accepted AddPeer, no PSK":   {addPSK, Reply{Status: OK, ServerKey: server}},
		"May telling NotFound":          {may, Reply{Status: NotFound}},
		"May telling Invalid":           {may, Reply{Status: Invalid}},
		"an end time on a refused May":  {may, Reply{Status: Refused, Until: 5}},
		"an end time on a locked May":   {may, Reply{Status: Locked, Until: 5}},
		"Locked on RemovePeer":          {remove, Reply{Status: Locked}},
		"Locked on AddPeer":             {addPSK, Reply{Status: Locked}},
		"an end time on RemovePeer":     {remove, Reply{Status: OK, Until: 5}},
		"an end time on a Look":         {samples[18].r, Reply{Status: OK, Until: 5}},
		"a server key on a Look":        {samples[18].r, Reply{Status: OK, ServerKey: server}},
		"Locked on a Look":              {samples[18].r, Reply{Status: Locked}},
		"an unknown status":             {remove, Reply{Status: 6}},
		"May telling an unknown status": {may, Reply{Status: 6}},
		"an unknown verb":               {Request{Verb: 99}, Reply{Status: OK}},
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
	// Locked is May's alone, and carries nothing.
	for _, s := range samples {
		if s.r.Verb == May {
			continue
		}
		if _, err := DecodeReply(s.r, []byte{Version, byte(s.r.Verb), byte(Locked)}); !errors.Is(err, ErrMalformed) {
			t.Fatalf("verb %d took May's locked", s.r.Verb)
		}
	}
	if _, err := DecodeReply(may, []byte{Version, byte(May), byte(Locked), 0, 0, 0, 0, 0x70, 0xdb, 0xd8, 0x80}); !errors.Is(err, ErrMalformed) {
		t.Fatal("a locked May carried an end time")
	}
	if _, err := DecodeReply(may, []byte{Version, byte(May), 6}); !errors.Is(err, ErrMalformed) {
		t.Fatal("May answered a status it has not")
	}
}

// A page of Peers holds at most PeersPerReply devices. Each comes after the
// one before it and after where the page starts. A later page is announced
// only by a full one. There is never a preshared key, because PeerInfo has
// no place for one.
func TestPeersRepliesComeInBoundedOrderedPages(t *testing.T) {
	first, after, remove, may := Request{Verb: Peers}, Request{Verb: Peers, After: device}, samples[2].r, samples[13].r
	info := func(i int) PeerInfo {
		k := key
		k[0] = byte(i + 1)
		return PeerInfo{Key: k, Addr: netip.AddrFrom4([4]byte{10, 77, 0, byte(10 + i)}), Until: 1893456000, Unlocked: int64(i%2) * 1764670000, Admin: i == 0,
			Handshake: 1764633600, Received: 1 << 40, Sent: 7, Endpoint: netip.MustParseAddrPort("203.0.113.77:51820")}
	}
	page := func(n int) []PeerInfo {
		var out []PeerInfo
		for i := range n {
			out = append(out, info(i))
		}
		return out
	}
	wide := func() []PeerInfo { // the largest a page can be: IPv6 inside and out
		out := page(PeersPerReply)
		for i := range out {
			out[i].Addr = netip.AddrFrom16([16]byte{0xfd, 0x77, 15: byte(10 + i)})
			out[i].Endpoint = netip.MustParseAddrPort("[2001:db8::1]:65535")
		}
		return out
	}
	quiet := page(1)
	quiet[0].Endpoint, quiet[0].Handshake = netip.AddrPort{}, 0
	for _, g := range []struct {
		req  Request
		r    Reply
		size int
	}{
		{first, Reply{Status: OK}, 3 + 1 + 1},
		{first, Reply{Status: OK, Peers: page(3)}, 3 + 1 + 3*85 + 1},
		{after, Reply{Status: OK, Peers: page(PeersPerReply), More: true}, 3 + 1 + 8*85 + 1},
		{first, Reply{Status: OK, Peers: wide(), More: true}, 3 + 1 + 8*109 + 1},
		{first, Reply{Status: OK, Peers: quiet}, 3 + 1 + 79 + 1},
		{first, Reply{Status: Failed}, 3},
	} {
		b, err := EncodeReply(g.req, g.r)
		if err != nil || len(b) != g.size {
			t.Fatalf("EncodeReply(%+v) = %d bytes, %v; want %d", g.r, len(b), err, g.size)
		}
		got, err := DecodeReply(g.req, b)
		if err != nil || !reflect.DeepEqual(got, g.r) {
			t.Fatalf("DecodeReply = %+v, %v; want %+v", got, err, g.r)
		}
		for n := range len(b) {
			if _, err := DecodeReply(g.req, b[:n]); err == nil {
				t.Fatalf("a page cut to %d bytes was read", n)
			}
		}
		if _, err := DecodeReply(g.req, append(b, 0)); err == nil {
			t.Fatal("a trailing byte was read")
		}
	}
	with := func(i int, change func(*PeerInfo)) []PeerInfo {
		out := page(3)
		change(&out[i])
		return out
	}
	for name, bad := range map[string]struct {
		req Request
		r   Reply
	}{
		"nine devices":                {first, Reply{Status: OK, Peers: page(PeersPerReply + 1)}},
		"more after a part page":      {first, Reply{Status: OK, Peers: page(3), More: true}},
		"more after an empty page":    {first, Reply{Status: OK, More: true}},
		"out of order":                {first, Reply{Status: OK, Peers: with(2, func(p *PeerInfo) { p.Addr = netip.MustParseAddr("10.77.0.9") })}},
		"the same address twice":      {first, Reply{Status: OK, Peers: with(1, func(p *PeerInfo) { p.Addr = netip.MustParseAddr("10.77.0.10") })}},
		"not after the start":         {Request{Verb: Peers, After: netip.MustParseAddr("10.77.0.10")}, Reply{Status: OK, Peers: page(2)}},
		"a zero key":                  {first, Reply{Status: OK, Peers: with(0, func(p *PeerInfo) { p.Key = [32]byte{} })}},
		"a loopback device":           {first, Reply{Status: OK, Peers: with(0, func(p *PeerInfo) { p.Addr = netip.MustParseAddr("127.0.0.1") })}},
		"a mapped endpoint":           {first, Reply{Status: OK, Peers: with(0, func(p *PeerInfo) { p.Endpoint = netip.MustParseAddrPort("[::ffff:203.0.113.77]:51820") })}},
		"an endpoint on port 0":       {first, Reply{Status: OK, Peers: with(0, func(p *PeerInfo) { p.Endpoint = netip.MustParseAddrPort("203.0.113.77:0") })}},
		"an unspecified endpoint":     {first, Reply{Status: OK, Peers: with(0, func(p *PeerInfo) { p.Endpoint = netip.MustParseAddrPort("0.0.0.0:51820") })}},
		"an end past 2100":            {first, Reply{Status: OK, Peers: with(0, func(p *PeerInfo) { p.Until = MaxUntil + 1 })}},
		"a handshake before 1970":     {first, Reply{Status: OK, Peers: with(0, func(p *PeerInfo) { p.Handshake = -1 })}},
		"a window past 2100":          {first, Reply{Status: OK, Peers: with(1, func(p *PeerInfo) { p.Unlocked = MaxUntil + 1 })}},
		"a window before 1970":        {first, Reply{Status: OK, Peers: with(1, func(p *PeerInfo) { p.Unlocked = -1 })}},
		"devices on a failure":        {first, Reply{Status: Failed, Peers: page(1)}},
		"more on a failure":           {first, Reply{Status: Failed, More: true}},
		"devices on RemovePeer":       {remove, Reply{Status: OK, Peers: page(1)}},
		"an empty page on RemovePeer": {remove, Reply{Status: OK, Peers: []PeerInfo{}}},
		"more on May":                 {may, Reply{Status: OK, More: true}},
		"a server key on Peers":       {first, Reply{Status: OK, ServerKey: key}},
		"an end time on Peers":        {first, Reply{Status: OK, Until: 5}},
	} {
		if b, err := EncodeReply(bad.req, bad.r); !errors.Is(err, ErrMalformed) || b != nil {
			t.Errorf("%s: encoded %x, %v", name, b, err)
		}
	}
	// Byte by byte: offsets in a one-device page are 3 the count, 4-35 the
	// key, 36-40 the address, 41-48 the end, 49-56 the window, 57 Admin,
	// 58-65 the handshake, 66-81 the counters, 82-88 the endpoint and 89 More.
	one, err := EncodeReply(first, Reply{Status: OK, Peers: page(1)})
	if err != nil || len(one) != 90 {
		t.Fatalf("one device: %d bytes, %v", len(one), err)
	}
	for name, at := range map[string][2]int{
		"Admin 2":                   {57, 2},
		"More 2":                    {89, 2},
		"count 9":                   {3, 9},
		"count 0 with a device":     {3, 0},
		"endpoint family 5":         {82, 5},
		"no endpoint, bytes follow": {82, 0},
		"handshake past 2100":       {58, 0xff},
		"window past 2100":          {49, 0xff},
	} {
		b := bytes.Clone(one)
		b[at[0]] = byte(at[1])
		if _, err := DecodeReply(first, b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: read", name)
		}
	}
}
