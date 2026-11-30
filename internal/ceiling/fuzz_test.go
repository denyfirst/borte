package ceiling

import (
	"bytes"
	"net/netip"
	"reflect"
	"testing"
)

// FuzzParseCeiling holds three things for any input: Parse never panics;
// whatever it accepts round-trips through Marshal unchanged; and no accepted
// rule touches an address the ceiling may never hold.
func FuzzParseCeiling(f *testing.F) {
	for _, seed := range []string{
		good,
		"borte-ceiling v1\n",
		"borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\n",
		"borte-ceiling v1\nallow 100.64.0.0/11 udp 1-65535\n",
		"borte-ceiling v1\nallow fd20:1::/64 tcp 22,80-90\n",
		"borte-ceiling v1\nallow 169.254.169.254/32 tcp 80\n",
		"borte-ceiling v1\nallow ::ffff:10.0.0.0/104 tcp 22\n",
		"borte-ceiling v1\nallow 10.20.0.0/16 tcp 443,22\n",
		"borte-ceiling v1\r\nallow 10.20.0.0/16 tcp 22\r\n",
		"# only a comment\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			if c != nil {
				t.Fatal("an error came with a ceiling")
			}
			return
		}
		out := c.Marshal()
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("Marshal wrote what Parse refuses: %v", err)
		}
		if !reflect.DeepEqual(again.Rules(), c.Rules()) || !bytes.Equal(again.Marshal(), out) {
			t.Fatal("Marshal does not round-trip")
		}
		for _, r := range c.Rules() {
			if Refused(r.Network) || r.Network.Masked() != r.Network || (r.Proto != TCP && r.Proto != UDP) || len(r.Ports) == 0 {
				t.Fatalf("accepted a rule the ceiling may never hold: %v", r)
			}
			for i, p := range r.Ports {
				if p.First == 0 || p.Last < p.First || (i > 0 && p.First <= r.Ports[i-1].Last) {
					t.Fatalf("accepted ports out of order: %v", r.Ports)
				}
			}
			for _, a := range platformEndpoints {
				if c.Allows(r.Proto, netip.AddrPortFrom(a, r.Ports[0].First)) {
					t.Fatalf("a platform endpoint is allowed: %v", a)
				}
			}
		}
	})
}
