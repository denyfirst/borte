package ceiling

import (
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// rulesOf reads lines such as "10.20.0.0/16 tcp 22,443".
func rulesOf(t testing.TB, lines ...string) []Rule {
	t.Helper()
	c, err := Parse([]byte("borte-ceiling v1\nallow " + strings.Join(lines, "\nallow ") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c.Rules()
}

func linesOf(rules []Rule) (out []string) {
	for _, r := range rules {
		var ports []string
		for _, p := range r.Ports {
			ports = append(ports, p.String())
		}
		out = append(out, r.Network.String()+" "+r.Proto.String()+" "+strings.Join(ports, ","))
	}
	return out
}

func TestALineComesIntoTheCeilingAndGoes(t *testing.T) {
	office := rulesOf(t, "10.20.0.0/16 tcp 22,443", "10.20.0.0/16 udp 53")
	keep := linesOf(office)
	for _, tc := range []struct {
		add  string
		want []string
	}{
		{"10.30.0.0/24 tcp 443", []string{"10.20.0.0/16 tcp 22,443", "10.20.0.0/16 udp 53", "10.30.0.0/24 tcp 443"}},
		{"10.20.0.0/16 tcp 23-24,5432", []string{"10.20.0.0/16 tcp 22-24,443,5432", "10.20.0.0/16 udp 53"}},
		{"10.20.0.0/17 tcp 80", []string{"10.20.0.0/16 tcp 22,443", "10.20.0.0/16 udp 53", "10.20.0.0/17 tcp 80"}},
	} {
		if got := linesOf(With(office, rulesOf(t, tc.add)[0])); !slices.Equal(got, tc.want) {
			t.Errorf("with %s: %q", tc.add, got)
		}
	}
	whole := func(p string) Rule { return Rule{Network: netip.MustParsePrefix(p)} }
	for _, tc := range []struct {
		remove Rule
		want   []string
		there  bool
	}{
		{whole("10.20.0.0/16"), nil, true},
		{whole("10.20.0.0/17"), keep, false}, // in it, but no line of its own
		{rulesOf(t, "10.20.0.0/16 udp 53")[0], keep[:1], true},
		{rulesOf(t, "10.20.0.0/16 tcp 22")[0], []string{"10.20.0.0/16 tcp 443", "10.20.0.0/16 udp 53"}, true},
		{rulesOf(t, "10.20.0.0/16 tcp 22-23")[0], keep, false}, // 23 is not there
		{rulesOf(t, "10.20.0.0/16 udp 54")[0], keep, false},
		{rulesOf(t, "10.99.0.0/16 tcp 22")[0], keep, false},
	} {
		got, there := Without(office, tc.remove)
		if there != tc.there || !slices.Equal(linesOf(got), tc.want) {
			t.Errorf("without %+v: %v %q", tc.remove, there, linesOf(got))
		}
	}
	if got := linesOf(office); !slices.Equal(got, keep) {
		t.Fatalf("the ceiling they came from changed: %q", got)
	}
}

func TestCompareSaysWhatBecameOfEachLine(t *testing.T) {
	was := rulesOf(t, "10.20.0.0/16 tcp 22,80,443", "10.20.0.0/16 udp 53", "10.30.0.0/24 tcp 443")
	is := rulesOf(t, "10.40.0.0/16 tcp 8080", "10.20.0.0/16 tcp 22,443,5432", "10.20.0.0/16 udp 53")
	var got []string
	for _, c := range Compare(was, is) {
		got = append(got, []string{"=", "+", "-"}[c.Fate]+linesOf([]Rule{c.Rule})[0])
	}
	want := []string{"=10.20.0.0/16 tcp 22,443", "+10.20.0.0/16 tcp 5432", "-10.20.0.0/16 tcp 80", "=10.20.0.0/16 udp 53", "-10.30.0.0/24 tcp 443", "+10.40.0.0/16 tcp 8080"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	for _, c := range Compare(was, was) {
		if c.Fate != Kept {
			t.Errorf("the same ceiling: %+v", c)
		}
	}
}

func TestMissingPortsAreWhatNoRangeHolds(t *testing.T) {
	ports := func(n ...uint16) (out []PortRange) {
		for i := 0; i < len(n); i += 2 {
			out = append(out, PortRange{n[i], n[i+1]})
		}
		return out
	}
	for _, tc := range []struct{ want, have, missing []PortRange }{
		{ports(1, 10), ports(1, 10), nil},
		{ports(1, 10), ports(3, 4, 6, 6), ports(1, 2, 5, 5, 7, 10)},
		{ports(1, 10), ports(6, 6, 3, 4), ports(1, 2, 5, 5, 7, 10)}, // in any order
		{ports(1, 10), ports(11, 20), ports(1, 10)},
		{ports(5, 10, 20, 30), ports(1, 25), ports(26, 30)},
		{ports(65535, 65535), ports(1, 65535), nil},
		{ports(1, 65535), ports(1, 65534), ports(65535, 65535)},
		{ports(1, 65535), nil, ports(1, 65535)},
	} {
		if got := MissingPorts(tc.want, tc.have); !slices.Equal(got, tc.missing) {
			t.Fatalf("%v minus %v: %v", tc.want, tc.have, got)
		}
	}
}

func TestWidestLeavesOutWhatLiesInAnother(t *testing.T) {
	prefixes := func(all ...string) (out []netip.Prefix) {
		for _, p := range all {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}
	for _, tc := range []struct{ of, want []netip.Prefix }{
		{prefixes("10.20.3.7/32", "10.30.0.0/24", "10.20.0.0/16", "10.30.0.0/24"), prefixes("10.30.0.0/24", "10.20.0.0/16")},
		{prefixes("10.20.0.0/16", "10.21.0.0/16"), prefixes("10.20.0.0/16", "10.21.0.0/16")},
		{prefixes("fd20::/16", "fd20:1::/64", "10.20.0.0/16"), prefixes("fd20::/16", "10.20.0.0/16")},
		{nil, nil},
	} {
		if got := Widest(tc.of); !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v", tc.of, got)
		}
	}
	if In(netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.20.0.0/24")) || !In(netip.MustParsePrefix("10.20.3.0/24"), netip.MustParsePrefix("10.20.0.0/16")) ||
		In(netip.MustParsePrefix("::ffff:10.20.3.0/120"), netip.MustParsePrefix("10.20.0.0/16")) {
		t.Error("In says what lies in what the wrong way round")
	}
	if got := Networks(rulesOf(t, "10.20.0.0/16 tcp 22", "10.30.0.0/24 tcp 22", "10.20.0.0/16 udp 53")); !slices.Equal(got, prefixes("10.20.0.0/16", "10.30.0.0/24")) {
		t.Errorf("networks: %v", got)
	}
}

// FuzzCeilingChange holds that a line put into a ceiling is let through and
// takes nothing from it, that taking it out again leaves no more than there
// was, and that Compare says all of it.
func FuzzCeilingChange(f *testing.F) {
	f.Add(uint16(22), uint16(80), uint16(23), uint16(443), true)
	f.Add(uint16(1), uint16(65534), uint16(65535), uint16(65535), true)
	f.Add(uint16(53), uint16(53), uint16(53), uint16(60), false)
	f.Fuzz(func(t *testing.T, first, last, from, to uint16, same bool) {
		if first == 0 || last < first || from == 0 || to < from {
			return
		}
		line := func(network string, a, b uint16) Rule {
			return rulesOf(t, network+" tcp "+strconv.Itoa(int(a))+"-"+strconv.Itoa(int(b)))[0]
		}
		if first == last || from == to { // the file writes one port as one
			return
		}
		network := "10.20.0.0/16"
		if !same {
			network = "10.30.0.0/16"
		}
		was, r := []Rule{line("10.20.0.0/16", first, last)}, line(network, from, to)
		next := With(was, r)
		c := &Ceiling{rules: next}
		if !c.Covers(TCP, r.Network, r.Ports) || !c.Covers(TCP, was[0].Network, was[0].Ports) {
			t.Fatalf("%v with %v is %v", was, r, next)
		}
		back, there := Without(next, r)
		if !there || (&Ceiling{rules: back}).Covers(TCP, r.Network, []PortRange{{from, from}}) {
			t.Fatalf("%v without %v is %v, %v", next, r, back, there)
		}
		var kept, came []Rule
		for _, x := range Compare(was, next) {
			switch x.Fate {
			case Kept:
				kept = append(kept, x.Rule)
			case Came:
				came = append(came, x.Rule)
			default:
				t.Fatalf("%+v went", x)
			}
		}
		for _, x := range came {
			kept = With(kept, x)
		}
		if !reflect.DeepEqual(linesOf(kept), linesOf(next)) {
			t.Fatalf("Compare leaves %v of %v", kept, next)
		}
	})
}
