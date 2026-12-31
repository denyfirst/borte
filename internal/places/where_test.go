package places

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/ceiling"
)

func ports(pairs ...uint16) []ceiling.PortRange {
	var out []ceiling.PortRange
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, ceiling.PortRange{First: pairs[i], Last: pairs[i+1]})
	}
	return out
}

func TestParseWhereReadsWhatPeopleType(t *testing.T) {
	for _, tc := range []struct {
		typed string
		want  Where
		say   string // String()
	}{
		{"10.20.1.20:445", Where{ceiling.TCP, netip.MustParsePrefix("10.20.1.20/32"), ports(445, 445)}, "10.20.1.20 · TCP 445"},
		{"  10.20.2.0/24:22 ", Where{ceiling.TCP, netip.MustParsePrefix("10.20.2.0/24"), ports(22, 22)}, "10.20.2.0/24 · TCP 22"},
		{"10.20.1.40:443, 80", Where{ceiling.TCP, netip.MustParsePrefix("10.20.1.40/32"), ports(80, 80, 443, 443)}, "10.20.1.40 · TCP 80 and 443"},
		{"10.20.1.40:80,81,82-90,85", Where{ceiling.TCP, netip.MustParsePrefix("10.20.1.40/32"), ports(80, 90)}, "10.20.1.40 · TCP 80-90"},
		{"10.20.0.53:53/udp", Where{ceiling.UDP, netip.MustParsePrefix("10.20.0.53/32"), ports(53, 53)}, "10.20.0.53 · UDP 53"},
		{"10.20.0.53:53/UDP", Where{ceiling.UDP, netip.MustParsePrefix("10.20.0.53/32"), ports(53, 53)}, "10.20.0.53 · UDP 53"},
		{"10.20.0.53:53/tcp", Where{ceiling.TCP, netip.MustParsePrefix("10.20.0.53/32"), ports(53, 53)}, "10.20.0.53 · TCP 53"},
		{"10.20.1.40/32:22,80,443", Where{ceiling.TCP, netip.MustParsePrefix("10.20.1.40/32"), ports(22, 22, 80, 80, 443, 443)}, "10.20.1.40 · TCP 22, 80 and 443"},
		{"[2001:db8::10]:8000-8100", Where{ceiling.TCP, netip.MustParsePrefix("2001:db8::10/128"), ports(8000, 8100)}, "2001:db8::10 · TCP 8000-8100"},
		{"[2001:db8::/48]:22", Where{ceiling.TCP, netip.MustParsePrefix("2001:db8::/48"), ports(22, 22)}, "2001:db8::/48 · TCP 22"},
	} {
		w, err := ParseWhere(tc.typed)
		if err != nil {
			t.Fatalf("%q: %v", tc.typed, err)
		}
		if !w.Same(tc.want) || !w.valid() || w.String() != tc.say {
			t.Fatalf("%q: %+v, said %q", tc.typed, w, w.String())
		}
		// The pages show it in two parts, so the ports wrap whole.
		if w.String() != w.Host()+" · "+w.Service() {
			t.Fatalf("%q: said %q, not its host and service", tc.typed, w.String())
		}
		// The canonical form reads back as the same place.
		again, err := ParseWhere(w.Typed())
		if err != nil || !again.Same(w) {
			t.Fatalf("%q: %q read back as %+v, %v", tc.typed, w.Typed(), again, err)
		}
	}
}

func TestParseWhereRefusesWhatNamesNoPlace(t *testing.T) {
	long := "10.20.1.20:" + strings.Repeat("1,", 80) + "2"
	many := "10.20.1.20:" + strings.TrimSuffix(strings.Repeat("1,3,5,7,9,", 13), ",")
	for _, tc := range []struct{ typed, say string }{
		{"", "Type where the place is"},
		{"   ", "Type where the place is"},
		{"10.20.1.20", "Add the port after a colon"},
		{"10.20.1.20:", "A port is a number"},
		{"10.20.1.20:0", "A port is a number"},
		{"10.20.1.20:65536", "A port is a number"},
		{"10.20.1.20:022", "A port is a number"},
		{"10.20.1.20:+22", "A port is a number"},
		{"10.20.1.20:a", "A port is a number"},
		{"10.20.1.20:22,", "A port is a number"},
		{"10.20.1.20:22/sctp", "A port is a number"},
		{"10.20.1.20:90-80", "A range of ports is low-high"},
		{"10.20.1.20:80-80", "A range of ports is low-high"},
		{"10.20.1.20:80-", "A range of ports is low-high"},
		{"10.20.1.20:80-90-100", "A range of ports is low-high"},
		{"2001:db8::10:443", "Write an IPv6 address in brackets"},
		{"[2001:db8::10]443", "After an IPv6 address in brackets"},
		{"[2001:db8::10]", "After an IPv6 address in brackets"},
		{"[2001:db8::1%eth0]:22", "That is not an address or a network"},
		{"[::ffff:10.20.1.20]:22", "Write an IPv4 address as IPv4"},
		{"[::ffff:10.20.1.0/120]:22", "Write an IPv4 address as IPv4"},
		{"10.20.3.5/24:22", "10.20.3.5/24 is not where a network starts: did you mean 10.20.3.0/24?"},
		{"10.20.1.20/33:22", "That is not an address or a network"},
		{"gate.example.org:443", "That is not an address or a network"},
		{"010.20.1.20:22", "That is not an address or a network"},
		{"127.0.0.1:22", "Borte never opens"},
		{"169.254.169.254:80", "Borte never opens"},
		{"224.0.0.1:5353/udp", "Borte never opens"},
		{"0.0.0.0:22", "Borte never opens"},
		{"[::]:22", "Borte never opens"},
		{"[::1]:22", "Borte never opens"},
		{"0.0.0.0/0:22", "Borte never opens"},
		{many, "A place has at most 64 ports"},
		{long, "That is longer than any place's address"},
	} {
		_, err := ParseWhere(tc.typed)
		if !errors.Is(err, ErrWhere) {
			t.Fatalf("%q: %v", tc.typed, err)
		}
		say := Say(err)
		if !strings.HasPrefix(say, tc.say) || !strings.HasSuffix(say, ".") && !strings.HasSuffix(say, "?") {
			t.Fatalf("%q said %q, want %q", tc.typed, say, tc.say)
		}
	}
}

// A refusal says what to type; it never repeats what was typed, which may
// be anything at all.
func TestParseWhereNeverRepeatsWhatWasTyped(t *testing.T) {
	for _, typed := range []string{"zzz", "zzz:22", "10.20.1.20:zzz", "[zzz]:22", "10.20.1.20:22/zzz", "zzz/24:22", strings.Repeat("zzz", 60)} {
		_, err := ParseWhere(typed)
		if err == nil || strings.Contains(err.Error(), "zzz") {
			t.Fatalf("%q: %v", typed, err)
		}
	}
}

func mustCeiling(t testing.TB, rules string) *ceiling.Ceiling {
	t.Helper()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\n" + rules))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const office = "allow 10.20.0.0/16 tcp 22,80,443,445,631\nallow 10.20.0.0/16 udp 53\nallow 10.30.5.0/24 udp 500\nallow 10.40.0.0/16 tcp 8000-8100\nallow 10.40.7.0/24 tcp 9000\n"

func TestOutsideSaysWhatRootAllowed(t *testing.T) {
	c := mustCeiling(t, office)
	for _, tc := range []struct{ typed, say string }{
		{"10.20.1.20:445", ""},
		{"10.20.2.0/24:22", ""},
		{"10.20.1.40:80,443", ""},
		{"10.20.0.53:53/udp", ""},
		{"10.40.7.9:8050,9000", ""},
		{"10.20.3.0/24:3389", "Outside the ceiling: root allowed TCP 22, 80, 443, 445 and 631 on 10.20.0.0/16, not 3389"},
		{"10.20.3.4:22,3389,5900", "Outside the ceiling: root allowed TCP 22, 80, 443, 445 and 631 on 10.20.0.0/16, not 3389 or 5900"},
		{"10.20.0.53:5353/udp", "Outside the ceiling: root allowed UDP 53 on 10.20.0.0/16, not 5353"},
		{"10.30.5.1:22", "Outside the ceiling: root allowed only UDP on 10.30.5.0/24, not TCP"},
		{"10.31.0.1:22", "Outside the ceiling: root allowed nothing at 10.31.0.1"},
		{"10.20.0.0/15:22", "Outside the ceiling: root allowed nothing at 10.20.0.0/15"},
		{"10.40.0.1:7990-8200", "Outside the ceiling: root allowed TCP 8000-8100 on 10.40.0.0/16, not 7990-7999 or 8101-8200"},
		{"10.40.7.9:8000-9001", "Outside the ceiling: root allowed TCP 8000-8100 and 9000 there, not 8101-8999 or 9001"},
		{"[2001:db8::1]:22", "Outside the ceiling: root allowed nothing at 2001:db8::1"},
	} {
		w, err := ParseWhere(tc.typed)
		if err != nil {
			t.Fatal(err)
		}
		if got := Outside(c, w); got != tc.say {
			t.Fatalf("%q:\n got %q\nwant %q", tc.typed, got, tc.say)
		}
		if covered := c.Covers(w.Proto, w.Network, w.Ports); covered != (tc.say == "") {
			t.Fatalf("%q: Covers says %v", tc.typed, covered)
		}
	}
	// No ceiling at all allows nothing.
	w, _ := ParseWhere("10.20.1.20:445")
	if Outside(nil, w) == "" {
		t.Fatal("a nil ceiling covered a place")
	}
}

func TestOutsideListsAtMostTenPorts(t *testing.T) {
	c := mustCeiling(t, "allow 10.20.0.0/16 tcp 1,3,5,7,9,11,13,15,17,19,21,23\n")
	w, _ := ParseWhere("10.20.1.1:2,4,6,8,10,12,14,16,18,20,22,24")
	say := Outside(c, w)
	if !strings.Contains(say, "root allowed TCP 1, 3, 5, 7, 9, 11, 13, 15, 17, 19 and 2 more on 10.20.0.0/16, not 2, 4, 6, 8, 10, 12, 14, 16, 18, 20 or 2 more") {
		t.Fatal(say)
	}
}

func TestKindOfSaysWhatAPlaceIs(t *testing.T) {
	for _, tc := range []struct{ typed, say, icon string }{
		{"10.20.1.20:445", "Windows file sharing", "i-folder"},
		{"10.20.2.0/24:22", "SSH on a whole network", "i-terminal"},
		{"10.20.1.40:631", "Printing over IPP", "i-printer"},
		{"10.20.1.40:80,443", "A web app", "i-globe"},
		{"10.20.1.40:443", "A web app over HTTPS", "i-globe"},
		{"10.20.0.53:53/udp", "DNS", "i-places"},
		{"10.20.0.53:22/udp", "UDP 22", "i-places"},
		{"10.20.1.40:8000-8100,9000", "TCP 8000-8100 and 9000", "i-places"},
		{"10.20.1.40:1,2,4,6,8,10", "TCP 1-2, 4, 6, 8 and 10", "i-places"},
		{"10.20.1.40:1,2,4,6,8,10,12", "TCP 1-2, 4, 6, 8 and 2 more", "i-places"},
	} {
		w, err := ParseWhere(tc.typed)
		if err != nil {
			t.Fatal(err)
		}
		if k := KindOf(w); k.Say != tc.say || k.Icon != tc.icon {
			t.Fatalf("%q: %+v", tc.typed, k)
		}
	}
}

// FuzzParseWhere holds that whatever is typed, a place read is a valid one
// that reads back the same from its canonical form, and the ceiling's
// sentence agrees with Covers.
func FuzzParseWhere(f *testing.F) {
	for _, s := range []string{"10.20.1.20:445", "10.20.2.0/24:22", "10.20.1.40:443, 80", "10.20.0.53:53/udp", "[2001:db8::10]:8000-8100",
		"10.20.3.5/24:22", "[::ffff:10.20.1.20]:22", "10.20.1.20:90-80", "127.0.0.1:22", "10.40.7.9:8000-9001"} {
		f.Add(s)
	}
	c, err := ceiling.Parse([]byte("borte-ceiling v1\n" + office))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		w, err := ParseWhere(typed)
		if err != nil {
			if !errors.Is(err, ErrWhere) || Say(err) == "" {
				t.Fatalf("%q: %v", typed, err)
			}
			return
		}
		if !w.valid() || len(w.Ports) > MaxPorts {
			t.Fatalf("%q: %+v", typed, w)
		}
		again, err := ParseWhere(w.Typed())
		if err != nil || !again.Same(w) {
			t.Fatalf("%q: %q read back as %+v, %v", typed, w.Typed(), again, err)
		}
		if (Outside(c, w) == "") != c.Covers(w.Proto, w.Network, w.Ports) {
			t.Fatalf("%q: the sentence and Covers disagree", typed)
		}
		run := Widen(c, w)
		if (run == "") != c.Covers(w.Proto, w.Network, w.Ports) || strings.Trim(strings.TrimPrefix(run, `sudo borte ceiling --add "`), `0123456789abcdef.:/-, tpu"`) != "" {
			t.Fatalf("%q: root's command is %s", typed, run)
		}
	})
}

// What root is to run to have a place reached covers that place, and nothing
// that was not asked for. It is built from numbers alone.
func TestWidenNamesOnlyWhatIsMissing(t *testing.T) {
	c := mustCeiling(t, office)
	for _, tc := range []struct{ typed, run string }{
		{"10.20.1.20:445", ""},
		{"10.20.3.7:5432", `sudo borte ceiling --add "10.20.3.7 tcp 5432"`},
		{"10.20.3.0/24:22,3389", `sudo borte ceiling --add "10.20.3.0/24 tcp 3389"`},
		{"10.20.0.53:5353/udp", `sudo borte ceiling --add "10.20.0.53 udp 5353"`},
		{"10.40.0.1:7990-8200", `sudo borte ceiling --add "10.40.0.1 tcp 7990-7999,8101-8200"`},
		{"10.20.0.53:22/udp", `sudo borte ceiling --add "10.20.0.53 udp 22"`}, // TCP 22 is allowed there
		{"[2001:db8::1]:22", `sudo borte ceiling --add "2001:db8::1 tcp 22"`},
	} {
		w, err := ParseWhere(tc.typed)
		if err != nil {
			t.Fatal(err)
		}
		if got := Widen(c, w); got != tc.run {
			t.Errorf("%q:\n got %s\nwant %s", tc.typed, got, tc.run)
		}
	}
	if got := Widen(c, Where{}); got != "" {
		t.Errorf("a place that is nowhere: %s", got)
	}
}

func TestRuleTextIsALineInWords(t *testing.T) {
	c := mustCeiling(t, "allow 10.30.0.0/24 tcp 443,5432\nallow 10.20.3.7/32 udp 53\nallow 10.40.0.0/16 tcp 1,3,5,7,9\n")
	for i, want := range []string{"10.30.0.0/24 TCP 443 and 5432", "10.20.3.7 UDP 53", "10.40.0.0/16 TCP 1, 3, 5 and 2 more"} {
		if got := RuleText(c.Rules()[i], 3); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
