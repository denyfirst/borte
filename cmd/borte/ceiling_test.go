package main

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/rootwire"
)

// limits reads lines of a ceiling, such as "10.20.0.0/16 tcp 22,443".
func limits(t *testing.T, lines ...string) []ceiling.Rule {
	t.Helper()
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow " + strings.Join(lines, "\nallow ") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c.Rules()
}

var (
	theBlock = netip.MustParsePrefix("10.77.0.0/24")
	theOwn   = []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("10.20.0.5")}
)

func officeCeiling(t *testing.T) []ceiling.Rule {
	return limits(t, "10.20.0.0/16 tcp 22,80,443,445,3389,8080,8443", "10.20.0.0/16 udp 53")
}

func narrow(t *testing.T, screen string) {
	t.Helper()
	for line := range strings.Lines(screen) {
		if line = strings.TrimRight(line, "\n"); utf8.RuneCountInString(line) > column || strings.HasSuffix(line, " ") {
			t.Errorf("a line is wider than the terminal, or ends in spaces: %q", line)
		}
	}
}

func TestCeilingTakesWholeLines(t *testing.T) {
	for _, tc := range []struct {
		args        []string
		add, remove string
	}{
		{nil, "", ""},
		{[]string{"--add", "10.30.0.0/24"}, "10.30.0.0/24", ""},
		{[]string{"--add", "10.20.3.7 tcp 5432"}, "10.20.3.7 tcp 5432", ""},
		{[]string{"--add=10.20.3.7/32  TCP 5432, 22"}, "10.20.3.7 tcp 22,5432", ""},
		{[]string{"-add", "2001:db8:20::/64 udp 53"}, "2001:db8:20::/64 udp 53", ""},
		{[]string{"--remove", "10.30.0.0/24", "--add", "10.31.0.0/24 tcp 443", "--remove", "10.20.0.0/16 udp 53", "--add", "10.32.0.0/24"},
			"10.31.0.0/24 tcp 443; 10.32.0.0/24", "10.30.0.0/24; 10.20.0.0/16 udp 53"},
	} {
		c, err := parse(append([]string{"ceiling"}, tc.args...))
		texts := func(rules []ceiling.Rule) string {
			var out []string
			for _, r := range rules {
				out = append(out, lineText(r))
			}
			return strings.Join(out, "; ")
		}
		if err != nil || c.name != cmdCeiling || texts(c.add) != tc.add || texts(c.remove) != tc.remove {
			t.Errorf("%q: %+v, %v", tc.args, c, err)
		}
	}
	for _, tc := range []struct {
		args []string
		why  string
	}{
		{[]string{"--add", ""}, "type a network, such as 10.30.0.0/24"},
		{[]string{"--add", "office"}, `"office" is neither an address nor a network`},
		{[]string{"--add", "10.30.0.5/24"}, "that network is written 10.30.0.0/24. Type it so if you mean all of it"},
		{[]string{"--add", "10.20.3.7", "tcp", "5432"}, `A network goes with its ports in one pair of quotes, such as --add "10.20.3.7 tcp 5432"`},
		{[]string{"10.30.0.0/24"}, "unexpected argument"},
		{[]string{"--add", "10.20.3.7 5432"}, `after the network comes tcp or udp, and then the ports, such as "10.20.3.7 tcp 22,443"`},
		{[]string{"--add", "10.20.3.7 tcp"}, "after the network comes tcp or udp, and then the ports"},
		{[]string{"--add", "10.20.3.7 icmp 1"}, "after the network comes tcp or udp"},
		{[]string{"--add", "10.20.3.7 tcp 0"}, `"0" is not a port`},
		{[]string{"--add", "10.20.3.7 tcp 65536"}, `"65536" is not a port`},
		{[]string{"--add", "10.20.3.7 tcp 22 udp 53"}, `"udp" is not a port`},
		{[]string{"--add", "127.0.0.1 tcp 22"}, "Borte opens nothing in 127.0.0.1"},
		{[]string{"--add", "169.254.169.254"}, "Borte opens nothing in 169.254.169.254"},
		{[]string{"--add", "0.0.0.0/0"}, "Borte opens nothing in 0.0.0.0/0"},
		{[]string{"--add", "::ffff:10.20.3.7 tcp 22"}, "Borte opens nothing in ::ffff:10.20.3.7"},
		{[]string{"--remove", "10.30.0.0/24 tcp 22;reboot"}, `"22;reboot" is not a port`},
		{[]string{"--set", "10.30.0.0/24"}, "flag provided but not defined"},
		{[]string{"--add"}, "flag needs an argument"},
	} {
		if _, err := parse(append([]string{"ceiling"}, tc.args...)); !errors.Is(err, errUsage) || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%q: %v\nwant %s", tc.args, err, tc.why)
		}
	}
}

func TestTheCeilingIsShownWithHowToChangeIt(t *testing.T) {
	const want = `Devices may ever reach this. Admins open single places inside it, on the pages:

  10.20.0.0/16   TCP 22, 80, 443, 445, 3389, 8080, 8443
  10.20.0.0/16   UDP 53

Only root changes it, here. A network or a single server, such as 10.30.0.0/24:

  sudo borte ceiling --add 10.30.0.0/24
  sudo borte ceiling --remove 10.30.0.0/24
`
	if got := ceilingShown(officeCeiling(t)); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	long := ceilingShown(limits(t, "10.20.0.0/16 tcp 1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31,33,35,37,39", "10.20.3.7/32 udp 53"))
	narrow(t, long)
	if !strings.Contains(long, "\n                 33, 35, 37, 39\n  10.20.3.7      UDP 53\n") {
		t.Errorf("a line with many ports:\n%s", long)
	}
}

func TestAChangeOfTheCeilingIsWorkedOut(t *testing.T) {
	was := officeCeiling(t)
	line := func(s string) ceiling.Rule {
		t.Helper()
		r, why := takeLine(s)
		if why != "" {
			t.Fatal(why)
		}
		return r
	}
	lines := func(s string) (out []ceiling.Rule) {
		for _, l := range strings.Split(s, "; ") {
			if l != "" {
				out = append(out, line(l))
			}
		}
		return out
	}
	office := "10.20.0.0/16 tcp 22,80,443,445,3389,8080,8443"
	for _, tc := range []struct{ remove, add, want string }{
		{"", "10.30.0.0/24 tcp 443", office + "; 10.20.0.0/16 udp 53; 10.30.0.0/24 tcp 443"},
		{"", "10.20.3.7 tcp 5432", office + "; 10.20.0.0/16 udp 53; 10.20.3.7 tcp 5432"},
		{"", "10.20.0.0/16 tcp 23", "10.20.0.0/16 tcp 22-23,80,443,445,3389,8080,8443; 10.20.0.0/16 udp 53"},
		{"10.20.0.0/16 udp 53", "", office},
		{"10.20.0.0/16", "10.30.0.0/24 tcp 443", "10.30.0.0/24 tcp 443"},
		{"10.20.0.0/16", "10.20.0.0/17 tcp 443", "10.20.0.0/17 tcp 443"},
		{"10.20.0.0/16 udp 53", "10.20.0.53 udp 53", office + "; 10.20.0.53 udp 53"},
		// Only what is new of two lines comes.
		{"", "10.20.3.7 tcp 443; 10.30.0.0/24 tcp 443", office + "; 10.20.0.0/16 udp 53; 10.30.0.0/24 tcp 443"},
		// The gate's own server in a wider network is as at install: the
		// firewall opens nothing on it.
		{"", "10.0.0.0/11 tcp 22", office + "; 10.20.0.0/16 udp 53; 10.0.0.0/11 tcp 22"},
	} {
		got, err := changeOf(was, lines(tc.remove), lines(tc.add), theBlock, theOwn)
		var texts []string
		for _, r := range got {
			texts = append(texts, lineText(r))
		}
		if err != nil || strings.Join(texts, "; ") != tc.want {
			t.Errorf("without %q, with %q: %q, %v", tc.remove, tc.add, texts, err)
		}
	}
	var many []string // each other one, so that none lies in another
	for i := range 64 {
		many = append(many, fmt.Sprintf("10.30.%d.0/24 tcp 443", i))
	}
	var hosts []string
	for i := range 256 {
		hosts = append(hosts, fmt.Sprintf("10.20.4.%d tcp 5432", i))
	}
	for _, tc := range []struct{ remove, add, why string }{
		{"10.40.0.0/24", "", "10.40.0.0/24 is not in the ceiling. See what is: sudo borte ceiling"},
		{"10.20.0.0/16 tcp 22-23", "", "10.20.0.0/16 tcp 22-23 is not in the ceiling. See what is: sudo borte ceiling"},
		{"10.20.0.0/17", "", "10.20.0.0/17 is not in the ceiling. See what is: sudo borte ceiling"},
		{"10.20.0.0/16; 10.20.0.0/16", "", "10.20.0.0/16 is not in the ceiling. See what is: sudo borte ceiling"},
		{"10.20.0.0/16", "", "that leaves nothing devices may reach. Add another network in the same command, with --add. To take Borte off this server: sudo borte remove"},
		{"", "10.77.0.0/16 tcp 443", "10.77.0.0/24 in it is the tunnel's own, where the devices are. Name the networks beside it"},
		{"", "10.77.0.0/24 tcp 443", "10.77.0.0/24 is the tunnel's own, where the devices are. Name another network"},
		{"", "10.77.0.9 tcp 443", "10.77.0.0/24 is the tunnel's own, where the devices are. Name another network"},
		{"", "10.20.0.5 tcp 443", "10.20.0.5 is this server itself. Borte opens nothing that runs on its own server"},
		{"", "203.0.113.7 tcp 9999", "203.0.113.7 is this server itself. Borte opens nothing that runs on its own server"},
		{"", strings.Join(many, "; "), "those would be 65 networks, and a device's tunnel holds 63. Name the wider networks they lie in"},
		{"", strings.Join(hosts, "; "), "the ceiling has no room for that: "},
		{"", "10.20.3.7 tcp 443", errHolds.Error()},
		{"", "10.20.0.0/16 tcp 22,80", errHolds.Error()},
		{"10.20.0.0/16 udp 53", "10.20.0.0/16 udp 53", errHolds.Error()},
	} {
		if got, err := changeOf(was, lines(tc.remove), lines(tc.add), theBlock, theOwn); err == nil || !strings.HasPrefix(err.Error(), tc.why) || got != nil {
			t.Errorf("without %.60q, with %.60q: %v, %v\nwant %s", tc.remove, tc.add, got, err, tc.why)
		}
	}
	if !slices.EqualFunc(was, officeCeiling(t), func(a, b ceiling.Rule) bool { return lineText(a) == lineText(b) }) {
		t.Error("the ceiling there is changed")
	}
}

// TestRootSeesAChangeBeforeItIsMade holds the approved screens word for word.
func TestRootSeesAChangeBeforeItIsMade(t *testing.T) {
	const office = `Devices may ever reach, from now on:

         10.20.0.0/16   TCP 22, 80, 443, 445, 3389, 8080, 8443
         10.20.0.0/16   UDP 53
`
	const nothing = `
This opens nothing by itself: an admin opens places there, on the pages. The
pages are away for a few seconds, and admins sign in again. Open connections
wait, and go on.

`
	was, wider := officeCeiling(t), limits(t, "10.20.0.0/16 tcp 22,80,443,445,3389,8080,8443", "10.20.0.0/16 udp 53", "10.30.0.0/24 tcp 443,5432")
	none := &rootwire.Outside{}
	for _, tc := range []struct {
		name      string
		was, next []ceiling.Rule
		left      *rootwire.Outside
		want      string
	}{
		{"a network", was, wider, none, office + "  new    10.30.0.0/24   TCP 443, 5432\n" + nothing},
		{"a server", was, append(slices.Clone(was), limits(t, "10.20.3.7/32 tcp 5432")...), none, office + "  new    10.20.3.7      TCP 5432\n" + nothing},
		{"one with places goes", wider, was, &rootwire.Outside{Places: []rootwire.Left{
			{Name: "Customer database", Where: "10.30.0.5, TCP 5432", People: 3}, {Name: "Wiki", Where: "https://10.30.0.8", People: 14}}},
			office + `  gone   10.30.0.0/24   TCP 443, 5432

Two places are outside it then. Nobody reaches them any more, and what is open
to them ends at once:

  Customer database   10.30.0.5, TCP 5432   3 people
  Wiki                https://10.30.0.8     14 people

They stay on the Places page, marked, and open again if the network comes back.
The pages are away for a few seconds, and admins sign in again.

`},
		{"one place", wider, was, &rootwire.Outside{Places: []rootwire.Left{{Name: "Wiki", Where: "https://10.30.0.8", People: 1}}},
			office + `  gone   10.30.0.0/24   TCP 443, 5432

One place is outside it then. Nobody reaches it any more, and what is open to it
ends at once:

  Wiki   https://10.30.0.8   1 person

It stays on the Places page, marked, and opens again if the network comes back.
The pages are away for a few seconds, and admins sign in again.

`},
		{"more than a reply holds", wider, was, &rootwire.Outside{Places: []rootwire.Left{{Name: "Wiki", Where: "https://10.30.0.8", People: 1}}, More: 2},
			office + `  gone   10.30.0.0/24   TCP 443, 5432

Three places are outside it then. Nobody reaches them any more, and what is open
to them ends at once:

  Wiki   https://10.30.0.8   1 person
  and 2 more

They stay on the Places page, marked, and open again if the network comes back.
The pages are away for a few seconds, and admins sign in again.

`},
		{"one with none goes", wider, was, none, office + `  gone   10.30.0.0/24   TCP 443, 5432

The pages are away for a few seconds, and admins sign in again. Open connections
wait, and go on.

`},
		{"a ceiling too long to ask of", wider, was, nil, office + `  gone   10.30.0.0/24   TCP 443, 5432

Places it leaves outside stay on the Places page, marked. Nobody reaches them
any more, and what is open to them ends at once. The pages are away for a few
seconds, and admins sign in again.

`},
	} {
		got := changeShown(tc.was, tc.next, tc.left)
		if got != tc.want {
			t.Errorf("%s: got\n%s\nwant\n%s", tc.name, got, tc.want)
		}
		narrow(t, got)
	}
}

// However many places a change leaves outside, and however long their names,
// root reads how many there are, and no line is torn.
func TestManyPlacesLeftOutsideAreCounted(t *testing.T) {
	var left rootwire.Outside
	for i := range 20 {
		left.Places = append(left.Places, rootwire.Left{Name: fmt.Sprintf("Place %d", i), Where: "10.30.0.5, TCP 22"})
	}
	left.More = 3
	got := leftShown(left)
	narrow(t, got)
	if !strings.HasPrefix(got, "23 places are outside it then.") || strings.Count(got, "\n  Place ") != maxLeft || !strings.Contains(got, "\n  and 11 more\n") ||
		!strings.Contains(got, "  Place 0    10.30.0.5, TCP 22   nobody now\n") {
		t.Errorf("many:\n%s", got)
	}
	long := leftShown(rootwire.Outside{Places: []rootwire.Left{{Name: "Wiki", Where: "https://10.30.0.8", People: 2},
		{Name: strings.TrimSpace(strings.Repeat("Müştərilər ", 5)), Where: "https://[2001:db8:30:40:50:60:70:80]:8443", People: 256}}})
	narrow(t, long)
	if !strings.Contains(long, "\n      https://[2001:db8:30:40:50:60:70:80]:8443, 256 people\n") {
		t.Errorf("long:\n%s", long)
	}
}

func TestRootHearsOfDevicesThatDoNotSendThere(t *testing.T) {
	prefixes := func(all ...string) (out []netip.Prefix) {
		for _, p := range all {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}
	sends := prefixes("10.77.0.0/24", "10.20.0.0/16")
	for _, tc := range []struct {
		next string
		want []netip.Prefix
	}{
		{"10.20.0.0/16 tcp 22;10.30.0.0/24 tcp 22", prefixes("10.30.0.0/24")},
		{"10.20.0.0/16 tcp 22;10.20.3.7/32 tcp 5432", nil},
		{"10.20.0.0/17 tcp 22", nil},
		{"10.0.0.0/11 tcp 22", prefixes("10.0.0.0/11")},
		{"10.20.0.0/16 tcp 22;2001:db8:20::/64 tcp 22", nil}, // no device sends IPv6 into this tunnel
	} {
		if got := unsent(sends, theBlock, limits(t, strings.Split(tc.next, ";")...)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v", tc.next, got)
		}
	}
	const want = `  look   The 12 devices added until now do not send to 10.30.0.0/24. Web places
         there open on them all the same. For a Direct place, edit the tunnel in
         the device's WireGuard app and add this to "Allowed IPs":
         10.30.0.0/24
         Or remove the device on the pages and add it again.
`
	if got := notSent(io.Discard, 12, prefixes("10.30.0.0/24")); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	one := notSent(io.Discard, 1, prefixes("10.30.0.0/24", "10.20.3.7/32"))
	narrow(t, one)
	if !strings.Contains(one, "The device added until now does not send to 10.30.0.0/24 and 10.20.3.7.") || !strings.Contains(one, "\n         10.30.0.0/24, 10.20.3.7\n") {
		t.Errorf("one device, two networks:\n%s", one)
	}
	if notSent(io.Discard, 0, prefixes("10.30.0.0/24"))+notSent(io.Discard, 12, nil) != "" {
		t.Error("something is said where there is nothing to say")
	}
}

// A network named alone is asked about once, whatever else is in the command,
// and one that cannot be is refused before the question.
func TestCeilingAsksWhichServicesAreMeant(t *testing.T) {
	ask := func(c *command, lines ...string) (screen string, err error) {
		t.Helper()
		var w strings.Builder
		a := questioner{w: &w, line: func() (string, error) {
			if len(lines) == 0 {
				return "", errEnd
			}
			typed := lines[0]
			lines = lines[1:]
			w.WriteString(typed + "⏎\n")
			return typed, nil
		}}
		err = a.askBare(c, officeCeiling(t), theBlock, theOwn)
		if err == nil && len(lines) != 0 {
			t.Errorf("not asked for: %q", lines)
		}
		return w.String(), err
	}
	bare := func(all ...string) *command {
		c := &command{}
		for _, s := range all {
			r, why := takeLine(s)
			if why != "" {
				t.Fatal(why)
			}
			c.add = append(c.add, r)
		}
		return c
	}
	c := bare("10.30.0.0/24", "10.20.3.7 udp 514", "10.31.0.0/24")
	screen, err := ask(c, "443 x", "443 5432")
	if err != nil || lineText(c.add[0]) != "10.30.0.0/24 tcp 443,5432" || lineText(c.add[1]) != "10.20.3.7 udp 514" || lineText(c.add[2]) != "10.31.0.0/24 tcp 443,5432" {
		t.Errorf("%+v, %v", c.add, err)
	}
	const want = `
   Which services there?
   This opens nothing yet: admins choose later who opens what.
     22          SSH
     80 443      web apps
     8080 8443   web apps on their other usual ports
     445         Windows file sharing
     3389        remote desktops
   Enter: all of these. Or type only the ports you want, such as 22 443: 443 x⏎
`
	if !strings.HasPrefix(screen, want) || !strings.Contains(screen, `"x" is not a port.`) {
		t.Errorf("got\n%s\nwant\n%s", screen, want)
	}
	c = bare("10.30.0.0/24")
	if _, err := ask(c, ""); err != nil || lineText(c.add[0]) != "10.30.0.0/24 tcp 22,80,443,445,3389,8080,8443" {
		t.Errorf("Enter: %+v, %v", c.add, err)
	}
	for _, all := range [][]string{{"10.77.0.0/16"}, {"10.30.0.0/24", "10.20.0.5 tcp 22"}} {
		if screen, err := ask(bare(all...)); err == nil || errors.Is(err, errEnd) || screen != "" {
			t.Errorf("%q: %v\n%s", all, err, screen)
		}
	}
	if _, err := ask(bare("10.30.0.0/24")); !errors.Is(err, errEnd) {
		t.Errorf("nothing typed: %v", err)
	}
}

func TestNoLeavesTheCeilingAsItIs(t *testing.T) {
	for typed, want := range map[string]bool{"": true, "y": true, "yes": true, "n": false, "no": false} {
		var w strings.Builder
		a := questioner{w: &w, line: func() (string, error) { return typed, nil }}
		if yes, err := a.agreedToChange(); err != nil || yes != want || w.String() != "Enter: change it.   Ctrl+C: leave it as it is. " {
			t.Errorf("%q: %v, %v, %q", typed, yes, err, w.String())
		}
	}
	a := questioner{w: &strings.Builder{}, line: func() (string, error) { return "", errCancelledHere }}
	if yes, err := a.agreedToChange(); yes || !errors.Is(err, errCancelledHere) {
		t.Errorf("Ctrl+C: %v, %v", yes, err)
	}
}

var errCancelledHere = errors.New("cancelled")
