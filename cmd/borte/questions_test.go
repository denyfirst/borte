package main

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// a server of a provider's, with one private network
func serverHere() surroundings {
	own := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("10.20.0.5"),
		netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::7")}
	return surroundings{
		addrs: own, leaves: own[1], networks: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		taken: func(int) bool { return false },
		leads: func(endpoint string, _ int) (string, string) {
			return fine, "Devices call " + endpoint + ", which is this server."
		},
	}
}

var errEnd = errors.New("nothing more is typed")

// typing answers install's questions with lines, and returns the screen: what
// was typed ends in ⏎.
func typing(t *testing.T, here surroundings, c *command, lines ...string) (screen string, err error) {
	t.Helper()
	var w strings.Builder
	a := questioner{w: &w, here: here, line: func() (string, error) {
		if len(lines) == 0 {
			return "", errEnd
		}
		typed := lines[0]
		lines = lines[1:]
		w.WriteString(typed + "⏎\n")
		return typed, nil
	}}
	err = a.install(c)
	if err == nil && len(lines) != 0 {
		t.Errorf("install did not ask for %q", lines)
	}
	for line := range strings.Lines(w.String()) {
		asked, _, _ := strings.Cut(line, "⏎")
		if line = strings.TrimRight(line, "\n"); utf8.RuneCountInString(line) > column && !strings.Contains(line, "⏎") {
			t.Errorf("a line is wider than the terminal: %q", line)
		}
		if strings.HasSuffix(strings.TrimRight(asked, " \n"), " ") {
			t.Errorf("a line ends in spaces: %q", line)
		}
	}
	return w.String(), err
}

func rulesOf(c command) (out []string) {
	for _, r := range c.allow {
		out = append(out, r.Network.String()+" "+r.Proto.String()+" "+portsText(r))
	}
	return out
}

// TestInstallAsksThreeQuestions holds the approved screen word for word: with
// the pages' name alone typed, Enter does the rest.
func TestInstallAsksThreeQuestions(t *testing.T) {
	c, err := parse([]string{"install"})
	if err != nil {
		t.Fatal(err)
	}
	screen, err := typing(t, serverHere(), &c, "", "gate.example.org", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	const want = `
Three questions, and Borte sets up the gate. Nothing changes on this server
until you have seen it all and said yes.

1. Where do devices find this server?
   The address the internet knows it by, or a name that leads there.
   Enter: 203.0.113.7, which this server has. Or type another: ⏎

2. What name do the pages get?
   People open it in their browser once the tunnel is on. Take a name under a
   domain of yours, such as gate.example.org. It opens only inside the tunnel.
   The name: gate.example.org⏎

3. What may devices ever reach?
   This is the outer limit. On the pages, admins open single places inside it,
   and nobody gets past it, not with a stolen admin's account either.
   This server is on one network, 10.20.0.0/16.
   Enter: that one. Or type others, or a single server's address: ⏎

   And which services there?
   This opens nothing yet: admins choose later who opens what.
     22          SSH
     80 443      web apps
     8080 8443   web apps on their other usual ports
     445         Windows file sharing
     3389        remote desktops
   Enter: all of these. Or type only the ports you want, such as 22 443: ⏎

Borte will be set up like this:

  Devices call             203.0.113.7, UDP port 51820
  The pages' name          gate.example.org
  Devices may ever reach   10.20.0.0/16, TCP 22, 80, 443, 445, 3389, 8080, 8443

Enter: set it up.   Type no to answer again: ⏎
`
	if screen != want {
		t.Errorf("the screen is\n%s\nand should be\n%s", screen, want)
	}
	if c.endpoint != "203.0.113.7" || c.pagesName != "gate.example.org" || c.port != 51820 || !slices.Equal(rulesOf(c), []string{"10.20.0.0/16 tcp 22,80,443,445,3389,8080,8443"}) {
		t.Errorf("asked: %s, %s, %d, %v", c.endpoint, c.pagesName, c.port, rulesOf(c))
	}
	if err := c.fits(); err != nil {
		t.Errorf("install would refuse its own answers: %v", err)
	}
}

// TestInstallAsksOnlyWhatFlagsLeaveOut: a flag's answer is not asked again,
// and still stands in the summary.
func TestInstallAsksOnlyWhatFlagsLeaveOut(t *testing.T) {
	endpoint, name, allow := []string{"--endpoint", "vpn.example.org"}, []string{"--name", "gate.example.org"}, []string{"--allow", "10.30.0.0/16 udp 53"}
	all := map[string][]string{"--endpoint": endpoint, "--name": name, "--allow": allow}
	titles := map[string]string{"--endpoint": "Where do devices find", "--name": "What name do the pages", "--allow": "What may devices ever"}
	for _, left := range [][]string{{"--endpoint"}, {"--name"}, {"--allow"}, {"--endpoint", "--name"}, {"--name", "--allow"}, {"--endpoint", "--allow"}} {
		args, lines := []string{"install"}, []string{}
		for flag, given := range all {
			if !slices.Contains(left, flag) {
				args = append(args, given...)
			}
		}
		for _, flag := range left {
			lines = append(lines, map[string][]string{"--endpoint": {""}, "--name": {"gate.example.org"}, "--allow": {"", ""}}[flag]...)
		}
		c, err := parse(args)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.missing(); !slices.Equal(got, left) {
			t.Fatalf("missing after %v: %v", args, got)
		}
		screen, err := typing(t, serverHere(), &c, append(lines, "")...)
		if err != nil {
			t.Fatal(err)
		}
		for flag, title := range titles {
			if strings.Contains(screen, title) != slices.Contains(left, flag) {
				t.Errorf("with %v, whether install asks for %s is wrong:\n%s", args, flag, screen)
			}
		}
		if n := map[int]string{1: "One question,", 2: "Two questions,"}[len(left)]; !strings.HasPrefix(screen, "\n"+n) || !strings.Contains(screen, "\n1. ") {
			t.Errorf("%d are left, and the screen begins %.40q", len(left), screen)
		}
		if err := c.fits(); err != nil {
			t.Error(err)
		}
		if len(left) == 1 && left[0] != "--allow" && !strings.Contains(screen, "10.30.0.0/16, UDP 53") {
			t.Errorf("the summary leaves out a flag's answer:\n%s", screen)
		}
	}
	c, err := parse(slices.Concat([]string{"install"}, endpoint, name, allow))
	if err != nil || c.missing() != nil {
		t.Errorf("with every flag: %v, missing %v", err, c.missing())
	}
}

// TestInstallSaysWhyAnAnswerDoesNotDo: each is asked again until it does, and
// none is mended by guessing.
func TestInstallSaysWhyAnAnswerDoesNotDo(t *testing.T) {
	c, err := parse([]string{"install"})
	if err != nil {
		t.Fatal(err)
	}
	refused := []struct{ typed, why string }{
		{"https://vpn.example.org", "Only the name itself, without https:// or a port."},
		{"vpn.example.org:51820", "Only the name itself, without https:// or a port."},
		{"vpn", "That is neither an address nor a whole name, such as vpn.example.org."},
		{"vpn example org", "That is neither an address nor a whole name, such as vpn.example.org."},
		{"-vpn.example.org", "That is neither an address nor a whole name, such as vpn.example.org."},
		{"203.0.113.300", "That is neither an address nor a whole name, such as vpn.example.org."},
		{"127.0.0.1", "No device reaches a server at 127.0.0.1."},
		{"fe80::1", "No device reaches a server at fe80::1."},
		{"VPN.example.org.", ""},

		{"", "That is not a whole name, such as gate.example.org."},
		{"gate", "That is not a whole name, such as gate.example.org."},
		{"10.20.1.5", "That is not a whole name, such as gate.example.org."},
		{"https://gate.example.org", "Only the name itself, without https:// or a port."},
		{"vpn.example.org", "Devices find this server at vpn.example.org. With the tunnel on, Borte answers for every name under the pages' name, and they would lose it."},
		{"example.org", "Devices find this server at vpn.example.org. With the tunnel on, Borte answers for every name under the pages' name, and they would lose it."},
		{"Gate.Example.org", ""},

		{"10.20.0.0/8", "That network is written 10.0.0.0/8. Type it so if you mean all of it."},
		{"10.20.0.5", "That is this server itself. Borte opens nothing that runs on its own server."},
		{"10.20.0.5/32", "That is this server itself. Borte opens nothing that runs on its own server."},
		{"wiki.example.org", `"wiki.example.org" is neither an address nor a network, such as 10.20.0.0/16. A name does not do here.`},
		{"10.20.0.0/16 and 10.30.0.0/16", `"and" is neither an address nor a network, such as 10.20.0.0/16. A name does not do here.`},
		{"fd00::/64", "Devices get IPv4 addresses, so what they reach has to have one too."},
		{"0.0.0.0/0", "Borte opens nothing in 0.0.0.0/0: the network touches loopback, link-local, multicast, reserved, translation or platform metadata addresses."},
		{"169.254.169.254", "Borte opens nothing in 169.254.169.254: the network touches loopback, link-local, multicast, reserved, translation or platform metadata addresses."},
		{",", "Type a network, or a single server's address."},
		{manyNetworks(64), "Those are 64, and a device's tunnel holds 63. Type the wider networks they lie in."},
		{"10.20.0.0/16, 172.16.5.9 10.20.4.0/24", ""},

		{"ssh", `"ssh" is not a port. A port is a number from 1 to 65535.`},
		{"0", `"0" is not a port. A port is a number from 1 to 65535.`},
		{"65536", `"65536" is not a port. A port is a number from 1 to 65535.`},
		{"-22", `"-22" is not a port. A port is a number from 1 to 65535.`},
		{"9000-8000", `"9000-8000" is not a port. A port is a number from 1 to 65535.`},
		{"22/tcp", `"22/tcp" is not a port. A port is a number from 1 to 65535.`},
		{" , ", "Type at least one port."},
		{manyPorts(65), "Those are too many: a line of the limit holds 64 ports or ranges, such as 8000-8100."},
		{"443, 22 8000-8100 443 8050-8200", ""},
	}
	var lines []string
	for _, r := range refused {
		lines = append(lines, r.typed)
	}
	screen, err := typing(t, serverHere(), &c, append(lines, "")...)
	if err != nil {
		t.Fatal(err)
	}
	rest := strings.Join(strings.Fields(screen), " ")
	for _, r := range refused {
		typed := strings.Join(strings.Fields(r.typed), " ")
		at := strings.Index(rest, typed+"⏎ ")
		if at < 0 {
			at = strings.Index(rest, typed+" ⏎ ")
		}
		if at < 0 {
			t.Fatalf("%q was not typed where it should be", r.typed)
		}
		if _, rest, _ = strings.Cut(rest[at:], "⏎ "); r.why != "" && !strings.HasPrefix(rest, r.why) {
			t.Errorf("after %q install says %.140q, not %q", r.typed, rest, r.why)
		}
	}
	if c.endpoint != "vpn.example.org" || c.pagesName != "gate.example.org" ||
		!slices.Equal(rulesOf(c), []string{"10.20.0.0/16 tcp 22,443,8000-8200", "172.16.5.9/32 tcp 22,443,8000-8200"}) {
		t.Errorf("asked: %s, %s, %v", c.endpoint, c.pagesName, rulesOf(c))
	}
	if err := c.fits(); err != nil {
		t.Error(err)
	}
}

func manyNetworks(n int) string {
	var out []string
	for i := range n {
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 30, byte(2 * i), 0}), 24).String())
	}
	return strings.Join(out, " ")
}

func manyPorts(n int) string {
	var out []string
	for i := range n {
		out = append(out, strconv.Itoa(8000+2*i))
	}
	return strings.Join(out, " ")
}

// TestInstallNeverTakesTheGatesOwnNameForThePages: neither by flags, nor when
// one of the two is asked, nor at a restore.
func TestInstallNeverTakesTheGatesOwnNameForThePages(t *testing.T) {
	allow := []string{"--allow", "10.20.0.0/16 tcp 22"}
	for endpoint, name := range map[string]string{"gate.example.org": "gate.example.org", "vpn.gate.example.org": "gate.example.org", "VPN.Example.org": "example.org"} {
		_, err := parse(slices.Concat([]string{"install", "--endpoint", endpoint, "--name", name}, allow))
		if !errors.Is(err, errUsage) || !strings.Contains(err.Error(), "they would lose it") {
			t.Errorf("--endpoint %s --name %s: %v", endpoint, name, err)
		}
		c, err := parse(slices.Concat([]string{"install", "--name", name}, allow))
		if err != nil {
			t.Fatal(err)
		}
		if screen, err := typing(t, serverHere(), &c, endpoint); !errors.Is(err, errEnd) || !strings.Contains(strings.Join(strings.Fields(screen), " "), "they would lose it") {
			t.Errorf("asked for the endpoint, %s was taken beside --name %s: %v\n%s", endpoint, name, err, screen)
		}
	}
	for endpoint, name := range map[string]string{"vpn.example.org": "gate.example.org", "example.org": "gate.example.org", "mygate.example.org": "gate.example.org", "203.0.113.7": "gate.example.org"} {
		if _, err := parse(slices.Concat([]string{"install", "--endpoint", endpoint, "--name", name}, allow)); err != nil {
			t.Errorf("--endpoint %s --name %s: %v", endpoint, name, err)
		}
	}
}

// TestInstallAsksAgainAfterNo: the earlier answers are offered, and Enter takes
// each again. Endpoint and name may trade places without one standing in the
// other's way.
func TestInstallAsksAgainAfterNo(t *testing.T) {
	c, err := parse([]string{"install"})
	if err != nil {
		t.Fatal(err)
	}
	screen, err := typing(t, serverHere(), &c,
		"gate.example.org", "pages.example.org", "10.20.1.0/24 172.16.5.9", "443", "what?", "no",
		"", "", "", "", "NO",
		"pages.example.org", "gate.example.org", "10.20.1.0/24", "22 443", "n",
		"", "", "", "", "yes")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Enter: gate.example.org, as before.", "Enter: pages.example.org, as before.", "Enter: the 2 as before.", "Enter: 443, as before.",
		"Enter: 10.20.1.0/24, as before.", "Enter: 22 443, as before."} {
		if !strings.Contains(screen, want) {
			t.Errorf("%q is not offered:\n%s", want, screen)
		}
	}
	if c.endpoint != "pages.example.org" || c.pagesName != "gate.example.org" || !slices.Equal(rulesOf(c), []string{"10.20.1.0/24 tcp 22,443"}) {
		t.Errorf("asked: %s, %s, %v", c.endpoint, c.pagesName, rulesOf(c))
	}
	if n := strings.Count(screen, "Borte will be set up like this:"); n != 4 {
		t.Errorf("shown %d times whole, and answered 4 times", n)
	}
}

// TestInstallEndsWhenNobodyAnswers: at every question.
func TestInstallEndsWhenNobodyAnswers(t *testing.T) {
	answers := []string{"", "gate.example.org", "", ""}
	for n := range len(answers) + 1 {
		c, err := parse([]string{"install"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := typing(t, serverHere(), &c, answers[:n]...); !errors.Is(err, errEnd) {
			t.Errorf("after %d answers: %v", n, err)
		}
	}
}

// TestInstallOffersWhatTheServerKnows: an address the internet knows, the
// networks it is on, and a port no program has.
func TestInstallOffersWhatTheServerKnows(t *testing.T) {
	addr := func(s ...string) (out []netip.Addr) {
		for _, a := range s {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	many := func(n int) (out []netip.Prefix) {
		for i := range n {
			out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 30, byte(i), 0}), 24))
		}
		return out
	}
	const noAnswer = "Type the address or the name."
	for name, tc := range map[string]struct {
		addrs    []netip.Addr
		networks []netip.Prefix
		taken    int // ports from the usual one on
		args     []string
		want     []string
		not      []string
	}{
		"behind a router": {addr("127.0.0.1", "10.20.0.5"), many(1), 0, nil,
			[]string{"This server has only the address 10.20.0.5, which the internet does not know. Your provider's page shows the one it does, or your router's. The address or name: ⏎ " + noAnswer}, []string{"which this server has"}},
		"behind a router, on two networks": {addr("10.20.0.5", "172.16.5.2"), many(2), 1, nil,
			[]string{"only the addresses 10.20.0.5 and 172.16.5.2, which", "This server is on two networks: 10.30.0.0/24 10.30.1.0/24 Enter: both. Or type",
				"UDP port 51821 (51820 is taken here)", "10.30.0.0/24, TCP 22, 80, 443, 445, 3389, 8080, 8443 10.30.1.0/24, TCP 22"}, nil},
		"on IPv6 beside a private IPv4": {addr("10.20.0.5", "2001:db8::7"), many(1), 0, nil, []string{"has only the address 10.20.0.5"}, []string{"2001:db8::7"}},
		"on IPv6 alone":                 {addr("::1", "fe80::1", "2001:db8::7"), many(1), 0, nil, []string{"Enter: 2001:db8::7, which this server has."}, nil},
		"with no address at all":        {addr("127.0.0.1", "::1"), many(1), 0, nil, []string{"a name that leads there. The address or name: ⏎ " + noAnswer}, []string{"has only"}},
		"on no private network": {addr("203.0.113.7"), nil, 0, nil,
			[]string{"Borte sees no private network that this server is on. A network such as 10.20.0.0/16, or a single server's address: ⏎ Type a network"}, nil},
		"on three networks": {addr("203.0.113.7"), many(3), 0, nil, []string{"This server is on 3 networks:", "Enter: all of them. Or type"}, nil},
		"on nine networks": {addr("203.0.113.7"), many(9), 0, nil,
			[]string{"This server is on 9 networks. Type those that people need. Networks such as 10.20.0.0/16, or single servers' addresses: ⏎ Type a network"}, []string{"10.30.8.0/24, TCP"}},
		"with three ports taken":   {addr("203.0.113.7"), many(1), 3, nil, []string{"UDP port 51823 (51820 is taken here)"}, nil},
		"with a port by its flag":  {addr("203.0.113.7"), many(1), 3, []string{"--port", "51820"}, []string{"UDP port 51820 The"}, []string{"is taken here"}},
		"with a block by its flag": {addr("203.0.113.7"), many(1), 0, []string{"--block", "10.77.0.0/22"}, []string{"Devices' addresses 10.77.0.0/22 Devices may"}, nil},
	} {
		here := serverHere()
		here.addrs, here.networks, here.leaves = tc.addrs, tc.networks, netip.Addr{}
		here.taken = func(port int) bool { return port < 51820+tc.taken }
		c, err := parse(append([]string{"install"}, tc.args...))
		if err != nil {
			t.Fatal(err)
		}
		// Enter where something is offered, and something typed where not.
		lines := []string{""}
		if here.public() == (netip.Addr{}) {
			lines = append(lines, "vpn.example.org")
		}
		lines = append(lines, "gate.example.org", "")
		if n := len(tc.networks); n == 0 || n > maxOffered {
			lines = append(lines, "10.20.0.0/16")
		}
		screen, err := typing(t, here, &c, append(lines, "", "")...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, screen)
		}
		flat := strings.Join(strings.Fields(screen), " ")
		for _, want := range tc.want {
			if !strings.Contains(flat, want) {
				t.Errorf("%s: install does not say %q:\n%s", name, want, screen)
			}
		}
		for _, not := range tc.not {
			if strings.Contains(flat, not) {
				t.Errorf("%s: install says %q:\n%s", name, not, screen)
			}
		}
	}
	// The way out decides between two that the internet knows.
	here := serverHere()
	here.addrs = addr("198.51.100.4", "203.0.113.7")
	if got := here.public(); got != here.addrs[1] {
		t.Errorf("offered %v, and the server leaves by %v", got, here.addrs[1])
	}
	here.leaves = netip.MustParseAddr("10.20.0.5")
	if got := here.public(); got != here.addrs[0] {
		t.Errorf("offered %v where the way out has an address the internet does not know", got)
	}
}

// TestInstallSaysWhereTheNameLeads: what is worth a look is said before the
// next question, and what is fine is not.
func TestInstallSaysWhereTheNameLeads(t *testing.T) {
	here := serverHere()
	here.taken = func(port int) bool { return port == 51820 }
	here.leads = func(endpoint string, port int) (string, string) {
		if endpoint != "vpn.example.org" || port != 51821 {
			t.Errorf("asked where %s leads, port %d", endpoint, port)
		}
		return look, endpoint + " leads nowhere."
	}
	c, err := parse([]string{"install"})
	if err != nil {
		t.Fatal(err)
	}
	screen, err := typing(t, here, &c, "vpn.example.org", "gate.example.org", "", "", "")
	if err != nil || !strings.Contains(screen, "vpn.example.org⏎\n   vpn.example.org leads nowhere.\n\n2. ") {
		t.Errorf("%v\n%s", err, screen)
	}
}

// TestInstallOutsideATerminalNamesTheFlag: a script hears what it left out.
func TestInstallOutsideATerminalNamesTheFlag(t *testing.T) {
	for _, flag := range (command{}).missing() {
		if err := errNotTold([]string{flag}); needed[flag] == "" || !strings.HasPrefix(err.Error(), flag+" is needed: "+needed[flag]) {
			t.Errorf("%s: %v", flag, err)
		}
	}
}

// TestAServerOnATestNetworkOffersItsPublicAddress: the way out is found by an
// address nobody has. A server that is itself on that network, as a test server
// was, offered its own address there, which no phone reaches.
func TestAServerOnATestNetworkOffersItsPublicAddress(t *testing.T) {
	way := func(own string, on ...string) func(netip.Addr) netip.Addr {
		return func(far netip.Addr) netip.Addr {
			for _, p := range on {
				if q := netip.MustParsePrefix(p); q.Contains(far) {
					return q.Addr()
				}
			}
			if at, err := netip.ParseAddr(own); err == nil && at.Is4() == far.Is4() {
				return at
			}
			return netip.Addr{}
		}
	}
	for name, tc := range map[string]struct {
		from func(netip.Addr) netip.Addr
		want string
	}{
		"an ordinary server":         {way("198.18.7.7"), "198.18.7.7"},
		"on one test network":        {way("198.18.7.7", "192.0.2.1/24"), "198.18.7.7"},
		"on two":                     {way("198.18.7.7", "192.0.2.1/24", "198.51.100.9/24"), "198.18.7.7"},
		"on a test network alone":    {way("192.0.2.5"), "192.0.2.5"},
		"with IPv6 alone":            {way("2a00:1450::7"), "2a00:1450::7"},
		"with no way out":            {way(""), ""},
		"with a loopback way":        {way("127.0.0.1"), ""},
		"on every one of them alone": {way("", "192.0.2.1/24", "198.51.100.9/24", "203.0.113.9/24", "2001:db8::7/32"), ""},
	} {
		want, _ := netip.ParseAddr(tc.want)
		if got := leavesFor(tc.from); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	here := surroundings{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.18.7.7")}}
	here.leaves = leavesFor(way("203.0.113.7", "192.0.2.1/24"))
	if got := here.public(); got != netip.MustParseAddr("203.0.113.7") {
		t.Errorf("install offers %v", got)
	}
}
