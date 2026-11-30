package ceiling

import (
	"errors"
	"io/fs"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const good = `# written by root at install
borte-ceiling v1

allow 10.20.0.0/16 tcp 22,443,3389
allow 10.20.0.0/16 udp 53
allow 10.20.5.10/32 tcp 1-65535
	allow	192.168.1.0/24	tcp	80,8000-8099,9000
allow fd20:1::/64 tcp 5432
`

func mustParse(t *testing.T, text string) *Ceiling {
	t.Helper()
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return c
}

func TestParseCeilingAcceptsCanonicalRules(t *testing.T) {
	c := mustParse(t, good)
	want := []Rule{
		{netip.MustParsePrefix("10.20.0.0/16"), TCP, []PortRange{{22, 22}, {443, 443}, {3389, 3389}}},
		{netip.MustParsePrefix("10.20.0.0/16"), UDP, []PortRange{{53, 53}}},
		{netip.MustParsePrefix("10.20.5.10/32"), TCP, []PortRange{{1, 65535}}},
		{netip.MustParsePrefix("192.168.1.0/24"), TCP, []PortRange{{80, 80}, {8000, 8099}, {9000, 9000}}},
		{netip.MustParsePrefix("fd20:1::/64"), TCP, []PortRange{{5432, 5432}}},
	}
	if got := c.Rules(); !reflect.DeepEqual(got, want) {
		t.Fatalf("rules = %v, want %v", got, want)
	}
	again := mustParse(t, string(c.Marshal()))
	if !reflect.DeepEqual(again.Rules(), want) || string(again.Marshal()) != string(c.Marshal()) {
		t.Fatal("Marshal does not round-trip")
	}
	// Rules hands out copies: changing one leaves the ceiling as root wrote it.
	got := c.Rules()
	got[0].Ports[0].Last = 65535
	if !reflect.DeepEqual(c.Rules(), want) {
		t.Fatal("Rules exposed the ceiling's own slices")
	}
	empty := mustParse(t, "borte-ceiling v1\n")
	if len(empty.Rules()) != 0 || empty.Allows(TCP, netip.MustParseAddrPort("10.20.0.1:22")) {
		t.Fatal("an empty ceiling must allow nothing")
	}
}

func TestCeilingRefusesGatewayAndSpecialAddresses(t *testing.T) {
	for _, network := range []string{
		"0.0.0.0/0", "::/0", // everything, the gateway included
		"127.0.0.0/8", "127.0.0.1/32", "::1/128", // loopback
		"169.254.0.0/16", "169.254.169.254/32", "fe80::/64", // link-local and the common metadata address
		"0.0.0.0/8", "224.0.0.0/4", "239.1.2.0/24", "240.0.0.0/4", "255.255.255.255/32", "ff02::/16",
		"::ffff:10.20.0.0/112", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", // translation
		"100.64.0.0/10", "100.100.100.200/32", // contains Alibaba's metadata endpoint
		"168.63.0.0/16", "168.63.129.16/32", // contains Azure's platform endpoint
		"fd00::/8", "fd00:ec2::/32", "fd20:ce::/32", "fd00:c1::/32", "fd00:a9fe:a9fe::/48", // IPv6 metadata endpoints
		"128.0.0.0/1", "0.0.0.0/1", // huge networks that reach one of the above
	} {
		_, err := Parse([]byte("borte-ceiling v1\nallow " + network + " tcp 22\n"))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted, want refused", network)
		}
	}
	// Neighbours of the refused ranges stay usable.
	for _, network := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/11", "168.62.0.0/16", "fd20:1::/64", "8.8.8.8/32"} {
		if _, err := Parse([]byte("borte-ceiling v1\nallow " + network + " tcp 22\n")); err != nil {
			t.Errorf("%s: %v, want accepted", network, err)
		}
	}
}

func TestParseCeilingRefusesMalformedInput(t *testing.T) {
	cases := map[string]string{
		"no header":        "allow 10.20.0.0/16 tcp 22\n",
		"empty":            "",
		"wrong version":    "borte-ceiling v2\nallow 10.20.0.0/16 tcp 22\n",
		"header twice":     "borte-ceiling v1\nborte-ceiling v1\n",
		"carriage return":  "borte-ceiling v1\r\nallow 10.20.0.0/16 tcp 22\r\n",
		"NUL":              "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\x00\n",
		"escape":           "borte-ceiling v1\n\x1b[2Jallow 10.20.0.0/16 tcp 22\n",
		"non-ASCII":        "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22  \n",
		"trailing comment": "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22 # ssh\n",
		// Comments are skipped, so only the byte check keeps these out: a
		// terminal escape, a NUL, a carriage return or non-ASCII text in a
		// comment would reach whoever prints the file.
		"escape in a comment":    "# \x1b]0;owned\x07\nborte-ceiling v1\n",
		"NUL in a comment":       "borte-ceiling v1\n# a\x00b\n",
		"CR in a comment":        "borte-ceiling v1\n# a\rb\n",
		"non-ASCII in a comment": "borte-ceiling v1\n# təhlükəsiz\n",
		"DEL in a comment":       "borte-ceiling v1\n# a\x7fb\n",
		"deny":                   "borte-ceiling v1\ndeny 10.20.0.0/16 tcp 22\n",
		"missing ports":          "borte-ceiling v1\nallow 10.20.0.0/16 tcp\n",
		"host bits":              "borte-ceiling v1\nallow 10.20.0.5/16 tcp 22\n",
		"bare address":           "borte-ceiling v1\nallow 10.20.0.5 tcp 22\n",
		"leading zero octet":     "borte-ceiling v1\nallow 010.20.0.0/16 tcp 22\n",
		"long IPv6 form":         "borte-ceiling v1\nallow fd20:0001::/64 tcp 22\n",
		"zone":                   "borte-ceiling v1\nallow fe80::1%eth0/128 tcp 22\n",
		"other protocol":         "borte-ceiling v1\nallow 10.20.0.0/16 icmp 22\n",
		"upper-case protocol":    "borte-ceiling v1\nallow 10.20.0.0/16 TCP 22\n",
		"port zero":              "borte-ceiling v1\nallow 10.20.0.0/16 tcp 0\n",
		"port too big":           "borte-ceiling v1\nallow 10.20.0.0/16 tcp 65536\n",
		"leading zero port":      "borte-ceiling v1\nallow 10.20.0.0/16 tcp 022\n",
		"signed port":            "borte-ceiling v1\nallow 10.20.0.0/16 tcp +22\n",
		"empty port":             "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,,443\n",
		"reversed range":         "borte-ceiling v1\nallow 10.20.0.0/16 tcp 443-22\n",
		"one-port range":         "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22-22\n",
		"open range":             "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22-\n",
		"descending ports":       "borte-ceiling v1\nallow 10.20.0.0/16 tcp 443,22\n",
		"overlapping ports":      "borte-ceiling v1\nallow 10.20.0.0/16 tcp 20-30,25\n",
		"duplicate port":         "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,22\n",
		"same network twice":     "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\nallow 10.20.0.0/16 tcp 443\n",
		"too many port items":    "borte-ceiling v1\nallow 10.20.0.0/16 tcp " + portList(maxPorts+1) + "\n",
		"too large":              "borte-ceiling v1\n#" + strings.Repeat("x", MaxSize) + "\n",
		"too many rules":         "borte-ceiling v1\n" + manyRules(MaxRules+1),
		"rule before header":     "allow 10.20.0.0/16 tcp 22\nborte-ceiling v1\n",
		"header with suffix":     "borte-ceiling v1x\n",
		"rule with extra word":   "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22 443\n",
	}
	for name, text := range cases {
		c, err := Parse([]byte(text))
		if !errors.Is(err, ErrInvalid) || c != nil {
			t.Errorf("%s: got %v, %v; want ErrInvalid", name, c, err)
		}
	}
	// The limits themselves are allowed.
	mustParse(t, "borte-ceiling v1\n"+manyRules(MaxRules))
	mustParse(t, "borte-ceiling v1\nallow 10.20.0.0/16 tcp "+portList(maxPorts)+"\n")
}

func TestParseCeilingErrorsNeverRepeatTheLine(t *testing.T) {
	_, err := Parse([]byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\nallow 10.99.0.0/16 secret-word 22\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3") || strings.Contains(err.Error(), "secret-word") {
		t.Fatalf("error %q must name line 3 without repeating it", err)
	}
}

func portList(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(1000 + i)
	}
	return strings.Join(items, ",")
}

func manyRules(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("allow 10." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250+1) + ".0/24 tcp 22\n")
	}
	return b.String()
}

func TestCeilingCoversOnlyWhatRootWrote(t *testing.T) {
	c := mustParse(t, good)
	p := netip.MustParsePrefix
	ports := func(r ...PortRange) []PortRange { return r }
	inside := []struct {
		proto   Proto
		network string
		ports   []PortRange
	}{
		{TCP, "10.20.0.0/16", ports(PortRange{22, 22})},
		{TCP, "10.20.7.0/24", ports(PortRange{443, 443}, PortRange{3389, 3389})},
		{UDP, "10.20.9.9/32", ports(PortRange{53, 53})},
		{TCP, "10.20.5.10/32", ports(PortRange{1, 65535})},
		// 10.20.5.10 takes ports from both rules that hold it.
		{TCP, "10.20.5.10/32", ports(PortRange{22, 22}, PortRange{40000, 40010})},
		{TCP, "192.168.1.128/25", ports(PortRange{8000, 8099}, PortRange{9000, 9000})},
		{TCP, "fd20:1::5/128", ports(PortRange{5432, 5432})},
	}
	for _, in := range inside {
		if !c.Covers(in.proto, p(in.network), in.ports) {
			t.Errorf("%s %s %v: refused, want covered", in.proto, in.network, in.ports)
		}
	}
	outside := []struct {
		proto   Proto
		network string
		ports   []PortRange
	}{
		{TCP, "10.20.0.0/15", ports(PortRange{22, 22})},       // wider network
		{TCP, "10.21.0.0/16", ports(PortRange{22, 22})},       // next door
		{UDP, "10.20.0.0/16", ports(PortRange{22, 22})},       // other protocol
		{TCP, "10.20.0.0/16", ports(PortRange{23, 23})},       // other port
		{TCP, "10.20.0.0/16", ports(PortRange{22, 443})},      // a range that only starts and ends inside
		{TCP, "10.20.0.0/24", ports(PortRange{1, 65535})},     // 10.20.5.10's all-ports rule does not hold the /24
		{TCP, "192.168.1.0/24", ports(PortRange{8000, 8100})}, // one past the end
		{TCP, "192.168.1.0/24", nil},                          // no ports at all
		{TCP, "192.168.1.0/24", ports(PortRange{0, 80})},      // port zero
		{TCP, "192.168.1.0/24", ports(PortRange{90, 80})},     // reversed
		{TCP, "fd20:1::/48", ports(PortRange{5432, 5432})},    // wider IPv6 network
		{6, "10.20.0.5/16", ports(PortRange{22, 22})},         // not canonical
	}
	for _, out := range outside {
		network, _ := netip.ParsePrefix(out.network)
		if c.Covers(out.proto, network, out.ports) {
			t.Errorf("%s %s %v: covered, want refused", out.proto, out.network, out.ports)
		}
	}
	var none *Ceiling
	if none.Covers(TCP, p("10.20.0.0/16"), ports(PortRange{22, 22})) || none.Allows(TCP, netip.MustParseAddrPort("10.20.0.1:22")) || none.Overlaps(p("0.0.0.0/0")) {
		t.Fatal("a missing ceiling must allow nothing")
	}
}

func TestCeilingAllowsOnlyItsDestinations(t *testing.T) {
	c := mustParse(t, good)
	for dst, want := range map[string]bool{
		"10.20.3.4:22":          true,
		"10.20.3.4:23":          false,
		"10.20.5.10:23":         true,
		"[::ffff:10.20.3.4]:22": true, // the same IPv4 destination, written mapped
		"10.21.3.4:22":          false,
		"192.168.1.9:8050":      true,
		"192.168.1.9:8100":      false,
		"[fd20:1::9]:5432":      true,
		"[fd20:2::9]:5432":      false,
		"127.0.0.1:22":          false,
		"169.254.169.254:80":    false,
	} {
		if got := c.Allows(TCP, netip.MustParseAddrPort(dst)); got != want {
			t.Errorf("tcp %s: %v, want %v", dst, got, want)
		}
	}
	if c.Allows(UDP, netip.MustParseAddrPort("10.20.3.4:22")) || !c.Allows(UDP, netip.MustParseAddrPort("10.20.3.4:53")) {
		t.Fatal("protocols are not kept apart")
	}
}

func TestCeilingOverlapsFindsTheTunnelBlock(t *testing.T) {
	c := mustParse(t, good)
	if !c.Overlaps(netip.MustParsePrefix("10.20.128.0/24")) || !c.Overlaps(netip.MustParsePrefix("10.0.0.0/8")) {
		t.Fatal("a tunnel block inside a rule must overlap")
	}
	if c.Overlaps(netip.MustParsePrefix("10.77.0.0/24")) {
		t.Fatal("a separate tunnel block must not overlap")
	}
}

func TestCeilingFileModesRootMustHold(t *testing.T) {
	const root = 0
	for mode, want := range map[fs.FileMode]error{
		0o600:                    nil,
		0o640:                    nil,
		0o400:                    nil,
		0o440:                    nil,
		0o644:                    errFileMode, // the web process could read it
		0o660:                    errFileMode, // borte-netd's group could change it
		0o700:                    errFileMode,
		0o600 | fs.ModeSetuid:    errFileMode,
		0o600 | fs.ModeSticky:    errFileMode,
		0o600 | fs.ModeSymlink:   errNotRootsFile,
		0o600 | fs.ModeDir:       errNotRootsFile,
		0o600 | fs.ModeNamedPipe: errNotRootsFile,
	} {
		if err := checkFile(mode, root, root); !errors.Is(err, want) {
			t.Errorf("file %v: %v, want %v", mode, err, want)
		}
	}
	if !errors.Is(checkFile(0o600, 1000, root), errNotRootsFile) {
		t.Fatal("a file another user owns must be refused")
	}
	for mode, want := range map[fs.FileMode]error{
		fs.ModeDir | 0o755:                 nil,
		fs.ModeDir | 0o750:                 nil,
		fs.ModeDir | 0o775:                 errDirectory,
		fs.ModeDir | 0o757:                 errDirectory,
		fs.ModeDir | fs.ModeSticky | 0o777: errDirectory, // /tmp
		fs.ModeSymlink | 0o777:             errDirectory,
		0o755:                              errDirectory,
	} {
		if err := checkDir(mode, root, root); !errors.Is(err, want) {
			t.Errorf("directory %v: %v, want %v", mode, err, want)
		}
	}
	if !errors.Is(checkDir(fs.ModeDir|0o755, 1000, root), errDirectory) {
		t.Fatal("a directory another user owns must be refused")
	}
}
