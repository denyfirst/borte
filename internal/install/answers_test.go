package install

import (
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
)

func TestParseAllowTakesOneCeilingLine(t *testing.T) {
	r, err := ParseAllow("10.20.0.0/16 tcp 22,443,8000-8099")
	if err != nil {
		t.Fatal(err)
	}
	if r.Network != netip.MustParsePrefix("10.20.0.0/16") || r.Proto != ceiling.TCP || len(r.Ports) != 3 {
		t.Fatalf("parsed %+v", r)
	}
	for name, line := range map[string]string{
		"empty":                  "",
		"a second rule":          "10.20.0.0/16 tcp 22\nallow 10.30.0.0/16 tcp 22",
		"a carriage return":      "10.20.0.0/16 tcp 22\r",
		"a comment":              "10.20.0.0/16 tcp 22 # ssh",
		"host bits":              "10.20.0.1/16 tcp 22",
		"loopback":               "127.0.0.0/8 tcp 22",
		"a metadata endpoint":    "169.254.169.254/32 tcp 80",
		"an unknown protocol":    "10.20.0.0/16 icmp 0",
		"no ports":               "10.20.0.0/16 tcp",
		"ports out of order":     "10.20.0.0/16 tcp 443,22",
		"the word allow again":   "allow 10.20.0.0/16 tcp 22",
		"a header in the middle": "borte-ceiling v1",
	} {
		if _, err := ParseAllow(line); !errors.Is(err, ErrAnswers) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlanRoutesAtMostOneConfigurationsNetworks(t *testing.T) {
	a := answers()
	a.Ceiling = nil
	for i := range 63 { // with the block, 64 networks: the most one configuration takes
		a.Ceiling = append(a.Ceiling, ceiling.Rule{Network: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 20, byte(i), 0}), 24),
			Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 22, Last: 22}}})
	}
	files, err := Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	s, err := DecodeSettings([]byte(file(t, files, SettingsPath).Content))
	if err != nil || len(s.AllowedIPs) != 64 {
		t.Fatalf("%d networks routed: %v", len(s.AllowedIPs), err)
	}
}

// A line for one server in a network devices know already takes no room of its
// own: the wider one sends there. The ceiling and the units keep every line.
func TestPlanRoutesAWideNetworkOnce(t *testing.T) {
	a := answers()
	one := func(p string, proto ceiling.Proto) ceiling.Rule {
		return ceiling.Rule{Network: netip.MustParsePrefix(p), Proto: proto, Ports: []ceiling.PortRange{{First: 5432, Last: 5432}}}
	}
	a.Ceiling = []ceiling.Rule{one("10.20.3.7/32", ceiling.TCP), one("10.20.0.0/16", ceiling.TCP), one("10.20.0.0/16", ceiling.UDP), one("10.30.0.0/24", ceiling.TCP), one("fd20::/64", ceiling.TCP)}
	files, err := Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	s, err := DecodeSettings([]byte(file(t, files, SettingsPath).Content))
	if want := []netip.Prefix{a.Block, netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.30.0.0/24")}; err != nil || !slices.Equal(s.AllowedIPs, want) {
		t.Errorf("routes %v, %v", s.AllowedIPs, err)
	}
	if got := file(t, files, CeilingPath).Content; strings.Count(got, "\nallow ") != 5 || !strings.Contains(got, "allow 10.20.3.7/32 tcp 5432\n") {
		t.Errorf("the ceiling:\n%s", got)
	}
	if got := file(t, files, UnitDir+"/"+ProxyUnit).Content; !strings.Contains(got, "10.20.3.7/32") && !strings.Contains(got, "10.20.0.0/16") {
		t.Errorf("borte-proxy may not go there:\n%s", got)
	}
}

func TestDecodeSettingsTakesOnlyWhatPlanWrites(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	good := file(t, files, SettingsPath).Content
	s, err := DecodeSettings([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if s.Endpoint != "gate.example.com" || s.Port != 51820 || s.Block != netip.MustParsePrefix("10.77.0.0/24") ||
		!slices.Equal(s.AllowedIPs, []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.20.0.0/16")}) {
		t.Fatalf("decoded %+v", s)
	}
	for name, text := range map[string]string{
		"an unknown field":       strings.Replace(good, `"port"`, `"postup": "id", "port"`, 1),
		"a second object":        good + "{}",
		"an endpoint with a cmd": strings.Replace(good, `"gate.example.com"`, `"gate.example.com\nPostUp = id"`, 1),
		"port zero":              strings.Replace(good, `51820`, `0`, 1),
		"a moved gateway":        strings.Replace(good, `"10.77.0.2"`, `"10.77.0.9"`, 1),
		"routes not led by the block": strings.Replace(good, `"10.77.0.0/24",
    "10.20.0.0/16"`, `"10.20.0.0/16",
    "10.77.0.0/24"`, 1),
		"a route of the other family": strings.Replace(good, `"10.20.0.0/16"`, `"fd20::/64"`, 1),
		"a route with host bits":      strings.Replace(good, `"10.20.0.0/16"`, `"10.20.0.1/16"`, 1),
		"a repeated route":            strings.Replace(good, `"10.20.0.0/16"`, `"10.77.0.0/24"`, 1),
		"a block too small":           strings.ReplaceAll(good, `10.77.0.0/24`, `10.77.0.0/30`),
		"too large":                   good + strings.Repeat(" ", MaxSettings),
		"not JSON":                    "endpoint = gate.example.com\n",
	} {
		if _, err := DecodeSettings([]byte(text)); !errors.Is(err, ErrSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSettingsKeepWhenBorteWasInstalled: the settings keep the install's
// time in UTC, to the second, for the gate's page, and take no other form.
func TestSettingsKeepWhenBorteWasInstalled(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	good := file(t, files, SettingsPath).Content
	const written = `"installed": "2026-11-30T05:41:07Z"`
	if !strings.Contains(good, written) {
		t.Fatalf("the settings do not keep the time as %s:\n%s", written, good)
	}
	s, err := DecodeSettings([]byte(good))
	if want := time.Date(2026, 11, 30, 5, 41, 7, 0, time.UTC); err != nil || s.Installed != want {
		t.Fatalf("decoded %v, %v; want %v", s.Installed, err, want)
	}
	for name, at := range map[string]string{
		"no time":              ``,
		"the zero time":        `"installed": "0001-01-01T00:00:00Z"`,
		"a time in a zone":     `"installed": "2026-11-30T09:41:07+04:00"`,
		"UTC by its offset":    `"installed": "2026-11-30T05:41:07+00:00"`,
		"a time past a second": `"installed": "2026-11-30T05:41:07.5Z"`,
		"a number":             `"installed": 1764481267`,
		"words":                `"installed": "yesterday"`,
		"null":                 `"installed": null`,
	} {
		text := strings.Replace(good, written, at, 1)
		if at == "" {
			text = strings.Replace(good, ",\n  "+written, "", 1)
		}
		if text == good {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if _, err := DecodeSettings([]byte(text)); !errors.Is(err, ErrSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOnlyRootsDirectoriesAndPlainPathsAreWritten(t *testing.T) {
	for name, c := range map[string]struct {
		mode fs.FileMode
		uid  uint32
		ok   bool
	}{
		"root's 0755":        {fs.ModeDir | 0o755, 0, true},
		"root's 0700":        {fs.ModeDir | 0o700, 0, true},
		"group-writable":     {fs.ModeDir | 0o775, 0, false},
		"world-writable":     {fs.ModeDir | 0o757, 0, false},
		"sticky /tmp":        {fs.ModeDir | fs.ModeSticky | 0o777, 0, false},
		"another owner":      {fs.ModeDir | 0o755, 1000, false},
		"a link":             {fs.ModeSymlink | 0o777, 0, false},
		"a file, not a dir":  {0o755, 0, false},
		"a link to a dir":    {fs.ModeDir | fs.ModeSymlink | 0o755, 0, false},
		"root's, read-only":  {fs.ModeDir | 0o555, 0, true},
		"group-writable 070": {fs.ModeDir | 0o070, 0, false},
	} {
		if rootOnlyDir(c.mode, c.uid) != c.ok {
			t.Errorf("%s: %v", name, !c.ok)
		}
	}
	for name, c := range map[string]struct {
		mode fs.FileMode
		uid  uint32
		ok   bool
	}{
		"root's 0755":    {0o755, 0, true},
		"root's 0700":    {0o700, 0, true},
		"group-writable": {0o775, 0, false},
		"world-writable": {0o757, 0, false},
		"another owner":  {0o755, 1000, false},
		"setuid":         {fs.ModeSetuid | 0o755, 0, false},
		"setgid":         {fs.ModeSetgid | 0o755, 0, false},
		"a link":         {fs.ModeSymlink | 0o777, 0, false},
		"a directory":    {fs.ModeDir | 0o755, 0, false},
	} {
		if rootOnlyFile(c.mode, c.uid) != c.ok {
			t.Errorf("program %s: %v", name, !c.ok)
		}
	}
	for p, ok := range map[string]bool{
		"/etc/borte/ceiling": true, "/etc/systemd/system/borte-netd.service": true,
		"/": false, "etc/borte/ceiling": false, "/etc/borte/": false, "/etc/../tmp/x": false, "/etc//borte": false,
		"/etc/borte/ceiling\n": false, "/etc/borte/a b": false,
	} {
		if plainFilePath(p) != ok {
			t.Errorf("%q: %v", p, !ok)
		}
	}
}

func TestParseAllowNamesTheReasonNotTheLine(t *testing.T) {
	_, err := ParseAllow("169.254.169.254/32 tcp 80")
	if err == nil || strings.Contains(err.Error(), "line") || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("%v", err)
	}
}

// TestResolversAreReadAsTheCLibraryReadsThem: the first three nameserver
// lines, each at port 53; one borte-lookup cannot use is left out, and a
// file that leaves none is refused.
func TestResolversAreReadAsTheCLibraryReadsThem(t *testing.T) {
	ubuntu := "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n" +
		"# Do not edit.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lab.example\n"
	for name, c := range map[string]struct {
		conf string
		want []string
	}{
		"systemd-resolved's stub": {ubuntu, []string{"127.0.0.53:53"}},
		"three, in order": {"nameserver 192.0.2.1\nnameserver 2001:db8::1\n\tnameserver   192.0.2.3  # the third\n",
			[]string{"192.0.2.1:53", "[2001:db8::1]:53", "192.0.2.3:53"}},
		"a fourth is never asked":            {"nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\nnameserver 192.0.2.4\n", []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"}},
		"a fourth stays out after a bad one": {"nameserver fe80::1%eth0\nnameserver 192.0.2.2\nnameserver 192.0.2.3\nnameserver 192.0.2.4\n", []string{"192.0.2.2:53", "192.0.2.3:53"}},
		"one named twice":                    {"nameserver 192.0.2.1\nnameserver 192.0.2.1\n", []string{"192.0.2.1:53"}},
		"commented out":                      {"#nameserver 192.0.2.9\n; nameserver 192.0.2.8\nnameserver 192.0.2.1\n", []string{"192.0.2.1:53"}},
		"no final newline, CRLF lines":       {"nameserver 192.0.2.1\r\nnameserver 192.0.2.2", []string{"192.0.2.1:53", "192.0.2.2:53"}},
		"a keyword that only starts alike":   {"nameservers 192.0.2.9\nnameserver 192.0.2.1\n", []string{"192.0.2.1:53"}},
	} {
		got, err := Resolvers([]byte(c.conf))
		var text []string
		for _, u := range got {
			text = append(text, u.String())
		}
		if err != nil || !slices.Equal(text, c.want) {
			t.Errorf("%s: %v, %v", name, text, err)
		}
	}
	for name, conf := range map[string]string{
		"an empty file":           "",
		"no nameserver":           "search lab.example\noptions edns0\n",
		"a nameserver of words":   "nameserver dns.example\n",
		"every address":           "nameserver 0.0.0.0\nnameserver ::\n",
		"a link-local with zone":  "nameserver fe80::1%eth0\n",
		"a multicast address":     "nameserver 224.0.0.251\n",
		"a mapped address":        "nameserver ::ffff:192.0.2.1\n",
		"an address with a port":  "nameserver 192.0.2.1:5353\n",
		"a short IPv4 form":       "nameserver 127.1\n",
		"a nameserver line alone": "nameserver\n",
		"too long a file":         strings.Repeat("#", MaxResolvConf) + "\nnameserver 192.0.2.1\n",
	} {
		if got, err := Resolvers([]byte(conf)); !errors.Is(err, ErrResolvers) || got != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}
