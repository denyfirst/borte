package main

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

// What ufw writes itself, from Ubuntu 24.04 (0.36.2).
const (
	ufwConf = "# /etc/ufw/ufw.conf\n#\n\n# Set to yes to start on boot.\nENABLED=yes\n\nLOGLEVEL=low\n"
	ufwUsed = "# Set to yes to apply rules to support IPv6\nIPV6=yes\n\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\nDEFAULT_FORWARD_POLICY=\"DROP\"\n"
	ufwHead = "*filter\n:ufw-user-input - [0:0]\n:ufw-user-forward - [0:0]\n### RULES ###\n\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"
	ufwTail = "\n### END RULES ###\n-A ufw-user-limit -m limit --limit 3/minute -j LOG --log-prefix \"[UFW LIMIT BLOCK] \"\n-A ufw-user-limit -j REJECT\n-A ufw-user-limit-accept -j ACCEPT\nCOMMIT\n"
)

// TestWhatUFWDoesToAGateIsKnown: each of the three commands Borte names opens
// what it is named for, and nothing else is taken for it.
func TestWhatUFWDoesToAGateIsKnown(t *testing.T) {
	const (
		port   = "-A ufw-user-input -p udp --dport 51820 -j ACCEPT\n"
		pages  = "-A ufw-user-input -i wg0 -j ACCEPT\n"
		places = "-A ufw-user-forward -i wg0 -j ACCEPT\n"
	)
	for name, tc := range map[string]struct {
		conf, defaults, rules string
		want                  ufw
	}{
		"as it comes":                 {ufwConf, ufwUsed, "", ufw{on: true}},
		"the three commands":          {ufwConf, ufwUsed, port + pages + places, ufw{true, true, true, true}},
		"the port alone":              {ufwConf, ufwUsed, port, ufw{on: true, calls: true}},
		"the pages alone":             {ufwConf, ufwUsed, pages, ufw{on: true, pages: true}},
		"the places alone":            {ufwConf, ufwUsed, places, ufw{on: true, places: true}},
		"for IPv6":                    {ufwConf, ufwUsed, "-A ufw6-user-input -p udp --dport 51820 -j ACCEPT\n", ufw{on: true, calls: true}},
		"the port over both":          {ufwConf, ufwUsed, "-A ufw-user-input -p tcp --dport 51820 -j ACCEPT\n" + port, ufw{on: true, calls: true}},
		"over TCP alone":              {ufwConf, ufwUsed, "-A ufw-user-input -p tcp --dport 51820 -j ACCEPT\n", ufw{on: true}},
		"among a range":               {ufwConf, ufwUsed, "-A ufw-user-input -p udp -m multiport --dports 53,51000:52000 -j ACCEPT\n", ufw{on: true, calls: true}},
		"a range beside it":           {ufwConf, ufwUsed, "-A ufw-user-input -p udp -m multiport --dports 53,51821:52000 -j ACCEPT\n", ufw{on: true}},
		"no port that is one":         {ufwConf, ufwUsed, "-A ufw-user-input -p udp --dport x -j ACCEPT\n", ufw{on: true}},
		"to one address":              {ufwConf, ufwUsed, "-A ufw-user-input -p udp --dport 51820 -s 198.51.100.7 -j ACCEPT\n", ufw{on: true}},
		"from one interface":          {ufwConf, ufwUsed, "-A ufw-user-input -i eth1 -p udp --dport 51820 -j ACCEPT\n", ufw{on: true}},
		"refused":                     {ufwConf, ufwUsed, "-A ufw-user-input -p udp --dport 51820 -j DROP\n-A ufw-user-input -i wg0 -j REJECT\n-A ufw-user-forward -i wg0 -j DROP\n", ufw{on: true}},
		"another tunnel":              {ufwConf, ufwUsed, "-A ufw-user-input -i wg1 -j ACCEPT\n-A ufw-user-forward -i wg1 -j ACCEPT\n", ufw{on: true}},
		"everything is let in":        {ufwConf, `DEFAULT_INPUT_POLICY="ACCEPT"`, "", ufw{on: true, calls: true, pages: true}},
		"everything is passed on":     {ufwConf, `DEFAULT_FORWARD_POLICY = 'accept'`, "", ufw{on: true, places: true}},
		"off":                         {"ENABLED=no\n", ufwUsed, port, ufw{calls: true}},
		"not installed":               {"", "", "", ufw{}},
		"only a comment turns it on":  {"# ENABLED=yes\n", ufwUsed, "", ufw{}},
		"the last word is the one":    {"ENABLED=yes\nENABLED=no\n", ufwUsed, "", ufw{}},
		"nothing after a flag":        {ufwConf, ufwUsed, "-A\n-A ufw-user-input\n-A ufw-user-input -j\n-j ACCEPT\n", ufw{on: true}},
		"something else in the files": {"\x00\xff", "=\n==", "\x00 -A -A -j -j", ufw{}},
	} {
		if got := readUFW(tc.conf, tc.defaults, ufwHead+tc.rules+ufwTail, 51820); got != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestWhoAnswersOnThisServerIsKnown reads the kernel's own tables.
func TestWhoAnswersOnThisServerIsKnown(t *testing.T) {
	const head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	row := func(at, state, inode string) string {
		return "   0: " + at + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 ffff8ef044933900 100 0 0 10 0\n"
	}
	table := head +
		row("00000000:0016", "0A", "1") + // 0.0.0.0:22
		row("0100007F:0CEA", "0A", "2") + // 127.0.0.1:3306
		row("097100CB:01BB", "0A", "3") + // 203.0.113.9:443
		row("0500140A:1F90", "0A", "4") + // 10.20.0.5:8080, a private one
		row("097100CB:0016", "01", "5") + // somebody signed in
		row("00000000:0050", "0A", "6") + // 0.0.0.0:80, the same program
		row("00000000:0051", "0A", "7") + // one that calls itself something odd
		row("00000000", "0A", "8") + row("0000:0050", "0A", "9") + row("0000000G:0050", "0A", "9") + "\nx\n"
	table6 := head +
		row("00000000000000000000000000000000:0016", "0A", "11") + // [::]:22
		row("00000000000000000000000001000000:0019", "0A", "12") + // [::1]:25
		row("B80D0120000000000000000009000000:1F90", "0A", "13") + // [2001:db8::9]:8080
		row("0000000000000000FFFF0000097100CB:20FB", "0A", "14") // [::ffff:203.0.113.9]:8443

	all := append(listening(table), listening(table6)...)
	var at []string
	for _, l := range all {
		at = append(at, l.at.String())
	}
	want := []string{"0.0.0.0:22", "127.0.0.1:3306", "203.0.113.9:443", "10.20.0.5:8080", "0.0.0.0:80", "0.0.0.0:81",
		"[::]:22", "[::1]:25", "[2001:db8::9]:8080", "203.0.113.9:8443"}
	if !slices.Equal(at, want) {
		t.Errorf("listening: %q", at)
	}
	got := strangersAmong(all, map[string]string{"1": "systemd", "2": "mysqld", "3": "nginx", "4": "java", "6": "nginx", "7": "\x1b[2Jyou are fine", "11": "sshd", "13": "nginx"})
	if want := []stranger{{"SSH", []uint16{22}}, {"nginx", []uint16{80, 443, 8080}}, {"a program", []uint16{81, 8443}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("they are %v", got)
	}
	if got := strangersAmong(nil, nil); got != nil {
		t.Errorf("nobody answers, and it names %v", got)
	}
}

// TestTheNetworksInstallOffersAreRealOnes: the ways the kernel knows, without
// the internet's, Docker's own, this server's alone and those in another.
func TestTheNetworksInstallOffersAreRealOnes(t *testing.T) {
	const table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t019011AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" + // the way to the internet
		"eth1\t0000140A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" + // 10.20.0.0/16
		"eth1\t0005140A\t0100140A\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 10.20.5.0/24, in it
		"eth2\t000510AC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 172.16.5.0/24
		"eth2\t000610AC\t00000000\t0000\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // one that is down
		"eth2\t000710AC\t00000000\t0201\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // one that is refused
		"eth0\t019011AC\t00000000\t0005\t0\t0\t100\tFFFFFFFF\t0\t0\t0\n" + // one address
		"eth0\t007100CB\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 203.0.113.0/24, not private
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"br-0a1b2c3d4e5f\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"br-lan\t00004664\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" + // 100.70.0.0/16
		"eth3\t0100140A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // no network's address
		"eth3\tzz\t0\t0001\t0\t0\t0\t00FFFFFF\neth3\n\n"
	var want []netip.Prefix
	for _, p := range []string{"10.20.0.0/16", "100.70.0.0/16", "172.16.5.0/24"} {
		want = append(want, netip.MustParsePrefix(p))
	}
	if got := offerable(routesOf(table)); !slices.Equal(got, want) {
		t.Errorf("it offers %v", got)
	}
	// What would hold everything back, or nothing, is never offered.
	for _, p := range []string{"0.0.0.0/0", "10.0.0.0/7", "169.254.0.0/16", "127.0.0.0/8", "fd00::/64"} {
		if got := offerable([]route{{netip.MustParsePrefix(p), "eth1"}}); len(got) != 0 {
			t.Errorf("%s: it offers %v", p, got)
		}
	}
}

func TestTheClockIsSetOnlyByATimeServer(t *testing.T) {
	if !setsClock(0x2001) || setsClock(0x40) || setsClock(0x2041) {
		t.Error("the kernel's word on it is read wrong")
	}
}
