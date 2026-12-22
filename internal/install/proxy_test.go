package install

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/ceiling"
)

// TestBorteProxyRunsWithNoCapabilityAndReachesOnlyTheCeiling: borte-proxy
// runs as its own user with no capability, in the same sandbox as the
// others. It starts only once borte-netd is ready, so the output rule that
// holds its UID is in the kernel first. systemd lets it reach the ceiling's
// networks alone, a second fence behind that rule, over their address
// families and no other. It has no user namespace of its own, so the UID it
// reads from a connection is borted's real one. It never pulls borte-certd
// in, whose running stays root's choice.
func TestBorteProxyRunsWithNoCapabilityAndReachesOnlyTheCeiling(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	u := file(t, files, UnitDir+"/"+ProxyUnit).Content
	for _, line := range []string{
		"Type=notify", "NotifyAccess=main", "User=borte-proxy", "Group=borte-proxy",
		"ExecStart=/usr/local/bin/borte-proxy -borted-uid 981 -name borte.example.org -places 10.77.0.3 -borted /run/borte-proxy/borted.sock" +
			" -netd /run/borte-netd/question.sock -certd /run/borte-certd/places.sock -state-dir /var/lib/borte-proxy",
		"ExecReload=/usr/bin/kill -HUP $MAINPID",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
		"StateDirectory=borte-proxy", "StateDirectoryMode=0700", "UMask=0077",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
		"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RemoveIPC=yes", "PrivateIPC=yes",
		"ProtectProc=invisible", "ProcSubset=pid",
		// The ceiling names 10.20.0.0/16 twice, once for UDP.
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "IPAddressAllow=10.20.0.0/16 fd20:1::/64", "IPAddressDeny=any",
		"SystemCallArchitectures=native", "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
		"Restart=on-failure", "WantedBy=multi-user.target",
		"Requires=borte-proxy-https.socket borte-proxy-http.socket borte-proxy-borted.socket borte-netd.service",
		"After=borte-proxy-https.socket borte-proxy-http.socket borte-proxy-borted.socket borte-netd.service borte-certd-places.socket",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("borte-proxy's unit lacks %q:\n%s", line, u)
		}
	}
	for _, never := range []string{"CAP_", "User=root", "DynamicUser", "PrivateUsers", "PrivateNetwork", "AF_NETLINK", "AF_PACKET",
		"ExecStartPre", "PermissionsStartOnly", "ReadWritePaths", "LoadCredential", "Environment", "Sockets=", "borte-certd.service"} {
		if strings.Contains(u, never) {
			t.Errorf("borte-proxy's unit holds %q", never)
		}
	}
	for _, key := range []string{"ExecStart", "ExecReload", "User", "Requires", "IPAddressAllow", "IPAddressDeny", "RestrictAddressFamilies"} {
		if n := len(unitLines(u, key)); n != 1 {
			t.Errorf("borte-proxy's unit has %d %s lines", n, key)
		}
	}
	for _, key := range []string{"Wants", "Requires", "Requisite", "BindsTo", "Upholds", "PartOf"} {
		for _, v := range unitLines(u, key) {
			if strings.Contains(v, "certd") || strings.Contains(v, "borted.service") {
				t.Errorf("borte-proxy's unit pulls in more than borte-netd: %s=%s", key, v)
			}
		}
	}
	if !slices.Contains(Users, "borte-proxy") ||
		!strings.Contains(file(t, files, SysusersPath).Content, "\nu borte-proxy - \"Borte web places\" /var/lib/borte-proxy /usr/sbin/nologin\n") {
		t.Error("borte-proxy is not a system user of its own")
	}
}

// TestBorteProxysFenceIsTheCeilingsTCPNetworks: an app is reached over TCP,
// so a network the ceiling opens for UDP alone is not opened to borte-proxy,
// and a ceiling with no TCP opens nothing to it.
func TestBorteProxysFenceIsTheCeilingsTCPNetworks(t *testing.T) {
	rule := func(network string, proto ceiling.Proto) ceiling.Rule {
		return ceiling.Rule{Network: netip.MustParsePrefix(network), Proto: proto, Ports: []ceiling.PortRange{{First: 443, Last: 443}}}
	}
	for _, c := range []struct {
		rules    []ceiling.Rule
		allow    []string
		families string
	}{
		{[]ceiling.Rule{rule("10.20.0.0/16", ceiling.TCP), rule("172.16.5.0/24", ceiling.UDP)}, []string{"10.20.0.0/16"}, "AF_UNIX AF_INET"},
		{[]ceiling.Rule{rule("fd20:1::/64", ceiling.TCP), rule("10.20.0.0/16", ceiling.UDP)}, []string{"fd20:1::/64"}, "AF_UNIX AF_INET6"},
		{[]ceiling.Rule{rule("10.20.0.53/32", ceiling.UDP)}, nil, "AF_UNIX"},
	} {
		a := answers()
		a.Ceiling = c.rules
		files, err := Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		u := file(t, files, UnitDir+"/"+ProxyUnit).Content
		if got := unitLines(u, "IPAddressAllow"); !slices.Equal(got, c.allow) {
			t.Errorf("under %v, borte-proxy may reach %q, want %q", c.rules, got, c.allow)
		}
		if got := unitLines(u, "IPAddressDeny"); !slices.Equal(got, []string{"any"}) {
			t.Errorf("under %v, borte-proxy is denied %q", c.rules, got)
		}
		if got := unitLines(u, "RestrictAddressFamilies"); !slices.Equal(got, []string{c.families}) {
			t.Errorf("under %v, borte-proxy may open %q, want %s", c.rules, got, c.families)
		}
	}
}

// TestBorteProxyListensOnlyOnTheWebPlacesAddress: the web places' two
// listeners are one socket each on their tunnel address, at 443 and 80,
// bound before the address exists, admitting devices' addresses only. The
// third socket is root's, open to borted's group alone. All three go to
// borte-proxy alone, under the names it asks for, and are enabled before
// borted, which asks it from the start.
func TestBorteProxyListensOnlyOnTheWebPlacesAddress(t *testing.T) {
	for _, c := range []struct{ block, https, http string }{
		{"10.77.0.0/24", "10.77.0.3:443", "10.77.0.3:80"},
		{"fd77:1::/64", "[fd77:1::3]:443", "[fd77:1::3]:80"},
	} {
		a := answers()
		a.Block = netip.MustParsePrefix(c.block)
		files, err := Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		for unit, own := range map[string][]string{
			"borte-proxy-https.socket": {"ListenStream=" + c.https, "FileDescriptorName=https", "FreeBind=yes",
				"IPAddressAllow=" + c.block, "IPAddressDeny=any"},
			"borte-proxy-http.socket": {"ListenStream=" + c.http, "FileDescriptorName=http", "FreeBind=yes",
				"IPAddressAllow=" + c.block, "IPAddressDeny=any"},
			"borte-proxy-borted.socket": {"ListenSequentialPacket=/run/borte-proxy/borted.sock", "FileDescriptorName=borted",
				"SocketUser=root", "SocketGroup=borted", "SocketMode=0660", "DirectoryMode=0755", "RemoveOnStop=yes"},
		} {
			u := file(t, files, UnitDir+"/"+unit).Content
			for _, line := range append(own, "Service=borte-proxy.service", "WantedBy=sockets.target") {
				if !strings.Contains(u, "\n"+line+"\n") {
					t.Errorf("%s %s lacks %q:\n%s", c.block, unit, line, u)
				}
			}
			if strings.Count(u, "Listen") != 1 || strings.Count(u, "SocketGroup=") > 1 || len(unitLines(u, "IPAddressAllow")) > 1 ||
				strings.Contains(u, "0.0.0.0") || strings.Contains(u, "[::]") || strings.Contains(u, "Accept=") {
				t.Errorf("%s %s listens on more than its own:\n%s", c.block, unit, u)
			}
			if n := slices.Index(Units, unit); n < 0 || n > slices.Index(Units, ProxyUnit) {
				t.Errorf("%s is not enabled before borte-proxy: %v", unit, Units)
			}
		}
	}
	if n := slices.Index(Units, ProxyUnit); n < slices.Index(Units, "borte-netd.service") || n > slices.Index(Units, BortedUnit) {
		t.Errorf("borte-proxy is not enabled between borte-netd and borted: %v", Units)
	}
}

// TestPlanRefusesABorteProxyThatCouldMisdirect: borte-proxy is a program of
// its own, at a path its unit takes as it is.
func TestPlanRefusesABorteProxyThatCouldMisdirect(t *testing.T) {
	for name, mutate := range map[string]func(*Answers){
		"no program":              func(a *Answers) { a.Proxy = "" },
		"a relative program":      func(a *Answers) { a.Proxy = "bin/borte-proxy" },
		"a program with a flag":   func(a *Answers) { a.Proxy = "/usr/local/bin/borte-proxy -borted /tmp/s" },
		"a program and a line":    func(a *Answers) { a.Proxy = "/usr/local/bin/borte-proxy\nExecStartPre=/bin/sh" },
		"a percent":               func(a *Answers) { a.Proxy = "/usr/local/bin/%n" },
		"borte-netd's program":    func(a *Answers) { a.Proxy = a.Binary },
		"borted's program":        func(a *Answers) { a.Proxy = a.Borted },
		"borte-lookup's program":  func(a *Answers) { a.Proxy = a.Lookup },
		"borte-certd's program":   func(a *Answers) { a.Proxy = a.Certd },
		"root's user":             func(a *Answers) { a.ProxyUID = 0 },
		"borted's user":           func(a *Answers) { a.ProxyUID = a.BortedUID },
		"borte-certd's user":      func(a *Answers) { a.ProxyUID = a.CertdUID },
		"two others in one place": func(a *Answers) { a.Lookup = a.Borted },
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
}
