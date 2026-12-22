package install

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// unitLines returns a unit's lines that start with key=.
func unitLines(unit, key string) []string {
	var out []string
	for _, line := range strings.Split(unit, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			out = append(out, v)
		}
	}
	return out
}

// TestBortedRunsWithNoPrivilegeInASandbox: borted runs as its own user
// with no capability at all, in user and network namespaces of its own,
// with its state directory its only writable place and AF_UNIX its only
// socket family. Its command line is fixed at install.
func TestBortedRunsWithNoPrivilegeInASandbox(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	u := file(t, files, UnitDir+"/"+BortedUnit).Content
	for _, line := range []string{
		"Type=notify", "NotifyAccess=main", "User=borted", "Group=borted",
		"ExecStart=/usr/local/bin/borted -name borte.example.org -admin 10.77.0.2 -pages 10.77.0.1 -places 10.77.0.3 -block 10.77.0.0/24" +
			" -state-dir /var/lib/borted -netd /run/borte-netd/main.sock -lookup /run/borte-lookup/lookup.sock -root /run/borted/root.sock -certd /run/borte-certd/certd.sock" +
			" -proxy /run/borte-proxy/borted.sock",
		"After=borted-admin.socket borted-pages.socket borted-dns-udp.socket borted-dns-tcp.socket borted-root.socket borte-netd-main.socket borte-netd.service borte-lookup.socket borte-certd.socket borte-proxy-borted.socket",
		"ExecReload=/usr/bin/kill -HUP $MAINPID",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
		"StateDirectory=borted", "StateDirectoryMode=0700", "UMask=0077",
		"PrivateUsers=yes", "PrivateNetwork=yes",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
		"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RemoveIPC=yes", "PrivateIPC=yes",
		"ProtectProc=invisible", "ProcSubset=pid",
		"RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any",
		"SystemCallArchitectures=native", "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
		"Requires=borted-admin.socket borted-pages.socket borted-dns-udp.socket borted-dns-tcp.socket borted-root.socket",
		"LoadCredentialEncrypted=seal:/etc/credstore.encrypted/borted.seal",
		"LoadCredential=ceiling:/etc/borte/ceiling",
		"LoadCredential=settings:/etc/borte/install.json",
		"Wants=borte-netd-main.socket borte-lookup.socket borte-proxy-borted.socket",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("borted's unit lacks %q", line)
		}
	}
	for _, never := range []string{"CAP_", "User=root", "DynamicUser", "AF_INET", "AF_NETLINK", "IPAddressAllow",
		"ExecStartPre", "PermissionsStartOnly", "ReadWritePaths", "-ceiling", "Sockets=", "borte-certd.service"} {
		if strings.Contains(u, never) {
			t.Errorf("borted's unit holds %q", never)
		}
	}
	if len(unitLines(u, "ExecStart")) != 1 || len(unitLines(u, "ExecReload")) != 1 || len(unitLines(u, "User")) != 1 {
		t.Fatalf("borted's unit runs more than its one command:\n%s", u)
	}
	// borted never starts borte-certd: whether it runs is root's choice.
	for _, key := range []string{"Wants", "Requires", "Requisite", "BindsTo", "Upholds", "PartOf"} {
		for _, v := range unitLines(u, key) {
			if strings.Contains(v, "certd") {
				t.Errorf("borted's unit pulls borte-certd in: %s=%s", key, v)
			}
		}
	}
	// borted and borte-netd are two users: borte-netd admits borted's UID
	// alone, so neither unit may run as the other.
	if strings.Contains(file(t, files, UnitDir+"/borte-netd.service").Content, "User=borted") {
		t.Fatal("borte-netd runs as borted")
	}
}

// TestRootsSocketIsRootsAlone: root's socket to borted is made by systemd
// as root's, mode 0600, in a directory only root may enter, and passed to
// borted alone under the name it asks for.
func TestRootsSocketIsRootsAlone(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	u := file(t, files, UnitDir+"/borted-root.socket").Content
	for _, line := range []string{
		"ListenSequentialPacket=/run/borted/root.sock", "FileDescriptorName=root",
		"SocketUser=root", "SocketGroup=root", "SocketMode=0600", "DirectoryMode=0700", "RemoveOnStop=yes",
		"Service=borted.service", "WantedBy=sockets.target",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("root's socket lacks %q", line)
		}
	}
	for _, never := range []string{"borted\n", "0660", "0666", "0755", "Accept=", "ListenStream", "ListenDatagram"} {
		if strings.Contains(u, never) {
			t.Errorf("root's socket holds %q:\n%s", never, u)
		}
	}
}

// TestBortedListensOnlyOnItsTunnelAddresses: each of borted's listeners
// is one socket on its own tunnel address, the pages' two over TCP at 443
// and the resolver's over UDP and TCP at 53 on the pages address, bound
// before the address exists, admitting devices' addresses only, and passed
// to borted alone under the name borted asks for.
func TestBortedListensOnlyOnItsTunnelAddresses(t *testing.T) {
	for _, c := range []struct {
		block, pages, admin, dns string
	}{
		{"10.77.0.0/24", "10.77.0.1:443", "10.77.0.2:443", "10.77.0.1:53"},
		{"fd77:1::/64", "[fd77:1::1]:443", "[fd77:1::2]:443", "[fd77:1::1]:53"},
	} {
		a := answers()
		a.Block = netip.MustParsePrefix(c.block)
		files, err := Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range []struct{ unit, listen, name, at string }{
			{"borted-admin.socket", "ListenStream", AdminListener, c.admin},
			{"borted-pages.socket", "ListenStream", PagesListener, c.pages},
			{"borted-dns-udp.socket", "ListenDatagram", DNSDatagram, c.dns},
			{"borted-dns-tcp.socket", "ListenStream", DNSStream, c.dns},
		} {
			u := file(t, files, UnitDir+"/"+l.unit).Content
			for _, line := range []string{
				l.listen + "=" + l.at, "FileDescriptorName=" + l.name, "FreeBind=yes",
				"IPAddressAllow=" + c.block, "IPAddressDeny=any", "Service=" + BortedUnit, "WantedBy=sockets.target",
			} {
				if !strings.Contains(u, "\n"+line+"\n") {
					t.Errorf("%s %s lacks %q:\n%s", c.block, l.unit, line, u)
				}
			}
			if strings.Count(u, "Listen") != 1 || len(unitLines(u, "IPAddressAllow")) != 1 ||
				strings.Contains(u, "0.0.0.0") || strings.Contains(u, "[::]") || strings.Contains(u, "Accept=yes") {
				t.Errorf("%s %s listens on more than its address:\n%s", c.block, l.unit, u)
			}
		}
	}
}

func TestPlanRefusesAPagesNameOrProgramThatCouldMisdirect(t *testing.T) {
	for name, mutate := range map[string]func(*Answers){
		"no pages' name":             func(a *Answers) { a.Name = "" },
		"a pages' name in capitals":  func(a *Answers) { a.Name = "Borte.example.org" },
		"a pages' name of one label": func(a *Answers) { a.Name = "borte" },
		"an address for a name":      func(a *Answers) { a.Name = "10.77.0.1" },
		"a pages' name with a line":  func(a *Answers) { a.Name = "borte.example.org\nExecStartPre=/bin/sh" },
		"a pages' name with a space": func(a *Answers) { a.Name = "borte.example.org -state-dir /tmp" },
		"a wildcard pages' name":     func(a *Answers) { a.Name = "*.example.org" },
		"no borted":                  func(a *Answers) { a.Borted = "" },
		"a relative borted":          func(a *Answers) { a.Borted = "borted" },
		"a borted with an argument":  func(a *Answers) { a.Borted = "/usr/local/bin/borted -state-dir /tmp" },
		"borted as borte-netd":       func(a *Answers) { a.Borted = a.Binary },
		"a relative kill":            func(a *Answers) { a.Kill = "kill" },
		"a kill with an argument":    func(a *Answers) { a.Kill = "/usr/bin/kill -9 1;" },
		"no borte-lookup":            func(a *Answers) { a.Lookup = "" },
		"a relative borte-lookup":    func(a *Answers) { a.Lookup = "borte-lookup" },
		"a borte-lookup with a flag": func(a *Answers) { a.Lookup = "/usr/local/bin/borte-lookup -upstream 10.20.0.1:53" },
		"borte-lookup as borted":     func(a *Answers) { a.Lookup = a.Borted },
		"borte-lookup as borte-netd": func(a *Answers) { a.Lookup = a.Binary },
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
}

func TestSettingsKeepThePagesName(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	good := file(t, files, SettingsPath).Content
	s, err := DecodeSettings([]byte(good))
	if err != nil || s.Name != "borte.example.org" {
		t.Fatalf("decoded %+v, %v", s, err)
	}
	for name, text := range map[string]string{
		"no name":            strings.Replace(good, `  "name": "borte.example.org",`+"\n", "", 1),
		"a name in capitals": strings.Replace(good, `"borte.example.org"`, `"Borte.example.org"`, 1),
		"a name with a line": strings.Replace(good, `"borte.example.org"`, `"borte.example.org\nx"`, 1),
		"an address":         strings.Replace(good, `"borte.example.org"`, `"10.77.0.1"`, 1),
	} {
		if text == good {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if _, err := DecodeSettings([]byte(text)); !errors.Is(err, ErrSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestBorteLookupRunsWithNoPrivilegeReachingOnlyTheResolvers: borte-lookup
// runs as a user systemd makes for it, with no capability, no file and no
// user namespace, so the UID it checks is borted's real one. It may open
// only the address families its resolvers need and reach only their
// addresses; its socket is root's, open to borted's group alone.
func TestBorteLookupRunsWithNoPrivilegeReachingOnlyTheResolvers(t *testing.T) {
	for _, c := range []struct {
		upstreams        []string
		args, allow, fam string
	}{
		{[]string{"127.0.0.53:53"}, " -upstream 127.0.0.53:53", "127.0.0.53", "AF_UNIX AF_INET"},
		{[]string{"[2001:db8::53]:53", "192.0.2.53:53", "192.0.2.53:5353"},
			" -upstream [2001:db8::53]:53 -upstream 192.0.2.53:53 -upstream 192.0.2.53:5353", "2001:db8::53 192.0.2.53", "AF_UNIX AF_INET6 AF_INET"},
	} {
		a := answers()
		a.Upstreams = nil
		for _, u := range c.upstreams {
			a.Upstreams = append(a.Upstreams, netip.MustParseAddrPort(u))
		}
		files, err := Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		u := file(t, files, UnitDir+"/"+LookupUnit).Content
		for _, line := range []string{
			"Type=notify", "NotifyAccess=main", "DynamicUser=yes",
			"ExecStart=/usr/local/bin/borte-lookup -borted-uid 981" + c.args,
			"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "UMask=0077",
			"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
			"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
			"ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
			"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RemoveIPC=yes", "PrivateIPC=yes",
			"ProtectProc=invisible", "ProcSubset=pid",
			"RestrictAddressFamilies=" + c.fam, "IPAddressAllow=" + c.allow, "IPAddressDeny=any",
			"SystemCallArchitectures=native", "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
			"Requires=borte-lookup.socket", "WantedBy=multi-user.target",
		} {
			if !strings.Contains(u, "\n"+line+"\n") {
				t.Errorf("%v: borte-lookup's unit lacks %q:\n%s", c.upstreams, line, u)
			}
		}
		for _, never := range []string{"CAP_", "\nUser=", "\nGroup=", "PrivateUsers", "PrivateNetwork", "StateDirectory", "ReadWritePaths",
			"ExecStartPre", "AF_NETLINK", "AF_PACKET", "Sockets=", "/etc/resolv.conf"} {
			if strings.Contains(u, never) {
				t.Errorf("borte-lookup's unit holds %q", never)
			}
		}
		if len(unitLines(u, "ExecStart")) != 1 || len(unitLines(u, "IPAddressAllow")) != 1 {
			t.Fatalf("borte-lookup's unit:\n%s", u)
		}
	}
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	s := file(t, files, UnitDir+"/borte-lookup.socket").Content
	for _, line := range []string{
		"ListenSequentialPacket=" + LookupSocket, "FileDescriptorName=" + LookupListener,
		"SocketUser=root", "SocketGroup=borted", "SocketMode=0660", "Service=" + LookupUnit,
	} {
		if !strings.Contains(s, "\n"+line+"\n") {
			t.Errorf("borte-lookup's socket lacks %q:\n%s", line, s)
		}
	}
	if strings.Count(s, "Listen") != 1 {
		t.Errorf("borte-lookup's socket listens on more than its path:\n%s", s)
	}
}

// TestPlanRefusesResolversBorteLookupCannotUse: one to three plain
// addresses, each once, none of them a device's.
func TestPlanRefusesResolversBorteLookupCannotUse(t *testing.T) {
	ups := func(list ...string) func(*Answers) {
		return func(a *Answers) {
			a.Upstreams = nil
			for _, u := range list {
				a.Upstreams = append(a.Upstreams, netip.MustParseAddrPort(u))
			}
		}
	}
	for name, mutate := range map[string]func(*Answers){
		"none":                      ups(),
		"four":                      ups("192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53", "192.0.2.4:53"),
		"one twice":                 ups("192.0.2.1:53", "192.0.2.1:53"),
		"one in the devices' block": ups("10.77.0.9:53"),
		"the gateway's own":         ups("10.77.0.1:53"),
		"every address":             ups("0.0.0.0:53"),
		"every IPv6 address":        ups("[::]:53"),
		"a multicast address":       ups("224.0.0.251:5353"),
		"port 0":                    ups("192.0.2.1:0"),
		"an address with a zone":    ups("[fe80::1%eth0]:53"),
		"a mapped address":          ups("[::ffff:192.0.2.1]:53"),
		"no address at all":         func(a *Answers) { a.Upstreams = []netip.AddrPort{{}} },
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
	a := answers()
	ups("192.0.2.1:53", "[2001:db8::1]:53", "192.0.2.1:5353")(&a)
	if _, err := Plan(a); err != nil {
		t.Fatalf("three good resolvers: %v", err)
	}
}
