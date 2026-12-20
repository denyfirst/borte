package install

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/inside"
)

// TestBorteCertdRunsWithNoCapabilityAndReachesNothingInside: borte-certd
// runs as its own user with no capability, in the same sandbox as the
// others, but with the internet's address families. systemd denies it
// every network inside, the tunnel's block and the ceiling's networks,
// each IPv4 one in its NAT64 form too, and allows the host's resolvers
// alone among them. It has no user namespace of its own, so the UID it
// reads from a connection is its peer's real one. Its command line is
// fixed at install, and its DNS token is found by name, so a gate with
// none yet starts it all the same.
func TestBorteCertdRunsWithNoCapabilityAndReachesNothingInside(t *testing.T) {
	a := answers()
	a.Upstreams = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53"),
		netip.MustParseAddrPort("127.0.0.53:5353")}
	files, err := Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	u := file(t, files, UnitDir+"/"+CertdUnit).Content
	for _, line := range []string{
		"Type=notify", "NotifyAccess=main", "User=borte-certd", "Group=borte-certd",
		"Environment=BORTE_CERTD_DIRECTORY=https://acme-v02.api.letsencrypt.org/directory",
		"ExecStart=/usr/local/bin/borte-certd -borted-uid 981 -proxy-uid 982 -name borte.example.org -directory ${BORTE_CERTD_DIRECTORY}" +
			" -resolver 127.0.0.53:53 -resolver [2001:db8::53]:53 -resolver 127.0.0.53:5353 -state-dir /var/lib/borte-certd",
		"LoadCredentialEncrypted=borte-certd.desec-token",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
		"StateDirectory=borte-certd", "StateDirectoryMode=0700", "UMask=0077",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
		"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RemoveIPC=yes", "PrivateIPC=yes",
		"ProtectProc=invisible", "ProcSubset=pid",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "IPAddressAllow=127.0.0.53 2001:db8::53",
		"SystemCallArchitectures=native", "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
		// borte-netd's output chain holds its UID, so borte-netd is ready first.
		"Requires=borte-certd.socket borte-certd-places.socket borte-netd.service",
		"After=borte-certd.socket borte-certd-places.socket borte-netd.service network-online.target",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("borte-certd's unit lacks %q:\n%s", line, u)
		}
	}
	for _, never := range []string{"CAP_", "User=root", "DynamicUser", "PrivateUsers", "PrivateNetwork", "AF_NETLINK", "AF_PACKET",
		"IPAddressDeny=any", "[Install]", "WantedBy", "ExecStartPre", "PermissionsStartOnly", "ReadWritePaths", "-lab-roots", "-desec",
		"LoadCredential=", "credstore", "Sockets="} {
		if strings.Contains(u, never) {
			t.Errorf("borte-certd's unit holds %q", never)
		}
	}
	if len(unitLines(u, "ExecStart")) != 1 || len(unitLines(u, "IPAddressAllow")) != 1 || len(unitLines(u, "IPAddressDeny")) != 1 {
		t.Fatalf("borte-certd's unit:\n%s", u)
	}

	var denied []netip.Prefix
	for _, s := range strings.Fields(unitLines(u, "IPAddressDeny")[0]) {
		p, err := netip.ParsePrefix(s)
		if err != nil || slices.Contains(denied, p) {
			t.Fatalf("IPAddressDeny holds %q, which is not a network named once", s)
		}
		denied = append(denied, p)
	}
	must := append(inside.Networks(), a.Block, inside.NAT64(a.Block))
	for _, r := range a.Ceiling {
		must = append(must, r.Network, inside.NAT64(r.Network))
	}
	var once []netip.Prefix // the ceiling names 10.20.0.0/16 twice, and fd20:1::/64 is its own NAT64 form
	for _, p := range must {
		if !slices.Contains(denied, p) {
			t.Errorf("IPAddressDeny lacks %s", p)
		}
		if !slices.Contains(once, p) {
			once = append(once, p)
		}
	}
	if len(denied) != len(once) {
		t.Errorf("IPAddressDeny names %d networks, want %d", len(denied), len(once))
	}
	for _, s := range []string{"172.65.32.248", "2606:4700:60:0:f53d:5624:85c7:3a2c", "88.99.64.5", "64:ff9b::ac41:20f8", "203.0.113.7"} {
		a := netip.MustParseAddr(s)
		if slices.ContainsFunc(denied, func(p netip.Prefix) bool { return p.Contains(a) }) {
			t.Errorf("%s, on the internet, is denied", s)
		}
	}
}

// TestEachOfBorteCertdsSocketsIsOneUsersAlone: systemd makes borte-certd's
// two sockets as root's, one open to borted's group alone and one to
// borte-proxy's. Only the sockets are enabled: borte-certd runs when borted
// or root first asks.
func TestEachOfBorteCertdsSocketsIsOneUsersAlone(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	for unit, own := range map[string][]string{
		"borte-certd.socket":        {"ListenSequentialPacket=/run/borte-certd/certd.sock", "FileDescriptorName=certd", "SocketGroup=borted"},
		"borte-certd-places.socket": {"ListenSequentialPacket=/run/borte-certd/places.sock", "FileDescriptorName=places", "SocketGroup=borte-proxy"},
	} {
		s := file(t, files, UnitDir+"/"+unit).Content
		for _, line := range append(own, "SocketUser=root", "SocketMode=0660", "DirectoryMode=0755", "RemoveOnStop=yes",
			"Service=borte-certd.service", "WantedBy=sockets.target") {
			if !strings.Contains(s, "\n"+line+"\n") {
				t.Errorf("%s lacks %q:\n%s", unit, line, s)
			}
		}
		if strings.Count(s, "Listen") != 1 || strings.Count(s, "SocketGroup=") != 1 {
			t.Errorf("%s listens on more than its path, or for more than one group:\n%s", unit, s)
		}
		if n := slices.Index(Units, unit); !slices.Contains(CertdSockets, unit) || n < 0 || n > slices.Index(Units, BortedUnit) {
			t.Errorf("%s is not enabled before borted: %v", unit, Units)
		}
	}
	if slices.Contains(Units, CertdUnit) || len(CertdSockets) != 2 {
		t.Fatalf("units enabled: %v", Units)
	}
	if !slices.Contains(Users, "borte-certd") ||
		!strings.Contains(file(t, files, SysusersPath).Content, "\nu borte-certd - \"Borte certificates\" /var/lib/borte-certd /usr/sbin/nologin\n") {
		t.Fatal("borte-certd is not a system user of its own")
	}
}

// TestPlanRefusesABorteCertdThatCouldMisdirect: borte-certd is a program
// of its own, run as a user of its own, and orders from an HTTPS address
// that its command line takes as it is.
func TestPlanRefusesABorteCertdThatCouldMisdirect(t *testing.T) {
	for name, mutate := range map[string]func(*Answers){
		"no program":                 func(a *Answers) { a.Certd = "" },
		"a relative program":         func(a *Answers) { a.Certd = "bin/borte-certd" },
		"a program with a space":     func(a *Answers) { a.Certd = "/usr/local/bin/borte certd" },
		"borte-netd's program":       func(a *Answers) { a.Certd = a.Binary },
		"borted's program":           func(a *Answers) { a.Certd = a.Borted },
		"borte-lookup's program":     func(a *Answers) { a.Certd = a.Lookup },
		"root":                       func(a *Answers) { a.CertdUID = 0 },
		"borted's user":              func(a *Answers) { a.CertdUID = a.BortedUID },
		"borte-proxy's user":         func(a *Answers) { a.CertdUID = a.ProxyUID },
		"no directory":               func(a *Answers) { a.Directory = "" },
		"plain HTTP":                 func(a *Answers) { a.Directory = "http://acme-v02.api.letsencrypt.org/directory" },
		"no host":                    func(a *Answers) { a.Directory = "https:///directory" },
		"a user":                     func(a *Answers) { a.Directory = "https://user@acme.example/directory" },
		"a query":                    func(a *Answers) { a.Directory = "https://acme.example/directory?x=1" },
		"a fragment":                 func(a *Answers) { a.Directory = "https://acme.example/directory#x" },
		"a percent, systemd's sign":  func(a *Answers) { a.Directory = "https://acme.example/%2e%2e/directory" },
		"a dollar, systemd's sign":   func(a *Answers) { a.Directory = "https://acme.example/$HOME" },
		"a space":                    func(a *Answers) { a.Directory = "https://acme.example/dir ectory" },
		"a semicolon":                func(a *Answers) { a.Directory = "https://acme.example/directory;x" },
		"a quote":                    func(a *Answers) { a.Directory = `https://acme.example/"directory"` },
		"a backslash":                func(a *Answers) { a.Directory = `https://acme.example/\directory` },
		"a new line":                 func(a *Answers) { a.Directory = "https://acme.example/directory\nExecStartPre=/bin/sh" },
		"letters past ASCII":         func(a *Answers) { a.Directory = "https://acmé.example/directory" },
		"a capital scheme, then HTP": func(a *Answers) { a.Directory = "HTTPS://acme.example/directory" },
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
	for _, dir := range []string{"https://acme-staging-v02.api.letsencrypt.org/directory", "https://pebble.borte.test:14000/dir",
		"https://[2001:db8::1]:14000/dir", "https://192.0.2.10/acme/directory"} {
		a := answers()
		a.Directory = dir
		if _, err := Plan(a); err != nil {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

// TestTheStagingDropInSetsOnlyTheCA: the drop-in root's --staging writes
// sets borte-certd's CA to Let's Encrypt's staging service, and nothing
// else of its unit. Both directories are ones Plan takes.
func TestTheStagingDropInSetsOnlyTheCA(t *testing.T) {
	var lines []string
	for line := range strings.Lines(Staging()) {
		if line = strings.TrimSuffix(line, "\n"); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if !slices.Equal(lines, []string{"[Service]", "Environment=BORTE_CERTD_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory"}) {
		t.Errorf("the drop-in sets %q", lines)
	}
	if StagingDropIn != "/etc/systemd/system/borte-certd.service.d/staging.conf" || TokenPath != "/etc/credstore.encrypted/borte-certd.desec-token" {
		t.Errorf("the drop-in is at %s, the token at %s", StagingDropIn, TokenPath)
	}
	for _, d := range []string{LetsEncrypt, LetsEncryptStaging} {
		if !plainDirectory(d) {
			t.Errorf("%s is not a directory Plan takes", d)
		}
	}
}
