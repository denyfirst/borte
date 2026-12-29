package install

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/daily"
)

func answers() Answers {
	return Answers{
		Endpoint: "gate.example.com",
		Name:     "borte.example.org",
		Port:     51820,
		Ceiling: []ceiling.Rule{
			{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 22, Last: 22}, {First: 443, Last: 443}}},
			{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.UDP, Ports: []ceiling.PortRange{{First: 53, Last: 53}}},
			{Network: netip.MustParsePrefix("fd20:1::/64"), Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 5432, Last: 5432}}},
		},
		Block:      netip.MustParsePrefix("10.77.0.0/24"),
		BortedUID:  981,
		ProxyUID:   982,
		Binary:     "/usr/local/bin/borte-netd",
		Borted:     "/usr/local/bin/borted",
		Kill:       "/usr/bin/kill",
		Sysctl:     "/usr/sbin/sysctl",
		Lookup:     "/usr/local/bin/borte-lookup",
		Certd:      "/usr/local/bin/borte-certd",
		Notice:     "/usr/local/bin/borte-notice",
		Log:        "/usr/local/bin/borte-log",
		Updates:    "/usr/local/bin/borte-updates",
		Proxy:      "/usr/local/bin/borte-proxy",
		Borte:      "/usr/local/bin/borte",
		CertdUID:   983,
		NoticeUID:  984,
		UpdatesUID: 985,
		Directory:  LetsEncrypt,
		Upstreams:  []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")},
		// Not in UTC, and past the second: the settings keep it in UTC, to the second.
		Installed: time.Date(2026, 11, 30, 9, 41, 7, 500, time.FixedZone("AZT", 4*60*60)),
	}
}

func file(t *testing.T, files []File, path string) File {
	t.Helper()
	i := slices.IndexFunc(files, func(f File) bool { return f.Path == path })
	if i < 0 {
		t.Fatalf("no %s in the plan", path)
	}
	return files[i]
}

func TestPlanWritesExactlyTheseFiles(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		owner, group string
		mode         uint32
	}{
		SysusersPath:                            {"root", "root", 0o644},
		CeilingPath:                             {"root", "borte-netd", 0o640}, // the web process can neither read nor write it
		SettingsPath:                            {"root", "root", 0o644},
		UnitDir + "/borte-forwarding.service":   {"root", "root", 0o644},
		ModulesPath:                             {"root", "root", 0o644},
		UnitDir + "/borte-netd-main.socket":     {"root", "root", 0o644},
		UnitDir + "/borte-netd-question.socket": {"root", "root", 0o644},
		UnitDir + "/borte-netd.service":         {"root", "root", 0o644},
		UnitDir + "/borted-admin.socket":        {"root", "root", 0o644},
		UnitDir + "/borted-pages.socket":        {"root", "root", 0o644},
		UnitDir + "/borted-dns-udp.socket":      {"root", "root", 0o644},
		UnitDir + "/borted-dns-tcp.socket":      {"root", "root", 0o644},
		UnitDir + "/borted-root.socket":         {"root", "root", 0o644},
		UnitDir + "/borte-lookup.socket":        {"root", "root", 0o644},
		UnitDir + "/borte-lookup.service":       {"root", "root", 0o644},
		UnitDir + "/borte-certd.socket":         {"root", "root", 0o644},
		UnitDir + "/borte-certd-places.socket":  {"root", "root", 0o644},
		UnitDir + "/borte-certd.service":        {"root", "root", 0o644},
		UnitDir + "/borte-proxy-https.socket":   {"root", "root", 0o644},
		UnitDir + "/borte-proxy-http.socket":    {"root", "root", 0o644},
		UnitDir + "/borte-proxy-borted.socket":  {"root", "root", 0o644},
		UnitDir + "/borte-proxy.service":        {"root", "root", 0o644},
		UnitDir + "/borted.service":             {"root", "root", 0o644},
		UnitDir + "/borte-notice.socket":        {"root", "root", 0o644},
		UnitDir + "/borte-notice-root.socket":   {"root", "root", 0o644},
		UnitDir + "/borte-notice.service":       {"root", "root", 0o644},
		UnitDir + "/borte-log.socket":           {"root", "root", 0o644},
		UnitDir + "/borte-log.service":          {"root", "root", 0o644},
		UnitDir + "/borte-updates.socket":       {"root", "root", 0o644},
		UnitDir + "/borte-updates.service":      {"root", "root", 0o644},
		UnitDir + "/borte-backup.service":       {"root", "root", 0o644},
		UnitDir + "/borte-backup.timer":         {"root", "root", 0o644},
	}
	if len(files) != len(want) {
		t.Fatalf("%d files, want %d", len(files), len(want))
	}
	for _, f := range files {
		w, ok := want[f.Path]
		if !ok || f.Owner != w.owner || f.Group != w.group || f.Mode != w.mode {
			t.Errorf("%s: %s:%s %o", f.Path, f.Owner, f.Group, f.Mode)
		}
		if !strings.HasSuffix(f.Content, "\n") || strings.Contains(f.Content, "\r") {
			t.Errorf("%s does not end in one newline", f.Path)
		}
	}

	// The ceiling is root's rules, in a form the strict reader takes.
	c, err := ceiling.Parse([]byte(file(t, files, CeilingPath).Content))
	if err != nil || len(c.Rules()) != 3 {
		t.Fatalf("ceiling: %v", err)
	}

	// The settings name the gateway's addresses and what devices route.
	var s Settings
	if err := json.Unmarshal([]byte(file(t, files, SettingsPath).Content), &s); err != nil {
		t.Fatal(err)
	}
	if s.Pages != netip.MustParseAddr("10.77.0.1") || s.Admin != netip.MustParseAddr("10.77.0.2") || s.Places != netip.MustParseAddr("10.77.0.3") ||
		!slices.Equal(s.AllowedIPs, []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.20.0.0/16")}) {
		t.Fatalf("settings: %+v", s) // the IPv6 network cannot be routed through an IPv4 tunnel
	}

	// Each socket belongs to one group.
	for path, group := range map[string]string{UnitDir + "/borte-netd-main.socket": "borted", UnitDir + "/borte-netd-question.socket": "borte-proxy",
		UnitDir + "/borte-lookup.socket": "borted", UnitDir + "/borte-certd.socket": "borted",
		UnitDir + "/borte-certd-places.socket": "borte-proxy", UnitDir + "/borte-proxy-borted.socket": "borted"} {
		u := file(t, files, path).Content
		if !strings.Contains(u, "SocketGroup="+group+"\n") || !strings.Contains(u, "SocketMode=0660\n") || !strings.Contains(u, "SocketUser=root\n") {
			t.Errorf("%s:\n%s", path, u)
		}
	}
	// The users come first, so the rest can name them; the settings come
	// last, as the mark of a finished installation.
	if files[0].Path != SysusersPath || files[len(files)-1].Path != SettingsPath {
		t.Fatalf("written in the wrong order: first %s, last %s", files[0].Path, files[len(files)-1].Path)
	}
	for _, f := range files {
		if strings.HasPrefix(f.Path, "/etc/sysctl") {
			t.Fatalf("%s would turn forwarding on early in boot, before the firewall", f.Path)
		}
	}
}

// TestForwardingTurnsOnOnlyAfterBorteNetd: forwarding is turned on by a
// unit ordered after borte-netd, which is ready only once its firewall is
// in the kernel, and that unit holds no capability.
func TestForwardingTurnsOnOnlyAfterBorteNetd(t *testing.T) {
	for _, block := range []string{"10.77.0.0/24", "fd77:1::/64"} {
		a := answers()
		a.Block = netip.MustParsePrefix(block)
		files, err := Plan(a)
		if err != nil {
			t.Fatal(err)
		}
		u := file(t, files, UnitDir+"/borte-forwarding.service").Content
		want := "ExecStart=/usr/sbin/sysctl -q -w net.ipv4.ip_forward=1"
		if a.Block.Addr().Is6() {
			want = "ExecStart=/usr/sbin/sysctl -q -w net.ipv6.conf.all.forwarding=1"
		}
		for _, line := range []string{"Requires=borte-netd.service", "After=borte-netd.service", "Type=oneshot", want,
			"DynamicUser=yes", "AmbientCapabilities=CAP_NET_ADMIN", "CapabilityBoundingSet=CAP_NET_ADMIN", "NoNewPrivileges=yes", "ProtectSystem=strict", "WantedBy=multi-user.target"} {
			if !strings.Contains(u, "\n"+line+"\n") {
				t.Errorf("%s: the forwarding unit lacks %q", block, line)
			}
		}
		if strings.Contains(u, "ProtectKernelTunables") || strings.Count(u, "ExecStart") != 1 || strings.Count(u, "CAP_") != 2 || strings.Contains(u, "User=root") {
			t.Errorf("%s: the forwarding unit:\n%s", block, u)
		}
		if !strings.Contains(file(t, files, UnitDir+"/borte-netd.service").Content, "\nType=notify\n") {
			t.Error("borte-netd does not tell systemd when its firewall is in place")
		}
	}
}

func TestBorteNetdRunsWithOneCapabilityInASandbox(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	u := file(t, files, UnitDir+"/borte-netd.service").Content
	for _, line := range []string{
		"User=borte-netd", "Group=borte-netd",
		"AmbientCapabilities=CAP_NET_ADMIN", "CapabilityBoundingSet=CAP_NET_ADMIN", "NoNewPrivileges=yes",
		"StateDirectory=borte-netd", "StateDirectoryMode=0700", "UMask=0077",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelModules=yes", "RestrictSUIDSGID=yes", "MemoryDenyWriteExecute=yes",
		"RestrictAddressFamilies=AF_UNIX AF_NETLINK", "IPAddressDeny=any", "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
		"ProtectProc=invisible", "ProcSubset=pid", "PrivateIPC=yes",
		"ExecStart=/usr/local/bin/borte-netd -port 51820 -block 10.77.0.0/24 -pages 10.77.0.1 -admin 10.77.0.2 -places 10.77.0.3 -borted-uid 981 -proxy-uid 982 -certd-uid 983 -notice-uid 984 -updates-uid 985 -resolver 127.0.0.53:53 -state-dir /var/lib/borte-netd",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("the service lacks %q", line)
		}
	}
	for _, never := range []string{"User=root", "CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "PermissionsStartOnly", "ExecStartPre", "-ceiling", "AF_INET"} {
		if strings.Contains(u, never) {
			t.Errorf("the service holds %q", never)
		}
	}
	if strings.Count(u, "ExecStart=") != 1 || strings.Count(u, "CAP_") != 2 || strings.Contains(u, "forward-only-tunnel") {
		t.Fatal("the service has more than one command or capability")
	}
	a := answers()
	a.ForwardOnlyTunnel = true
	if files, err := Plan(a); err != nil || !strings.Contains(file(t, files, UnitDir+"/borte-netd.service").Content,
		" -state-dir /var/lib/borte-netd -forward-only-tunnel\n") {
		t.Fatalf("a host that forwarded nothing does not keep borte-netd to the tunnel's traffic: %v", err)
	}
	if !strings.Contains(file(t, files, SysusersPath).Content, "/usr/sbin/nologin") || strings.Contains(file(t, files, SysusersPath).Content, "/bin/sh") {
		t.Fatal("a Borte user could log in")
	}
}

// TestTheDailyBackupHoldsNoMoreThanItNeeds: its unit has no network, may
// write to one folder alone, and keeps of root's power the reading. Nothing
// starts it, nor its timer, until root's command does.
func TestTheDailyBackupHoldsNoMoreThanItNeeds(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	u := file(t, files, UnitDir+"/"+BackupUnit).Content
	for _, line := range []string{
		"Type=oneshot", "ExecStart=/usr/local/bin/borte backup --daily run", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "AmbientCapabilities=",
		"LoadCredentialEncrypted=seal:/etc/credstore.encrypted/borted.seal", "NoNewPrivileges=yes", "UMask=0077", "TimeoutStartSec=1h",
		"PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any",
		"ProtectSystem=strict", "ReadWritePaths=-/var/backups/borte", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "MemoryDenyWriteExecute=yes", "ProtectProc=invisible", "ProcSubset=pid", "PrivateIPC=yes",
		"SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("the service lacks %q", line)
		}
	}
	for _, never := range []string{"[Install]", "CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN", "AF_INET", "StateDirectory", "ExecStartPre", "ExecStartPost", "StandardOutput"} {
		if strings.Contains(u, never) {
			t.Errorf("the service holds %q", never)
		}
	}
	if strings.Count(u, "ExecStart") != 1 || strings.Count(u, "ReadWritePaths") != 1 || strings.Count(u, "CAP_") != 1 || BackupDir == daily.Dir {
		t.Errorf("the service has more than one command, folder or capability:\n%s", u)
	}
	timer := file(t, files, UnitDir+"/"+BackupTimer).Content
	for _, line := range []string{"OnCalendar=*-*-* 03:00:00", "RandomizedDelaySec=1h", "FixedRandomDelay=yes", "Persistent=yes", "WantedBy=timers.target"} {
		if !strings.Contains(timer, "\n"+line+"\n") {
			t.Errorf("the timer lacks %q", line)
		}
	}
	if slices.Contains(Units, BackupUnit) || slices.Contains(Units, BackupTimer) {
		t.Error("an installation turns the daily backup on by itself")
	}
}

func TestPlanRefusesAnswersThatCouldMisdirect(t *testing.T) {
	for name, mutate := range map[string]func(*Answers){
		"port zero":             func(a *Answers) { a.Port = 0 },
		"a block on link-local": func(a *Answers) { a.Block = netip.MustParsePrefix("169.254.169.0/24") },
		"a block on loopback":   func(a *Answers) { a.Block = netip.MustParsePrefix("127.0.0.0/24") },
		"a relative sysctl":     func(a *Answers) { a.Sysctl = "sysctl" },
		"a sysctl with a space": func(a *Answers) { a.Sysctl = "/usr/sbin/sysctl -w kernel.x=1" },
		"more networks than a configuration routes": func(a *Answers) {
			a.Ceiling = nil
			for i := range 64 {
				a.Ceiling = append(a.Ceiling, ceiling.Rule{Network: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 20, byte(i), 0}), 24),
					Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 22, Last: 22}}})
			}
		},
		"port too big":             func(a *Answers) { a.Port = 65536 },
		"borted as root":           func(a *Answers) { a.BortedUID = 0 },
		"one UID for both":         func(a *Answers) { a.ProxyUID = a.BortedUID },
		"host bits in the block":   func(a *Answers) { a.Block = netip.PrefixFrom(netip.MustParseAddr("10.77.0.5"), 24) },
		"a block too small":        func(a *Answers) { a.Block = netip.MustParsePrefix("10.77.0.0/30") },
		"the block in the ceiling": func(a *Answers) { a.Block = netip.MustParsePrefix("10.20.7.0/24") },
		"a relative binary":        func(a *Answers) { a.Binary = "borte-netd" },
		"a binary with a space":    func(a *Answers) { a.Binary = "/usr/local/bin/borte netd" },
		"a binary with a newline":  func(a *Answers) { a.Binary = "/usr/local/bin/borte-netd\nExecStartPre=/bin/sh -c id" },
		"a binary with a quote":    func(a *Answers) { a.Binary = "/usr/local/bin/'x'" },
		"a binary going up":        func(a *Answers) { a.Binary = "/usr/local/../../tmp/borte-netd" },
		"no borte":                 func(a *Answers) { a.Borte = "" },
		"a borte with a word":      func(a *Answers) { a.Borte = "/usr/local/bin/borte install" },
		"a borte that is borted":   func(a *Answers) { a.Borte = a.Borted },
		"an endpoint with a port":  func(a *Answers) { a.Endpoint = "gate.example.com:51820" },
		"an endpoint with a line":  func(a *Answers) { a.Endpoint = "gate.example.com\nPostUp = id" },
		"a loopback endpoint":      func(a *Answers) { a.Endpoint = "127.0.0.1" },
		"no ceiling":               func(a *Answers) { a.Ceiling = nil },
		"no install time":          func(a *Answers) { a.Installed = time.Time{} },
		"a ceiling on link-local": func(a *Answers) {
			a.Ceiling = []ceiling.Rule{{Network: netip.MustParsePrefix("169.254.0.0/16"), Proto: ceiling.TCP, Ports: []ceiling.PortRange{{First: 80, Last: 80}}}}
		},
		"a rule without ports": func(a *Answers) {
			a.Ceiling = []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: ceiling.TCP}}
		},
		"an unknown protocol": func(a *Answers) {
			a.Ceiling = []ceiling.Rule{{Network: netip.MustParsePrefix("10.20.0.0/16"), Proto: 1, Ports: []ceiling.PortRange{{First: 1, Last: 1}}}}
		},
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
}

func TestChooseBlockAvoidsEveryNetwork(t *testing.T) {
	avoid := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("192.168.1.0/24")}
	for range 2000 {
		b, err := RandomBlock(avoid)
		if err != nil {
			t.Fatal(err)
		}
		if b.Bits() != 24 || b.Masked() != b || slices.ContainsFunc(avoid, b.Overlaps) || !netip.MustParsePrefix("10.0.0.0/8").Overlaps(b) {
			t.Fatalf("chose %v", b)
		}
	}
	// With 10/8 taken, it moves to the shared space and never onto
	// Alibaba's metadata endpoint.
	taken := append(avoid, netip.MustParsePrefix("10.0.0.0/8"))
	for range 2000 {
		b, err := RandomBlock(taken)
		if err != nil {
			t.Fatal(err)
		}
		if !netip.MustParsePrefix("100.64.0.0/10").Overlaps(b) || b.Contains(netip.MustParseAddr("100.100.100.200")) {
			t.Fatalf("chose %v", b)
		}
	}
	all := append(taken, netip.MustParsePrefix("100.64.0.0/10"))
	if _, err := ChooseBlock(rand.Reader, all); err == nil {
		t.Fatal("a block was chosen with nothing free")
	}
	if _, err := ChooseBlock(bytes.NewReader(nil), avoid); err == nil {
		t.Fatal("a block was chosen without randomness")
	}
}

func TestDeviceAddrsYieldsEveryDeviceAddressInOrder(t *testing.T) {
	var got []netip.Addr
	for a := range DeviceAddrs(netip.MustParsePrefix("10.77.0.0/24")) {
		got = append(got, a)
	}
	// The network, the gateway's three and the broadcast address are left.
	if len(got) != 251 || got[0] != netip.MustParseAddr("10.77.0.4") || got[250] != netip.MustParseAddr("10.77.0.254") {
		t.Fatalf("%d addresses, %v to %v", len(got), got[0], got[len(got)-1])
	}
	for i, a := range got {
		if !DeviceAddr(netip.MustParsePrefix("10.77.0.0/24"), a) || i > 0 && a.Compare(got[i-1]) <= 0 {
			t.Fatalf("%v at %d", a, i)
		}
	}
	// It stops when asked, in a block too wide to walk.
	n := 0
	for a := range DeviceAddrs(netip.MustParsePrefix("fd77:1::/64")) {
		if n++; n == 3 {
			if a != netip.MustParseAddr("fd77:1::6") {
				t.Fatal(a)
			}
			break
		}
	}
	for a, ok := range map[string]bool{"10.64.255.255": true, "10.67.255.255": false, "10.64.0.3": false, "10.68.0.4": false} {
		if DeviceAddr(netip.MustParsePrefix("10.64.0.0/14"), netip.MustParseAddr(a)) != ok {
			t.Errorf("%s", a)
		}
	}
}

func TestPeerIsTheEndpointADeviceTakes(t *testing.T) {
	for host, want := range map[string]string{
		"gate.example.org": "gate.example.org:51820",
		"192.0.2.7":        "192.0.2.7:51820",
		"2001:db8::7":      "[2001:db8::7]:51820",
	} {
		if got := (Settings{Endpoint: host, Port: 51820}).Peer(); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
}

// A program that is added is taken off with the others.
func TestProgramsAreAllThereAre(t *testing.T) {
	in, err := os.ReadDir("../../cmd")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range in {
		if e.Name() != "borte-freshness" { // CI's own: no release holds it
			names = append(names, e.Name())
		}
	}
	if !slices.Equal(names, Programs) {
		t.Errorf("cmd holds %q", names)
	}
}

// What Brought leaves out, an undone installation leaves behind.
func TestBroughtNamesEverythingAnInstallationWrites(t *testing.T) {
	files, dirs := Brought()
	plan, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plan {
		if !slices.Contains(files, f.Path) {
			t.Errorf("%s would stay behind", f.Path)
		}
		for l := range strings.Lines(f.Content) { // the directories systemd makes for the services
			if d, ok := strings.CutPrefix(strings.TrimSpace(l), "StateDirectory="); ok && !slices.Contains(dirs, "/var/lib/"+d) {
				t.Errorf("/var/lib/%s would stay behind", d)
			}
		}
	}
	if len(plan) == 0 || !slices.Contains(files, TokenPath) || !slices.Contains(files, SealCredential) || !slices.Contains(files, StagingDropIn) || !slices.Contains(files, LogDropIn) || !slices.Contains(dirs, BackupDir) || !slices.Contains(dirs, UpgradeDir) {
		t.Error("a secret or root's change would stay behind")
	}
	all := append(slices.Clone(files), dirs...)
	slices.Sort(all)
	// The daily backups are not Borte's to take away: they are why root can
	// bring the gate back.
	if slices.ContainsFunc(all, func(p string) bool { return strings.HasPrefix(p, daily.Dir) || strings.HasPrefix(daily.Dir, p) }) {
		t.Error("the backups would go with the gate")
	}
	if len(slices.Compact(all)) != len(files)+len(dirs) || slices.Contains(files, UnfinishedPath) {
		t.Error("a path is named twice, or the note of an unfinished setup goes with the rest")
	}
}
