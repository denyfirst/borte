package install

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// borte-updates runs as its own user with no capability, in the sandbox and
// behind the fence borte-notice has. It is handed nothing: there is no secret
// it could give away. Its socket is there from the start and it is not: it
// runs once somebody looks.
func TestBorteUpdatesRunsWithNothingAndReachesNothingInside(t *testing.T) {
	a := answers()
	a.Upstreams = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53")}
	files, err := Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	u, notice := file(t, files, UnitDir+"/"+UpdatesUnit).Content, file(t, files, UnitDir+"/"+NoticeUnit).Content
	for _, line := range []string{
		"User=borte-updates", "Group=borte-updates",
		"ExecStart=/usr/local/bin/borte-updates -borted-uid 981",
		"StartLimitIntervalSec=0", "IPAddressAllow=127.0.0.53 2001:db8::53",
		// borte-netd's output chain holds its UID, so borte-netd is ready first.
		"Requires=borte-updates.socket borte-netd.service",
		"After=borte-updates.socket borte-netd.service network-online.target",
		// It ends well when nobody asks, and is not started again for that.
		"Restart=on-failure",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("borte-updates' unit lacks %q:\n%s", line, u)
		}
	}
	own := []string{"Description=", "Requires=", "After=", "User=", "Group=", "ExecStart=", "LoadCredentialEncrypted="}
	rest := func(unit string) (out []string) {
		for line := range strings.Lines(unit) {
			if !slices.ContainsFunc(own, func(k string) bool { return strings.HasPrefix(line, k) }) {
				out = append(out, line)
			}
		}
		return out
	}
	if got, want := rest(u), rest(notice); !slices.Equal(got, want) {
		t.Errorf("borte-updates' unit is not fenced as borte-notice's:\n%q\n%q", got, want)
	}
	for _, never := range []string{"LoadCredential", "Credential", "StateDirectory", "ReadWritePaths", "Environment", "[Install]", "ExecStartPre"} {
		if strings.Contains(u, never) {
			t.Errorf("borte-updates' unit holds %q", never)
		}
	}
	if len(unitLines(u, "ExecStart")) != 1 {
		t.Errorf("borte-updates' unit:\n%s", u)
	}
	if !slices.Contains(Users, "borte-updates") ||
		!strings.Contains(file(t, files, SysusersPath).Content, "\nu borte-updates - \"Borte updates\" - /usr/sbin/nologin\n") {
		t.Error("borte-updates is not a system user of its own")
	}

	s := file(t, files, UnitDir+"/"+UpdatesSocketUnit).Content
	for _, line := range []string{"ListenSequentialPacket=/run/borte-updates/updates.sock", "FileDescriptorName=updates", "SocketUser=root", "SocketGroup=borted",
		"SocketMode=0660", "DirectoryMode=0755", "RemoveOnStop=yes", "Service=borte-updates.service", "WantedBy=sockets.target"} {
		if !strings.Contains(s, "\n"+line+"\n") {
			t.Errorf("borte-updates' socket lacks %q:\n%s", line, s)
		}
	}
	if strings.Count(s, "Listen") != 1 || strings.Count(s, "SocketGroup=") != 1 || strings.Count(s, "SocketMode=") != 1 {
		t.Errorf("borte-updates' socket is for more than borted and root:\n%s", s)
	}
	if !slices.Contains(Units, UpdatesSocketUnit) || !slices.Contains(Started, UpdatesUnit) {
		t.Error("nobody can look for a newer release, or borte-updates starts by itself")
	}
	brought, _ := Brought()
	for _, path := range []string{UnitDir + "/" + UpdatesUnit, UnitDir + "/" + UpdatesSocketUnit} {
		if !slices.Contains(brought, path) {
			t.Errorf("a removal leaves %s", path)
		}
	}
}

func TestPlanRefusesABorteUpdatesThatCouldMisdirect(t *testing.T) {
	for name, mutate := range map[string]func(*Answers){
		"no program":             func(a *Answers) { a.Updates = "" },
		"a relative program":     func(a *Answers) { a.Updates = "bin/borte-updates" },
		"a program with a space": func(a *Answers) { a.Updates = "/usr/local/bin/borte updates" },
		"borte-notice's program": func(a *Answers) { a.Updates = a.Notice },
		"root":                   func(a *Answers) { a.UpdatesUID = 0 },
		"borted's user":          func(a *Answers) { a.UpdatesUID = a.BortedUID },
		"borte-proxy's user":     func(a *Answers) { a.UpdatesUID = a.ProxyUID },
		"borte-certd's user":     func(a *Answers) { a.UpdatesUID = a.CertdUID },
		"borte-notice's user":    func(a *Answers) { a.UpdatesUID = a.NoticeUID },
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
}
