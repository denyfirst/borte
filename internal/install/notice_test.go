package install

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// borte-notice runs as its own user with no capability, in the sandbox and
// behind the fence borte-certd has, and may write nowhere. Its command line
// names whom it answers and the gate. Each channel's secret is found by name,
// so a gate with none still starts it.
func TestBorteNoticeRunsWithNoCapabilityAndReachesNothingInside(t *testing.T) {
	a := answers()
	a.Upstreams = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53"),
		netip.MustParseAddrPort("127.0.0.53:5353")}
	files, err := Plan(a)
	if err != nil {
		t.Fatal(err)
	}
	u, certd := file(t, files, UnitDir+"/"+NoticeUnit).Content, file(t, files, UnitDir+"/"+CertdUnit).Content
	for _, line := range []string{
		"User=borte-notice", "Group=borte-notice",
		"ExecStart=/usr/local/bin/borte-notice -borted-uid 981 -name borte.example.org",
		"LoadCredentialEncrypted=borte-notice.telegram", "LoadCredentialEncrypted=borte-notice.mail",
		"StartLimitIntervalSec=0", "RestartSec=2",
		"IPAddressAllow=127.0.0.53 2001:db8::53",
		// borte-netd's output chain holds its UID, so borte-netd is ready first.
		"Requires=borte-notice.socket borte-notice-root.socket borte-netd.service",
		"After=borte-notice.socket borte-notice-root.socket borte-netd.service network-online.target",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("borte-notice's unit lacks %q:\n%s", line, u)
		}
	}
	// Everything else is borte-certd's, which its own test holds to its
	// sandbox and its fence, but for what borte-certd keeps on the disk.
	own := []string{"Description=", "StartLimitIntervalSec=", "Requires=", "After=", "User=", "Group=", "ExecStart=", "LoadCredentialEncrypted=", "StateDirectory", "Environment="}
	rest := func(unit string) (out []string) {
		for line := range strings.Lines(unit) {
			if !slices.ContainsFunc(own, func(k string) bool { return strings.HasPrefix(line, k) }) {
				out = append(out, line)
			}
		}
		return out
	}
	if got, want := rest(u), rest(certd); !slices.Equal(got, want) {
		t.Errorf("borte-notice's unit is not fenced as borte-certd's:\n%q\n%q", got, want)
	}
	for _, never := range []string{"StateDirectory", "ReadWritePaths", "Environment", "[Install]", "ExecStartPre", "credstore", "LoadCredential="} {
		if strings.Contains(u, never) {
			t.Errorf("borte-notice's unit holds %q", never)
		}
	}
	if len(unitLines(u, "ExecStart")) != 1 {
		t.Errorf("borte-notice's unit:\n%s", u)
	}
	if !slices.Contains(Users, "borte-notice") ||
		!strings.Contains(file(t, files, SysusersPath).Content, "\nu borte-notice - \"Borte notices\" - /usr/sbin/nologin\n") {
		t.Error("borte-notice is not a system user of its own")
	}
	// No other unit is handed a channel's secret.
	for _, f := range files {
		if f.Path != UnitDir+"/"+NoticeUnit && (strings.Contains(f.Content, TelegramCredential) || strings.Contains(f.Content, MailCredential)) {
			t.Errorf("%s names a channel's secret", f.Path)
		}
	}
}

// Each socket is one asker's: borted's, and root's own, which no group opens.
// An installation leaves them off with all else that is root's to turn on.
func TestBorteNoticesSocketsAreOffUntilRootTurnsNoticesOn(t *testing.T) {
	files, err := Plan(answers())
	if err != nil {
		t.Fatal(err)
	}
	for unit, own := range map[string][]string{
		"borte-notice.socket":      {"ListenSequentialPacket=/run/borte-notice/notice.sock", "FileDescriptorName=notice", "SocketGroup=borted", "SocketMode=0660"},
		"borte-notice-root.socket": {"ListenSequentialPacket=/run/borte-notice/root.sock", "FileDescriptorName=root", "SocketGroup=root", "SocketMode=0600"},
	} {
		s := file(t, files, UnitDir+"/"+unit).Content
		for _, line := range append(own, "SocketUser=root", "DirectoryMode=0755", "RemoveOnStop=yes", "Service=borte-notice.service", "WantedBy=sockets.target") {
			if !strings.Contains(s, "\n"+line+"\n") {
				t.Errorf("%s lacks %q:\n%s", unit, line, s)
			}
		}
		if strings.Count(s, "Listen") != 1 || strings.Count(s, "SocketGroup=") != 1 || strings.Count(s, "SocketMode=") != 1 {
			t.Errorf("%s listens on more than its path, or for more than one asker:\n%s", unit, s)
		}
		if !slices.Contains(NoticeSockets, unit) || !slices.Contains(Optional, unit) {
			t.Errorf("%s is not among those root turns on", unit)
		}
	}
	// Every unit is of one kind: on at install, root's to turn on, or started
	// by another. What an installation writes is also what a removal takes.
	brought, _ := Brought()
	for _, f := range files {
		name, ok := strings.CutPrefix(f.Path, UnitDir+"/")
		if !ok {
			continue
		}
		kinds := 0
		for _, list := range [][]string{Units, Optional, Started} {
			if slices.Contains(list, name) {
				kinds++
			}
		}
		if kinds != 1 {
			t.Errorf("%s is of %d kinds", name, kinds)
		}
		if starts := strings.Contains(f.Content, "\n[Install]\n"); starts == slices.Contains(Started, name) {
			t.Errorf("%s can be enabled: %v", name, starts)
		}
	}
	for _, path := range []string{TelegramPath, MailPath, UnitDir + "/" + NoticeUnit, UnitDir + "/" + NoticeSocketUnit, UnitDir + "/" + NoticeRootSocketUnit} {
		if !slices.Contains(brought, path) {
			t.Errorf("a removal leaves %s", path)
		}
	}
}

func TestPlanRefusesABorteNoticeThatCouldMisdirect(t *testing.T) {
	for name, mutate := range map[string]func(*Answers){
		"no program":             func(a *Answers) { a.Notice = "" },
		"a relative program":     func(a *Answers) { a.Notice = "bin/borte-notice" },
		"a program with a space": func(a *Answers) { a.Notice = "/usr/local/bin/borte notice" },
		"borte-certd's program":  func(a *Answers) { a.Notice = a.Certd },
		"root":                   func(a *Answers) { a.NoticeUID = 0 },
		"borted's user":          func(a *Answers) { a.NoticeUID = a.BortedUID },
		"borte-proxy's user":     func(a *Answers) { a.NoticeUID = a.ProxyUID },
		"borte-certd's user":     func(a *Answers) { a.NoticeUID = a.CertdUID },
	} {
		a := answers()
		mutate(&a)
		if files, err := Plan(a); !errors.Is(err, ErrAnswers) || files != nil {
			t.Errorf("%s: planned %d files (%v)", name, len(files), err)
		}
	}
}
