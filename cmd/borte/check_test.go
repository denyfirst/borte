package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/why"
)

var (
	gateSettings = install.Settings{Endpoint: "gate.example.org", Name: "gate.example.org", Port: 51820}
	gateIP       = netip.MustParseAddr("203.0.113.9")
	leylaAt      = netip.MustParseAddr("10.77.0.10")
	ayselAt      = netip.MustParseAddr("10.77.0.111")
)

// shown is what systemctl show prints of Borte's units on a gate that runs,
// with those in but as they are said there: "ActiveState UnitFileState".
func shown(but map[string]string) string {
	var blocks []string
	for _, u := range shownUnits() {
		state := "active enabled"
		switch {
		case slices.Contains(install.Started, u):
			state = "inactive static"
		case slices.Contains(install.Optional, u):
			state = "inactive disabled"
		}
		if s, ok := but[u]; ok {
			state = s
		}
		active, enabled, _ := strings.Cut(state, " ")
		blocks = append(blocks, "Id="+u+"\nActiveState="+active+"\nUnitFileState="+enabled+"\n")
	}
	return strings.Join(blocks, "\n")
}

// answers is what borted says, one reply after another; the last one stays.
type answers struct {
	replies []*rootwire.Check // nil: it does not answer
	asked   []rootwire.Request
}

func (a *answers) ask(req rootwire.Request) (rootwire.Reply, error) {
	a.asked = append(a.asked, req)
	c := a.replies[0]
	if len(a.replies) > 1 {
		a.replies = a.replies[1:]
	}
	if c == nil {
		return rootwire.Reply{}, errors.New("borted is not running. See: systemctl status borted")
	}
	return rootwire.Reply{OK: true, Check: c}, nil
}

// wellAt is a gate nothing is wrong with, at now.
func wellAt(now func() time.Time, replies ...*rootwire.Check) (lookout, *answers) {
	a := &answers{replies: replies}
	return lookout{
		units:   func() (string, error) { return shown(nil), nil },
		listens: func() (int, error) { return 51820, nil },
		itself:  func(string) bool { return false },
		leads:   func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{gateIP}, nil },
		here: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), gateIP, netip.MustParseAddr("2001:db8::9")}, nil
		},
		stands: func() (bool, bool, error) { return true, true, nil },
		limit:  func() ([]ceiling.Rule, error) { return rules("10.20.0.0/16 tcp 22,443") },
		clock:  func() (bool, error) { return true, nil },
		ufw:    func(int) (ufw, error) { return ufw{}, nil },
		docker: func() bool { return false },
		others: func() ([]stranger, error) { return nil, nil },
		ask:    a.ask, now: now, every: lookEvery,
	}, a
}

// rules reads lines as a ceiling file has them.
func rules(lines ...string) ([]ceiling.Rule, error) {
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow " + strings.Join(lines, "\nallow ") + "\n"))
	if err != nil {
		return nil, err
	}
	return c.Rules(), nil
}

// noon is a fixed clock, in the zone the certificate's day is said in.
var noon = time.Date(2026, 12, 28, 12, 0, 0, 0, time.Local)

func atNoon() time.Time { return noon }

// TestCheckSaysHowTheGateStands: each line says what is well, or what is
// worth a look and what to do about it.
func TestCheckSaysHowTheGateStands(t *testing.T) {
	leyla := rootwire.Checked{Called: "Leyla's admin device", Addr: leylaAt, Say: "its tunnel is on", Calls: true, On: true}
	well := func() *rootwire.Check {
		return &rootwire.Check{Devices: []rootwire.Checked{leyla}, Reached: true, Last: noon.Unix() - 240, CertEnds: noon.Add(80 * 24 * time.Hour).Unix()}
	}
	allWell := []string{
		"  fine   Every part of Borte runs.",
		"  fine   WireGuard listens on UDP port 51820. Of Borte, the internet can reach\n         nothing else.",
		"  fine   The firewall holds devices to 10.20.0.0/16.",
		"  fine   gate.example.org leads to this server, 203.0.113.9.",
		"  fine   This server's clock is set by a time server.",
		"  fine   The pages' certificate is good until 18 March 2027.",
		"  fine   A device last reached the gate 4 minutes ago.",
	}
	leads := func(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(ctx context.Context, name string) ([]netip.Addr, error) {
			if _, ends := ctx.Deadline(); !ends || name != "gate.example.org" {
				return nil, errors.New("asked for " + name + " with no end")
			}
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	limitOf := func(lines ...string) func() ([]ceiling.Rule, error) {
		return func() ([]ceiling.Rule, error) { return rules(lines...) }
	}
	const (
		ufwPages = "  look   ufw keeps devices from the pages. Let them in from the tunnel, where\n" +
			"         Borte's own firewall decides: sudo ufw allow in on wg0"
		ufwPlaces = "  look   ufw stops what the gate passes on to places. Let that through:\n         sudo ufw route allow in on wg0"
	)
	for name, tc := range map[string]struct {
		change func(l *lookout, s *install.Settings, c *rootwire.Check)
		line   int // which line it changes, or the first of those
		want   string
	}{
		"all is well": {func(*lookout, *install.Settings, *rootwire.Check) {}, 0, allWell[0]},
		"two parts are down": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.units = func() (string, error) {
				return shown(map[string]string{"borted.service": "failed enabled", "borted-root.socket": "inactive disabled"}), nil
			}
		}, 0, "  look   borted-root.socket does not run. See why:\n         journalctl -b -u borted-root.socket\n" +
			"  look   borted.service does not run. See why: journalctl -b -u borted"},
		"systemd does not answer": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.units = func() (string, error) { return "", errors.New("systemctl show: exit status 1\nno bus") }
		}, 0, "  look   systemd does not say which parts of Borte run: systemctl show: exit\n         status 1 no bus"},
		"no tunnel": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.listens = func() (int, error) { return 0, nil }
		}, 1, "  look   WireGuard does not listen: the tunnel is not up. See why:\n         journalctl -b -u borte-netd"},
		"another port": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.listens = func() (int, error) { return 40000, nil }
		}, 1, "  look   WireGuard listens on UDP port 40000, and devices call port 51820."},
		"the kernel does not say": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.listens = func() (int, error) { return 0, errors.New("operation not permitted") }
		}, 1, "  look   The kernel does not say where WireGuard listens: operation not\n         permitted"},
		"no firewall": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.stands = func() (bool, bool, error) { return false, false, nil }
		}, 2, "  look   Borte's firewall does not stand, so nothing holds devices back. Start\n         it anew: sudo systemctl restart borte-netd"},
		"the kernel does not say of the firewall": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.stands = func() (bool, bool, error) { return true, true, errors.New("operation not permitted") }
		}, 2, "  look   The kernel does not say whether Borte's firewall stands: operation not\n         permitted"},
		"nothing is open": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.stands = func() (bool, bool, error) { return true, false, nil }
			l.limit = limitOf("10.20.0.0/16 tcp 22", "10.20.0.0/16 udp 53", "172.16.5.9/32 tcp 22")
		}, 2, "  fine   The firewall holds devices to 10.20.0.0/16 and 172.16.5.9 and opens\n         nothing there yet."},
		"many networks": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.limit = limitOf("10.20.0.0/16 tcp 22", "10.30.0.0/16 tcp 22", "10.40.0.0/16 tcp 22", "172.16.5.9/32 tcp 22")
		}, 2, "  fine   The firewall holds devices to 4 networks and servers."},
		"the ceiling cannot be read": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.limit = func() ([]ceiling.Rule, error) { return nil, errors.New("line 2: a port is missing") }
		}, 2, "  look   The ceiling cannot be read: line 2: a port is missing"},
		"no time server": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.clock = func() (bool, error) { return false, nil }
		}, 4, "  look   No time server sets this server's clock. Once it is off, no code is\n" +
			"         right. Have one set it: sudo timedatectl set-ntp true"},
		"the clock is not known": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.clock = func() (bool, error) { return true, errors.New("function not implemented") }
		}, 4, "  look   Whether this server's clock is right is not known: function not\n         implemented"},

		"ufw, and a device got here before": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.ufw = func(port int) (ufw, error) { return ufw{on: port == 51820}, nil }
		}, 4, allWell[4] + "\n" + ufwPages + "\n" + ufwPlaces},
		"ufw lets all of it through": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.ufw = func(int) (ufw, error) { return ufw{on: true, calls: true, pages: true, places: true}, nil }
		}, 4, allWell[4]},
		"ufw is not known": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.ufw = func(int) (ufw, error) { return ufw{on: true}, errors.New("no such thing") }
		}, 4, allWell[4] + "\n  look   What this server's own firewall, ufw, lets through is not known: no\n         such thing"},
		"Docker": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) { l.docker = func() bool { return true } }, 4, allWell[4] +
			"\n  look   Docker runs on this server. It usually stops what a gate passes on: web\n" +
			"         places would open, but not SSH, remote desktops or files. Borte belongs\n         on a server without it."},
		"SSH answers": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.others = func() ([]stranger, error) { return []stranger{{"SSH", []uint16{22}}}, nil }
		}, 6, allWell[6] + "\n  also   SSH answers on TCP port 22. That is not Borte's. Let only your own\n         address reach it."},
		"many answer": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.others = func() ([]stranger, error) {
				return []stranger{{"SSH", []uint16{22}}, {"nginx", []uint16{80, 443}}, {"x", []uint16{1, 2, 3, 4, 5}}, {"y", []uint16{7}}, {"z", []uint16{8}}, {"q", []uint16{9}}}, nil
			}
		}, 6, allWell[6] + "\n  also   SSH answers on TCP port 22, nginx on 80 and 443, x on 1, 2, 3, 4 and\n" +
			"         others, y on 7 and 2 more. They are not Borte's. Let only those reach\n         them who have to."},
		"who answers is not known": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.others = func() ([]stranger, error) { return []stranger{{"SSH", []uint16{22}}}, errors.New("no") }
		}, 6, allWell[6]},
		"both addresses are here": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.leads = leads("203.0.113.9", "2001:db8::9")
		}, 3, "  fine   gate.example.org leads to this server, 203.0.113.9 and 2001:db8::9."},
		"the name leads elsewhere": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.leads = leads("198.51.100.7")
		}, 3, "  look   gate.example.org leads to 198.51.100.7, which is no address of this\n" +
			"         server. That is right only if a router there passes UDP port 51820 on\n         to it."},
		"one of its addresses is elsewhere": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.leads = leads("203.0.113.9", "2001:db8::bad")
		}, 3, "  look   gate.example.org leads to 2001:db8::bad, which is no address of this\n" +
			"         server. That is right only if a router there passes UDP port 51820 on\n         to it."},
		"the name leads nowhere": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) { l.leads = leads() }, 3,
			"  look   gate.example.org leads nowhere, so no device finds the gate. Give the\n         name this server's address in its DNS."},
		"DNS does not answer": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.leads = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no answer") }
		}, 3, "  look   Where gate.example.org leads is not known: this server's DNS resolvers\n         do not answer."},
		"the name is the server's own": {func(l *lookout, _ *install.Settings, _ *rootwire.Check) {
			l.itself = func(name string) bool { return name == "gate.example.org" }
			l.leads = func(context.Context, string) ([]netip.Addr, error) { panic("asked all the same") }
		}, 3, "  look   This server has gate.example.org as its own name, so it cannot see\n" +
			"         where that leads for devices. Ask on another computer:\n         nslookup gate.example.org"},
		"an address of this server": {func(l *lookout, s *install.Settings, _ *rootwire.Check) {
			s.Endpoint = "203.0.113.9"
			l.itself = func(string) bool { panic("an address is no name") }
		}, 3, "  fine   Devices call 203.0.113.9, which is this server."},
		"an address of another": {func(_ *lookout, s *install.Settings, _ *rootwire.Check) { s.Endpoint = "198.51.100.7" }, 3,
			"  look   Devices call 198.51.100.7, which is no address of this server. That is\n" +
				"         right only if a router there passes UDP port 51820 on to it."},
		"no certificate": {func(_ *lookout, _ *install.Settings, c *rootwire.Check) { c.CertEnds = 0 }, 5,
			"  look   The pages have no certificate yet, so no browser opens them. Give them\n         one: sudo borte certificate --lets-encrypt"},
		"the certificate has ended": {func(_ *lookout, _ *install.Settings, c *rootwire.Check) { c.CertEnds = noon.Unix() }, 5,
			"  look   The pages' certificate ended on 28 December 2026, so browsers warn of\n" +
				"         them. Give them a new one: sudo borte certificate --lets-encrypt"},
		"no device came": {func(_ *lookout, _ *install.Settings, c *rootwire.Check) { c.Reached, c.Last = false, 0 }, 6,
			"  look   No device has ever reached the gate. Open UDP port 51820 in your\n" +
				"         provider's firewall, and in this server's own if it has one."},
		"one came, and nobody knows when": {func(_ *lookout, _ *install.Settings, c *rootwire.Check) { c.Last = 0 }, 6,
			"  fine   A device has reached the gate before."},
		"no device at all": {func(_ *lookout, _ *install.Settings, c *rootwire.Check) { *c = rootwire.Check{CertEnds: c.CertEnds} }, 6,
			"  look   No device is enrolled yet. Add the first admin: sudo borte admin add"},
	} {
		t.Run(name, func(t *testing.T) {
			c, s := well(), gateSettings
			l, _ := wellAt(atNoon, c)
			tc.change(&l, &s, c)
			want := slices.Clone(allWell)
			want[tc.line] = tc.want
			said := "\nThe gate\n" + strings.Join(want, "\n") + "\n"
			if len(c.Devices) > 0 {
				said += "\nIts devices\n  Leyla's admin device   10.77.0.10   its tunnel is on\n"
			}
			var out strings.Builder
			l.check(t.Context(), &out, s, false)
			if out.String() != said {
				t.Errorf("it says\n%s\nand not\n%s", out.String(), said)
			}
		})
	}
}

// TestInstallNamesEveryCommandUFWNeeds: before any device got here, ufw's
// closed port is worth a line too. The three commands were tried on Ubuntu
// 24.04 with ufw on: each one short, and something does not open.
func TestInstallNamesEveryCommandUFWNeeds(t *testing.T) {
	l, _ := wellAt(atNoon, nil)
	l.ufw = func(int) (ufw, error) { return ufw{on: true}, nil }
	var out strings.Builder
	l.server(t.Context(), &out, gateSettings, false)
	if _, said, _ := strings.Cut(out.String(), "a time server.\n"); said != "  look   This server's own firewall, ufw, is on and keeps the port closed. Open\n"+
		"         it: sudo ufw allow 51820/udp\n"+
		"  look   ufw keeps devices from the pages. Let them in from the tunnel, where\n         Borte's own firewall decides: sudo ufw allow in on wg0\n"+
		"  look   ufw stops what the gate passes on to places. Let that through:\n         sudo ufw route allow in on wg0\n" {
		t.Errorf("it says\n%s", said)
	}
}

// TestTheGuideSaysWhatCheckSays: what docs/INSTALL.md shows of borte check is
// what it prints, and what the guide has a stop say is what a device that
// stops there gets, and all of it.
func TestTheGuideSaysWhatCheckSays(t *testing.T) {
	file, err := os.ReadFile(filepath.Join("..", "..", "docs", "INSTALL.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, guide, _ := strings.Cut(strings.ReplaceAll(string(file), "\r\n", "\n"), "\n## When a device does not connect\n")
	guide, _, _ = strings.Cut(guide, "\n## ")

	s, here := gateSettings, netip.MustParseAddr("203.0.113.7")
	s.Endpoint = here.String()
	l, _ := wellAt(atNoon, &rootwire.Check{CertEnds: noon.Add(90 * 24 * time.Hour).Unix(),
		Devices: []rootwire.Checked{{Called: "Leyla's admin device", Addr: leylaAt, Say: "nothing heard, ever"}}})
	l.here = func() ([]netip.Addr, error) { return []netip.Addr{here}, nil }
	l.stands = func() (bool, bool, error) { return true, false, nil }
	l.others = func() ([]stranger, error) { return []stranger{{"SSH", []uint16{22}}}, nil }
	var out strings.Builder
	l.check(t.Context(), &out, s, false)
	if !strings.Contains(guide, "\n```text"+out.String()+"```\n") {
		t.Errorf("the guide does not show what borte check prints:\n%s", out.String())
	}

	ago := func(d time.Duration) time.Time { return noon.Add(-d) }
	for stop, stopped := range map[why.Stop][]func(*why.Facts){
		why.LetIn: {
			func(f *why.Facts) { f.Person = "" },
			func(f *why.Facts) { f.End = ago(time.Hour) },
			func(f *why.Facts) { f.Opens = 0 },
		},
		why.Heard: {
			func(f *why.Facts) { f.Called, f.Heard, f.Handshake = false, time.Time{}, time.Time{} },
			func(f *why.Facts) { f.Heard, f.Handshake = ago(3*time.Hour), ago(3*time.Hour) },
		},
		why.Tunnel: {func(f *why.Facts) { f.Handshake = time.Time{} }},
		why.Names:  {func(f *why.Facts) { f.Asked = time.Time{} }},
		why.Unlocked: {
			func(f *why.Facts) { f.Until = time.Time{} },
			func(f *why.Facts) { f.Until, f.Code = time.Time{}, false },
			func(f *why.Facts) { f.Until, f.Closed = time.Time{}, noon.Add(time.Minute) },
		},
	} {
		var want []string
		for _, change := range stopped {
			f := why.Facts{Now: noon, Noun: "phone", Person: "Aysel", Name: s.Name, Opens: 1, Inside: 1, Called: true, NeedsNames: true,
				Signs:     why.Signs{Since: ago(24 * time.Hour), Read: noon, Heard: noon, Asked: ago(time.Minute)},
				Handshake: ago(time.Minute), Coded: []string{"Wiki"}, Until: noon.Add(time.Hour), Code: true}
			change(&f)
			if at := why.Of(f).At; at != stop {
				t.Fatalf("a device meant to stop at %s stops at %s", stop, at)
			}
			switch x := why.LineOf(f); {
			case x.More != "":
				want = append(want, x.More)
			case x.At.IsZero():
				want = append(want, x.Say)
			default:
				want = append(want, l.line(rootwire.Checked{Say: x.Say, At: x.At.Unix()}))
			}
		}
		_, item, _ := strings.Cut(guide, "\n- **"+stop.String()+":** ")
		item, _, _ = strings.Cut(item, "\n- ")
		item, _, _ = strings.Cut(item, "\n\n")
		var says []string
		for i, part := range strings.Split(item, "`") {
			if i%2 == 1 {
				says = append(says, strings.Join(strings.Fields(part), " "))
			}
		}
		if !slices.Equal(says, want) {
			t.Errorf("at %s the guide says %q, and borte check %q", stop, says, want)
		}
	}
}

// TestCheckSaysWhatItCanWithoutBorted: the day borted is down is the day root
// runs it.
func TestCheckSaysWhatItCanWithoutBorted(t *testing.T) {
	l, a := wellAt(atNoon, nil)
	var out strings.Builder
	l.check(t.Context(), &out, gateSettings, true)
	const want = "\nThe gate\n  fine   Every part of Borte runs.\n  fine   WireGuard listens on UDP port 51820. Of Borte, the internet can reach\n         nothing else.\n" +
		"  fine   The firewall holds devices to 10.20.0.0/16.\n  fine   gate.example.org leads to this server, 203.0.113.9.\n" +
		"  fine   This server's clock is set by a time server.\n" +
		"  look   How far devices get is not known: borted is not running. See: systemctl\n         status borted\n"
	if out.String() != want || len(a.asked) != 1 {
		t.Errorf("asked %d times, it says\n%s", len(a.asked), out.String())
	}
}

// TestOnlyWhatShouldRunIsMissed: what root may turn off is not missed, and a
// part started now and then is missed only when it failed.
func TestOnlyWhatShouldRunIsMissed(t *testing.T) {
	for name, tc := range map[string]struct {
		but  map[string]string
		want []string
	}{
		"a gate that runs":              {nil, nil},
		"borted takes its settings":     {map[string]string{"borted.service": "reloading enabled"}, nil},
		"borted starts again and again": {map[string]string{"borted.service": "activating enabled"}, []string{"borted.service"}},
		"root's own certificate":        {map[string]string{install.CertdSockets[0]: "inactive disabled", install.CertdSockets[1]: "inactive disabled"}, nil},
		"borte-certd's socket is down":  {map[string]string{install.CertdSockets[0]: "inactive enabled"}, []string{install.CertdSockets[0]}},
		"a daily backup, on":            {map[string]string{install.BackupTimer: "active enabled"}, nil},
		"a daily backup, on and down":   {map[string]string{install.BackupTimer: "inactive enabled"}, []string{install.BackupTimer}},
		"a backup that runs now":        {map[string]string{install.BackupUnit: "activating static"}, nil},
		"a backup that failed":          {map[string]string{install.BackupUnit: "failed static"}, []string{install.BackupUnit}},
		"a socket that failed, off":     {map[string]string{install.BackupTimer: "failed disabled"}, []string{install.BackupTimer}},
		"a unit turned off by hand":     {map[string]string{"borte-forwarding.service": "inactive disabled"}, []string{"borte-forwarding.service"}},
	} {
		if got := notRunning(shown(tc.but)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q are missed", name, got)
		}
	}
	// What systemd did not say of a unit is no word that it runs.
	needed := slices.DeleteFunc(slices.Clone(install.Units), func(u string) bool { return slices.Contains(install.CertdSockets, u) })
	for _, text := range []string{"", "\n\n\n", "Id=\nActiveState=active\n", "ActiveState=active", "no such thing"} {
		if got := notRunning(text); !slices.Equal(got, needed) {
			t.Errorf("%q: %q are missed", text, got)
		}
	}
}

func TestAHostsOwnNameIsKnown(t *testing.T) {
	const hosts = "127.0.0.1 localhost\n# 127.0.1.1 gate.example.org\n203.0.113.9\twiki.example.org Gate.Example.net # the gate\n198.51.100.7\n"
	for name, tc := range map[string]struct {
		name, own string
		want      bool
	}{
		"no": {"gate.example.org", "server", false}, "the host's name": {"gate.example.org", "Gate.example.org", true},
		"in /etc/hosts": {"gate.example.net", "server", true}, "in a comment there": {"the", "server", false},
		"an address there": {"203.0.113.9", "server", false}, "part of a name": {"example.net", "server", false},
	} {
		if got := ownName(tc.name, tc.own, hosts); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// TestCheckWatchesWhatChanges: for two minutes each device that gets further
// or less far is said once, and nothing for a clock that only moved on.
func TestCheckWatchesWhatChanges(t *testing.T) {
	leyla := func(say string, at int64) rootwire.Checked {
		return rootwire.Checked{Called: "Leyla's admin device", Addr: leylaAt, Say: say, At: at}
	}
	aysel := rootwire.Checked{Called: "Aysel's phone", Addr: ayselAt, Say: "nothing heard, ever"}
	with := func(ds ...rootwire.Checked) *rootwire.Check { return &rootwire.Check{Devices: ds} }
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		l, a := wellAt(time.Now,
			with(leyla("last heard", began.Unix()-3600), aysel),
			with(leyla("last heard", began.Unix()-3590), aysel), // 2 s
			with(leyla("it calls, and does not take the gate's answers", 0), aysel),
			nil, nil, // 6 and 8 s
			with(leyla("its tunnel is on", 0), aysel),
			with(leyla("its tunnel is on", 0), rootwire.Checked{Called: "a device", Addr: ayselAt.Next(), Say: "nothing heard, ever", More: "it has no person yet"}, aysel),
			with(leyla("its tunnel is on", 0), rootwire.Checked{Called: "Rauf's laptop", Addr: ayselAt.Next(), Say: "nothing heard, ever"}, aysel))
		var out strings.Builder
		l.check(t.Context(), &out, gateSettings, true)
		at := func(s int) string { return began.Add(time.Duration(s) * time.Second).Format("15:04:05") }
		_, got, _ := strings.Cut(out.String(), "\nIts devices\n")
		want := "  Leyla's admin device   10.77.0.10    last heard 1 hour ago\n" +
			"  Aysel's phone          10.77.0.111   nothing heard, ever\n" +
			"\nSwitch the tunnel on, on a device. Watching for two minutes; Ctrl+C ends it.\n" +
			"  " + at(4) + "  Leyla's admin device   it calls, and does not take the gate's answers\n" +
			"  " + at(6) + "  borted does not answer\n" +
			"  " + at(10) + "  Leyla's admin device   its tunnel is on\n" +
			"  " + at(12) + "  a device               nothing heard, ever; it has no person yet\n" +
			"  " + at(14) + "  Rauf's laptop          nothing heard, ever\n" +
			"The two minutes are over.\n"
		if got != want {
			t.Errorf("it says\n%s\nand not\n%s", got, want)
		}
		if took := time.Since(began); took != watchFor || len(a.asked) < 60 || len(a.asked) > 61 {
			t.Errorf("it took %v and asked %d times", took, len(a.asked))
		}
	})
	synctest.Test(t, func(t *testing.T) {
		l, _ := wellAt(time.Now, &rootwire.Check{Devices: []rootwire.Checked{aysel}, More: 12})
		var out strings.Builder
		l.check(t.Context(), &out, gateSettings, true)
		if want := "\n  and 12 more. The Devices page says of each why it does not connect.\n\nSwitch the tunnel on, on a device. Watching for two minutes; Ctrl+C ends it.\n" +
			"Nothing changed in two minutes. On the device, is the tunnel on, and is its Endpoint\ngate.example.org:51820? Try another network too, such as a phone's mobile data.\n"; !strings.HasSuffix(out.String(), want) {
			t.Errorf("it ends\n%s", out.String())
		}
	})
	// Ctrl+C ends it at once.
	synctest.Test(t, func(t *testing.T) {
		l, _ := wellAt(time.Now, with(aysel))
		ctx, cancel := context.WithCancel(t.Context())
		began := time.Now()
		time.AfterFunc(5*time.Second, cancel)
		var out strings.Builder
		l.check(ctx, &out, gateSettings, true)
		if time.Since(began) != 5*time.Second || !strings.HasSuffix(out.String(), "Ctrl+C ends it.\n\n") {
			t.Errorf("after %v it ends\n%s", time.Since(began), out.String())
		}
	})
}

// TestADeviceJustEnrolledIsWaitedFor: root hears each step the device takes,
// and where it stopped when they go on without it.
func TestADeviceJustEnrolledIsWaitedFor(t *testing.T) {
	const begins = "\nSwitch the tunnel on, on that device. On a phone, turn Wi-Fi off first, so\n" +
		"it comes in from the internet.\n   Waiting for it. Enter: go on without waiting.\n"
	ends := time.Now().Add(1000 * time.Hour).Unix()
	is := func(d rootwire.Checked) *rootwire.Check {
		d.Called, d.Addr = "Leyla Aliyeva's admin device", leylaAt
		return &rootwire.Check{Devices: []rootwire.Checked{d}, CertEnds: ends}
	}
	silent := is(rootwire.Checked{Say: "nothing heard, ever"})
	calls := is(rootwire.Checked{Say: "it calls, and does not take the gate's answers", Calls: true})
	on := is(rootwire.Checked{Say: "its tunnel is on", More: "it has not asked the gate for a name yet", Calls: true, On: true})
	bare := is(rootwire.Checked{Say: "its tunnel is on", Calls: true, On: true})
	bare.CertEnds = 0
	unknown := &rootwire.Check{CertEnds: ends}
	for name, tc := range map[string]struct {
		replies []*rootwire.Check
		admin   bool
		took    time.Duration
		want    string
	}{
		"an admin's, step by step": {[]*rootwire.Check{unknown, silent, calls, calls, on}, true, 8 * time.Second,
			"   it calls the gate\n   its tunnel is on\nX is connected. Now open https://gate.example.org on it.\n"},
		"on already":                      {[]*rootwire.Check{on}, false, 0, "   its tunnel is on\nX is connected.\n"},
		"borted came back":                {[]*rootwire.Check{nil, on}, false, 2 * time.Second, "   its tunnel is on\nX is connected.\n"},
		"no certificate yet":              {[]*rootwire.Check{bare}, true, 0, "   its tunnel is on\nX is connected.\n"},
		"no certificate, a user's device": {[]*rootwire.Check{bare}, false, 0, "   its tunnel is on\nX is connected.\n"},
		"never heard": {[]*rootwire.Check{silent}, true, time.Minute,
			"It is not connected yet: nothing heard, ever. To see what stops it: sudo borte check\n"},
		"it takes no answer": {[]*rootwire.Check{calls}, false, time.Minute,
			"   it calls the gate\nIt is not connected yet: it calls, and does not take the gate's answers. To see what stops it: sudo borte check\n"},
		"borted never knew it": {[]*rootwire.Check{unknown}, false, time.Minute, "It is not connected yet. To see what stops it: sudo borte check\n"},
		"borted went away": {[]*rootwire.Check{silent, nil}, false, time.Minute,
			"Whether it is connected is not known: borted is not running. See: systemctl status borted\n"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l, a := wellAt(func() time.Time { return time.Unix(ends-3600, 0) }, tc.replies...)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				began := time.Now()
				var out strings.Builder
				connected, without := l.arrives(ctx, &out, gateSettings, leylaAt, "X", tc.admin)
				if out.String() != begins+tc.want || time.Since(began) != tc.took {
					t.Errorf("after %v it says\n%s", time.Since(began), out.String())
				}
				if connected != strings.Contains(tc.want, "X is connected.") || without != (name == "no certificate yet") {
					t.Errorf("it reports %v, %v", connected, without)
				}
				if i := slices.IndexFunc(a.asked, func(r rootwire.Request) bool { return r.Verb != rootwire.DeviceCheck || r.Device != leylaAt }); i >= 0 {
					t.Errorf("it asked %s", fmt.Sprint(a.asked[i].Verb, a.asked[i].Device))
				}
			})
		})
	}
}
