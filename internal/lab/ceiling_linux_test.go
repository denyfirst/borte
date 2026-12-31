//go:build linux

package lab

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
)

// ceilingChanges has root put a network into the ceiling on their terminal, and
// take a port out and put it back from a script. The person, unlocked as they
// are, keeps an open connection through the first change, loses the place the
// second leaves outside, and has it back after the third with no new code. The
// ceiling, the settings and the units are in the end as they were at first.
func (p *phone) ceilingChanges(t *testing.T, s *site, admin *phone, app *authenticator) {
	t.Helper()
	files := func() (out string) {
		t.Helper()
		for _, f := range []string{ceiling.Path, "/etc/borte/install.json", "/etc/systemd/system/borte-proxy.service", "/etc/systemd/system/borte-certd.service",
			"/etc/systemd/system/borte-notice.service", "/etc/systemd/system/borte-updates.service"} {
			b, err := os.ReadFile(f) // #nosec G304 -- one of the names above.
			if err != nil {
				t.Fatal(err)
			}
			out += f + "\n" + string(b)
		}
		return out
	}
	was := files()
	says := func(when, screen string, all ...string) {
		t.Helper()
		screen = strings.Join(strings.Fields(screen), " ")
		for _, want := range all {
			if !strings.Contains(screen, want) {
				t.Errorf("%s, borte ceiling does not say %q: %s", when, want, tail(screen))
			}
		}
	}
	says("alone", borte(t, "ceiling"), "10.20.0.0/16 TCP 22, 8080", "sudo borte ceiling --add 10.30.0.0/24")
	if files() != was {
		t.Error("showing the ceiling changed it")
	}

	open := talk(t, p.device, s.world.svc["ssh"], netip.AddrPortFrom(host1, 22))
	c := types(t, "ceiling", "--add", "10.30.0.0/24")
	c.until("Or type only the ports you want, such as 22 443: ")
	c.answer("443")
	says("before the yes", c.until("Enter: change it."), "new 10.30.0.0/24 TCP 443", "This opens nothing by itself")
	if files() != was {
		t.Error("the ceiling changed before root said yes")
	}
	since := time.Now()
	c.answer("")
	says("after it", c.done(), "The ceiling is changed.", "fine Every part of Borte runs.", "fine The firewall holds devices to 10.20.0.0/16 and 10.30.0.0/24.",
		"devices added until now do not send to 10.30.0.0/24.")
	t.Logf("the ceiling changed in %v", time.Since(since))
	open.say(t, "after root put a network into the ceiling")
	p.reachesPlaces(t, s)

	says("taking a port out", borte(t, "ceiling", "--remove", "10.20.0.0/16 tcp 22", "--remove", "10.30.0.0/24"), "gone 10.20.0.0/16 TCP 22", "gone 10.30.0.0/24 TCP 443",
		"One place is outside it then.", "Servers 10.20.1.5, TCP 22 1 person", "The ceiling is changed.", "fine The firewall holds devices to 10.20.0.0/16.")
	if got, err := open.read(quiet); err == nil {
		t.Errorf("the connection to a place outside the ceiling is open still, and says %q", got)
	}
	if err := p.ns.in(func() error {
		c, err := net.DialTimeout("tcp4", netip.AddrPortFrom(host1, 22).String(), quiet)
		if err == nil {
			_ = c.Close()
		}
		return err
	}); err == nil {
		t.Error("a place outside the ceiling answers")
	}
	if status, text := p.wiki(t); status != 200 || text != wikiText {
		t.Errorf("the place that is still inside answered %d: %.300s", status, text)
	}

	says("putting it back", borte(t, "ceiling", "--add", "10.20.0.0/16 tcp 22"), "new 10.20.0.0/16 TCP 22", "The ceiling is changed.")
	p.reachesPlaces(t, s)
	if now := files(); now != was {
		t.Errorf("the ceiling, the settings or a unit is not as it was: %s", now)
	}
	says("once more", borte(t, "ceiling", "--add", "10.20.0.0/16 tcp 22"), "The ceiling is like that already: nothing changed.")
	admin.signIn(t, app)
	admin.find(t, "/audit", `(on the server: 10\.30\.0\.0/24 TCP 443 is in it now\.)`)
}
