package lab

import (
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/qrcode"
)

// checkSays runs borte check, whose output is no terminal, so it does not
// watch, and holds it to each of wants.
func checkSays(t *testing.T, when string, wants ...string) {
	t.Helper()
	told := strings.Join(strings.Fields(borte(t, "check")), " ")
	for _, want := range append(wants, "fine Every part of Borte runs.", "fine WireGuard listens on UDP port 51820.") {
		if !regexp.MustCompile(want).MatchString(told) {
			t.Errorf("%s, borte check does not say %q: %s", when, want, tail(told))
		}
	}
}

// rootWatches has root watch on a terminal while the admin's laptop, which
// bring brings, switches its tunnel on.
func rootWatches(t *testing.T, bring func() *phone) *phone {
	t.Helper()
	c := types(t, "check")
	c.until("Watching for two minutes; Ctrl+C ends it.")
	p := bring()
	p.calls()
	c.until(adminName + "'s admin device   its tunnel is on")
	c.answer("\x03") // Ctrl+C
	c.done()
	return p
}

// addsAGuest adds a device in front of root, as docs/INSTALL.md has it: its app
// scans the code on the terminal, its tunnel comes on, and root hears so.
// Then it goes again.
func (s *site) addsAGuest(t *testing.T, roots string) {
	t.Helper()
	c := types(t, "device", "add")
	conf, err := qrcode.ReadTerminal(c.until("Enter: done, it is scanned."))
	if err != nil {
		t.Fatalf("the code on root's terminal: %v", err)
	}
	c.answer("")
	c.until("Waiting for it (Enter: go on without waiting)")
	guest := s.bring(t, "guest", string(conf), roots)
	guest.calls()
	c.until("its tunnel is on\nDevice " + guest.addr.String() + " is connected.")
	c.done()
	checkSays(t, "with a guest", `a device `+regexp.QuoteMeta(guest.addr.String())+` its tunnel is on; it has no person yet`)
	borte(t, "device", "revoke", guest.addr.String())

	// One that never comes is not waited for longer than root likes.
	c = types(t, "device", "add")
	c.until("Enter: done, it is scanned.")
	c.answer("")
	at := match(t, c.until("Waiting for it"), `Device (\S+) is enrolled`)
	c.until("go on without waiting)")
	c.answer("")
	if told := c.done(); !strings.Contains(told, "It is not connected yet") {
		t.Errorf("without its device, borte device add ends with: %s", tail(told))
	}
	borte(t, "device", "revoke", at)
}
