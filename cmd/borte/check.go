package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/rootwire"
)

const (
	// watchFor is how long borte check watches the devices.
	watchFor = 2 * time.Minute
	// lookEvery is how often it asks borted meanwhile. borted reads its
	// devices once in three seconds at most, whoever asks.
	lookEvery = 2 * time.Second
	// nameWithin bounds asking where the gate's name leads.
	nameWithin = 15 * time.Second
	// column is where a line of borte check breaks.
	column = 80
)

// lookout is what borte check looks at ([ADR 0017]). It changes nothing, and
// nothing leaves the server but the question where the gate's name leads, to
// the server's own resolvers.
//
// [ADR 0017]: https://github.com/denyfirst/borte/blob/main/docs/adr/0017-why-it-does-not-connect.md
type lookout struct {
	units   func() (string, error)                                       // what systemctl show says of Borte's units
	listens func() (int, error)                                          // the UDP port WireGuard listens on, or 0
	itself  func(name string) bool                                       // this server may answer for name without asking DNS
	leads   func(ctx context.Context, name string) ([]netip.Addr, error) // where DNS has name lead
	here    func() ([]netip.Addr, error)                                 // this server's own addresses
	stands  func() (holds, opens bool, err error)                        // whether Borte's firewall is in the kernel, and opens any place
	limit   func() ([]ceiling.Rule, error)                               // the ceiling
	clock   func() (set bool, err error)                                 // whether a time server sets this server's clock
	ufw     func(port int) (ufw, error)                                  // the server's own firewall, when that is ufw
	docker  func() bool                                                  // whether Docker runs here
	others  func() ([]stranger, error)                                   // programs the internet may reach here that are not Borte's
	ask     func(rootwire.Request) (rootwire.Reply, error)               // borted
	now     func() time.Time
	every   time.Duration // how often a watched device is looked at
}

// check says how the gate stands and how far each device gets, and with
// watching what changes in the next minutes, until ctx ends.
func (l lookout) check(ctx context.Context, w io.Writer, s install.Settings, watching bool) {
	fmt.Fprint(w, "\nThe gate\n")
	c := l.gate(ctx, w, s)
	if c == nil || len(c.Devices) == 0 {
		return
	}
	fmt.Fprint(w, "\nIts devices\n")
	names, addrs := 0, 0
	for _, d := range c.Devices {
		names, addrs = max(names, utf8.RuneCountInString(d.Called)), max(addrs, len(d.Addr.String()))
	}
	for _, d := range c.Devices {
		fmt.Fprintf(w, "  %-*s   %-*s   %s\n", names, d.Called, addrs, d.Addr, l.line(d))
	}
	if c.More > 0 {
		fmt.Fprintf(w, "  and %d more. The Devices page says of each why it does not connect.\n", c.More)
	}
	if watching {
		l.watch(ctx, w, s, c.Devices, names)
	}
}

// line is how far d gets, in one line.
func (l lookout) line(d rootwire.Checked) string {
	s := d.Say
	if d.At != 0 {
		s += " " + pages.Ago(time.Unix(d.At, 0), l.now())
	}
	if d.More != "" {
		s += "; " + d.More
	}
	return s
}

// What a line of the gate begins with: all is well there, it is worth a look,
// or it is no fault and only good to know.
const (
	fine = "fine"
	look = "look"
	also = "also"
)

// uncut is a command that stands on one line, so root can copy it: its
// spaces are none broken takes.
func uncut(command string) string { return strings.ReplaceAll(command, " ", "\u00a0") }

// broken is one line of the gate, broken where the terminal ends.
func broken(mark, text string) string { return wrapped("  "+mark+"   ", text) }

// gate says how the gate stands, and returns what borted knows of the
// devices, or nil when it does not answer.
func (l lookout) gate(ctx context.Context, w io.Writer, s install.Settings) *rootwire.Check {
	say := func(mark, text string) { fmt.Fprint(w, marked(w, mark, text)) }
	reply, err := l.ask(rootwire.Request{Verb: rootwire.DeviceCheck})
	c := reply.Check
	l.server(ctx, w, s, err == nil && c.Reached)
	defer l.strangers(w)
	if err != nil {
		say(look, "How far devices get is not known: "+err.Error())
		return nil
	}
	say(l.certificate(c.CertEnds))
	switch {
	case len(c.Devices) == 0 && c.More == 0:
		say(look, "No device is enrolled yet. Add the first admin: "+uncut("sudo borte admin add"))
	case !c.Reached:
		say(look, fmt.Sprintf("No device has ever reached the gate. Open UDP port %d in your provider's firewall, and in this server's own if it has one.", s.Port))
	case c.Last == 0:
		say(fine, "A device has reached the gate before.")
	default:
		say(fine, "A device last reached the gate "+pages.Ago(time.Unix(c.Last, 0), l.now())+".")
	}
	return c
}

const getCertificate = "sudo borte certificate --lets-encrypt"

// certificate says how the pages' certificate stands, which ends at ends.
func (l lookout) certificate(ends int64) (mark, text string) {
	at := time.Unix(ends, 0)
	switch day := at.Format("2 January 2006"); {
	case ends == 0:
		return look, "The pages have no certificate yet, so no browser opens them. Give them one: " + uncut(getCertificate)
	case !at.After(l.now()):
		return look, "The pages' certificate ended on " + day + ", so browsers warn of them. Give them a new one: " + uncut(getCertificate)
	default:
		return fine, "The pages' certificate is good until " + day + "."
	}
}

// name says where the name or address leads that devices reach the gate at.
func (l lookout) name(ctx context.Context, s install.Settings) (mark, text string) {
	here, err := l.here()
	if err != nil {
		return look, "This server does not say which addresses it has: " + err.Error()
	}
	elsewhere := fmt.Sprintf(" That is right only if a router there passes UDP port %d on to it.", s.Port)
	if a, err := netip.ParseAddr(s.Endpoint); err == nil {
		if slices.Contains(here, a) {
			return fine, "Devices call " + s.Endpoint + ", which is this server."
		}
		return look, "Devices call " + s.Endpoint + ", which is no address of this server." + elsewhere
	}
	if l.itself(s.Endpoint) {
		return look, "This server has " + s.Endpoint + " as its own name, so it cannot see where that leads for devices. Ask on another computer: " + uncut("nslookup "+s.Endpoint)
	}
	ctx, cancel := context.WithTimeout(ctx, nameWithin)
	defer cancel()
	addrs, err := l.leads(ctx, s.Endpoint)
	switch away := slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return slices.Contains(here, a) }); {
	case err != nil:
		return look, "Where " + s.Endpoint + " leads is not known: this server's DNS resolvers do not answer."
	case len(addrs) == 0:
		return look, s.Endpoint + " leads nowhere, so no device finds the gate. Give the name this server's address in its DNS."
	case len(away) > 0:
		return look, s.Endpoint + " leads to " + listed(away) + ", which is no address of this server." + elsewhere
	}
	return fine, s.Endpoint + " leads to this server, " + listed(addrs) + "."
}

func listed(addrs []netip.Addr) string {
	var out []string
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return anded(out)
}

// shownUnits are the units borte check looks at.
func shownUnits() []string { return slices.Concat(install.Units, install.Optional, install.Started) }

// notRunning reads what systemctl show said of the units, and returns those
// that should run and do not. borte-certd's sockets, the daily backup's timer
// and borte-notice's sockets run only when root's commands turned them on; the
// services those start run now and then, and only a failed one counts.
func notRunning(shown string) []string {
	type unit struct{ active, enabled string }
	of := map[string]unit{}
	for block := range strings.SplitSeq(strings.ReplaceAll(shown, "\r\n", "\n"), "\n\n") {
		said := map[string]string{}
		for line := range strings.Lines(block) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				said[k] = v
			}
		}
		of[said["Id"]] = unit{active: said["ActiveState"], enabled: said["UnitFileState"]}
	}
	var out []string
	for _, name := range shownUnits() {
		u, mayBeOff := of[name], slices.Contains(install.CertdSockets, name) || slices.Contains(install.Optional, name)
		switch {
		case u.active == "active" || u.active == "reloading":
		case slices.Contains(install.Started, name) && u.active != "failed":
		case mayBeOff && u.enabled != "enabled" && u.active != "failed":
		default:
			out = append(out, name)
		}
	}
	return out
}

// ownName reports whether own, a host's own name, or hosts, its /etc/hosts,
// has name.
func ownName(name, own, hosts string) bool {
	if strings.EqualFold(name, own) {
		return true
	}
	for line := range strings.Lines(hosts) {
		line, _, _ = strings.Cut(line, "#")
		if f := strings.Fields(line); len(f) > 1 && slices.ContainsFunc(f[1:], func(n string) bool { return strings.EqualFold(n, name) }) {
			return true
		}
	}
	return false
}

// watch says for watchFor, or until ctx ends, whenever a device gets further
// or less far than it did. width is the longest of the devices' names.
func (l lookout) watch(ctx context.Context, w io.Writer, s install.Settings, devices []rootwire.Checked, width int) {
	fmt.Fprint(w, "\nSwitch the tunnel on, on a device. Watching for two minutes; Ctrl+C ends it.\n")
	ctx, cancel := context.WithTimeout(ctx, watchFor)
	defer cancel()
	// How long ago something was changes with the clock alone.
	far := func(d rootwire.Checked) string { return d.Say + ";" + d.More }
	was := map[netip.Addr]string{}
	for _, d := range devices {
		was[d.Addr] = far(d)
	}
	changed, silent := false, false
	for l.rest(ctx) {
		at := l.now().Format("15:04:05")
		reply, err := l.ask(rootwire.Request{Verb: rootwire.DeviceCheck})
		if err != nil {
			if !silent {
				fmt.Fprintf(w, "  %s  borted does not answer\n", at)
			}
			silent = true
			continue
		}
		silent = false
		for _, d := range reply.Check.Devices {
			if was[d.Addr] == far(d) {
				continue
			}
			was[d.Addr], changed = far(d), true
			fmt.Fprintf(w, "  %s  %-*s   %s\n", at, width, d.Called, l.line(d))
		}
	}
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		fmt.Fprintln(w)
	case changed:
		fmt.Fprint(w, "The two minutes are over.\n")
	default:
		fmt.Fprintf(w, "Nothing changed in two minutes. On the device, is the tunnel on, and is its Endpoint\n%s? Try another network too, such as a phone's mobile data.\n",
			net.JoinHostPort(s.Endpoint, strconv.Itoa(s.Port)))
	}
}

// rest waits until the next look, and reports false once ctx ended.
func (l lookout) rest(ctx context.Context) bool {
	next := time.NewTimer(l.every)
	defer next.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-next.C:
		return true
	}
}

// arrives waits until the device at addr, which called names, is connected,
// or ctx ends, and says each step it takes and how it ended.
func (l lookout) arrives(ctx context.Context, w io.Writer, s install.Settings, addr netip.Addr, called string, admin bool) (connected bool) {
	fmt.Fprint(w, "\n"+painted(w, strong, "Switch the tunnel on, on that device.")+" On a phone, turn Wi-Fi off first, so\n"+
		"it comes in from the internet.\n"+indented+question(w, "Waiting for it. Enter: go on without waiting.")+"\n")
	var last *rootwire.Checked
	var ends int64
	var err error
	calls := false
	for {
		var reply rootwire.Reply
		if reply, err = l.ask(rootwire.Request{Verb: rootwire.DeviceCheck, Device: addr}); err == nil {
			ends = reply.Check.CertEnds
			// borted knows it once it has read borte-netd's devices again.
			if len(reply.Check.Devices) == 1 {
				last = &reply.Check.Devices[0]
			}
		}
		if err == nil && last != nil && last.Calls && !last.On && !calls {
			calls = true
			fmt.Fprint(w, indented+painted(w, faint, "it calls the gate")+"\n")
		}
		if err == nil && last != nil && last.On {
			fmt.Fprint(w, indented+painted(w, faint, "its tunnel is on")+"\n"+painted(w, good, called+" is connected."))
			if admin {
				if ends == 0 {
					const left = "What is left is the pages' certificate."
					fmt.Fprint(w, "\n\n"+strings.Replace(wrapped("", left+" Without one, browsers refuse the pages. Get it, and that device opens https://"+s.Name+":"), left, painted(w, strong, left), 1))
					fmt.Fprintf(w, "\n    %s\n", painted(w, strong, getCertificate))
					return true
				}
				fmt.Fprintf(w, " Now open https://%s on it.", s.Name)
			}
			fmt.Fprintln(w)
			return true
		}
		if !l.rest(ctx) {
			break
		}
	}
	switch {
	case err != nil:
		fmt.Fprintf(w, "Whether it is connected is not known: %v\n", err)
	case last != nil:
		fmt.Fprintf(w, "It is not connected yet: %s. To see what stops it: sudo borte check\n", l.line(*last))
	default:
		fmt.Fprint(w, "It is not connected yet. To see what stops it: sudo borte check\n")
	}
	return false
}
