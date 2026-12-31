package main

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/wireguard"
)

// server says how the server under the gate stands: Borte's own parts, and
// what is not Borte's and may still stop it ([ADR 0020]). reached says that a
// device got here before, so the way in is open.
//
// [ADR 0020]: https://github.com/denyfirst/borte/blob/main/docs/adr/0020-the-first-ten-minutes.md
func (l lookout) server(ctx context.Context, w io.Writer, s install.Settings, reached bool) {
	say := func(mark, text string) { fmt.Fprint(w, marked(w, mark, text)) }
	if shown, err := l.units(); err != nil {
		say(look, "systemd does not say which parts of Borte run: "+err.Error())
	} else if off := notRunning(shown); len(off) == 0 {
		say(fine, everyPart)
	} else {
		for _, u := range off {
			say(look, u+" does not run. See why: "+uncut("journalctl -b -u "+strings.TrimSuffix(u, ".service")))
		}
	}

	switch port, err := l.listens(); {
	case err != nil:
		say(look, "The kernel does not say where WireGuard listens: "+err.Error())
	case port == 0:
		say(look, "WireGuard does not listen: the tunnel is not up. See why: "+uncut("journalctl -b -u borte-netd"))
	case port != s.Port:
		say(look, fmt.Sprintf("WireGuard listens on UDP port %d, and devices call port %d.", port, s.Port))
	default:
		say(fine, fmt.Sprintf("WireGuard listens on UDP port %d. Of Borte, the internet can reach nothing else.", port))
	}

	say(l.wall())
	say(l.name(ctx, s))

	switch set, err := l.clock(); {
	case err != nil:
		say(look, "Whether this server's clock is right is not known: "+err.Error())
	case set:
		say(fine, "This server's clock is set by a time server.")
	default:
		say(look, "No time server sets this server's clock. Once it is off, no code is right. Have one set it: "+uncut("sudo timedatectl set-ntp true"))
	}

	switch u, err := l.ufw(s.Port); {
	case err != nil:
		say(look, "What this server's own firewall, ufw, lets through is not known: "+err.Error())
	case u.on:
		if !u.calls && !reached {
			say(look, "This server's own firewall, ufw, is on and keeps the port closed. Open it: "+uncut(fmt.Sprintf("sudo ufw allow %d/udp", s.Port)))
		}
		if !u.pages {
			say(look, "ufw keeps devices from the pages. Let them in from the tunnel, where Borte's own firewall decides: "+uncut("sudo ufw allow in on "+wireguard.Interface))
		}
		if !u.places {
			say(look, "ufw stops what the gate passes on to places. Let that through: "+uncut("sudo ufw route allow in on "+wireguard.Interface))
		}
	}
	if l.docker() {
		say(look, dockerHere)
	}
}

const everyPart = "Every part of Borte runs."

// dockerHere is why Borte does not belong beside Docker.
const dockerHere = "Docker runs on this server. It usually stops what a gate passes on: web places would open, but not SSH, remote desktops or files. Borte belongs on a server without it."

// wall says whether Borte's firewall stands in the kernel, and holds devices
// to the ceiling.
func (l lookout) wall() (mark, text string) {
	const again = "sudo systemctl restart borte-netd"
	holds, opens, err := l.stands()
	if err != nil {
		return look, "The kernel does not say whether Borte's firewall stands: " + err.Error()
	}
	if !holds {
		return look, "Borte's firewall does not stand, so nothing holds devices back. Start it anew: " + uncut(again)
	}
	rules, err := l.limit()
	if err != nil {
		return look, "The ceiling cannot be read: " + err.Error()
	}
	var networks []string
	for _, r := range rules {
		if n := networkText(r.Network); !slices.Contains(networks, n) {
			networks = append(networks, n)
		}
	}
	text = "The firewall holds devices to "
	switch n := len(networks); {
	case n == 0: // the ceiling's reader refuses it
		return look, "The ceiling is empty, so devices reach no place."
	case n > 3:
		text += strconv.Itoa(n) + " networks and servers"
	case n > 1:
		text += strings.Join(networks[:n-1], ", ") + " and " + networks[n-1]
	default:
		text += networks[0]
	}
	if !opens {
		text += " and opens nothing there yet"
	}
	return fine, text + "."
}

// strangers says which programs that are not Borte's the internet may reach on
// this server.
func (l lookout) strangers(w io.Writer) {
	const most = 4
	all, err := l.others()
	if err != nil || len(all) == 0 {
		return // only good to know, so not worth a line that it is not known
	}
	var parts []string
	for _, p := range all[:min(len(all), most)] {
		ports := make([]string, len(p.ports))
		for i, port := range p.ports {
			ports[i] = strconv.Itoa(int(port))
		}
		if len(ports) > most {
			ports = append(ports[:most], "others")
		}
		text := p.called + " on "
		if len(parts) == 0 {
			text = p.called + " answers on TCP port "
		}
		parts = append(parts, text+anded(ports))
	}
	if n := len(all) - most; n > 0 {
		parts = append(parts, strconv.Itoa(n)+" more")
	}
	text := anded(parts) + ". They are not Borte's. Let only those reach them who have to."
	if len(all) == 1 {
		text = parts[0] + ". That is not Borte's. Let only your own address reach it."
	}
	fmt.Fprint(w, marked(w, also, text))
}

func anded(words []string) string {
	if n := len(words); n > 1 {
		return strings.Join(words[:n-1], ", ") + " and " + words[n-1]
	}
	return words[0]
}

// ufw is what the server's own firewall, when it is ufw, does to a gate.
type ufw struct {
	on     bool
	calls  bool // devices' calls from the internet get in
	pages  bool // devices reach the gate itself through the tunnel
	places bool // what the gate passes on from the tunnel gets through
}

// readUFW reads ufw's own files: whether it is on (ufw.conf), what it does with
// what no rule names (/etc/default/ufw), and the rules root gave it (user.rules
// and user6.rules, as iptables takes them).
func readUFW(conf, defaults, rules string, port int) ufw {
	said := func(file, key string) string {
		value := ""
		for line := range strings.Lines(file) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(k) == key {
				value = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
			}
		}
		return value
	}
	u := ufw{on: said(conf, "ENABLED") == "yes"}
	in := said(defaults, "DEFAULT_INPUT_POLICY") == "accept"
	u.calls, u.pages, u.places = in, in, said(defaults, "DEFAULT_FORWARD_POLICY") == "accept"
	for line := range strings.Lines(rules) {
		chain, rule, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "-A "), " ")
		of := flagsOf(rule)
		if of["-j"] != "ACCEPT" {
			continue
		}
		tunnel := of["-i"] == wireguard.Interface
		switch strings.Replace(chain, "ufw6-", "ufw-", 1) {
		case "ufw-user-input":
			u.pages = u.pages || tunnel
			// Open to some addresses alone is closed to a phone on its way.
			u.calls = u.calls || of["-i"] == "" && of["-s"] == "" && (of["-p"] == "" || of["-p"] == "udp") &&
				holdsPort(cmp.Or(of["--dport"], of["--dports"]), port)
		case "ufw-user-forward":
			u.places = u.places || tunnel
		}
	}
	return u
}

// flagsOf reads one rule of iptables as its flags with the word after each.
func flagsOf(rule string) map[string]string {
	of := map[string]string{}
	words := strings.Fields(rule)
	for i := range len(words) - 1 {
		if strings.HasPrefix(words[i], "-") {
			of[words[i]] = words[i+1]
		}
	}
	return of
}

// holdsPort reports whether port is among ports as iptables writes them:
// "51820", "51820:51830", "53,51820". None named is every port.
func holdsPort(ports string, port int) bool {
	if ports == "" {
		return true
	}
	for one := range strings.SplitSeq(ports, ",") {
		from, to, ranged := strings.Cut(one, ":")
		if !ranged {
			to = from
		}
		first, err1 := strconv.Atoi(from)
		last, err2 := strconv.Atoi(to)
		if err1 == nil && err2 == nil && first <= port && port <= last {
			return true
		}
	}
	return false
}

// listener is one TCP port something listens on.
type listener struct {
	at    netip.AddrPort
	inode string // the socket's, as /proc has it everywhere
}

// listening reads the kernel's /proc/net/tcp or tcp6 for what listens.
func listening(table string) (out []listener) {
	const listens = "0A"
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != listens {
			continue
		}
		host, port, _ := strings.Cut(f[1], ":")
		raw, err := hex.DecodeString(host)
		n, bad := strconv.ParseUint(port, 16, 16)
		if err != nil || bad != nil || len(raw)%4 != 0 {
			continue
		}
		for word := range slices.Chunk(raw, 4) { // each in the machine's order, which is little-endian wherever Borte runs
			slices.Reverse(word)
		}
		if addr, ok := netip.AddrFromSlice(raw); ok {
			out = append(out, listener{netip.AddrPortFrom(addr.Unmap(), uint16(n)), f[9]})
		}
	}
	return out
}

// stranger is a program that is not Borte's, with the ports it listens on.
type stranger struct {
	called string
	ports  []uint16
}

// strangersAmong are the programs among all that the internet may reach: at
// every address of the server's, or at one the internet knows. holder names
// who holds a socket, as that program calls itself.
func strangersAmong(all []listener, holder map[string]string) (out []stranger) {
	for _, l := range all {
		if !l.at.Addr().IsUnspecified() && !known(l.at.Addr()) {
			continue
		}
		called := plainName(holder[l.inode])
		if l.at.Port() == 22 {
			called = "SSH" // held by systemd on some systems, and by sshd on others
		}
		i := slices.IndexFunc(out, func(s stranger) bool { return s.called == called })
		if i < 0 {
			i, out = len(out), append(out, stranger{called: called})
		}
		if !slices.Contains(out[i].ports, l.at.Port()) {
			out[i].ports = append(out[i].ports, l.at.Port())
		}
	}
	for _, s := range out {
		slices.Sort(s.ports)
	}
	slices.SortFunc(out, func(a, b stranger) int { return cmp.Compare(a.ports[0], b.ports[0]) })
	return out
}

// plainName is a program's name when it is one. Any user may call their
// program anything, and root's terminal takes no orders from it.
func plainName(s string) string {
	if s == "" || strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r))
	}) {
		return "a program"
	}
	return s
}

// setsClock reports whether a time server sets the kernel's clock, from the
// status adjtimex gives.
func setsClock(status int32) bool {
	const unsynchronised = 0x40 // STA_UNSYNC
	return status&unsynchronised == 0
}

// offerable are the networks among routes, each with its interface, that
// install offers: private IPv4 networks that are not Docker's own, not this
// server alone, and in no other.
func offerable(routes []route) (out []netip.Prefix) {
	private := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10")}
	for _, r := range routes {
		if dockers(r.dev) || r.to.IsSingleIP() || ceiling.Refused(r.to) ||
			!slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Bits() <= r.to.Bits() && p.Contains(r.to.Addr()) }) {
			continue
		}
		out = append(out, r.to)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return ceiling.Widest(out)
}

// dockers reports whether dev is one of the bridges Docker makes: docker0, or
// br- with the twelve digits of a network's number.
func dockers(dev string) bool {
	number, ok := strings.CutPrefix(dev, "br-")
	_, err := hex.DecodeString(number)
	return dev == "docker0" || ok && err == nil && len(number) == 12
}

// route is one way the kernel knows.
type route struct {
	to  netip.Prefix
	dev string
}

// routesOf reads the kernel's /proc/net/route: IPv4 ways that are up and lead
// somewhere, without the default one.
func routesOf(table string) (out []route) {
	const up, reject = 0x1, 0x200
	word := func(s string) (netip.Addr, bool) {
		raw, err := hex.DecodeString(s)
		if err != nil || len(raw) != 4 {
			return netip.Addr{}, false
		}
		slices.Reverse(raw)
		return netip.AddrFromSlice(raw)
	}
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		to, ok1 := word(f[1])
		mask, ok2 := word(f[7])
		flags, err := strconv.ParseUint(f[3], 16, 16)
		if !ok1 || !ok2 || err != nil || flags&up == 0 || flags&reject != 0 {
			continue
		}
		bits := 0
		for _, b := range mask.AsSlice() {
			for ; b&0x80 != 0; b <<= 1 {
				bits++
			}
		}
		if p := netip.PrefixFrom(to, bits); bits != 0 && p.Masked() == p {
			out = append(out, route{p, f[0]})
		}
	}
	return out
}
