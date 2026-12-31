package main

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/inside"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/wgconf"
)

// questioner puts to root what `borte install` was not told ([ADR 0020]). It
// changes nothing: it fills in the command, and root sees it whole before
// anything is set up.
//
// [ADR 0020]: https://github.com/denyfirst/borte/blob/main/docs/adr/0020-the-first-ten-minutes.md
type questioner struct {
	w io.Writer
	// line returns the next line root types. Its error ends the command.
	line func() (string, error)
	here surroundings
	name string // the pages' name when its flag gave it, so it is not asked
}

// surroundings is what the server knows of itself.
type surroundings struct {
	addrs    []netip.Addr        // its own addresses
	leaves   netip.Addr          // the one it leaves for the internet by, or none
	networks []netip.Prefix      // the private networks it reaches by itself
	taken    func(port int) bool // whether a program has this UDP port
	// leads says how the endpoint stands, as borte check does.
	leads func(endpoint string, port int) (mark, text string)
}

const (
	usualPort = 51820
	// maxOffered bounds the networks install offers. With more than these
	// the server is a router, and which of them devices are to reach is
	// nothing Enter should answer.
	maxOffered = 8
	// indented is where the text of a question stands.
	indented = "   "
	// maxTyped is how many networks fit in a device's tunnel beside the gate's
	// own.
	maxTyped = wgconf.MaxAllowedIPs - 1
)

// usualPorts are the ports install offers, and what they are for.
var usualPorts = []struct {
	ports []uint16
	what  string
}{
	{[]uint16{22}, "SSH"},
	{[]uint16{80, 443}, "web apps"},
	{[]uint16{8080, 8443}, "web apps on their other usual ports"},
	{[]uint16{445}, "Windows file sharing"},
	{[]uint16{3389}, "remote desktops"},
}

// missing names install's flags that were not given and are needed.
func (c command) missing() (flags []string) {
	if c.endpoint == "" {
		flags = append(flags, "--endpoint")
	}
	if c.pagesName == "" {
		flags = append(flags, "--name")
	}
	if len(c.allow) == 0 {
		flags = append(flags, "--allow")
	}
	return flags
}

// needed says what each of missing's flags is.
var needed = map[string]string{
	"--endpoint": "the name or address devices reach this gate at",
	"--name":     "the pages' name inside the tunnel, such as gate.example.org",
	"--allow":    "what devices may reach",
}

// underPages says why devices cannot find the gate at endpoint when the pages
// are at name, or nothing. With the tunnel on, the gate answers for every name
// under the pages' name (ADR 0008), its own public one among them.
func underPages(endpoint, name string) string {
	if endpoint == "" || name == "" {
		return ""
	}
	if _, under := hostname.Under(strings.ToLower(strings.TrimSuffix(endpoint, ".")), name); !under {
		return ""
	}
	return "Devices find this server at " + endpoint + ". With the tunnel on, Borte answers for every name under the pages' name, and they would lose it."
}

// wrapped is text broken where the terminal ends. first begins its first line,
// and the others begin under it. A command root may copy stays whole (uncut).
func wrapped(first, text string) string {
	rest := strings.Repeat(" ", utf8.RuneCountInString(first))
	out, line, bare := "", first, true
	for word := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == ' ' || r == '\n' }) {
		word = strings.ReplaceAll(word, "\u00a0", " ")
		switch {
		case bare:
			line += word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > column:
			out, line = out+line+"\n", rest+word
		default:
			line += " " + word
		}
		bare = false
	}
	return out + line + "\n"
}

func (a *questioner) say(text string) { fmt.Fprint(a.w, wrapped(indented, text)) }

// asked puts prompt to root until take takes what they typed. take returns
// why it does not.
func (a *questioner) asked(prompt string, take func(typed string) (why string)) error {
	for {
		fmt.Fprint(a.w, indented+question(a.w, prompt)+" ")
		typed, err := a.line()
		if err != nil {
			fmt.Fprintln(a.w)
			return err
		}
		why := take(strings.TrimSpace(typed))
		if why == "" {
			return nil
		}
		a.say(why)
	}
}

// install asks for everything c lacks until root says yes to the whole.
func (a *questioner) install(c *command) error {
	missing := c.missing()
	count := [...]string{"One question", "Two questions", "Three questions"}[len(missing)-1]
	fmt.Fprintf(a.w, "\n%s, and Borte sets up the gate. Nothing changes on this server\nuntil you have seen it all and said yes.\n", count)
	if !slices.Contains(missing, "--name") {
		a.name = c.pagesName
	}
	usual := !c.portGiven
	if usual {
		c.port = a.free()
	}
	for {
		for i, flag := range missing {
			fmt.Fprint(a.w, "\n"+painted(a.w, strong, strconv.Itoa(i+1)+". "))
			ask := map[string]func(*command) error{"--endpoint": a.askEndpoint, "--name": a.askName, "--allow": a.askCeiling}[flag]
			if err := ask(c); err != nil {
				return err
			}
		}
		a.summary(c, usual)
		yes, err := a.agreed()
		if err != nil || yes {
			return err
		}
	}
}

// free is the first UDP port from the usual one on that no program has.
func (a *questioner) free() int {
	for port := usualPort; port < usualPort+100; port++ {
		if !a.here.taken(port) {
			return port
		}
	}
	return usualPort // refused later, and told why
}

// askEndpoint asks where devices find the server.
func (a *questioner) askEndpoint(c *command) error {
	fmt.Fprintln(a.w, painted(a.w, strong, "Where do devices find this server?"))
	a.say("The address the internet knows it by, or a name that leads there.")
	offered, prompt := c.endpoint, "The address or name:"
	if offered != "" {
		prompt = "Enter: " + offered + ", as before. Or type another:"
	} else if public := a.here.public(); public.IsValid() {
		offered = public.String()
		prompt = "Enter: " + offered + ", which this server has. Or type another:"
	} else if own := a.here.private(); len(own) == 1 {
		a.say("This server has only the address " + own[0].String() + ", which the internet does not know. Your provider's page shows the one it does, or your router's.")
	} else if len(own) > 1 {
		a.say("This server has only the addresses " + listed(own) + ", which the internet does not know. Your provider's page shows the one it does, or your router's.")
	}
	err := a.asked(prompt, func(typed string) string {
		if typed == "" {
			typed = offered
		}
		took, why := takeEndpoint(typed)
		if why == "" {
			why = underPages(took, a.name)
		}
		if why == "" {
			c.endpoint = took
		}
		return why
	})
	if err != nil {
		return err
	}
	if mark, text := a.here.leads(c.endpoint, c.port); mark == look {
		a.say(text)
	}
	return nil
}

// takeEndpoint reads the name or address devices reach the gate at, or says
// why it is none.
func takeEndpoint(typed string) (endpoint, why string) {
	if typed == "" {
		return "", "Type the address or the name."
	}
	if addr, err := netip.ParseAddr(typed); err == nil {
		if !install.PlainEndpoint(typed) {
			return "", "No device reaches a server at " + addr.String() + "."
		}
		return addr.String(), ""
	}
	if strings.ContainsAny(typed, "/:") {
		return "", "Only the name itself, without https:// or a port."
	}
	name := strings.ToLower(strings.TrimSuffix(typed, "."))
	if !hostname.Valid(name) {
		return "", "That is neither an address nor a whole name, such as vpn.example.org."
	}
	return name, ""
}

// public is the address to offer: the one the server leaves for the internet
// by, or else another the internet knows. An IPv6 one is offered only where
// there is no IPv4 at all: a phone may have IPv4 alone.
func (s surroundings) public() netip.Addr {
	candidates := append([]netip.Addr{s.leaves}, s.addrs...)
	has4 := slices.ContainsFunc(s.addrs, func(a netip.Addr) bool { return a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() })
	for _, a := range candidates {
		if a.IsValid() && a.Is4() == has4 && known(a) {
			return a
		}
	}
	return netip.Addr{}
}

// documentation are the networks set aside for examples (RFC 5737, RFC 3849).
// The internet has none of them, so the way to one is the way out.
var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
}

// leavesFor is the address a server leaves for the internet by. from is the one
// it takes to reach far, or none. A server that is itself on one of those
// networks, as a test server can be, does not go out for that one.
func leavesFor(from func(far netip.Addr) netip.Addr) netip.Addr {
	for _, n := range documentation {
		if at := from(n.Addr().Next()); at.IsGlobalUnicast() && !n.Contains(at) {
			return at
		}
	}
	return netip.Addr{}
}

// known reports whether the internet knows an address like a.
func known(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !slices.ContainsFunc(inside.Networks(), func(p netip.Prefix) bool { return p.Contains(a) })
}

// private are the addresses to name when the internet knows none of them.
func (s surroundings) private() (out []netip.Addr) {
	for _, a := range s.addrs {
		if a.Is4() && a.IsGlobalUnicast() && len(out) < maxOffered {
			out = append(out, a)
		}
	}
	return out
}

// askName asks for the pages' name.
func (a *questioner) askName(c *command) error {
	fmt.Fprintln(a.w, painted(a.w, strong, "What name do the pages get?"))
	a.say("People open it in their browser once the tunnel is on. Take a name under a domain of yours, such as gate.example.org. It opens only inside the tunnel.")
	before, prompt := c.pagesName, "The name:"
	if before != "" {
		prompt = "Enter: " + before + ", as before. Or type another:"
	}
	return a.asked(prompt, func(typed string) string {
		if typed == "" && before != "" {
			typed = before
		}
		name := strings.ToLower(strings.TrimSuffix(typed, "."))
		if strings.ContainsAny(name, "/:") {
			return "Only the name itself, without https:// or a port."
		}
		if !hostname.Valid(name) {
			return "That is not a whole name, such as gate.example.org."
		}
		if why := underPages(c.endpoint, name); why != "" {
			return why
		}
		c.pagesName = name
		return ""
	})
}

// askCeiling asks for the outer limit: networks, and then services.
func (a *questioner) askCeiling(c *command) error {
	fmt.Fprintln(a.w, painted(a.w, strong, "What may devices ever reach?"))
	a.say("This is the outer limit. On the pages, admins open single places inside it, and nobody gets past it, not with a stolen admin's account either.")
	var networks []netip.Prefix
	offered, prompt := a.offered(c.allow)
	if err := a.asked(prompt, func(typed string) (why string) {
		if typed == "" && len(offered) != 0 {
			networks = offered
			return ""
		}
		networks, why = a.takeNetworks(typed)
		return why
	}); err != nil {
		return err
	}

	before := ""
	if len(c.allow) != 0 {
		before = portsText(c.allow[0])
	}
	ports, err := a.askServices("And which services there?", before)
	if err != nil {
		return err
	}
	c.allow = nil
	for _, n := range networks {
		rule, err := install.ParseAllow(n.String() + " tcp " + ports)
		if err != nil {
			return err // each half was tried on its own
		}
		c.allow = append(c.allow, rule)
	}
	return nil
}

// askServices asks which ports devices may ever reach on a network, and returns
// them as the ceiling writes them. before are those root chose the last time.
func (a *questioner) askServices(title, before string) (ports string, err error) {
	fmt.Fprintf(a.w, "\n%s%s\n", indented, painted(a.w, strong, title))
	a.say("This opens nothing yet: admins choose later who opens what.")
	var usual []uint16
	for _, u := range usualPorts {
		usual = append(usual, u.ports...)
		fmt.Fprintf(a.w, "%s  %-11s %s\n", indented, strings.Trim(fmt.Sprint(u.ports), "[]"), u.what)
	}
	offer, prompt := strings.Trim(fmt.Sprint(usual), "[]"), "Enter: all of these. Or type only the ports you want, such as 22 443:"
	if before != "" {
		offer = strings.ReplaceAll(before, ",", " ")
		prompt = "Enter: " + offer + ", as before. Or type the ports:"
	}
	err = a.asked(prompt, func(typed string) (why string) {
		if typed == "" {
			typed = offer
		}
		ports, why = takePorts(typed)
		return why
	})
	return ports, err
}

// offered says which networks the server is on, and returns what Enter takes
// and the prompt that says so. before are the rules root chose the last time.
func (a *questioner) offered(before []ceiling.Rule) (networks []netip.Prefix, prompt string) {
	or := " Or type others, or a single server's address:"
	if len(before) != 0 {
		var names []string
		for _, r := range before {
			networks, names = append(networks, r.Network), append(names, networkText(r.Network))
		}
		if len(names) == 1 {
			return networks, "Enter: " + names[0] + ", as before." + or
		}
		return networks, "Enter: the " + strconv.Itoa(len(names)) + " as before." + or
	}
	switch n := len(a.here.networks); {
	case n == 0:
		a.say("Borte sees no private network that this server is on.")
		return nil, "A network such as 10.20.0.0/16, or a single server's address:"
	case n > maxOffered:
		a.say("This server is on " + strconv.Itoa(n) + " networks. Type those that people need.")
		return nil, "Networks such as 10.20.0.0/16, or single servers' addresses:"
	case n == 1:
		a.say("This server is on one network, " + a.here.networks[0].String() + ".")
		return a.here.networks, "Enter: that one." + or
	default:
		a.say("This server is on " + map[bool]string{true: "two", false: strconv.Itoa(n)}[n == 2] + " networks:")
		for _, p := range a.here.networks {
			fmt.Fprintln(a.w, indented+"  "+p.String())
		}
		return a.here.networks, "Enter: " + map[bool]string{true: "both", false: "all of them"}[n == 2] + "." + or
	}
}

// apart cuts what root typed at spaces and commas.
func apart(typed string) []string {
	return strings.FieldsFunc(typed, func(r rune) bool { return unicode.IsSpace(r) || r == ',' })
}

// takeNetworks reads networks and single addresses, or says why they are none.
// One that lies in another goes with it.
func (a *questioner) takeNetworks(typed string) (networks []netip.Prefix, why string) {
	for _, word := range apart(typed) {
		p, err := netip.ParsePrefix(word)
		if one, bad := netip.ParseAddr(word); bad == nil {
			p, err = netip.PrefixFrom(one, one.BitLen()), nil
		}
		switch {
		case err != nil:
			return nil, strconv.Quote(word) + " is neither an address nor a network, such as 10.20.0.0/16. A name does not do here."
		case !p.Addr().Is4():
			return nil, "Devices get IPv4 addresses, so what they reach has to have one too."
		case p.Masked() != p:
			return nil, "That network is written " + p.Masked().String() + ". Type it so if you mean all of it."
		case p.IsSingleIP() && slices.Contains(a.here.addrs, p.Addr()):
			return nil, "That is this server itself. Borte opens nothing that runs on its own server."
		}
		if _, err := install.ParseAllow(p.String() + " tcp 443"); err != nil {
			return nil, "Borte opens nothing in " + networkText(p) + ": " + strings.TrimPrefix(err.Error(), install.ErrAnswers.Error()+": ") + "."
		}
		networks = append(networks, p)
	}
	if len(networks) == 0 {
		return nil, "Type a network, or a single server's address."
	}
	networks = ceiling.Widest(networks)
	if len(networks) > maxTyped {
		return nil, fmt.Sprintf("Those are %d, and a device's tunnel holds %d. Type the wider networks they lie in.", len(networks), maxTyped)
	}
	return networks, ""
}

// takePorts reads ports and ranges of them, and returns them as the ceiling
// writes them, or says why they are none.
func takePorts(typed string) (ports, why string) {
	type span struct{ first, last uint16 }
	var spans []span
	port := func(s string) (uint16, bool) {
		n, err := strconv.ParseUint(s, 10, 16)
		return uint16(n), err == nil && n != 0
	}
	for _, word := range apart(typed) {
		from, to, ranged := strings.Cut(word, "-")
		if !ranged {
			to = from
		}
		first, ok1 := port(from)
		last, ok2 := port(to)
		if !ok1 || !ok2 || last < first {
			return "", strconv.Quote(word) + " is not a port. A port is a number from 1 to 65535."
		}
		spans = append(spans, span{first, last})
	}
	if len(spans) == 0 {
		return "", "Type at least one port."
	}
	slices.SortFunc(spans, func(a, b span) int { return int(a.first) - int(b.first) })
	joined := spans[:1]
	for _, s := range spans[1:] {
		if end := &joined[len(joined)-1]; s.first <= end.last {
			end.last = max(end.last, s.last)
		} else {
			joined = append(joined, s)
		}
	}
	words := make([]string, len(joined))
	for i, s := range joined {
		words[i] = ceiling.PortRange{First: s.first, Last: s.last}.String()
	}
	ports = strings.Join(words, ",")
	if _, err := install.ParseAllow("10.20.0.0/16 tcp " + ports); err != nil {
		return "", "Those are too many: a line of the limit holds 64 ports or ranges, such as 8000-8100."
	}
	return ports, ""
}

// networkText is a network as people write it: a single address alone.
func networkText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// allowText is one line of the ceiling as people read it.
func allowText(r ceiling.Rule) string {
	return networkText(r.Network) + ", " + strings.ToUpper(r.Proto.String()) + " " + strings.ReplaceAll(portsText(r), ",", ", ")
}

// summary shows the whole of what will be set up. usual says that the port was
// Borte's to choose.
func (a *questioner) summary(c *command, usual bool) {
	port := ", UDP port " + strconv.Itoa(c.port)
	if usual && c.port != usualPort {
		port += " (" + strconv.Itoa(usualPort) + " is taken here)"
	}
	fmt.Fprint(a.w, "\n"+painted(a.w, strong, "Borte will be set up like this:")+"\n\n")
	fmt.Fprint(a.w, valued(a.w, "  Devices call             ", c.endpoint+port))
	fmt.Fprint(a.w, valued(a.w, "  The pages' name          ", c.pagesName))
	if c.block.IsValid() {
		fmt.Fprint(a.w, valued(a.w, "  Devices' addresses       ", c.block.String()))
	}
	first := "  Devices may ever reach   "
	for _, r := range c.allow {
		fmt.Fprint(a.w, valued(a.w, first, allowText(r)))
		first = strings.Repeat(" ", len(first))
	}
	fmt.Fprintln(a.w)
}

// agreed asks whether to set it up like that.
func (a *questioner) agreed() (yes bool, err error) {
	return a.answered("Enter: set it up.   Type no to answer again: ")
}

// answered puts prompt to root until they say yes, as with Enter, or no.
func (a *questioner) answered(prompt string) (yes bool, err error) {
	for {
		fmt.Fprint(a.w, question(a.w, prompt))
		typed, err := a.line()
		if err != nil {
			fmt.Fprintln(a.w)
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "", "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

// errNotTold is why install does not ask: nobody would answer.
func errNotTold(flags []string) error {
	return errors.New(flags[0] + " is needed: " + needed[flags[0]] + ". On a terminal, borte install asks for it")
}

// portsText is a rule's ports as the ceiling writes them.
func portsText(r ceiling.Rule) string {
	ports := make([]string, len(r.Ports))
	for i, p := range r.Ports {
		ports[i] = p.String()
	}
	return strings.Join(ports, ",")
}
