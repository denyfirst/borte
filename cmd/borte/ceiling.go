package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/wgconf"
)

// parseCeiling reads what to put into the ceiling and what to take out.
func parseCeiling(args []string) (command, error) {
	c := command{name: cmdCeiling}
	fs := flag.NewFlagSet("borte ceiling", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	for name, into := range map[string]*[]ceiling.Rule{"add": &c.add, "remove": &c.remove} {
		fs.Func(name, "a network, or a network with a protocol and its ports", func(typed string) error {
			r, why := takeLine(typed)
			if why != "" {
				return errors.New(why)
			}
			*into = append(*into, r)
			return nil
		})
	}
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	if fs.NArg() != 0 {
		return command{}, fmt.Errorf("%w: unexpected argument %q. A network goes with its ports in one pair of quotes, such as --add \"10.20.3.7 tcp 5432\"", errUsage, fs.Arg(0))
	}
	return c, nil
}

// takeLine reads one line of the ceiling as root types it: a network or a
// single address, and perhaps a protocol and ports. Without those the line
// names no protocol. why says what is wrong with it.
func takeLine(typed string) (r ceiling.Rule, why string) {
	words := strings.Fields(typed)
	if len(words) == 0 {
		return r, "type a network, such as 10.30.0.0/24"
	}
	p, err := netip.ParsePrefix(words[0])
	if one, bad := netip.ParseAddr(words[0]); bad == nil {
		p, err = netip.PrefixFrom(one, one.BitLen()), nil
	}
	if err != nil {
		return r, strconv.Quote(words[0]) + " is neither an address nor a network, such as 10.30.0.0/24"
	}
	if p.Masked() != p {
		return r, "that network is written " + p.Masked().String() + ". Type it so if you mean all of it"
	}
	if len(words) == 1 {
		if _, err := install.ParseAllow(p.String() + " tcp 443"); err != nil {
			return r, notOpened(p, err)
		}
		return ceiling.Rule{Network: p}, ""
	}
	proto := strings.ToLower(words[1])
	if proto != "tcp" && proto != "udp" || len(words) == 2 {
		return r, "after the network comes tcp or udp, and then the ports, such as " + strconv.Quote(networkText(p)+" tcp 22,443")
	}
	ports, why := takePorts(strings.Join(words[2:], " "))
	if why != "" {
		return r, strings.TrimSuffix(why, ".")
	}
	if r, err = install.ParseAllow(p.String() + " " + proto + " " + ports); err != nil {
		return ceiling.Rule{}, notOpened(p, err)
	}
	return r, ""
}

func notOpened(p netip.Prefix, err error) string {
	return "Borte opens nothing in " + networkText(p) + ": " + strings.TrimPrefix(err.Error(), install.ErrAnswers.Error()+": ")
}

// lineText is a line of the ceiling as root types it, or its network alone
// when it names no protocol.
func lineText(r ceiling.Rule) string {
	if r.Proto == 0 {
		return networkText(r.Network)
	}
	return networkText(r.Network) + " " + r.Proto.String() + " " + portsText(r)
}

const seeCeiling = "See what is: " + "sudo borte ceiling"

// errHolds is a change that changes nothing.
var errHolds = errors.New("the ceiling is like that already: nothing changed")

// changeOf returns the ceiling was after remove and add, or why it cannot be
// so. block is where the devices are, and own are the server's addresses.
func changeOf(was, remove, add []ceiling.Rule, block netip.Prefix, own []netip.Addr) ([]ceiling.Rule, error) {
	next := was
	for _, r := range remove {
		var there bool
		if next, there = ceiling.Without(next, r); !there {
			return nil, errors.New(lineText(r) + " is not in the ceiling. " + seeCeiling)
		}
	}
	for _, r := range add {
		switch {
		case r.Network.Overlaps(block) && ceiling.In(block, r.Network) && r.Network != block:
			return nil, errors.New(block.String() + " in it is the tunnel's own, where the devices are. Name the networks beside it")
		case r.Network.Overlaps(block):
			return nil, errors.New(block.String() + " is the tunnel's own, where the devices are. Name another network")
		case r.Network.IsSingleIP() && slices.Contains(own, r.Network.Addr()):
			return nil, errors.New(networkText(r.Network) + " is this server itself. Borte opens nothing that runs on its own server")
		}
		if !covers(next, r) {
			next = ceiling.With(next, r)
		}
	}
	if len(next) == 0 {
		return nil, errors.New("that leaves nothing devices may reach. Add another network in the same command, with --add. To take Borte off this server: sudo borte remove")
	}
	if n := len(install.Routes(block, next)); n > wgconf.MaxAllowedIPs {
		return nil, fmt.Errorf("those would be %d networks, and a device's tunnel holds %d. Name the wider networks they lie in", n-1, wgconf.MaxAllowedIPs-1)
	}
	if _, err := limitOf(next); err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(ceiling.Compare(was, next), func(c ceiling.Change) bool { return c.Fate != ceiling.Kept }) {
		return nil, errHolds
	}
	return next, nil
}

// limitOf is the ceiling of rules, or why there is none like it.
func limitOf(rules []ceiling.Rule) (*ceiling.Ceiling, error) {
	text := "borte-ceiling v1\n"
	for _, r := range rules {
		text += "allow " + r.Network.String() + " " + r.Proto.String() + " " + portsText(r) + "\n"
	}
	c, err := ceiling.Parse([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("the ceiling has no room for that: %w. Name wider networks, or ranges of ports", err)
	}
	return c, nil
}

// covers reports whether rules let through all of r already.
func covers(rules []ceiling.Rule, r ceiling.Rule) bool {
	c, err := limitOf(rules)
	return err == nil && c.Covers(r.Proto, r.Network, r.Ports)
}

// shownRules are lines of the ceiling, each after what became of it.
func shownRules(changes []ceiling.Change, marks map[ceiling.Fate]string) string {
	width := 0
	for _, c := range changes {
		width = max(width, len(networkText(c.Network)))
	}
	out := ""
	for _, c := range changes {
		out += wrapped(fmt.Sprintf("%s%-*s   ", marks[c.Fate], width, networkText(c.Network)),
			strings.ToUpper(c.Proto.String())+" "+strings.ReplaceAll(portsText(c.Rule), ",", ", "))
	}
	return out
}

// ceilingShown is what `borte ceiling` says of the ceiling alone.
func ceilingShown(rules []ceiling.Rule) string {
	return "Devices may ever reach this. Admins open single places inside it, on the pages:\n\n" +
		shownRules(ceiling.Compare(rules, rules), map[ceiling.Fate]string{ceiling.Kept: "  "}) +
		"\nOnly root changes it, here. A network or a single server, such as 10.30.0.0/24:\n\n" +
		"  sudo borte ceiling --add 10.30.0.0/24\n" +
		"  sudo borte ceiling --remove 10.30.0.0/24\n"
}

// pagesAway is what a change costs. borted keeps the admins' sessions in its
// memory alone, and starts again.
const pagesAway = "The pages are away for a few seconds, and admins sign in again."

// changeShown is what a change makes of the ceiling, and which places it
// leaves outside, or nil when that is not known.
func changeShown(was, next []ceiling.Rule, left *rootwire.Outside) string {
	changes := ceiling.Compare(was, next)
	out := "Devices may ever reach, from now on:\n\n" +
		shownRules(changes, map[ceiling.Fate]string{ceiling.Kept: "         ", ceiling.Came: "  new    ", ceiling.Went: "  gone   "}) + "\n"
	const away = pagesAway + " Open connections wait, and go on."
	if left == nil {
		return out + wrapped("", "Places it leaves outside stay on the Places page, marked. Nobody reaches them any more, and what is open to them ends at once. "+pagesAway) + "\n"
	}
	if len(left.Places)+left.More != 0 {
		return out + leftShown(*left) + "\n"
	}
	if slices.ContainsFunc(changes, func(c ceiling.Change) bool { return c.Fate == ceiling.Came }) {
		return out + wrapped("", "This opens nothing by itself: an admin opens places there, on the pages. "+away) + "\n"
	}
	return out + wrapped("", away) + "\n"
}

// maxLeft is how many places left outside root reads one by one.
const maxLeft = 12

// leftShown names the places a change leaves outside the ceiling.
func leftShown(left rootwire.Outside) string {
	n := len(left.Places) + left.More
	they, them, stay := "Nobody reaches them any more, and what is open to them ends at once:", "places are", "They stay on the Places page, marked, and open again if the network comes back."
	if n == 1 {
		they, them, stay = "Nobody reaches it any more, and what is open to it ends at once:", "place is", "It stays on the Places page, marked, and opens again if the network comes back."
	}
	out := wrapped("", inWords(n)+" "+them+" outside it then. "+they) + "\n"
	shown := left.Places[:min(len(left.Places), maxLeft)]
	names, wheres := 0, 0
	for _, p := range shown {
		names, wheres = max(names, utf8.RuneCountInString(p.Name)), max(wheres, utf8.RuneCountInString(p.Where))
	}
	for _, p := range shown {
		people := "nobody now"
		if p.People > 0 {
			people = manyText(p.People, "person", "people")
		}
		if names+wheres+len("     ")+len(people)+5 > column { // too wide for one line
			out += wrapped("  ", p.Name) + wrapped("      ", p.Where+", "+people)
			continue
		}
		out += fmt.Sprintf("  %-*s   %-*s   %s\n", names, p.Name, wheres, p.Where, people)
	}
	if more := n - len(shown); more > 0 {
		out += "  and " + strconv.Itoa(more) + " more\n"
	}
	return out + "\n" + wrapped("", stay+" "+pagesAway)
}

func manyText(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}

// inWords is n at the beginning of a sentence.
func inWords(n int) string {
	words := []string{"No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"}
	if n < len(words) {
		return words[n]
	}
	return strconv.Itoa(n)
}

// agreedToChange asks whether to change it like that.
func (a *questioner) agreedToChange() (yes bool, err error) {
	return a.answered("Enter: change it.   Ctrl+C: leave it as it is. ")
}

// unsent are the networks a device added before sends nothing to, once the
// ceiling is next: sends is what it sends into the tunnel.
func unsent(sends []netip.Prefix, block netip.Prefix, next []ceiling.Rule) []netip.Prefix {
	return slices.DeleteFunc(install.Routes(block, next), func(p netip.Prefix) bool {
		return slices.ContainsFunc(sends, func(q netip.Prefix) bool { return ceiling.In(p, q) })
	})
}

// notSent is what root hears about the devices added until now: what a device
// sends into the tunnel stands in its own WireGuard app, where the gate
// changes nothing.
func notSent(w io.Writer, devices int, networks []netip.Prefix) string {
	if devices == 0 || len(networks) == 0 {
		return ""
	}
	names := make([]string, len(networks))
	for i, p := range networks {
		names[i] = networkText(p)
	}
	who := "The " + strconv.Itoa(devices) + " devices added until now do"
	if devices == 1 {
		who = "The device added until now does"
	}
	there := "there open on them all the same."
	if devices == 1 {
		there = "there open on it all the same."
	}
	under := strings.Repeat(" ", len("  "+look+"   "))
	return marked(w, look, who+" not send to "+anded(names)+". Web places "+there+
		" For a Direct place, edit the tunnel in the device's WireGuard app and add this to "+uncut("\"Allowed IPs\"")+":") +
		wrapped(under, strings.Join(names, ", ")) + wrapped(under, "Or remove the device on the pages and add it again.")
}

// askBare asks which services are meant at the networks c adds alone. What
// cannot be is said before the question, not after it.
func (a *questioner) askBare(c *command, was []ceiling.Rule, block netip.Prefix, own []netip.Addr) error {
	for _, r := range c.add {
		if r.Proto == 0 {
			r.Proto, r.Ports = ceiling.TCP, []ceiling.PortRange{{First: 443, Last: 443}}
		}
		if _, err := changeOf(was, c.remove, []ceiling.Rule{r}, block, own); err != nil && !errors.Is(err, errHolds) {
			return err
		}
	}
	ports, err := a.askServices("Which services there?", "")
	if err != nil {
		return err
	}
	for i, r := range c.add {
		if r.Proto != 0 {
			continue
		}
		if c.add[i], err = install.ParseAllow(r.Network.String() + " tcp " + ports); err != nil {
			return err // each half was tried on its own
		}
	}
	return nil
}
