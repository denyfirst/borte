package places

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/denyfirst/borte/internal/ceiling"
)

// Where is where a place is: one protocol, one network (a single address
// is a network of one) and its ports, sorted, with ranges that touch
// joined.
type Where struct {
	Proto   ceiling.Proto
	Network netip.Prefix
	Ports   []ceiling.PortRange
}

const (
	// MaxPorts matches the ceiling's limit for one rule.
	MaxPorts = 64
	// MaxTyped bounds what "Where it is" takes.
	MaxTyped = 160
)

// ErrWhere is returned for a "Where it is" that names no place. Its text,
// after the colon, says what to type instead.
var ErrWhere = errors.New("not where a place can be")

func refuse(say string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrWhere, fmt.Sprintf(say, a...))
}

// Say is the sentence an error from this package carries for the person,
// after its kind.
func Say(err error) string {
	_, say, _ := strings.Cut(err.Error(), ": ")
	return say
}

// ParseWhere reads "Where it is" as a person types it: an address or a
// network, a colon, and one or more ports or ranges, then "/udp" for UDP
// (TCP otherwise). An IPv6 address or network goes in brackets:
//
//	10.20.1.20:445
//	10.20.2.0/24:22
//	10.20.1.40:80, 443
//	10.20.0.53:53/udp
//	[2001:db8::10]:8000-8100
//
// The network must be written as it starts, the ports in any order. It
// refuses what Borte never opens: loopback, link-local, multicast,
// reserved and address-translation ranges, and cloud metadata endpoints.
func ParseWhere(typed string) (Where, error) {
	s := strings.TrimSpace(typed)
	if s == "" {
		return Where{}, refuse("Type where the place is, as 10.20.1.20:445.")
	}
	if len(s) > MaxTyped {
		return Where{}, refuse("That is longer than any place's address.")
	}
	w := Where{Proto: ceiling.TCP}
	switch lower := strings.ToLower(s); {
	case strings.HasSuffix(lower, "/udp"):
		w.Proto, s = ceiling.UDP, s[:len(s)-len("/udp")]
	case strings.HasSuffix(lower, "/tcp"):
		s = s[:len(s)-len("/tcp")]
	}
	var host, ports string
	if rest, ok := strings.CutPrefix(s, "["); ok {
		var found bool
		if host, ports, found = strings.Cut(rest, "]:"); !found {
			return Where{}, refuse("After an IPv6 address in brackets comes a colon and the port, as [2001:db8::10]:443.")
		}
	} else {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return Where{}, refuse("Add the port after a colon, as 10.20.1.20:445.")
		}
		host, ports = s[:i], s[i+1:]
		if strings.Contains(host, ":") {
			return Where{}, refuse("Write an IPv6 address in brackets, as [2001:db8::10]:443.")
		}
	}
	network, err := parseNetwork(strings.TrimSpace(host))
	if err != nil {
		return Where{}, err
	}
	w.Network = network
	if w.Ports, err = parsePorts(ports); err != nil {
		return Where{}, err
	}
	return w, nil
}

func parseNetwork(host string) (netip.Prefix, error) {
	var network netip.Prefix
	if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return netip.Prefix{}, refuse("That is not an address or a network, such as 10.20.1.20 or 10.20.2.0/24.")
		}
		network = p
	} else {
		a, err := netip.ParseAddr(host)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, refuse("That is not an address or a network, such as 10.20.1.20 or 10.20.2.0/24.")
		}
		network = netip.PrefixFrom(a, a.BitLen())
	}
	if network.Addr().Is4In6() {
		return netip.Prefix{}, refuse("Write an IPv4 address as IPv4, as 10.20.1.20.")
	}
	if network.Masked() != network {
		return netip.Prefix{}, refuse("%s is not where a network starts: did you mean %s?", network, network.Masked())
	}
	if ceiling.Refused(network) {
		return netip.Prefix{}, refuse("Borte never opens loopback, link-local, multicast or reserved addresses, or a cloud's metadata address.")
	}
	return network, nil
}

func parsePorts(list string) ([]ceiling.PortRange, error) {
	items := strings.Split(strings.ReplaceAll(list, " ", ""), ",")
	if len(items) > MaxPorts {
		return nil, refuse("A place has at most %d ports or ranges.", MaxPorts)
	}
	ports := make([]ceiling.PortRange, 0, len(items))
	for _, item := range items {
		first, last, isRange := strings.Cut(item, "-")
		r := ceiling.PortRange{}
		var ok bool
		if r.First, ok = port(first); !ok {
			return nil, refuse("A port is a number from 1 to 65535, as 445.")
		}
		r.Last = r.First
		if isRange {
			if r.Last, ok = port(last); !ok || r.Last <= r.First {
				return nil, refuse("A range of ports is low-high, as 8000-8100.")
			}
		}
		ports = append(ports, r)
	}
	return ceiling.MergePorts(ports), nil
}

func port(s string) (uint16, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
		return 0, false
	}
	return uint16(n), true // #nosec G115 -- ParseUint with bit size 16 bounds n.
}

// valid reports whether w is exactly what ParseWhere returns.
func (w Where) valid() bool {
	n := w.Network
	if w.Proto != ceiling.TCP && w.Proto != ceiling.UDP || ceiling.Refused(n) || n.Masked() != n || n.Addr().Zone() != "" ||
		len(w.Ports) == 0 || len(w.Ports) > MaxPorts {
		return false
	}
	for i, r := range w.Ports {
		if r.First == 0 || r.Last < r.First || i > 0 && uint32(r.First) <= uint32(w.Ports[i-1].Last)+1 {
			return false
		}
	}
	return true
}

// Single reports whether the place is one address.
func (w Where) Single() bool { return w.Network.IsSingleIP() }

// Host is the address, or the network when it is more than one.
func (w Where) Host() string {
	if w.Single() {
		return w.Network.Addr().String()
	}
	return w.Network.String()
}

// String says where a place is, as the pages show it: "10.20.1.20 · TCP 445".
func (w Where) String() string {
	return w.Host() + " · " + w.Service()
}

// Service says what a place takes, its protocol and ports: "TCP 445".
func (w Where) Service() string {
	return protoName(w.Proto) + " " + portList(w.Ports, "and", 0)
}

// Same reports whether two places are in one place.
func (w Where) Same(o Where) bool {
	return w.Proto == o.Proto && w.Network == o.Network && slices.Equal(w.Ports, o.Ports)
}

// What a page says after Outside, before the line Widen gives.
const (
	IfNeeded = ". If it should be reached, root runs this on the gate:"
	NobodyIn = ", so nobody reaches it. To open it again, root runs this on the gate:"
)

// Outside says why the ceiling does not cover w, in one sentence without its
// full stop, or "" when it does. Only rules whose network holds the whole of
// w's count, as in ceiling.Covers, which decides.
func Outside(c *ceiling.Ceiling, w Where) string {
	if c.Covers(w.Proto, w.Network, w.Ports) {
		return ""
	}
	holding := around(c, w)
	if len(holding) == 0 {
		return "Outside the ceiling: root allowed nothing at " + w.Host()
	}
	on := " there"
	if nets := ceiling.Networks(holding); len(nets) == 1 {
		on = " on " + nets[0].String()
	}
	var allowed []ceiling.PortRange
	var others []string
	for _, r := range holding {
		if r.Proto == w.Proto {
			allowed = append(allowed, r.Ports...)
		} else if p := protoName(r.Proto); !slices.Contains(others, p) {
			others = append(others, p)
		}
	}
	if len(allowed) == 0 {
		return "Outside the ceiling: root allowed only " + strings.Join(others, " and ") + on + ", not " + protoName(w.Proto)
	}
	missing := ceiling.MissingPorts(w.Ports, allowed)
	if len(missing) == 0 {
		return "Outside the ceiling"
	}
	return "Outside the ceiling: root allowed " + protoName(w.Proto) + " " + portList(ceiling.MergePorts(allowed), "and", 10) + on +
		", not " + portList(missing, "or", 10)
}

// around are c's rules whose network holds the whole of w's.
func around(c *ceiling.Ceiling, w Where) []ceiling.Rule {
	return slices.DeleteFunc(c.Rules(), func(r ceiling.Rule) bool { return !ceiling.In(w.Network, r.Network) })
}

// Widen is the command that has the ceiling cover w and nothing beside it, for
// root to run on the gate, or "" when it covers w already. It holds what w
// says in digits and dots, never what somebody typed.
func Widen(c *ceiling.Ceiling, w Where) string {
	if !w.valid() || c.Covers(w.Proto, w.Network, w.Ports) {
		return ""
	}
	var allowed []ceiling.PortRange
	for _, r := range around(c, w) {
		if r.Proto == w.Proto {
			allowed = append(allowed, r.Ports...)
		}
	}
	var ports []string
	for _, r := range ceiling.MissingPorts(w.Ports, allowed) {
		ports = append(ports, r.String())
	}
	return `sudo borte ceiling --add "` + w.Host() + " " + w.Proto.String() + " " + strings.Join(ports, ",") + `"`
}

// RuleText is a line of the ceiling in words: "10.30.0.0/24 TCP 443 and 5432".
// Past most ports or ranges it says how many more.
func RuleText(r ceiling.Rule, most int) string {
	return Where{Network: r.Network}.Host() + " " + protoName(r.Proto) + " " + portList(r.Ports, "and", most)
}

// portList writes ports as a person reads them: "22", "22 and 80",
// "22, 80 and 443"; with "or" for what is missing. Past most items it says
// how many more.
func portList(ports []ceiling.PortRange, last string, most int) string {
	items := make([]string, 0, len(ports))
	for _, r := range ports {
		items = append(items, r.String())
	}
	if most > 0 && len(items) > most+1 { // "and 1 more" says less than the one port
		items = append(items[:most], strconv.Itoa(len(ports)-most)+" more")
	}
	if len(items) == 1 {
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " " + last + " " + items[len(items)-1]
}

// protoName is a protocol as the pages name it: TCP or UDP.
func protoName(p ceiling.Proto) string { return strings.ToUpper(p.String()) }

// Typed writes w the way ParseWhere reads it, in one canonical form:
// "10.20.1.20:445", "[2001:db8::10]:8000-8100", "10.20.0.53:53/udp".
func (w Where) Typed() string {
	host := w.Host()
	if w.Network.Addr().Is6() {
		host = "[" + host + "]"
	}
	items := make([]string, 0, len(w.Ports))
	for _, r := range w.Ports {
		items = append(items, r.String())
	}
	s := host + ":" + strings.Join(items, ",")
	if w.Proto == ceiling.UDP {
		s += "/udp"
	}
	return s
}
