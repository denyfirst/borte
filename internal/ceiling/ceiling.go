// Package ceiling reads and changes the file root writes at install, and later
// with `borte ceiling`: the networks, protocols and ports that devices may ever
// reach through Borte.
//
// The ceiling is the outer limit. `borte-netd` refuses every request that
// falls outside it, and nothing reachable from the web process can change
// it ([ADR 0002]). The format is small and strict so that what root reads
// is exactly what the kernel will enforce:
//
//	# Lines starting with # are comments.
//	borte-ceiling v1
//	allow 10.20.0.0/16 tcp 22,443,3389
//	allow 10.20.5.10/32 udp 53
//	allow fd20:1::/64 tcp 1-65535
//
// Each rule names one canonical network, one protocol and an ascending list
// of ports or port ranges. A network may never touch an address that is not
// a server: loopback, link-local, multicast, the unspecified and reserved
// ranges, address-translation ranges that could hide one of those, or a
// cloud platform's metadata endpoint.
//
// [ADR 0002]: https://github.com/denyfirst/borte/blob/main/docs/adr/0002-privilege-split-and-ceiling.md
package ceiling

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Proto is a transport protocol by its IP protocol number.
type Proto uint8

const (
	TCP Proto = 6
	UDP Proto = 17
)

func (p Proto) String() string {
	switch p {
	case TCP:
		return "tcp"
	case UDP:
		return "udp"
	}
	return "proto(" + strconv.Itoa(int(p)) + ")"
}

// PortRange is an inclusive range of ports; First equals Last for one port.
type PortRange struct {
	First, Last uint16
}

func (r PortRange) String() string {
	if r.First == r.Last {
		return strconv.Itoa(int(r.First))
	}
	return strconv.Itoa(int(r.First)) + "-" + strconv.Itoa(int(r.Last))
}

// Rule allows one network, one protocol and a set of ports.
type Rule struct {
	Network netip.Prefix
	Proto   Proto
	Ports   []PortRange // ascending, never overlapping
}

// Ceiling is a parsed, validated ceiling. The zero value allows nothing.
type Ceiling struct {
	rules []Rule
}

// Limits on what Parse reads.
const (
	MaxSize  = 64 << 10 // bytes in the file
	MaxRules = 256
	maxPorts = 64 // port items in one rule
)

const header = "borte-ceiling v1"

// ErrInvalid is wrapped by every error Parse returns.
var ErrInvalid = errors.New("invalid ceiling")

// Ranges no rule may touch: an address here is never a server, or it can
// hide one that is not. Kept in step with Keybash's target guard.
var refused = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Platform endpoints that sit inside ranges an organisation may really use,
// so the ranges above do not catch them. No rule may contain one.
var platformEndpoints = [...]netip.Addr{
	netip.MustParseAddr("100.100.100.200"),    // Alibaba Cloud metadata
	netip.MustParseAddr("168.63.129.16"),      // Azure platform (WireServer)
	netip.MustParseAddr("fd00:ec2::254"),      // AWS instance metadata, IPv6
	netip.MustParseAddr("fd20:ce::254"),       // Google Compute Engine metadata, IPv6-only VMs
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"), // Oracle Cloud instance metadata, IPv6
	netip.MustParseAddr("fd00:a9fe:a9fe::1"),  // Akamai (Linode) metadata, IPv6
}

// Refused reports whether a network touches an address no rule may hold.
func Refused(network netip.Prefix) bool {
	return !network.IsValid() || network.Addr().Is4In6() ||
		slices.ContainsFunc(refused[:], network.Overlaps) ||
		slices.ContainsFunc(platformEndpoints[:], network.Contains)
}

// Parse reads a ceiling file. It refuses anything that is not exactly the
// format above, and its errors name the line but never repeat its text.
func Parse(data []byte) (*Ceiling, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxSize)
	}
	for _, b := range data {
		if b != '\n' && (b < 0x20 || b > 0x7e) && b != '\t' {
			return nil, fmt.Errorf("%w: only printable ASCII, tabs and newlines are allowed", ErrInvalid)
		}
	}
	c := &Ceiling{}
	seenHeader := false
	for i, line := range strings.Split(string(data), "\n") {
		n := i + 1
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
		switch {
		case len(fields) == 0 || strings.HasPrefix(fields[0], "#"):
			continue
		case !seenHeader:
			if strings.Join(fields, " ") != header {
				return nil, fmt.Errorf("%w: line %d: the first rule line must be %q", ErrInvalid, n, header)
			}
			seenHeader = true
			continue
		}
		rule, err := parseRule(fields)
		if err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrInvalid, n, err)
		}
		if len(c.rules) == MaxRules {
			return nil, fmt.Errorf("%w: more than %d rules", ErrInvalid, MaxRules)
		}
		if slices.ContainsFunc(c.rules, func(r Rule) bool { return r.Network == rule.Network && r.Proto == rule.Proto }) {
			return nil, fmt.Errorf("%w: line %d: this network and protocol already have a rule", ErrInvalid, n)
		}
		c.rules = append(c.rules, rule)
	}
	if !seenHeader {
		return nil, fmt.Errorf("%w: no %q line", ErrInvalid, header)
	}
	return c, nil
}

func parseRule(fields []string) (Rule, error) {
	if len(fields) != 4 || fields[0] != "allow" {
		return Rule{}, errors.New(`a rule is "allow <network> <tcp|udp> <ports>"`)
	}
	network, err := netip.ParsePrefix(fields[1])
	if err != nil || network.String() != fields[1] || network.Masked() != network {
		return Rule{}, errors.New("the network must be canonical, such as 10.20.0.0/16 or 10.20.5.10/32")
	}
	if Refused(network) {
		return Rule{}, errors.New("the network touches loopback, link-local, multicast, reserved, translation or platform metadata addresses")
	}
	var proto Proto
	switch fields[2] {
	case "tcp":
		proto = TCP
	case "udp":
		proto = UDP
	default:
		return Rule{}, errors.New("the protocol must be tcp or udp")
	}
	ports, err := parsePorts(fields[3])
	if err != nil {
		return Rule{}, err
	}
	return Rule{Network: network, Proto: proto, Ports: ports}, nil
}

func parsePorts(list string) ([]PortRange, error) {
	items := strings.Split(list, ",")
	if len(items) > maxPorts {
		return nil, fmt.Errorf("more than %d port items in one rule", maxPorts)
	}
	ports := make([]PortRange, 0, len(items))
	for _, item := range items {
		first, last, isRange := strings.Cut(item, "-")
		r := PortRange{}
		var ok bool
		if r.First, ok = port(first); !ok {
			return nil, errors.New("a port is a number from 1 to 65535 without leading zeros")
		}
		r.Last = r.First
		if isRange {
			if r.Last, ok = port(last); !ok || r.Last <= r.First {
				return nil, errors.New("a port range is low-high with low below high")
			}
		}
		if len(ports) > 0 && r.First <= ports[len(ports)-1].Last {
			return nil, errors.New("ports must be ascending and must not overlap")
		}
		ports = append(ports, r)
	}
	return ports, nil
}

func port(s string) (uint16, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
		return 0, false
	}
	return uint16(n), true // #nosec G115 -- ParseUint with bit size 16 bounds n.
}

// Rules returns a copy of the rules in file order.
func (c *Ceiling) Rules() []Rule {
	if c == nil {
		return nil
	}
	out := make([]Rule, len(c.rules))
	for i, r := range c.rules {
		out[i] = Rule{Network: r.Network, Proto: r.Proto, Ports: slices.Clone(r.Ports)}
	}
	return out
}

// Allows reports whether one destination is inside the ceiling.
func (c *Ceiling) Allows(proto Proto, dst netip.AddrPort) bool {
	if c == nil {
		return false
	}
	addr := dst.Addr().Unmap()
	for _, r := range c.rules {
		if r.Proto == proto && r.Network.Contains(addr) && inPorts(r.Ports, dst.Port()) {
			return true
		}
	}
	return false
}

func inPorts(ports []PortRange, p uint16) bool {
	return slices.ContainsFunc(ports, func(r PortRange) bool { return r.First <= p && p <= r.Last })
}

// Covers reports whether every address of network and every port in ports is
// inside the ceiling for proto. Only rules whose network holds the whole of
// network count, so a request spread across two rules' networks is refused
// even where their union would cover it: the answer may be too strict, never
// too wide.
func (c *Ceiling) Covers(proto Proto, network netip.Prefix, ports []PortRange) bool {
	if c == nil || !network.IsValid() || network.Masked() != network || len(ports) == 0 {
		return false
	}
	var allowed []PortRange
	for _, r := range c.rules {
		if r.Proto == proto && r.Network.Bits() <= network.Bits() && r.Network.Contains(network.Addr()) {
			allowed = append(allowed, r.Ports...)
		}
	}
	allowed = merge(allowed)
	for _, want := range ports {
		if want.First == 0 || want.Last < want.First ||
			!slices.ContainsFunc(allowed, func(r PortRange) bool { return r.First <= want.First && want.Last <= r.Last }) {
			return false
		}
	}
	return true
}

// MergePorts returns ranges sorted, with those that overlap or touch joined,
// as Covers reads them. It leaves its argument as it was.
func MergePorts(ranges []PortRange) []PortRange { return merge(slices.Clone(ranges)) }

// merge sorts port ranges and joins those that overlap or touch.
func merge(ranges []PortRange) []PortRange {
	slices.SortFunc(ranges, func(a, b PortRange) int { return int(a.First) - int(b.First) })
	var out []PortRange
	for _, r := range ranges {
		if n := len(out); n > 0 && uint32(r.First) <= uint32(out[n-1].Last)+1 {
			out[n-1].Last = max(out[n-1].Last, r.Last)
			continue
		}
		out = append(out, r)
	}
	return out
}

// Overlaps reports whether any rule's network overlaps network, as the
// tunnel's own address block must never do.
func (c *Ceiling) Overlaps(network netip.Prefix) bool {
	return c != nil && slices.ContainsFunc(c.rules, func(r Rule) bool { return r.Network.Overlaps(network) })
}

// Marshal writes the ceiling in the canonical form Parse reads back.
func (c *Ceiling) Marshal() []byte {
	var b strings.Builder
	b.WriteString("# Borte ceiling: what devices may ever reach. Only root may change it.\n")
	b.WriteString(header + "\n")
	for _, r := range c.Rules() {
		items := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			items[i] = p.String()
		}
		fmt.Fprintf(&b, "allow %s %s %s\n", r.Network, r.Proto, strings.Join(items, ","))
	}
	return []byte(b.String())
}
