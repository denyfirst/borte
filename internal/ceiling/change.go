package ceiling

import (
	"net/netip"
	"slices"
)

// With returns rules with r in them too: its ports join those the rules have
// for its network and protocol already. It leaves rules as they were.
func With(rules []Rule, r Rule) []Rule {
	out := slices.Clone(rules)
	if i := find(out, r); i >= 0 {
		out[i].Ports = MergePorts(slices.Concat(out[i].Ports, r.Ports))
		return out
	}
	return append(out, Rule{Network: r.Network, Proto: r.Proto, Ports: MergePorts(r.Ports)})
}

// Without returns rules without r: its ports on its very network, or, when r
// names no protocol, all that network's lines. there says whether the rules had
// the whole of r; if not, nothing is taken out. It leaves rules as they were.
func Without(rules []Rule, r Rule) (out []Rule, there bool) {
	out = slices.Clone(rules)
	if r.Proto == 0 {
		out = slices.DeleteFunc(out, func(o Rule) bool { return o.Network == r.Network })
		return out, len(out) != len(rules)
	}
	i := find(out, r)
	if i < 0 || len(MissingPorts(r.Ports, out[i].Ports)) != 0 {
		return out, false
	}
	if out[i].Ports = MissingPorts(out[i].Ports, r.Ports); len(out[i].Ports) == 0 {
		out = slices.Delete(out, i, i+1)
	}
	return out, true
}

// find is the place of the rule for r's network and protocol, or -1.
func find(rules []Rule, r Rule) int {
	return slices.IndexFunc(rules, func(o Rule) bool { return o.Network == r.Network && o.Proto == r.Proto })
}

// Fate is what became of a line between two ceilings.
type Fate int

const (
	Kept Fate = iota
	Came
	Went
)

// Change is a line, or the ports of one that shared a fate.
type Change struct {
	Rule
	Fate Fate
}

// Compare says what became of each line of was in is, and which came. The
// lines was has go first, in its order; one whose ports alone changed is told
// in parts.
func Compare(was, is []Rule) (out []Change) {
	put := func(r Rule, ports []PortRange, f Fate) {
		if len(ports) != 0 {
			out = append(out, Change{Rule{Network: r.Network, Proto: r.Proto, Ports: ports}, f})
		}
	}
	for _, w := range was {
		var now []PortRange
		if i := find(is, w); i >= 0 {
			now = is[i].Ports
		}
		went := MissingPorts(w.Ports, now)
		put(w, MissingPorts(w.Ports, went), Kept)
		put(w, MissingPorts(now, w.Ports), Came)
		put(w, went, Went)
	}
	for _, r := range is {
		if find(was, r) < 0 {
			put(r, r.Ports, Came)
		}
	}
	return out
}

// MissingPorts returns the parts of want that no range of have holds, in
// ascending order and joined.
func MissingPorts(want, have []PortRange) []PortRange {
	var out []PortRange
	have = MergePorts(have)
	for _, w := range MergePorts(want) {
		first := uint32(w.First)
		for _, h := range have {
			if uint32(h.Last) < first || uint32(h.First) > uint32(w.Last) {
				continue
			}
			if uint32(h.First) > first {
				out = append(out, PortRange{First: uint16(first), Last: h.First - 1}) // #nosec G115 -- first is a port here.
			}
			first = uint32(h.Last) + 1
			if first > uint32(w.Last) {
				break
			}
		}
		if first <= uint32(w.Last) {
			out = append(out, PortRange{First: uint16(first), Last: w.Last}) // #nosec G115 -- first <= w.Last, a port.
		}
	}
	return out
}

// Networks are the networks of rules, each once, in their order.
func Networks(rules []Rule) (out []netip.Prefix) {
	for _, r := range rules {
		if !slices.Contains(out, r.Network) {
			out = append(out, r.Network)
		}
	}
	return out
}

// Widest are networks without those that lie in another, each once, in their
// order.
func Widest(networks []netip.Prefix) (out []netip.Prefix) {
	for i, p := range networks {
		wider := func(q netip.Prefix) bool { return q.Bits() < p.Bits() && q.Contains(p.Addr()) }
		if !slices.ContainsFunc(networks, wider) && !slices.Contains(networks[:i], p) {
			out = append(out, p)
		}
	}
	return out
}

// In reports whether the whole of p lies in q.
func In(p, q netip.Prefix) bool { return q.Bits() <= p.Bits() && q.Contains(p.Addr()) }
