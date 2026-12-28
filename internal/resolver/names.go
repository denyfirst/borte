// Package resolver is borted's DNS server inside the tunnel.
//
// It answers devices on the pages address, over UDP and TCP:
//   - the pages' name leads to the admin address for a device in the
//     admin-device set, and to the pages address for every other device;
//   - every name under the pages' name leads to the places address;
//   - names the host's own resolver would answer from the host itself, such
//     as its own name, "_gateway" or "localhost", have no address;
//   - every other name is passed on through borte-lookup, and its answer is
//     taken only if it answers the question and leads into none of the
//     gate's own addresses.
//
// Only the tunnel's address family is answered; a question for the other
// gets an empty answer. A query from outside the devices' block gets
// nothing, and no query or name is ever logged.
package resolver

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/dnswire"
	"github.com/denyfirst/borte/internal/pages"
)

// Names are the names and addresses the gate answers for itself.
type Names struct {
	Name   string       // the pages' name, such as gate.example.org
	Block  netip.Prefix // the devices' addresses; nobody else is answered
	Pages  netip.Addr   // where the pages' name leads for most devices
	Admin  netip.Addr   // where it leads for admin devices
	Places netip.Addr   // where every name under it leads
}

// ErrConfig is returned for names or a configuration that cannot be served.
var ErrConfig = errors.New("resolver: invalid configuration")

// Check refuses names that would answer wrongly: addresses outside the
// block or of another family, or two roles on one address.
func (n Names) Check() error {
	b := n.Block
	if !pages.ValidName(n.Name) || !b.IsValid() || b.Masked() != b {
		return ErrConfig
	}
	for _, a := range []netip.Addr{n.Pages, n.Admin, n.Places} {
		if !a.IsValid() || a.Zone() != "" || a.Is4In6() || a.Is4() != b.Addr().Is4() || !b.Contains(a) {
			return ErrConfig
		}
	}
	if n.Pages == n.Admin || n.Pages == n.Places || n.Admin == n.Places {
		return ErrConfig
	}
	return nil
}

// action is what to do with a device's query.
type action uint8

const (
	drop  action = iota // send nothing
	reply               // send the reply decide built
	own                 // send it too: it answers for one of the gate's own names
	pass                // pass the query on and send what comes back
)

// table is Names in the form decide compares against.
type table struct {
	Names
	name  string // the pages' name in small letters with its final dot
	under string // "." + name: the end of every name under it
}

func newTable(n Names) (table, error) {
	if err := n.Check(); err != nil {
		return table{}, err
	}
	name := n.Name + "."
	return table{Names: n, name: name, under: "." + name}, nil
}

// decide reads a device's query and says what to do with it. admin is
// whether the device asking is in the admin-device set.
func (t table) decide(msg []byte, admin bool) (action, dnswire.Query, []byte) {
	q, err := dnswire.Parse(msg)
	if err != nil {
		if r := dnswire.Refusal(q, err); r != nil {
			return reply, q, r
		}
		return drop, q, nil
	}
	name := dnswire.Lower(q.Question.Name)
	switch {
	case name == t.name && admin:
		return own, q, q.Answer(t.Admin)
	case name == t.name:
		return own, q, q.Answer(t.Pages)
	case strings.HasSuffix(name, t.under):
		return own, q, q.Answer(t.Places)
	case hostOwn(name) && addressQuestion(q.Question.Type):
		return reply, q, q.Answer(netip.Addr{})
	case !q.Recursion:
		// Without recursion a resolver answers from what it already
		// holds, which would tell one device what others asked for.
		return reply, q, q.Refuse()
	}
	return pass, q, nil
}

// hostOwn reports whether the host's resolver would answer name from the
// host itself rather than from DNS: a name of one label (the host's own
// name, "_gateway", "_outbound", or a short name from /etc/hosts), and
// names at or under "localhost" and "localdomain". name is in small letters
// with its final dot.
func hostOwn(name string) bool {
	if strings.Count(name, ".") <= 1 {
		return true
	}
	for _, zone := range []string{"localhost.", "localdomain."} {
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return true
		}
	}
	return false
}

// addressQuestion reports whether a question asks for addresses: the only
// kind the host's resolver makes up from the host itself.
func addressQuestion(t dnsmessage.Type) bool {
	return t == dnsmessage.TypeA || t == dnsmessage.TypeAAAA || t == dnsmessage.TypeALL
}
