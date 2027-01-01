package issuer

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/caa"
	"github.com/denyfirst/borte/internal/hostname"
)

// ErrNoDomain is a name in no domain that the internet knows.
var ErrNoDomain = errors.New("issuer: no name server has the domain")

// deSEC's name servers. A zone that names one of them is at deSEC.
var deSECServers = []string{"ns1.desec.io", "ns2.desec.org"}

// Place is where a record stands, or would.
type Place struct {
	Name string `json:"name"`
	// Zone is the zone Name lies in, "" when nobody has its domain, and
	// AtDeSEC whether that zone is at deSEC.
	Zone    string `json:"zone,omitempty"`
	AtDeSEC bool   `json:"at_desec,omitempty"`
}

// Look is what DNS says of the pages' name before a certificate is ordered:
// where its challenge record would go, and whom the domain lets issue.
type Look struct {
	// Home is the name itself, whose zone is such as example.org, and Servers
	// some of that zone's name servers, unless it is at deSEC: people know
	// where their DNS is kept by those.
	Home    Place    `json:"home"`
	Servers []string `json:"servers,omitempty"`
	// Record is where the challenge record goes, at the end of the CNAMEs
	// from _acme-challenge.<name>.
	Record Place `json:"record"`
	// CAA are the records a CA goes by for the name, and Rules where they
	// stand: at the name itself or the closest one above it that has any, or
	// where that one's CNAMEs lead.
	CAA   []caa.Record `json:"caa,omitempty"`
	Rules Place        `json:"rules,omitzero"`
}

// Fits reports whether l can be a look at name, with nothing in it that is not
// a name or a record: root's terminal shows them.
func (l Look) Fits(name string) bool {
	return l.Home.Name == name && l.Home.fits(true) && l.Record.fits(false) &&
		len(l.Servers) <= maxNamed && (len(l.Servers) == 0 || !l.Home.AtDeSEC) &&
		!slices.ContainsFunc(l.Servers, func(s string) bool { return !hostname.ValidRecord(s) }) &&
		(len(l.CAA) == 0) == (l.Rules == Place{}) && (len(l.CAA) == 0 || l.Rules.fits(true)) &&
		!slices.ContainsFunc(l.CAA, func(r caa.Record) bool { return !r.Valid() })
}

// fits reports whether p is a place. zoned is set where its zone is known.
func (p Place) fits(zoned bool) bool {
	if p.Zone == "" {
		return !zoned && !p.AtDeSEC && hostname.ValidRecord(p.Name)
	}
	_, in := hostname.Under(p.Name, p.Zone)
	return in && hostname.ValidRecord(p.Name) && hostname.ValidRecord(p.Zone)
}

// Look asks DNS about name, the pages' name.
//
// The host's resolvers say only which name servers a domain has. Everything in
// it comes from those: what root has just changed shows there first, and a
// resolver that is asked too early keeps "no such name" for as long as the
// domain says, which the order would then run into.
func (r *Resolvers) Look(ctx context.Context, name string) (Look, error) {
	if !hostname.Valid(name) {
		return Look{}, ErrNoDomain
	}
	w := walk{r: r, zones: make(map[string]zone)}
	home, err := w.zone(ctx, name)
	if err != nil {
		return Look{}, err
	}
	l := Look{Home: home.place(name), Servers: home.named()}
	last, in, err := w.end(ctx, "_acme-challenge."+name)
	if err != nil {
		return Look{}, err
	}
	l.Record = in.place(last)
	// A CA goes on up to the top-level domain itself. None is known to have a
	// CAA record, and nobody who sets up a gate could change it.
	for at := name; hostname.ValidRecord(at); _, at, _ = strings.Cut(at, ".") {
		last, in, err := w.end(ctx, at)
		if err != nil {
			return Look{}, err
		}
		if in.name == "" {
			continue // its CNAME leads nowhere
		}
		a, err := w.ask(ctx, in, last, caa.Type)
		if err != nil {
			return Look{}, err
		}
		if len(a.caa) > 0 {
			l.CAA, l.Rules = a.caa, in.place(last)
			break
		}
	}
	return l, nil
}

// Where returns where the challenge record of name goes, and some of the name
// servers of the zone it lies in, all from that zone's own servers.
func (r *Resolvers) Where(ctx context.Context, name string) (Place, []string, error) {
	w := walk{r: r, zones: make(map[string]zone)}
	last, in, err := w.end(ctx, "_acme-challenge."+name)
	if err != nil {
		return Place{}, nil, err
	}
	if in.name == "" {
		return Place{}, nil, ErrNoDomain
	}
	return in.place(last), in.named(), nil
}

// HasDeSEC reports whether domain is a zone of its own at deSEC.
func (r *Resolvers) HasDeSEC(ctx context.Context, domain string) (bool, error) {
	w := walk{r: r, zones: make(map[string]zone)}
	z, err := w.zone(ctx, domain)
	if errors.Is(err, ErrNoDomain) {
		return false, nil
	}
	return err == nil && z.name == domain && z.atDeSEC(), err
}

// zone is a zone and the names of its name servers.
type zone struct {
	name string
	ns   []string
}

func (z zone) atDeSEC() bool {
	return slices.ContainsFunc(z.ns, func(ns string) bool { return slices.Contains(deSECServers, ns) })
}

// maxNamed is how many of a zone's name servers a look names.
const maxNamed = 2

// named is the first of z's name servers by name, or none when z is at deSEC.
func (z zone) named() []string {
	if z.atDeSEC() {
		return nil
	}
	shown := slices.DeleteFunc(slices.Clone(z.ns), func(ns string) bool { return !hostname.ValidRecord(ns) })
	slices.Sort(shown)
	return shown[:min(maxNamed, len(shown))]
}

// place is name's, which lies in z.
func (z zone) place(name string) Place {
	return Place{Name: name, Zone: z.name, AtDeSEC: z.atDeSEC()}
}

// walk is one look at DNS, which finds each zone once.
type walk struct {
	r     *Resolvers
	zones map[string]zone             // the zone a name lies in
	at    map[string][]netip.AddrPort // the addresses of a zone's name servers
}

// zone returns the zone name lies in. It goes down from the domain, whose name
// servers the host's resolvers say, and asks each zone's own whether the next
// name down is a zone too.
func (w *walk) zone(ctx context.Context, name string) (zone, error) {
	var in zone
	labels := strings.Split(name, ".")
	for i := len(labels) - 2; i >= 0; i-- {
		at := strings.Join(labels[i:], ".")
		if known, ok := w.zones[at]; ok {
			in = known
			continue
		}
		var a answer
		var err error
		if in.name == "" {
			a, err = w.r.recursive(ctx, at, dnsmessage.TypeNS)
		} else {
			a, err = w.ask(ctx, in, at, dnsmessage.TypeNS)
		}
		if err != nil {
			return zone{}, err
		}
		if ns := slices.Concat(a.names, a.below); len(ns) > 0 {
			in = zone{name: at, ns: ns}
		}
		w.zones[at] = in
	}
	if in.name == "" {
		return zone{}, ErrNoDomain
	}
	return in, nil
}

// ask asks the name servers of in for name's records, in turn until one
// answers.
func (w *walk) ask(ctx context.Context, in zone, name string, typ dnsmessage.Type) (answer, error) {
	at, ok := w.at[in.name]
	if !ok {
		at = slices.Concat(w.r.addresses(ctx, in.ns)...)
		if w.at == nil {
			w.at = make(map[string][]netip.AddrPort)
		}
		w.at[in.name] = at
	}
	for _, server := range at {
		if ctx.Err() != nil {
			break
		}
		a, err := w.r.query(ctx, server, name, typ)
		if err == nil && (a.rcode == dnsmessage.RCodeSuccess || a.rcode == dnsmessage.RCodeNameError) {
			return a, nil
		}
	}
	return answer{}, errDNS
}

// end follows name's CNAMEs, as an order does, and returns the name at their
// end and the zone it lies in, none when nobody has its domain.
func (w *walk) end(ctx context.Context, name string) (last string, in zone, err error) {
	last, err = follow(ctx, func(ctx context.Context, at string) (string, error) {
		if in, err = w.zone(ctx, at); errors.Is(err, ErrNoDomain) {
			return "", nil
		} else if err != nil {
			return "", err
		}
		a, err := w.ask(ctx, in, at, dnsmessage.TypeCNAME)
		if err != nil {
			return "", err
		}
		return a.cname()
	}, name)
	return last, in, err
}
