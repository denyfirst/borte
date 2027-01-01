package issuer

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/caa"
	"github.com/denyfirst/borte/internal/dnswire"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/lookup"
)

// DNS is what an order asks of DNS. *Resolvers is the gate's.
type DNS interface {
	// CNAME returns where name's CNAME leads, or "" when it has none.
	CNAME(ctx context.Context, name string) (string, error)
	// Servers returns, for each name server of zone, its addresses.
	Servers(ctx context.Context, zone string) ([][]netip.AddrPort, error)
	// TXT returns the TXT values server itself holds at name.
	TXT(ctx context.Context, server netip.AddrPort, name string) ([]string, error)
	// Where returns where the challenge record of the pages' name goes, at the
	// end of its CNAMEs, and some of the name servers it is kept at.
	Where(ctx context.Context, name string) (Place, []string, error)
}

// Bounds.
const (
	// MaxCNAMEs is the most CNAMEs followed from _acme-challenge.<name>.
	MaxCNAMEs = 8
	// maxServers bounds the name servers of a zone asked.
	maxServers = 8
	// maxAddrs bounds the addresses of one name server asked.
	maxAddrs = 4
	// tryTimeout bounds one question to one server.
	tryTimeout = 3 * time.Second
)

var errDNS = errors.New("issuer: DNS did not answer")

// Resolvers asks the host's resolvers what an order needs to know, and a
// zone's own name servers whether they hold the record yet.
type Resolvers struct {
	upstreams []netip.AddrPort
	ask       func(ctx context.Context, server netip.AddrPort, q dnswire.Query, tcp bool) ([]byte, error)
}

// NewResolvers returns Resolvers that ask upstreams, the host's resolvers,
// in turn.
func NewResolvers(upstreams []netip.AddrPort) (*Resolvers, error) {
	if len(upstreams) == 0 || !slicesAll(upstreams, lookup.ValidUpstream) {
		return nil, errDNS
	}
	return &Resolvers{upstreams: slices.Clone(upstreams), ask: lookup.Ask}, nil
}

func slicesAll[T any](s []T, ok func(T) bool) bool {
	return !slices.ContainsFunc(s, func(v T) bool { return !ok(v) })
}

// answer is what was read of a DNS answer: its code, and the records in
// its answer section for the name asked, of the type asked.
type answer struct {
	rcode  dnsmessage.RCode
	names  []string     // CNAME or NS targets, small letters, no final dot
	addrs  []netip.Addr // A or AAAA
	values []string     // TXT, each record's strings joined
	caa    []caa.Record
	below  []string // the name servers of the name asked, from a server that has only the zone above it
}

// cname is the one CNAME in a, or "".
func (a answer) cname() (string, error) {
	switch len(a.names) {
	case 0:
		return "", nil
	case 1:
		return a.names[0], nil
	}
	return "", errDNS // a name has one CNAME at most
}

// question builds the query for name and typ.
func question(name string, typ dnsmessage.Type) (dnswire.Query, error) {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return dnswire.Query{}, err
	}
	return dnswire.Query{
		Question:    dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET},
		HasQuestion: true,
		EDNS:        true,
		UDPSize:     dnswire.MaxUDP,
	}, nil
}

// query asks server for name's records of type typ, over UDP and again
// over TCP when the answer was cut.
func (r *Resolvers) query(ctx context.Context, server netip.AddrPort, name string, typ dnsmessage.Type) (answer, error) {
	q, err := question(name, typ)
	if err != nil {
		return answer{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	resp, err := r.ask(ctx, server, q, false)
	if err == nil && truncated(resp) {
		resp, err = r.ask(ctx, server, q, true)
	}
	if err != nil {
		return answer{}, err
	}
	return readAnswer(resp, q.Question)
}

func truncated(resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	return err == nil && h.Truncated
}

// readAnswer reads resp, the answer to q: its code, and the records in its
// answer section owned by q's name, of q's type and class. Anything else
// in it is passed over.
func readAnswer(resp []byte, q dnsmessage.Question) (answer, error) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || !h.Response || h.Truncated {
		return answer{}, errDNS
	}
	got, err := p.Question()
	if err != nil || got.Type != q.Type || got.Class != q.Class || !dnswire.SameName(got.Name, q.Name) {
		return answer{}, errDNS
	}
	if err := p.SkipAllQuestions(); err != nil {
		return answer{}, errDNS
	}
	a := answer{rcode: h.RCode}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return a, a.referred(&p, q)
		}
		if err != nil {
			return answer{}, errDNS
		}
		if rh.Type != q.Type || rh.Class != dnsmessage.ClassINET || !dnswire.SameName(rh.Name, q.Name) {
			if err := p.SkipAnswer(); err != nil {
				return answer{}, errDNS
			}
			continue
		}
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return answer{}, errDNS
			}
			a.names = append(a.names, plain(r.CNAME))
		case dnsmessage.TypeNS:
			r, err := p.NSResource()
			if err != nil {
				return answer{}, errDNS
			}
			a.names = append(a.names, plain(r.NS))
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return answer{}, errDNS
			}
			a.addrs = append(a.addrs, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return answer{}, errDNS
			}
			a.addrs = append(a.addrs, netip.AddrFrom16(r.AAAA))
		case dnsmessage.TypeTXT:
			r, err := p.TXTResource()
			if err != nil {
				return answer{}, errDNS
			}
			a.values = append(a.values, strings.Join(r.TXT, ""))
		case caa.Type:
			r, err := p.UnknownResource()
			if err != nil {
				return answer{}, errDNS
			}
			c, err := caa.Parse(r.Data)
			if err != nil {
				return answer{}, errDNS
			}
			a.caa = append(a.caa, c)
		default:
			if err := p.SkipAnswer(); err != nil {
				return answer{}, errDNS
			}
		}
	}
}

// referred reads the authority section when name servers were asked for: a
// server that has only the zone above says there who has the name itself.
func (a *answer) referred(p *dnsmessage.Parser, q dnsmessage.Question) error {
	for q.Type == dnsmessage.TypeNS && len(a.names) == 0 {
		rh, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return errDNS
		}
		if rh.Type != dnsmessage.TypeNS || rh.Class != dnsmessage.ClassINET || !dnswire.SameName(rh.Name, q.Name) {
			if err := p.SkipAuthority(); err != nil {
				return errDNS
			}
			continue
		}
		r, err := p.NSResource()
		if err != nil {
			return errDNS
		}
		a.below = append(a.below, plain(r.NS))
	}
	return nil
}

// plain is a name in small letters without its final dot.
func plain(n dnsmessage.Name) string { return strings.TrimSuffix(dnswire.Lower(n), ".") }

// recursive asks the host's resolvers in turn until one answers with
// NOERROR or NXDOMAIN.
func (r *Resolvers) recursive(ctx context.Context, name string, typ dnsmessage.Type) (answer, error) {
	for _, up := range r.upstreams {
		if ctx.Err() != nil {
			return answer{}, ctx.Err()
		}
		a, err := r.query(ctx, up, name, typ)
		if err == nil && (a.rcode == dnsmessage.RCodeSuccess || a.rcode == dnsmessage.RCodeNameError) {
			return a, nil
		}
	}
	return answer{}, errDNS
}

// CNAME asks the host's resolvers for name's CNAME.
func (r *Resolvers) CNAME(ctx context.Context, name string) (string, error) {
	a, err := r.recursive(ctx, name, dnsmessage.TypeCNAME)
	if err != nil {
		return "", err
	}
	return a.cname()
}

// Addrs asks the host's resolvers for name's addresses, both kinds, at the
// end of its CNAMEs. None and no error is a name that leads nowhere.
func (r *Resolvers) Addrs(ctx context.Context, name string) ([]netip.Addr, error) {
	for range MaxCNAMEs + 1 {
		to, err := r.CNAME(ctx, name)
		if err != nil {
			return nil, err
		}
		if to == "" {
			break
		}
		name = to
	}
	var addrs []netip.Addr
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		a, err := r.recursive(ctx, name, typ)
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, a.addrs...)
	}
	return addrs, nil
}

// Servers asks the host's resolvers for zone's name servers and their
// addresses. A name server with no address on the internet is passed
// over; the gate may not reach any other.
func (r *Resolvers) Servers(ctx context.Context, zone string) ([][]netip.AddrPort, error) {
	a, err := r.recursive(ctx, zone, dnsmessage.TypeNS)
	if err != nil {
		return nil, err
	}
	servers := r.addresses(ctx, a.names)
	if len(servers) == 0 {
		return nil, errDNS
	}
	return servers, nil
}

// addresses asks the host's resolvers for the addresses of each of a zone's
// name servers that has one on the internet.
func (r *Resolvers) addresses(ctx context.Context, names []string) (servers [][]netip.AddrPort) {
	for _, ns := range slices.Compact(slices.Sorted(slices.Values(names))) {
		if len(servers) == maxServers {
			break
		}
		if !hostname.ValidRecord(ns) {
			continue
		}
		var addrs []netip.AddrPort
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			got, err := r.recursive(ctx, ns, typ)
			if err != nil {
				continue
			}
			for _, ad := range got.addrs {
				if OnInternet(ad) && len(addrs) < maxAddrs {
					addrs = append(addrs, netip.AddrPortFrom(ad, 53))
				}
			}
		}
		if len(addrs) > 0 {
			servers = append(servers, addrs)
		}
	}
	return servers
}

// OnInternet reports whether a is a unicast address on the internet: not
// private, loopback, link-local or unspecified.
func OnInternet(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.Is4In6()
}

// TXT asks server, a name server of name's zone, for name's TXT records.
func (r *Resolvers) TXT(ctx context.Context, server netip.AddrPort, name string) ([]string, error) {
	a, err := r.query(ctx, server, name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, err
	}
	switch a.rcode {
	case dnsmessage.RCodeSuccess:
		return a.values, nil
	case dnsmessage.RCodeNameError:
		return nil, nil
	}
	return nil, errDNS
}

// follow follows name through at most MaxCNAMEs CNAMEs, and returns where
// it leads. cname says where one leads, or "".
func follow(ctx context.Context, cname func(context.Context, string) (string, error), name string) (string, error) {
	seen := map[string]bool{name: true}
	for range MaxCNAMEs + 1 {
		target, err := cname(ctx, name)
		if err != nil {
			return "", fail(StageFind, ReasonDNS, err)
		}
		if target == "" {
			return name, nil
		}
		if !hostname.ValidRecord(target) || seen[target] {
			return "", fail(StageFind, ReasonCNAME, nil)
		}
		seen[target] = true
		name = target
	}
	return "", fail(StageFind, ReasonCNAME, nil)
}

// timing gives Patience, Poll and Settle, or their defaults.
func (i *Issuer) timing() (patience, poll, settle time.Duration) {
	patience, poll, settle = i.Patience, i.Poll, i.Settle
	if patience <= 0 {
		patience = DefaultPatience
	}
	if poll <= 0 {
		poll = DefaultPoll
	}
	if settle <= 0 {
		settle = DefaultSettle
	}
	return patience, poll, settle
}

// visible waits until every name server of zone answers name's TXT with
// value, at one of its addresses at least, and then Settle more, for the
// copies of them this host cannot see (DefaultSettle says why).
func (i *Issuer) visible(ctx context.Context, zone, name, value string) error {
	patience, poll, settle := i.timing()
	wait, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	waiting, err := i.DNS.Servers(wait, zone)
	if err != nil || len(waiting) == 0 {
		return fail(StageVisible, ReasonDNS, err)
	}
	for {
		waiting = slices.DeleteFunc(waiting, func(addrs []netip.AddrPort) bool {
			return slices.ContainsFunc(addrs, func(a netip.AddrPort) bool {
				values, err := i.DNS.TXT(wait, a, name)
				return err == nil && slices.Contains(values, value)
			})
		})
		if len(waiting) == 0 {
			break
		}
		t := time.NewTimer(poll)
		select {
		case <-wait.Done():
			t.Stop()
			return fail(StageVisible, ReasonNotVisible, wait.Err())
		case <-t.C:
		}
	}
	// The order's own end still stops it here: Issue says it was stopped.
	t := time.NewTimer(settle)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return fail(StageVisible, ReasonNotVisible, ctx.Err())
	case <-t.C:
		return nil
	}
}
