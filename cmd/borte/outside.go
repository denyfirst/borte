package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
)

// This file is what root's command has a process without root's power ask DNS
// and deSEC, and how root reads the answer (docs/adr/0021).

// outsideDo is what is asked.
type outsideDo string

const (
	// askLook asks DNS about the pages' name.
	askLook outsideDo = "look"
	// askDomain asks whether a domain of root's is at deSEC.
	askDomain outsideDo = "domain"
	// askToken asks deSEC about a token, and with its ID also about its
	// policies.
	askToken outsideDo = "token"
)

// outsideAsked is one question. It may hold the token, so it is never logged.
type outsideAsked struct {
	Do        outsideDo        `json:"do"`
	Name      string           `json:"name"` // the pages' name, root's domain, or where the challenge record goes
	Resolvers []netip.AddrPort `json:"resolvers,omitempty"`
	// API is deSEC's, and Roots a file with the CAs of a lab's, both as
	// borte-certd's unit gives them.
	API   string `json:"api,omitempty"`
	Roots string `json:"roots,omitempty"`
	Token string `json:"token,omitempty"`
	ID    string `json:"id,omitempty"`
}

// outsideWhy is why there is no good answer.
type outsideWhy string

const (
	whyNobodys  outsideWhy = "nobodys"  // no name server has the domain
	whyNoDNS    outsideWhy = "no-dns"   // DNS did not answer
	whyCircle   outsideWhy = "circle"   // the CNAMEs lead nowhere that can be followed
	whyRefused  outsideWhy = "refused"  // deSEC does not take the token
	whyPower    outsideWhy = "power"    // the token can manage tokens
	whyPolicies outsideWhy = "policies" // its policies are not as they have to be: see Fault
	whyOtherID  outsideWhy = "other-id" // the ID is another token's
	whyNoZone   outsideWhy = "no-zone"  // the token's account does not have the domain
	whyBusy     outsideWhy = "busy"     // deSEC asks to wait
	whyDown     outsideWhy = "down"     // deSEC does not answer, or not as it should
)

// whysOf are the reasons each question can end with.
var whysOf = map[outsideDo][]outsideWhy{
	askLook:   {whyNobodys, whyNoDNS, whyCircle},
	askDomain: {whyNoDNS},
	askToken:  {whyRefused, whyPower, whyPolicies, whyOtherID, whyNoZone, whyBusy, whyDown},
}

// outsideAnswer is the answer to one question.
type outsideAnswer struct {
	Why outsideWhy `json:"why,omitempty"`
	// Look is what DNS says, and From the addresses this server reaches deSEC
	// from, those of them that are on the internet (askLook).
	Look *issuer.Look `json:"look,omitempty"`
	From []netip.Addr `json:"from,omitempty"`
	// Has reports whether the domain is at deSEC (askDomain).
	Has bool `json:"has,omitempty"`
	// Zone is the token's domain that holds the record (askToken).
	Zone string `json:"zone,omitempty"`
	// Fault is what is wrong with the policies (whyPolicies).
	Fault *desec.Fault `json:"fault,omitempty"`
}

// maxCAA is how many CAA records are taken. More of them do not fit a screen.
const maxCAA = 40

// readOutside reads the answer to q. Every name in it is shown to root, so
// each has to be one.
func readOutside(b []byte, q outsideAsked) (outsideAnswer, error) {
	var a outsideAnswer
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil || d.More() || !a.fits(q) {
		return outsideAnswer{}, errors.New("what DNS or deSEC answered cannot be read")
	}
	return a, nil
}

// fits reports whether a is a whole answer to q, and nothing more.
func (a outsideAnswer) fits(q outsideAsked) bool {
	if a.Why != "" {
		return slices.Contains(whysOf[q.Do], a.Why) && (a.Fault != nil) == (a.Why == whyPolicies) && (a.Fault == nil || a.Fault.Valid()) &&
			a.Look == nil && a.From == nil && !a.Has && a.Zone == "" // a refusal says nothing else
	}
	switch q.Do {
	case askLook:
		return a.Look != nil && a.Look.Fits(q.Name) && len(a.Look.CAA) <= maxCAA && len(a.From) <= 2 &&
			!slices.ContainsFunc(a.From, func(at netip.Addr) bool { return !issuer.OnInternet(at) || at.Zone() != "" }) &&
			!a.Has && a.Zone == "" && a.Fault == nil
	case askDomain:
		return a.Look == nil && a.From == nil && a.Zone == "" && a.Fault == nil
	case askToken:
		_, in := hostname.Under(q.Name, a.Zone)
		return in && hostname.ValidRecord(a.Zone) && a.Look == nil && a.From == nil && !a.Has && a.Fault == nil
	}
	return false
}

// ofToken asks deSEC about a token through c: whether it takes it, whether it
// could give itself power, which of its domains holds record, and with named
// whether it may write that record alone.
func ofToken(ctx context.Context, c *desec.Client, record string, named bool) outsideAnswer {
	err := c.Check(ctx)
	zone := ""
	if err == nil {
		zone, err = c.Zone(ctx, record)
	}
	if err == nil && named {
		err = c.Narrow(ctx, zone, record)
	}
	var f *desec.Fault
	switch {
	case err == nil:
		return outsideAnswer{Zone: zone}
	case errors.As(err, &f):
		return outsideAnswer{Why: whyPolicies, Fault: f}
	case errors.Is(err, desec.ErrToken):
		return outsideAnswer{Why: whyRefused}
	case errors.Is(err, desec.ErrTokenPower):
		return outsideAnswer{Why: whyPower}
	case errors.Is(err, desec.ErrTokenID):
		return outsideAnswer{Why: whyOtherID}
	case errors.Is(err, desec.ErrNoZone):
		return outsideAnswer{Why: whyNoZone}
	case errors.Is(err, desec.ErrBusy):
		return outsideAnswer{Why: whyBusy}
	}
	return outsideAnswer{Why: whyDown}
}

// certdAsks is whom borte-certd asks: its unit names the host's resolvers, and
// in a lab another deSEC. shown is what systemctl says of how the unit starts.
// Root's command asks the same ones, so what it finds holds for the order too.
func certdAsks(shown string) outsideAsked {
	q := outsideAsked{API: desec.Endpoint}
	words := strings.Fields(shown)
	for i, w := range words[:max(0, len(words)-1)] {
		switch value := words[i+1]; w {
		case "-resolver", "--resolver":
			if a, err := netip.ParseAddrPort(value); err == nil {
				q.Resolvers = append(q.Resolvers, a)
			}
		case "-desec", "--desec":
			q.API = value
		case "-lab-roots", "--lab-roots":
			q.Roots = value
		}
	}
	return q
}
