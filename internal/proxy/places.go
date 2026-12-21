package proxy

import (
	"maps"
	"slices"
	"sync"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/proxywire"
)

// Places is the table of web places borte-proxy serves, as borted last
// sent it whole, and the stops borted has not heard yet.
//
// A table is taken only whole and only when it is newer than the one
// served: its parts come in order, each Split's own, and the whole is a
// valid table. Anything else leaves the one served as it is.
//
// A stop takes effect at once: the place is stopped until borted sends its
// next table, which then rules. A table that comes before borted heard of a
// stop keeps that place stopped as long as it is held to the certificate it
// was stopped under, since the table cannot know yet. Every connection to
// an app is checked anyway, so a table that opens a place again risks no
// more than one more refused connection.
type Places struct {
	mu       sync.Mutex
	served   uint64                     // the table served, 0 for none
	byLabel  map[string]proxywire.Place // its places by their names in the browser
	byNumber map[uint32]string          // and their names by number
	none     uint32                     // a number no place served has
	// The table coming in parts: its version, how many parts, and the
	// places of the parts that came, in order.
	next      uint64
	nextParts int
	nextIn    []proxywire.Place
	unheard   map[uint32]unheard // stops borted has not heard, by place
	woken     chan struct{}      // closed when there is news, then made anew
}

// unheard is a stop borted has not heard: what the place was held to when
// its app showed shown.
type unheard struct{ held, shown appcert.Cert }

// NewPlaces returns an empty table: borte-proxy opens nothing until borted
// sends one.
func NewPlaces() *Places {
	return &Places{
		byLabel:  map[string]proxywire.Place{},
		byNumber: map[uint32]string{},
		none:     1,
		unheard:  map[uint32]unheard{},
		woken:    make(chan struct{}),
	}
}

// Place returns the web place whose name in the browser is label. When
// there is none, the place returned has only a number, one no place served
// has: what is asked about it is asked as for any other.
func (p *Places) Place(label string) (proxywire.Place, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pl, ok := p.byLabel[label]; ok {
		return pl, true
	}
	return proxywire.Place{Number: p.none}, false
}

// Served returns the version of the table served, 0 for none.
func (p *Places) Served() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.served
}

// Stop stops the web place number, held to held, whose app showed shown,
// and has borted told. It reports whether this stopped it: a place the
// table no longer holds to held, one stopped already, or a certificate that
// is held's own stops nothing.
func (p *Places) Stop(number uint32, held, shown appcert.Cert) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	label, ok := p.byNumber[number]
	pl := p.byLabel[label]
	if !ok || !pl.TLS || pl.Stopped || pl.Cert != held || !shown.Valid() || shown.ID() == held.ID() {
		return false
	}
	pl.Stopped = true
	p.byLabel[label] = pl
	p.unheard[number] = unheard{held: held, shown: shown}
	p.wake()
	return true
}

// take takes one part of a table and returns the version served after it.
func (p *Places) take(r proxywire.Request) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case r.Part == 0 && r.Table > p.served:
		p.next, p.nextParts, p.nextIn = r.Table, r.Parts, slices.Clone(r.Places)
	case r.Part > 0 && r.Table == p.next && r.Parts == p.nextParts && len(p.nextIn) == r.Part*proxywire.PerPart:
		p.nextIn = append(p.nextIn, r.Places...)
	default:
		p.next, p.nextParts, p.nextIn = 0, 0, nil
		return p.served
	}
	if r.Part < r.Parts-1 {
		return p.served
	}
	table := p.nextIn
	p.next, p.nextParts, p.nextIn = 0, 0, nil
	if proxywire.ValidTable(table) {
		p.serve(r.Table, table)
	}
	return p.served
}

// serve makes table, version v, the one served. A stop borted has not heard
// keeps its place stopped while the table holds it to the same certificate;
// one for a place the table stops, drops or holds to another is done with.
func (p *Places) serve(v uint64, table []proxywire.Place) {
	byLabel := make(map[string]proxywire.Place, len(table))
	byNumber := make(map[uint32]string, len(table))
	for _, pl := range table {
		if s, ok := p.unheard[pl.Number]; ok {
			if pl.Stopped || pl.Cert != s.held {
				delete(p.unheard, pl.Number)
			} else {
				pl.Stopped = true
			}
		}
		byLabel[pl.Label], byNumber[pl.Number] = pl, pl.Label
	}
	maps.DeleteFunc(p.unheard, func(n uint32, _ unheard) bool { _, ok := byNumber[n]; return !ok })
	p.served, p.byLabel, p.byNumber = v, byLabel, byNumber
	p.none = 1
	for byNumber[p.none] != "" {
		p.none++
	}
	p.wake()
}

// news returns the table served and, by number, at most MaxStops stops
// borted has not heard; or, when neither is news to borted, which last
// heard of table have, a channel closed when there is news.
func (p *Places) news(have uint64) (uint64, []proxywire.Stop, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.served == have && len(p.unheard) == 0 {
		return p.served, nil, p.woken
	}
	var stops []proxywire.Stop
	for _, n := range slices.Sorted(maps.Keys(p.unheard)) {
		if len(stops) == proxywire.MaxStops {
			break
		}
		stops = append(stops, proxywire.Stop{Number: n, Shown: p.unheard[n].shown})
	}
	return p.served, stops, nil
}

// heard notes that borted was told stops.
func (p *Places) heard(stops []proxywire.Stop) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range stops {
		if u, ok := p.unheard[s.Number]; ok && u.shown == s.Shown {
			delete(p.unheard, s.Number)
		}
	}
}

// wake tells whoever waits that there is news.
func (p *Places) wake() {
	close(p.woken)
	p.woken = make(chan struct{})
}
