package proxy

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/proxywire"
)

var (
	own    = appcert.Cert{SHA256: [32]byte{0xab, 1}, For: "wiki.lab", By: "Lab CA", Until: 1893456000}
	other  = appcert.Cert{SHA256: [32]byte{0xcd, 2}, For: "wiki.lab", By: "Someone", Until: 1893456000}
	third  = appcert.Cert{SHA256: [32]byte{0xef, 3}, Until: 1893456000}
	public = appcert.Cert{Name: "git.example.org"}
)

// place is a web place numbered n, under label, held to c; a zero c makes a
// plain http:// one.
func place(n uint32, label string, c appcert.Cert) proxywire.Place {
	p := proxywire.Place{Number: n, Label: label, Name: "Place " + label, Icon: "i-doc", App: netip.MustParseAddrPort("10.20.5.10:443"), TLS: true, Cert: c}
	if c == (appcert.Cert{}) {
		p.TLS, p.App = false, netip.MustParseAddrPort("10.20.5.11:3000")
	}
	return p
}

// many is n web places, by number, each with its own label.
func many(n int) []proxywire.Place {
	out := make([]proxywire.Place, n)
	for i := range out {
		out[i] = place(uint32(i+1)*3, fmt.Sprintf("place-%d", i), own)
	}
	return out
}

// send gives p each part of table v, in turn, and returns what it served
// after each.
func send(p *Places, v uint64, table []proxywire.Place) []uint64 {
	parts := proxywire.Split(table)
	var served []uint64
	for i, part := range parts {
		served = append(served, p.take(proxywire.Request{Verb: proxywire.Table, Table: v, Part: i, Parts: len(parts), Places: part}))
	}
	return served
}

func part(v uint64, i, n int, places []proxywire.Place) proxywire.Request {
	return proxywire.Request{Verb: proxywire.Table, Table: v, Part: i, Parts: n, Places: places}
}

func TestATableIsTakenOnlyWholeNewerAndInOrder(t *testing.T) {
	p := NewPlaces()
	if p.Served() != 0 {
		t.Fatal("a new table serves something")
	}
	if _, ok := p.Place("place-0"); ok {
		t.Fatal("an empty table holds a place")
	}
	table := many(2*proxywire.PerPart + 5)
	parts := proxywire.Split(table)
	for i, pt := range parts[:2] {
		if got := p.take(part(7, i, 3, pt)); got != 0 {
			t.Fatalf("part %d of 3 served table %d", i, got)
		}
		if _, ok := p.Place("place-0"); ok {
			t.Fatalf("part %d of 3 opened a place", i)
		}
	}
	if got := p.take(part(7, 2, 3, parts[2])); got != 7 {
		t.Fatalf("the last part served %d", got)
	}
	for _, pl := range table {
		if got, ok := p.Place(pl.Label); !ok || !reflect.DeepEqual(got, pl) {
			t.Fatalf("%s: %+v, %v", pl.Label, got, ok)
		}
	}

	// An older table, or the same again, is not taken; nor is one whose
	// parts come out of turn, or that is not valid whole.
	one := []proxywire.Place{place(5, "wiki", own)}
	for name, try := range map[string]func() uint64{
		"an older table":       func() uint64 { return send(p, 6, one)[0] },
		"the same table again": func() uint64 { return send(p, 7, one)[0] },
		"a later part first":   func() uint64 { return p.take(part(8, 1, 2, one)) },
		"a part skipped": func() uint64 {
			p.take(part(8, 0, 3, parts[0]))
			return p.take(part(8, 2, 3, parts[2]))
		},
		"a part of another table between": func() uint64 {
			p.take(part(8, 0, 2, parts[0]))
			p.take(part(9, 0, 2, parts[0]))
			return p.take(part(8, 1, 2, one))
		},
		"a part saying another count": func() uint64 {
			p.take(part(8, 0, 2, parts[0]))
			return p.take(part(8, 1, 3, parts[1]))
		},
		"a label twice across parts": func() uint64 {
			dup := many(proxywire.PerPart + 1)
			dup[proxywire.PerPart].Label = dup[0].Label
			return send(p, 8, dup)[1]
		},
		"numbers out of order across parts": func() uint64 {
			back := many(proxywire.PerPart + 1)
			back[proxywire.PerPart].Number = 1
			return send(p, 8, back)[1]
		},
	} {
		if got := try(); got != 7 {
			t.Errorf("%s: served %d", name, got)
		}
		if _, ok := p.Place("wiki"); ok {
			t.Errorf("%s: opened a place", name)
		}
		if _, ok := p.Place("place-0"); !ok {
			t.Errorf("%s: lost the table served", name)
		}
	}

	// A newer table's first part starts it again, and it replaces the
	// whole of the one served.
	p.take(part(8, 0, 3, parts[0]))
	if got := send(p, 9, one); got[0] != 9 {
		t.Fatalf("a newer table served %v", got)
	}
	if _, ok := p.Place("place-0"); ok {
		t.Fatal("a place of the older table is still served")
	}
	if got, ok := p.Place("wiki"); !ok || got != one[0] {
		t.Fatalf("wiki: %+v, %v", got, ok)
	}
	if got := send(p, 10, nil); got[0] != 10 {
		t.Fatalf("an empty table served %v", got)
	}
	if _, ok := p.Place("wiki"); ok {
		t.Fatal("an empty table still holds a place")
	}
}

func TestAStopHoldsUntilBortedsNextTable(t *testing.T) {
	wiki, git, grafana := place(5, "wiki", own), place(9, "git", public), place(12, "grafana", appcert.Cert{})
	p := NewPlaces()
	send(p, 1, []proxywire.Place{wiki, git, grafana})
	for name, stop := range map[string]func() bool{
		"a place no table holds":         func() bool { return p.Stop(77, own, other) },
		"a place held to another":        func() bool { return p.Stop(wiki.Number, third, other) },
		"its own certificate":            func() bool { return p.Stop(wiki.Number, own, own) },
		"a damaged certificate":          func() bool { return p.Stop(wiki.Number, own, appcert.Cert{SHA256: [32]byte{1}}) },
		"a plain http:// place":          func() bool { return p.Stop(grafana.Number, appcert.Cert{}, other) },
		"a public name shown as its own": func() bool { return p.Stop(git.Number, public, appcert.Cert{Name: "git.example.org"}) },
	} {
		if stop() {
			t.Errorf("%s was stopped", name)
		}
	}
	if _, stops, _ := p.news(1); stops != nil {
		t.Fatalf("stops nothing stopped: %+v", stops)
	}

	if !p.Stop(wiki.Number, own, other) {
		t.Fatal("wiki was not stopped")
	}
	if p.Stop(wiki.Number, own, third) {
		t.Fatal("a stopped place was stopped again")
	}
	stopped := func(label string) bool {
		t.Helper()
		pl, ok := p.Place(label)
		if !ok {
			t.Fatalf("%s is not served", label)
		}
		return pl.Stopped
	}
	if !stopped("wiki") || stopped("git") {
		t.Fatal("the stop did not take effect alone")
	}
	_, stops, woken := p.news(1)
	if woken != nil || !reflect.DeepEqual(stops, []proxywire.Stop{{Number: wiki.Number, Shown: other}}) {
		t.Fatalf("news: %+v", stops)
	}

	// A table borted sent before it heard keeps wiki stopped, and the stop
	// unheard.
	send(p, 2, []proxywire.Place{wiki, git, grafana})
	if !stopped("wiki") {
		t.Fatal("a table from before borted heard opened wiki")
	}
	if _, stops, _ := p.news(2); len(stops) != 1 {
		t.Fatalf("the stop was lost: %+v", stops)
	}

	// Once heard, borted's next table rules: here it trusts the same
	// certificate again.
	p.heard(stops)
	if _, stops, woken := p.news(2); stops != nil || woken == nil {
		t.Fatalf("a heard stop is still news: %+v", stops)
	}
	if !stopped("wiki") {
		t.Fatal("hearing opened wiki")
	}
	send(p, 3, []proxywire.Place{wiki, git, grafana})
	if stopped("wiki") {
		t.Fatal("borted's next table did not open wiki")
	}

	// An unheard stop is done with when the table stops the place, drops
	// it, or holds it to another certificate; and it is heard only for
	// what it said.
	for name, next := range map[string][]proxywire.Place{
		"stops it":  {func() proxywire.Place { w := wiki; w.Stopped = true; return w }(), git},
		"drops it":  {git},
		"trusts it": {func() proxywire.Place { w := wiki; w.Cert = other; return w }(), git},
	} {
		p := NewPlaces()
		send(p, 1, []proxywire.Place{wiki, git})
		p.Stop(wiki.Number, own, other)
		send(p, 2, next)
		if _, stops, _ := p.news(2); stops != nil {
			t.Errorf("a table that %s left the stop news: %+v", name, stops)
		}
		if pl, ok := p.Place("wiki"); ok && pl.Stopped != next[0].Stopped {
			t.Errorf("a table that %s: wiki is %+v", name, pl)
		}
	}
	p = NewPlaces()
	send(p, 1, []proxywire.Place{wiki})
	p.Stop(wiki.Number, own, other)
	p.heard([]proxywire.Stop{{Number: wiki.Number, Shown: third}})
	if _, stops, _ := p.news(1); len(stops) != 1 {
		t.Fatal("a stop was heard for what another said")
	}
}

func TestNewsComesAtOnceOrWhenItHappens(t *testing.T) {
	p := NewPlaces()
	closed := func(c <-chan struct{}) bool {
		select {
		case <-c:
			return true
		default:
			return false
		}
	}
	served, stops, woken := p.news(0)
	if served != 0 || stops != nil || woken == nil || closed(woken) {
		t.Fatal("an empty table with nothing stopped is news")
	}
	table := many(proxywire.MaxStops + 5)
	send(p, 4, table)
	if !closed(woken) {
		t.Fatal("a new table woke no one")
	}
	if served, _, woken := p.news(0); served != 4 || woken != nil {
		t.Fatal("borted that heard of no table was not told of table 4")
	}
	_, _, woken = p.news(4)
	for _, pl := range table {
		p.Stop(pl.Number, own, other)
	}
	if !closed(woken) {
		t.Fatal("a stop woke no one")
	}
	_, first, _ := p.news(4)
	if len(first) != proxywire.MaxStops || first[0].Number != table[0].Number {
		t.Fatalf("the first news: %d stops from %d", len(first), first[0].Number)
	}
	p.heard(first)
	_, rest, _ := p.news(4)
	if len(rest) != 5 || rest[0].Number != table[proxywire.MaxStops].Number {
		t.Fatalf("the rest: %+v", rest)
	}
	// Taking parts wakes no one until the table is whole.
	p.heard(rest)
	_, _, woken = p.news(4)
	p.take(part(5, 0, 2, table[:proxywire.PerPart]))
	if closed(woken) {
		t.Fatal("half a table woke borted")
	}
}
