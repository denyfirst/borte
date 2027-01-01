package issuer

import (
	"strings"
	"testing"
)

// TestEachStateOfTheRecordsHasItsWords: for one record and for two in either
// order, with what to do, what there is to know, and how far they have come. A
// value that is there, and one the CA remembers, are never asked for as if they
// were not.
func TestEachStateOfTheRecordsHasItsWords(t *testing.T) {
	const (
		hosts = " With some DNS hosts a change takes a few minutes, with a few up to an hour."
		half  = "One of the two values is there, and the other not yet. Both have to stand there, each as a record of its own." + hosts
		wait  = "Some of the name servers have it, and others not yet. That takes a few minutes."
		other = "Another value stands there." + hosts
		it    = "It is not there yet." + hosts
		them  = "They are not there yet." + hosts
		one   = "One of them is there already. Both have the same name."
		both  = "Both have the same name."
		place = "They take the place of what stands there. Both have the same name."
		add2  = "Add these two records"
		write = "Write these two records"
	)
	for _, tc := range []struct {
		seen             []Seen
		what, after, yet string
		asked            int
	}{
		{[]Seen{SeenNone}, "Add this record", "", it, 1},
		{[]Seen{SeenOther}, "Change this record", "Only its value is new.", other, 1},
		{[]Seen{SeenSome}, "Write this record", "", wait, 1},
		{[]Seen{SeenNone, SeenNone}, add2, both, them, 2},
		{[]Seen{SeenOther, SeenOther}, write, place, other, 2},
		{[]Seen{SeenOther, SeenNone}, write, place, other, 2},
		{[]Seen{SeenAll, SeenNone}, write, one, half, 2},
		{[]Seen{SeenAll, SeenOther}, write, one, half, 2},
		{[]Seen{SeenAll, SeenSome}, write, one, wait, 2},
		{[]Seen{SeenSome, SeenNone}, write, one, wait, 2},
		{[]Seen{SeenSome, SeenOther}, write, one, wait, 2},
		{[]Seen{SeenNeedless, SeenNone}, "Add this record", "", it, 1},
		{[]Seen{SeenNeedless, SeenOther}, "Change this record", "Only its value is new.", other, 1},
		{[]Seen{SeenNeedless, SeenSome}, "Write this record", "", wait, 1},
	} {
		for range 2 {
			var records []Hand
			for _, s := range tc.seen {
				records = append(records, Hand{Seen: s})
			}
			what, after := WhatToWrite(records)
			if yet := NotYet(records); what != tc.what || after != tc.after || yet != tc.yet || len(ToWrite(records)) != tc.asked {
				t.Errorf("%v: %q, %q, %q, %d asked for", tc.seen, what, after, yet, len(ToWrite(records)))
			}
			if len(tc.seen) == 2 {
				tc.seen[0], tc.seen[1] = tc.seen[1], tc.seen[0]
			}
		}
	}
	if got := ToWrite([]Hand{{Seen: SeenNeedless}, {Seen: SeenNeedless}}); len(got) != 0 {
		t.Errorf("%d asked for where the CA remembers both", len(got))
	}
	if s := NotYet([]Hand{{Seen: SeenNone}}); strings.Contains(s, "  ") || !strings.HasSuffix(s, ".") {
		t.Errorf("%q is no sentence", s)
	}
}
