package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
)

// away is the look at a domain whose DNS is not at deSEC, with the record at at.
func away(at issuer.Place, servers ...string) outsideAnswer {
	return outsideAnswer{Look: &issuer.Look{Home: issuer.Place{Name: deskName, Zone: "example.org"}, Servers: servers, Record: at}}
}

var deskPlace = issuer.Place{Name: deskRecord, Zone: "example.org"}

// TestADomainElsewhereHasTwoWays: root is told where the DNS is, what each way
// takes, and which Borte would take. Writing by hand needs nothing else here.
func TestADomainElsewhereHasTwoWays(t *testing.T) {
	d := newDesk(t)
	d.look, d.acts = away(deskPlace, "ns1.example.net", "ns2.example.net"), []act{pastes("3"), pastes(" 2 ")}
	if err := d.guide.dns(); err != nil {
		t.Fatalf("%v\n%s", err, d.screen())
	}
	if got, want := d.screen(), ""+
		"   Let's Encrypt has to see a record in the DNS of example.org. That is kept at\n"+
		"   ns1.example.net and ns2.example.net.\n"+
		"\n"+
		"   How should the record get there?\n"+
		"   1   By itself, through deSEC   recommended\n"+
		"       You add one record at your DNS host, once. It needs an account at deSEC,\n"+
		"       which costs nothing.\n"+
		"   2   By hand\n"+
		"       No account and no key. You write a record now, and again about every\n"+
		"       seven weeks. The gate's page tells you when. If you miss it, browsers\n"+
		"       refuse the pages until you have.\n"+
		"   Enter: 1.   Or type 2: ⏎\n"+
		"  look   That is neither 1 nor 2.\n"+
		"   Enter: 1.   Or type 2: ⏎\n"+
		"  fine   Nothing there keeps Let's Encrypt out.\n"+
		"   gate.example.org needs no record of its own: devices learn where it is\n"+
		"   through the tunnel.\n"; got != want {
		t.Errorf("shown:\n%s", got)
	}
	if !d.guide.hand {
		t.Error("root's choice was not kept")
	}
}

// TestEnterKeepsTheWayRootHas: and the other one is a number away. A domain at
// deSEC is asked nothing, and nothing is written there by hand.
func TestEnterKeepsTheWayRootHas(t *testing.T) {
	for name, tc := range map[string]struct {
		hand  bool // before
		types string
		want  bool
		says  string
	}{
		"Enter, the first time":      {false, "", false, "Enter: 1. Or type 2:"},
		"Enter, by hand before":      {true, "", true, "2 By hand as now"},
		"by hand, by hand before":    {true, "2", true, "Enter: 2. Or type 1:"},
		"by itself, by hand before":  {true, "1", false, "Enter: 2. Or type 1:"},
		"by itself, the first time":  {false, "1", false, "1 By itself, through deSEC recommended"},
		"by hand, and not in digits": {false, "by hand", false, "That is neither 1 nor 2."},
	} {
		d := newDesk(t)
		d.guide.hand, d.look, d.acts = tc.hand, away(deskPlace, "ns1.example.net"), []act{pastes(tc.types)}
		err := d.guide.dns()
		if d.guide.hand != tc.want || tc.want != (err == nil) || err != nil && !errors.Is(err, errLeft) {
			t.Errorf("%s: by hand %v, %v\n%s", name, d.guide.hand, err, d.screen())
		}
		d.holds(name, tc.says)
		if strings.Contains(d.screen(), "as now") != tc.hand {
			t.Errorf("%s: the way there is now:\n%s", name, d.screen())
		}
	}
	led := atDeSEC("_acme-challenge.gate.example-org.dedyn.io", "example-org.dedyn.io")
	for name, look := range map[string]outsideAnswer{"at deSEC": lookOf(issuer.Place{}), "leading there": away(led, "ns1.example.net")} {
		d := newDesk(t)
		d.guide.hand, d.look = true, look
		if err := d.guide.dns(); err != nil || d.guide.hand || strings.Contains(d.screen(), "How should") {
			t.Errorf("%s: %v, by hand %v\n%s", name, err, d.guide.hand, d.screen())
		}
	}
	// Led elsewhere, the record is written there. Led to no zone, or to a whole
	// domain at deSEC, it cannot be.
	d := newDesk(t)
	d.look, d.acts = away(issuer.Place{Name: "x.example.net", Zone: "example.net"}, "ns1.example.org"), []act{pastes("2")}
	if err := d.guide.dns(); err != nil || !d.guide.hand {
		t.Errorf("led elsewhere: %v\n%s", err, d.screen())
	}
	d.holds("led elsewhere", "in the DNS of example.net, to which "+deskRecord+" leads.")
	for name, at := range map[string]issuer.Place{"to nowhere": {Name: "x.nobodys.example"}, "to a whole domain": atDeSEC("example-org.dedyn.io", "example-org.dedyn.io")} {
		d := newDesk(t)
		d.look, d.acts = away(at), []act{pastes("2")}
		if err := d.guide.dns(); !errors.Is(err, errLeft) || d.guide.hand || strings.Contains(d.screen(), "How should") {
			t.Errorf("%s: %v, by hand %v\n%s", name, err, d.guide.hand, d.screen())
		}
	}
}

// handAt is the n-th certificate's record, as far as it has come.
func handAt(n int, seen issuer.Seen) issuer.Hand {
	h := issuer.Hand{At: deskPlace, Servers: []string{"ns1.example.net"}, Value: strings.Repeat(string(rune('a'+n)), 42) + "A", Until: time.Unix(1_800_000_000, 0), Seen: seen}
	if seen == issuer.SeenNeedless {
		h.Value = ""
	}
	return h
}

// writes is root writing the records, of which each answer is a look.
func writes(t *testing.T, acts int, answers ...any) (*desk, error) {
	t.Helper()
	d := newDesk(t)
	for range acts {
		d.acts = append(d.acts, pastes(""))
	}
	err := d.guide.write(func() ([]issuer.Hand, error) {
		if len(answers) == 0 {
			t.Fatal("the record was looked for after it was there")
		}
		a := answers[0]
		answers = answers[1:]
		if err, failed := a.(error); failed {
			return nil, err
		}
		return a.([]issuer.Hand), nil
	})
	if len(answers) != 0 {
		t.Errorf("%d looks were not made:\n%s", len(answers), d.screen())
	}
	return d, err
}

func hands(h ...issuer.Hand) []issuer.Hand { return h }

// TestTheRecordIsShownUntilItIsThere: every word of it once, and then only how
// far it has come.
func TestTheRecordIsShownUntilItIsThere(t *testing.T) {
	d, err := writes(t, 3, hands(handAt(0, issuer.SeenNone)), hands(handAt(0, issuer.SeenNone)), hands(handAt(0, issuer.SeenSome)), hands(handAt(0, issuer.SeenAll)))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := d.screen(), ""+
		"   Add this record where the DNS of example.org is kept, at ns1.example.net.\n"+
		"      Type    TXT\n"+
		"      Name    _acme-challenge.gate\n"+
		"      Value   "+handAt(0, 1).Value+"\n"+
		"   Enter: look for it.   Ctrl+C: later, with the same command. ⏎\n"+
		"  look   It is not there yet. With some DNS hosts that takes a few minutes, with\n"+
		"         a few up to an hour.\n"+
		"   Enter: look for it.   Ctrl+C: later, with the same command. ⏎\n"+
		"  look   Some of the name servers have it, and others not yet. That takes a few\n"+
		"         minutes.\n"+
		"   Enter: look for it.   Ctrl+C: later, with the same command. ⏎\n"+
		"  fine   It is there. Keep the record: next time only its value changes.\n"; got != want {
		t.Errorf("shown:\n%s", got)
	}
}

// TestWebPlacesHaveASecondValueBesideTheFirst: both are shown at once, and how
// far each has come.
func TestWebPlacesHaveASecondValueBesideTheFirst(t *testing.T) {
	first, second := func(s issuer.Seen) issuer.Hand { return handAt(0, s) }, func(s issuer.Seen) issuer.Hand { return handAt(1, s) }
	d, err := writes(t, 3, hands(first(issuer.SeenOther), second(issuer.SeenOther)), hands(first(issuer.SeenOther), second(issuer.SeenOther)),
		hands(first(issuer.SeenAll), second(issuer.SeenOther)), hands(first(issuer.SeenAll), second(issuer.SeenAll)))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := d.screen(), ""+
		"   Write these two records where the DNS of example.org is kept, at\n"+
		"   ns1.example.net. They take the place of what stands there. Both have the same\n"+
		"   name.\n"+
		"      Type            TXT\n"+
		"      Name            _acme-challenge.gate\n"+
		"      Value, first    "+first(1).Value+"\n"+
		"      Value, second   "+second(1).Value+"\n"+
		"   Enter: look for them.   Ctrl+C: later, with the same command. ⏎\n"+
		"  look   Another value stands there. With some DNS hosts that takes a few\n"+
		"         minutes, with a few up to an hour.\n"+
		"   Enter: look for them.   Ctrl+C: later, with the same command. ⏎\n"+
		"  look   One of the two values is there, and the other not yet. Both have to\n"+
		"         stand there, each as a record of its own. With some DNS hosts that\n"+
		"         takes a few minutes, with a few up to an hour.\n"+
		"   Enter: look for them.   Ctrl+C: later, with the same command. ⏎\n"+
		"  fine   Both are there. Keep them: next time only their values change.\n"; got != want {
		t.Errorf("shown:\n%s", got)
	}
}

// TestEveryStateOfTheRecordsIsSaid: also when nothing is left to write, and
// when only one of the two is.
func TestEveryStateOfTheRecordsIsSaid(t *testing.T) {
	top := handAt(0, issuer.SeenNone)
	top.At.Name, top.Servers = "example.org", nil
	for name, tc := range map[string]struct {
		records []issuer.Hand
		there   bool
		says    []string
		not     string
	}{
		"there already":           {hands(handAt(0, issuer.SeenAll)), true, []string{"fine The record is there already. Keep it:"}, "Value"},
		"both there already":      {hands(handAt(0, issuer.SeenAll), handAt(1, issuer.SeenAll)), true, []string{"fine Both records are there already."}, "Value"},
		"remembered":              {hands(handAt(0, issuer.SeenNeedless)), true, []string{"There is nothing to write: Let's Encrypt remembers the last record."}, "Value"},
		"both remembered":         {hands(handAt(0, issuer.SeenNeedless), handAt(1, issuer.SeenNeedless)), true, []string{"There is nothing to write"}, "there already"},
		"one of two remembered":   {hands(handAt(0, issuer.SeenNeedless), handAt(1, issuer.SeenNone)), false, []string{"Add this record where", "Value " + handAt(1, 1).Value, "look for it."}, "two"},
		"the old value":           {hands(handAt(0, issuer.SeenOther)), false, []string{"Change this record where the DNS of example.org is kept, at ns1.example.net. Only its value is new."}, "Add"},
		"one of two there":        {hands(handAt(0, issuer.SeenOther), handAt(1, issuer.SeenSome)), false, []string{"One of these two records is there. Both have to be where the DNS of"}, "Change"},
		"two, and nothing there":  {hands(handAt(0, issuer.SeenNone), handAt(1, issuer.SeenNone)), false, []string{"Add these two records where"}, "Change"},
		"at a domain's own name":  {hands(top), false, []string{"Add this record where the DNS of example.org is kept. Type", "Name example.org itself, which some write @"}, ", at"},
		"remembered and there":    {hands(handAt(0, issuer.SeenNeedless), handAt(1, issuer.SeenAll)), true, []string{"The record is there already."}, "Both"},
		"on some of the servers":  {hands(handAt(0, issuer.SeenSome)), false, []string{"Add this record where"}, "Change"},
		"two, the second missing": {hands(handAt(0, issuer.SeenAll), handAt(1, issuer.SeenNone)), false, []string{"One of these two records is there."}, "Add these"},
	} {
		d, err := writes(t, 0, tc.records)
		if (err == nil) != tc.there || err != nil && !errors.Is(err, errLeft) {
			t.Errorf("%s: %v", name, err)
		}
		d.holds(name, tc.says...)
		if strings.Contains(d.screen(), tc.not) {
			t.Errorf("%s: %q is said:\n%s", name, tc.not, d.screen())
		}
	}
}

// TestAValueWhoseWeekIsOverIsReplaced: root may come back after days.
func TestAValueWhoseWeekIsOverIsReplaced(t *testing.T) {
	d, err := writes(t, 2, hands(handAt(0, issuer.SeenNone)), hands(handAt(2, issuer.SeenOther)), hands(handAt(2, issuer.SeenAll)))
	if err != nil {
		t.Fatal(err)
	}
	d.holds("a new value", "look What you were to write held for a week only. This takes its place:", "Change this record where", handAt(2, 1).Value, "It is there.")
	// A web place added meanwhile has one too.
	d, err = writes(t, 2, hands(handAt(0, issuer.SeenNone)), hands(handAt(0, issuer.SeenAll), handAt(1, issuer.SeenNone)), hands(handAt(0, issuer.SeenAll), handAt(1, issuer.SeenAll)))
	if err != nil {
		t.Fatal(err)
	}
	d.holds("a second one", "One of these two records is there.", handAt(1, 1).Value, "Both are there.")
}

// TestALookThatFailsLosesNothing: once root has the record, a fault is said, and
// Enter looks again. Before that, and when root leaves, the step ends.
func TestALookThatFailsLosesNothing(t *testing.T) {
	quiet := errors.New("DNS did not answer")
	d, err := writes(t, 2, hands(handAt(0, issuer.SeenNone)), quiet, hands(handAt(0, issuer.SeenAll)))
	if err != nil {
		t.Fatal(err)
	}
	d.holds("a fault", "look DNS did not answer. Enter: look for it.")
	if _, err := writes(t, 0, quiet); !errors.Is(err, quiet) {
		t.Errorf("before the record was shown: %v", err)
	}
	if _, err := writes(t, 1, hands(handAt(0, issuer.SeenNone)), errCancelled); !errors.Is(err, errCancelled) {
		t.Errorf("root left during a look: %v", err)
	}
	if got, want := handLater(time.Unix(1_800_000_000, 0)).Error(), "stopped. Nothing is lost: the value holds until 15 January 2027, and Borte looks for it on its own.\n"+
		"To see it again: sudo borte certificate --lets-encrypt"; got != want {
		t.Errorf("root who leaves reads %q", got)
	}
}

// TestTheStepsOfAnOrderByHandSayNothingOfDeSEC: nor of a record Borte writes.
func TestTheStepsOfAnOrderByHandSayNothingOfDeSEC(t *testing.T) {
	said := 0
	for s := issuer.StageRequest; s.Valid(); s++ {
		text := handStageSaid(s)
		if text != "" {
			said++
		}
		if strings.Contains(text, "deSEC") || strings.Contains(text, "written") || strings.Contains(text, "gone") {
			t.Errorf("%v: %q", s, text)
		}
	}
	if said != 3 {
		t.Errorf("%d steps are said", said)
	}
}
