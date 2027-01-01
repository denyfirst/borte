package issuer

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const handName = "_acme-challenge." + gate

// handStages are an order's stages when a person writes its record.
var handStages = []Stage{StageRequest, StageFind, StageVisible, StageCheck, StageFinish}

// write has the lab's DNS answer with values for name alone, as a person who
// changes the record does.
func (l *lab) write(name string, values ...string) {
	l.t.Helper()
	if err := l.manageDNS("clear-txt", map[string]string{"host": name + "."}); err != nil {
		l.t.Fatal(err)
	}
	for _, v := range values {
		if err := l.manageDNS("set-txt", map[string]string{"host": name + ".", "value": v}); err != nil {
			l.t.Fatal(err)
		}
	}
}

// TestLabIssuesWithRecordsWrittenByHand: both certificates come with values a
// person wrote side by side. The order waits for them and asks deSEC nothing,
// the CA hears nothing before a value is there, and the longest certificate is
// asked for.
func TestLabIssuesWithRecordsWrittenByHand(t *testing.T) {
	ctx := context.Background()
	l := newLab(t, "borte.test")
	i := l.issuer(&memJournal{})
	i.Provider = NoToken{}
	yes := Yes{Directory: l.directory, Terms: pebbleTerms, Hand: true}
	pages, places := Order{Which: Pages, Name: gate, Yes: yes}, Order{Which: Places, Name: gate, Yes: yes}

	_, err := i.Hand(ctx, places, true)
	asFailure(t, err, StageAccount, ReasonNoAccount)
	_, err = i.Hand(ctx, pages, false)
	asFailure(t, err, StageFind, ReasonNoRecord)

	first, err := i.Hand(ctx, pages, true)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Valid() || first.Seen != SeenNone || first.At != (Place{Name: handName, Zone: "borte.test"}) || !slices.Equal(first.Servers, []string{"ns1.borte.test"}) {
		t.Fatalf("what to write: %+v", first)
	}
	if left := time.Until(first.Until); left < handMargin || left > MaxHand {
		t.Errorf("the value holds for %v", left)
	}
	second, err := i.Hand(ctx, places, true)
	if err != nil {
		t.Fatal(err)
	}
	if second.Value == first.Value {
		t.Error("both certificates have one value")
	}
	// Looking again places no other order, with fresh or without.
	dir, err := i.CA.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, fresh := range []bool{false, true} {
		if again, err := i.Hand(ctx, pages, fresh); err != nil || again.Value != first.Value || again.Until != first.Until {
			t.Errorf("looking again with fresh %v: %+v, %v", fresh, again, err)
		}
	}
	orders := postsTo(t, i, dir.OrderURL)
	if len(orders) != 2 {
		t.Errorf("%d orders were placed for two certificates", len(orders))
	}
	for _, o := range orders {
		if p, ok := o["profile"]; ok {
			t.Errorf("an order by hand asked for the profile %v, and not for the longest certificate", p)
		}
	}

	// An order that comes before the record asks the CA nothing, so the value
	// stays good.
	pages.Request = request(t, newKey(t), nil)
	before := len(i.CA.HTTPClient.Transport.(*recorder).posts)
	_, err = i.Issue(ctx, pages, nil)
	asFailure(t, err, StageVisible, ReasonNotWritten)
	l.write(handName, value)
	if h, err := i.Hand(ctx, pages, false); err != nil || h.Seen != SeenOther {
		t.Errorf("with another value there: %+v, %v", h, err)
	}
	_, err = i.Issue(ctx, pages, nil)
	asFailure(t, err, StageVisible, ReasonNotWritten)
	if after := len(i.CA.HTTPClient.Transport.(*recorder).posts); after != before {
		t.Errorf("the CA was asked %d times before the record was there", after-before)
	}

	l.write(handName, first.Value, second.Value, value)
	began := time.Now()
	for _, o := range []Order{pages, places} {
		if h, err := i.Hand(ctx, o, false); err != nil || h.Seen != SeenAll {
			t.Errorf("with the values there: %+v, %v", h, err)
		}
		key := newKey(t)
		o.Request = requestFor(t, key, o.Which.Holds(gate))
		var stages []Stage
		at := map[Stage]time.Time{}
		chain, err := i.Issue(ctx, o, func(s Stage) { stages = append(stages, s); at[s] = time.Now() })
		if err != nil {
			t.Fatalf("%v: %v (%v)", o.Which, err, errors.Unwrap(err))
		}
		if !slices.Equal(stages, handStages) {
			t.Errorf("%v: stages %v", o.Which, stages)
		}
		// The wait for the copies out of sight runs once for both values.
		if gap := at[StageCheck].Sub(began); gap < labSettle {
			t.Errorf("%v: the CA was told %v after the record was there", o.Which, gap)
		}
		leaf, err := x509.ParseCertificate(chain[0])
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(leaf.DNSNames, []string{o.Which.Holds(gate)}) || !key.PublicKey.Equal(leaf.PublicKey) {
			t.Errorf("%v: the leaf names %v", o.Which, leaf.DNSNames)
		}
		_, err = i.Hand(ctx, o, false)
		asFailure(t, err, StageFind, ReasonNoRecord)
	}
	if c := l.desec.Changes(); len(c) != 0 {
		t.Errorf("deSEC took %+v", c)
	}
	if i.Account() == "" {
		t.Error("the account the record was asked with is not known")
	}
}

// TestLabAsksForNoRecordWhileTheCARemembers: the CA holds a proof from moments
// ago, so there is nothing to write, and the order goes on at once.
func TestLabAsksForNoRecordWhileTheCARemembers(t *testing.T) {
	ctx := context.Background()
	l := startLab(t, 100, "borte.test")
	i := l.issuer(&memJournal{})
	o := Order{Which: Pages, Name: gate, Yes: Yes{Directory: l.directory, Terms: pebbleTerms, Hand: true}, Request: request(t, newKey(t), nil)}
	h, err := i.Hand(ctx, o, true)
	if err != nil {
		t.Fatal(err)
	}
	l.write(handName, h.Value)
	if _, err := i.Issue(ctx, o, nil); err != nil {
		t.Fatal(err)
	}
	l.write(handName)
	h, err = i.Hand(ctx, o, true)
	if err != nil || h.Seen != SeenNeedless || h.Value != "" || !h.Valid() {
		t.Fatalf("after a proof: %+v, %v", h, err)
	}
	if _, err := i.Issue(ctx, o, nil); err != nil {
		t.Fatal(err)
	}
}

// TestLabASpentValueIsNotShownAgain: the CA looked and did not find the value,
// though this host did. It never looks for that one again, so the next record
// is another.
func TestLabASpentValueIsNotShownAgain(t *testing.T) {
	ctx := context.Background()
	l := newLab(t, "borte.test")
	i := l.issuer(&memJournal{})
	o := Order{Which: Pages, Name: gate, Yes: Yes{Directory: l.directory, Terms: pebbleTerms, Hand: true}, Request: request(t, newKey(t), nil)}
	h, err := i.Hand(ctx, o, true)
	if err != nil {
		t.Fatal(err)
	}
	i.DNS = seesItAll{i.DNS, h.Value}
	_, err = i.Issue(ctx, o, nil)
	asFailure(t, err, StageCheck, ReasonCAChallenge)
	_, err = i.Issue(ctx, o, nil)
	asFailure(t, err, StageFind, ReasonNoRecord)
	again, err := i.Hand(ctx, o, true)
	if err != nil || again.Value == h.Value {
		t.Fatalf("after a spent value: %+v, %v", again, err)
	}
}

// seesItAll is DNS where every name server has value.
type seesItAll struct {
	DNS
	value string
}

func (d seesItAll) TXT(context.Context, netip.AddrPort, string) ([]string, error) {
	return []string{d.value}, nil
}

// TestTheRecordByHandIsForItsCAAndItsWayAlone: a question without root's yes to
// this way, or for another CA, asks nobody anything.
func TestTheRecordByHandIsForItsCAAndItsWayAlone(t *testing.T) {
	ctx := context.Background()
	byHand := Yes{Directory: elsewhere, Terms: onTestCA.Terms, Hand: true}
	for name, tc := range map[string]struct {
		edit   func(i *Issuer, o *Order)
		reason Reason
	}{
		"not by hand":     {func(_ *Issuer, o *Order) { o.Yes.Hand = false }, ReasonCAOther},
		"another CA":      {func(_ *Issuer, o *Order) { o.Yes.Directory = "https://other.borte.test/dir" }, ReasonCAOther},
		"no CA":           {func(_ *Issuer, o *Order) { o.Yes.Directory = "" }, ReasonCAOther},
		"no certificate":  {func(_ *Issuer, o *Order) { o.Which = 0 }, ReasonRequest},
		"no name":         {func(_ *Issuer, o *Order) { o.Name = "" }, ReasonRequest},
		"nothing to keep": {func(i *Issuer, _ *Order) { i.Waiting = nil }, ReasonRequest},
	} {
		t.Run(name, func(t *testing.T) {
			i := &Issuer{CA: testClient(), Waiting: &memWaiting{}, DNS: &fakeDNS{}}
			o := Order{Which: Pages, Name: gate, Yes: byHand}
			tc.edit(i, &o)
			_, err := i.Hand(ctx, o, true)
			asFailure(t, err, StageRequest, tc.reason)
		})
	}
}

// waitingFor is an issuer with one order kept for the pages, and its order.
func waitingFor(t *testing.T, left time.Duration) (*Issuer, Order, Asked) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	a := Asked{Which: Pages, Name: gate, Directory: elsewhere, Order: "https://ca.borte.test/order/1", Authz: "https://ca.borte.test/authz/1", Value: value, Until: now.Add(left)}
	i := &Issuer{CA: testClient(), Waiting: &memWaiting{all: []Asked{a}}, now: func() time.Time { return now },
		Poll: time.Millisecond, Patience: 50 * time.Millisecond, Settle: 30 * time.Millisecond}
	return i, Order{Which: Pages, Name: gate, Yes: Yes{Directory: elsewhere, Terms: onTestCA.Terms, Hand: true}}, a
}

// TestAValueIsShownOnlyWhileItHolds: one that the CA forgets within half an
// hour is no longer shown, nor one for another name, certificate or CA.
func TestAValueIsShownOnlyWhileItHolds(t *testing.T) {
	for name, tc := range map[string]struct {
		left time.Duration
		edit func(*Asked)
		good bool
	}{
		"a day":                 {left: 24 * time.Hour, good: true},
		"just long enough":      {left: handMargin + time.Second, good: true},
		"half an hour":          {left: handMargin},
		"over":                  {left: -time.Minute},
		"another name":          {left: 24 * time.Hour, edit: func(a *Asked) { a.Name = "other.borte.test" }},
		"the other certificate": {left: 24 * time.Hour, edit: func(a *Asked) { a.Which = Places }},
		"another CA":            {left: 24 * time.Hour, edit: func(a *Asked) { a.Directory = "https://other.borte.test/dir" }},
		"a value that is none":  {left: 24 * time.Hour, edit: func(a *Asked) { a.Value = "\x1b[2J" }},
		"an order nowhere":      {left: 24 * time.Hour, edit: func(a *Asked) { a.Order = "" }},
	} {
		i, o, a := waitingFor(t, tc.left)
		if tc.edit != nil {
			tc.edit(&a)
			i.Waiting = &memWaiting{all: []Asked{a}}
		}
		got, err := i.asked(o)
		if tc.good && (err != nil || got != a) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if !tc.good {
			asFailure(t, err, StageFind, ReasonNoRecord)
		}
	}
	i, o, _ := waitingFor(t, time.Hour)
	i.Waiting = &memWaiting{loadErr: errors.New("damaged")}
	_, err := i.Hand(context.Background(), o, false)
	asFailure(t, err, StageFind, ReasonJournal)
}

// says is a fake name server's answer: values, or none at all when silent.
type says struct {
	values []string
	silent bool
}

// TestTheRecordIsThereOnceEveryServerThatAnswersHasIt: one that does not answer
// is left out while another does, one that has the old value or none is not.
func TestTheRecordIsThereOnceEveryServerThatAnswersHasIt(t *testing.T) {
	old := strings.Repeat("o", 43)
	has, other, none, silent := says{values: []string{old, value}}, says{values: []string{old}}, says{}, says{silent: true}
	for name, tc := range map[string]struct {
		servers []says
		want    Seen
	}{
		"one has it":                     {[]says{has}, SeenAll},
		"all have it":                    {[]says{has, has, has}, SeenAll},
		"one is silent":                  {[]says{has, silent, has}, SeenAll},
		"only one answers":               {[]says{silent, has}, SeenAll},
		"one has the old value":          {[]says{has, other}, SeenSome},
		"one has none":                   {[]says{none, has}, SeenSome},
		"all have the old value":         {[]says{other, other}, SeenOther},
		"the old value, none and silent": {[]says{none, other, silent}, SeenOther},
		"none has any":                   {[]says{none, none}, SeenNone},
		"nobody answers":                 {[]says{silent, silent}, 0},
		"no server":                      {nil, 0},
	} {
		i := &Issuer{DNS: serversOf(tc.servers)}
		seen, _, err := i.sees(context.Background(), Place{Name: handName, Zone: "borte.test"}, value)
		if tc.want == 0 {
			asFailure(t, err, StageVisible, ReasonDNS)
			continue
		}
		if err != nil || seen != tc.want {
			t.Errorf("%s: %v, %v", name, seen, err)
		}
	}
}

// serversOf is DNS with one name server for each of all. The first address of
// each never answers, so the second has to be asked.
func serversOf(all []says) *fakeDNS {
	d := &fakeDNS{}
	answers := map[netip.AddrPort]says{}
	for n, s := range all {
		dead := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(n)}), 53)
		live := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(n)}), 53)
		d.servers, answers[live] = append(d.servers, []netip.AddrPort{dead, live}), s
	}
	d.txt = func(server netip.AddrPort, _ string) ([]string, error) {
		s, ok := answers[server]
		if !ok || s.silent {
			return nil, errDNS
		}
		return s.values, nil
	}
	return d
}

// TestTheWaitForCopiesCountsFromTheFirstSight: an order that goes on later
// waits only what is left, and a value that went away begins again.
func TestTheWaitForCopiesCountsFromTheFirstSight(t *testing.T) {
	i, _, _ := waitingFor(t, time.Hour)
	now := time.Now()
	i.now = func() time.Time { return now }
	i.Settle = time.Hour
	i.DNS = serversOf([]says{{values: []string{value}}})
	at := Place{Name: handName, Zone: "borte.test"}
	look := func() time.Time {
		t.Helper()
		_, since, err := i.sees(context.Background(), at, value)
		if err != nil {
			t.Fatal(err)
		}
		return since
	}
	first := look()
	now = now.Add(time.Hour)
	if since := look(); !since.Equal(first) {
		t.Errorf("seen since %v, first at %v", since, first)
	}
	began := time.Now()
	if err := i.written(context.Background(), at, value); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("the order waited %v once more", took)
	}
	i.DNS = serversOf([]says{{}})
	if since := look(); !since.IsZero() {
		t.Errorf("a value that went away is seen since %v", since)
	}
	i.DNS = serversOf([]says{{values: []string{value}}})
	if since := look(); !since.Equal(now) {
		t.Errorf("seen again since %v, not %v", since, now)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	asFailure(t, i.written(ctx, at, value), StageVisible, ReasonNotVisible)
}

// TestAValueOnSomeServersIsWaitedFor: the others get it within minutes, and one
// that never does stops the order before the CA hears of it.
func TestAValueOnSomeServersIsWaitedFor(t *testing.T) {
	i, _, _ := waitingFor(t, time.Hour)
	at := Place{Name: handName, Zone: "borte.test"}
	i.DNS = serversOf([]says{{values: []string{value}}, {}})
	asFailure(t, i.written(context.Background(), at, value), StageVisible, ReasonNotVisible)

	i.Patience = 10 * time.Second
	asked := 0
	all := serversOf([]says{{values: []string{value}}})
	then := all.txt
	all.txt = func(s netip.AddrPort, name string) ([]string, error) { return then(s, name) }
	i.DNS = turnsGood{late: serversOf([]says{{values: []string{value}}, {}}), good: all, asked: &asked}
	if err := i.written(context.Background(), at, value); err != nil || asked < 2 {
		t.Errorf("after %d looks: %v", asked, err)
	}
}

// turnsGood is DNS whose servers have all got the value at the second look.
type turnsGood struct {
	late, good *fakeDNS
	asked      *int
}

func (d turnsGood) CNAME(ctx context.Context, name string) (string, error) {
	return d.good.CNAME(ctx, name)
}

func (d turnsGood) Where(ctx context.Context, name string) (Place, []string, error) {
	return d.good.Where(ctx, name)
}

func (d turnsGood) Servers(ctx context.Context, zone string) ([][]netip.AddrPort, error) {
	if *d.asked++; *d.asked > 1 {
		return d.good.Servers(ctx, zone)
	}
	return d.late.Servers(ctx, zone)
}

func (d turnsGood) TXT(ctx context.Context, s netip.AddrPort, name string) ([]string, error) {
	if *d.asked > 1 {
		return d.good.TXT(ctx, s, name)
	}
	return d.late.TXT(ctx, s, name)
}

// TestWhatIsKeptIsOneOrderForEachCertificate: a newer one takes the older one's
// place, the other certificate's stays, and what cannot be read is written anew.
func TestWhatIsKeptIsOneOrderForEachCertificate(t *testing.T) {
	i, _, pages := waitingFor(t, 24*time.Hour)
	w := i.Waiting.(*memWaiting)
	places := pages
	places.Which, places.Order = Places, "https://ca.borte.test/order/2"
	newer := pages
	newer.Order = "https://ca.borte.test/order/3"
	for _, a := range []Asked{places, newer} {
		if err := i.keep(a.Which, a); err != nil {
			t.Fatal(err)
		}
	}
	if all, _ := w.Load(); !slices.Equal(all, []Asked{places, newer}) {
		t.Errorf("kept %+v", all)
	}
	for _, reason := range []Reason{ReasonCAUnreachable, ReasonCALimit} {
		i.spent(context.Background(), Pages, fail(StageCheck, reason, nil))
	}
	ended, end := context.WithCancel(context.Background())
	end()
	i.spent(ended, Pages, fail(StageCheck, ReasonCAChallenge, nil))
	if all, _ := w.Load(); len(all) != 2 {
		t.Errorf("an order that can go on later was forgotten: %+v", all)
	}
	i.spent(context.Background(), Pages, fail(StageCheck, ReasonCAChallenge, nil))
	if all, _ := w.Load(); !slices.Equal(all, []Asked{places}) {
		t.Errorf("after a spent value: %+v", all)
	}
	w.loadErr = errors.New("damaged")
	if err := i.keep(Pages, pages); err != nil {
		t.Fatal(err)
	}
	w.loadErr = nil
	if all, _ := w.Load(); !slices.Equal(all, []Asked{pages}) {
		t.Errorf("after a damaged file: %+v", all)
	}
}

// TestARecordByHandHoldsNothingElse: root's terminal and the gate's page show
// it, so each part has to be what it says.
func TestARecordByHandHoldsNothingElse(t *testing.T) {
	good := Hand{At: Place{Name: handName, Zone: "borte.test"}, Servers: []string{"ns1.borte.test", "ns2.borte.test"}, Value: value, Until: time.Unix(1800000000, 0), Seen: SeenOther}
	if !good.Valid() {
		t.Fatal("a good one is refused")
	}
	for name, edit := range map[string]func(*Hand){
		"no place":              func(h *Hand) { h.At = Place{} },
		"no zone":               func(h *Hand) { h.At.Zone = "" },
		"another zone":          func(h *Hand) { h.At.Zone = "other.test" },
		"a server that is none": func(h *Hand) { h.Servers = []string{"ns1\x1b[2J"} },
		"many servers":          func(h *Hand) { h.Servers = []string{"a.test", "b.test", "c.test"} },
		"no value":              func(h *Hand) { h.Value = "" },
		"a value that is none":  func(h *Hand) { h.Value = value + "\n" },
		"a value not needed":    func(h *Hand) { h.Seen = SeenNeedless },
		"not seen":              func(h *Hand) { h.Seen = 0 },
		"seen beyond":           func(h *Hand) { h.Seen = SeenNeedless + 1 },
		"no end":                func(h *Hand) { h.Until = time.Time{} },
		"part of a second":      func(h *Hand) { h.Until = h.Until.Add(1) },
	} {
		h := good
		edit(&h)
		if h.Valid() {
			t.Errorf("%s: taken", name)
		}
	}
	for s := Seen(0); s < 9; s++ {
		if s.Ready() != (s == SeenAll || s == SeenNeedless) {
			t.Errorf("%d: ready %v", s, s.Ready())
		}
	}
}
