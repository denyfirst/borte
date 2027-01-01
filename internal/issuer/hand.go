package issuer

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/denyfirst/borte/internal/hostname"
)

// This file is the order whose record a person writes by hand ([ADR 0022]). It
// has two halves, days apart. Hand places the order and says what to write;
// Issue goes on with it once every name server that answers has the value.
//
// [ADR 0022]: https://github.com/denyfirst/borte/blob/main/docs/adr/0022-the-dns-you-have.md

const (
	// MaxHand is the longest a value is shown for. Let's Encrypt takes one for
	// a week.
	MaxHand = 7 * 24 * time.Hour
	// handMargin is how long a value has to hold still for it to be shown: who
	// writes the record needs minutes, and so does the order after it.
	handMargin = 30 * time.Minute
	// MaxAsked is the most orders kept: one for each certificate.
	MaxAsked = 2
)

// Asked is an order that waits for a person's record.
type Asked struct {
	Which Which  `json:"which"`
	Name  string `json:"name"` // the pages' name
	// Directory is the CA's the order is at, and Order and Authz its address
	// and its one authorization's there.
	Directory string `json:"directory"`
	Order     string `json:"order"`
	Authz     string `json:"authz"`
	// Value is what the record has to hold, or "" when the CA asks for none:
	// it remembers the last one.
	Value string `json:"value,omitempty"`
	// Until is when the CA forgets the order.
	Until time.Time `json:"until"`
}

// Valid reports whether a is an order Borte could have kept.
func (a Asked) Valid() bool {
	return a.Which.Valid() && hostname.Valid(a.Name) && ValidAddress(a.Directory) && ValidAddress(a.Order) && ValidAddress(a.Authz) &&
		(a.Value == "" || validValue(a.Value)) && !a.Until.IsZero()
}

// Waiting keeps the orders that wait for a person's record. borte-certd keeps
// them in a file of its own, so a restart loses none.
type Waiting interface {
	Load() ([]Asked, error)
	Save([]Asked) error
}

// Seen is how far the record a person writes has come. The numbers are part of
// borte-certd's wire form: never reuse or reorder one.
type Seen uint8

const (
	// SeenNone: no name server has any value there.
	SeenNone Seen = iota + 1
	// SeenOther: they have another value, such as the last one.
	SeenOther
	// SeenSome: some have the value, others not yet.
	SeenSome
	// SeenAll: every one that answers has it.
	SeenAll
	// SeenNeedless: the CA asks for no record this time.
	SeenNeedless
)

// Valid reports whether s is one of them.
func (s Seen) Valid() bool { return s >= SeenNone && s <= SeenNeedless }

// Ready reports whether the order can go on.
func (s Seen) Ready() bool { return s == SeenAll || s == SeenNeedless }

// Hand is the record a person has to write, and how far it has come.
type Hand struct {
	// At is where it goes, and Servers some of the name servers its zone is
	// kept at: people know their DNS host by those.
	At      Place    `json:"at"`
	Servers []string `json:"servers,omitempty"`
	// Value is what it has to hold, or "" when the CA asks for none.
	Value string `json:"value,omitempty"`
	// Until is when the CA forgets the value, in whole seconds.
	Until time.Time `json:"until"`
	Seen  Seen      `json:"seen"`
}

// Zero reports whether h says nothing.
func (h Hand) Zero() bool {
	return h.At == Place{} && h.Servers == nil && h.Value == "" && h.Until.IsZero() && h.Seen == 0
}

// Valid reports whether h is a record that can be shown, with nothing in it
// that is not a name or a value.
func (h Hand) Valid() bool {
	return h.At.fits(true) && len(h.Servers) <= maxNamed &&
		!slices.ContainsFunc(h.Servers, func(s string) bool { return !hostname.ValidRecord(s) }) &&
		h.Seen.Valid() && (h.Value == "") == (h.Seen == SeenNeedless) && (h.Value == "" || validValue(h.Value)) &&
		!h.Until.IsZero() && h.Until.Nanosecond() == 0
}

// sightings are when each value was first at every name server: the wait for
// the copies out of sight counts from then, and not from when the order goes
// on. They are in memory alone, so after a restart the whole wait runs again.
type sightings struct {
	mu   sync.Mutex
	when map[string]time.Time
}

// note keeps what was seen of value at now, and returns since when it is at
// every name server.
func (s *sightings) note(value string, all bool, now time.Time) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !all {
		delete(s.when, value)
		return time.Time{}
	}
	if s.when == nil {
		s.when = make(map[string]time.Time)
	}
	if _, ok := s.when[value]; !ok {
		s.when[value] = now
	}
	return s.when[value]
}

// Hand returns the record a person has to write for the certificate o names,
// and how far it has come. It is the one of the order that waits; while none
// does, fresh places one, and without fresh there is ReasonNoRecord. A failure
// is a *Failure.
func (i *Issuer) Hand(ctx context.Context, o Order, fresh bool) (Hand, error) {
	if i.CA == nil || i.Waiting == nil || !o.Which.Valid() || !hostname.Valid(o.Name) {
		return Hand{}, fail(StageRequest, ReasonRequest, nil)
	}
	if !o.Yes.Hand || !ValidAddress(o.Yes.Directory) || o.Yes.Directory != i.CA.DirectoryURL {
		return Hand{}, fail(StageRequest, ReasonCAOther, nil)
	}
	a, err := i.asked(o)
	if f := (*Failure)(nil); fresh && errors.As(err, &f) && f.Reason == ReasonNoRecord {
		a, err = i.place(ctx, o)
	}
	if err != nil {
		return Hand{}, err
	}
	at, servers, err := i.DNS.Where(ctx, o.Name)
	if err != nil {
		return Hand{}, whereFailure(err)
	}
	h := Hand{At: at, Servers: servers, Value: a.Value, Until: a.Until.UTC().Truncate(time.Second), Seen: SeenNeedless}
	if a.Value != "" {
		if h.Seen, _, err = i.sees(ctx, at, a.Value); err != nil {
			return Hand{}, err
		}
	}
	if !h.Valid() {
		return Hand{}, fail(StageFind, ReasonCNAME, nil)
	}
	return h, nil
}

// whereFailure names why it is not known where the record goes.
func whereFailure(err error) error {
	if f := (*Failure)(nil); errors.As(err, &f) {
		return f
	}
	if errors.Is(err, ErrNoDomain) {
		return fail(StageFind, ReasonCNAME, err)
	}
	return fail(StageFind, ReasonDNS, err)
}

// asked returns the order that waits for o's record, while its value holds
// long enough to be written.
func (i *Issuer) asked(o Order) (Asked, error) {
	i.waitMu.Lock()
	defer i.waitMu.Unlock()
	all, err := i.Waiting.Load()
	if err != nil {
		return Asked{}, fail(StageFind, ReasonJournal, err)
	}
	for _, a := range all {
		if i.waits(a, o) {
			return a, nil
		}
	}
	return Asked{}, fail(StageFind, ReasonNoRecord, nil)
}

// waits reports whether a is o's, and its value holds long enough still.
func (i *Issuer) waits(a Asked, o Order) bool {
	return a.Valid() && a.Which == o.Which && a.Name == o.Name && a.Directory == o.Yes.Directory && a.Until.After(i.clock().Add(handMargin))
}

// keep keeps a in the place of any order for the same certificate, or with the
// zero Asked none for which.
func (i *Issuer) keep(which Which, a Asked) error {
	i.waitMu.Lock()
	defer i.waitMu.Unlock()
	all, err := i.Waiting.Load()
	if err != nil {
		// What cannot be read is of no use, and is written anew.
		all = nil
	}
	all = slices.DeleteFunc(all, func(b Asked) bool { return !b.Valid() || b.Which == which })
	if a != (Asked{}) {
		all = append(all, a)
	}
	return i.Waiting.Save(all)
}

// place places the order that waits for o's record. It asks for no profile, so
// the certificate is the longest the CA gives.
func (i *Issuer) place(ctx context.Context, o Order) (Asked, error) {
	if !i.busy.TryLock() {
		return Asked{}, fail(StageRequest, ReasonBusy, nil)
	}
	defer i.busy.Unlock()
	// Another question may have placed one meanwhile.
	if a, err := i.asked(o); err == nil {
		return a, nil
	}
	dir, err := i.CA.Discover(ctx)
	if err != nil {
		return Asked{}, caFailure(StageAccount, err)
	}
	if err := i.account(ctx, dir, o); err != nil {
		return Asked{}, err
	}
	order, err := i.CA.AuthorizeOrder(ctx, acme.DomainIDs(o.Which.Holds(o.Name)))
	if err != nil {
		return Asked{}, caFailure(StageOrder, err)
	}
	if len(order.AuthzURLs) != 1 {
		return Asked{}, fail(StageOrder, ReasonCA, nil)
	}
	authz, err := i.CA.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		return Asked{}, caFailure(StageOrder, err)
	}
	_, value, err := i.challenge(authz, o)
	if err != nil {
		return Asked{}, err
	}
	a := Asked{Which: o.Which, Name: o.Name, Directory: o.Yes.Directory, Order: order.URI, Authz: order.AuthzURLs[0], Value: value,
		Until: i.clock().Add(MaxHand).UTC().Truncate(time.Second)}
	for _, t := range []time.Time{order.Expires, authz.Expires} {
		if !t.IsZero() && t.Before(a.Until) {
			a.Until = t.UTC().Truncate(time.Second)
		}
	}
	if !i.waits(a, o) {
		return Asked{}, fail(StageOrder, ReasonCA, nil)
	}
	if err := i.keep(o.Which, a); err != nil {
		return Asked{}, fail(StageOrder, ReasonJournal, err)
	}
	return a, nil
}

// sees asks every name server of at's zone for value, all at once, and says how
// far it has come, and since when it is at each of them.
func (i *Issuer) sees(ctx context.Context, at Place, value string) (Seen, time.Time, error) {
	servers, err := i.DNS.Servers(ctx, at.Zone)
	if err != nil || len(servers) == 0 {
		return 0, time.Time{}, fail(StageVisible, ReasonDNS, err)
	}
	type said struct{ answered, has, other bool }
	all := make([]said, len(servers))
	var wg sync.WaitGroup
	for n, addrs := range servers {
		wg.Go(func() {
			all[n].answered, all[n].has, all[n].other = i.saysAt(ctx, addrs, at.Name, value)
		})
	}
	wg.Wait()
	answered, has, other := 0, 0, false
	for _, s := range all {
		if s.answered {
			answered++
		}
		if s.has {
			has++
		}
		other = other || s.other
	}
	since := i.seen.note(value, answered > 0 && has == answered, i.clock())
	switch {
	case answered == 0:
		return 0, time.Time{}, fail(StageVisible, ReasonDNS, nil)
	case has == answered:
		return SeenAll, since, nil
	case has > 0:
		return SeenSome, since, nil
	case other:
		return SeenOther, since, nil
	}
	return SeenNone, since, nil
}

// saysAt asks one name server, at its addresses in turn until one answers.
func (i *Issuer) saysAt(ctx context.Context, addrs []netip.AddrPort, name, value string) (answered, has, other bool) {
	for _, a := range addrs {
		values, err := i.DNS.TXT(ctx, a, name)
		if err != nil {
			continue
		}
		has = slices.Contains(values, value)
		return true, has, !has && len(values) > 0
	}
	return false, false, false
}

// issueHand goes on with the order that waits for o's record, once the record
// is there. The CA hears nothing before: a value it looked for and did not find
// is spent, and somebody would have to write another.
func (i *Issuer) issueHand(ctx context.Context, o Order, stage func(Stage)) (order *acme.Order, err error) {
	stage(StageFind)
	a, err := i.asked(o)
	if err != nil {
		return nil, err
	}
	at, _, err := i.DNS.Where(ctx, o.Name)
	if err != nil {
		return nil, whereFailure(err)
	}
	stage(StageVisible)
	if a.Value != "" {
		if err := i.written(ctx, at, a.Value); err != nil {
			return nil, err
		}
	}
	stage(StageCheck)
	if err := i.proved(ctx, o, a); err != nil {
		return nil, err
	}
	stage(StageFinish)
	if order, err = i.CA.WaitOrder(ctx, a.Order); err != nil {
		f := caFailure(StageFinish, err)
		i.spent(ctx, o.Which, f)
		return nil, f
	}
	return order, nil
}

// written waits until every name server that answers has value, and then for
// the copies of them this host cannot see (DefaultSettle says why). A value
// that none has yet is not waited for.
func (i *Issuer) written(ctx context.Context, at Place, value string) error {
	patience, poll, settle := i.timing()
	wait, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	var since time.Time
	for {
		seen, when, err := i.sees(wait, at, value)
		if err != nil {
			return err
		}
		if seen == SeenAll {
			since = when
			break
		}
		if seen != SeenSome {
			return fail(StageVisible, ReasonNotWritten, nil)
		}
		if err := pause(wait, poll); err != nil {
			return fail(StageVisible, ReasonNotVisible, err)
		}
	}
	if err := pause(ctx, settle-i.clock().Sub(since)); err != nil {
		return fail(StageVisible, ReasonNotVisible, err)
	}
	return nil
}

// pause waits d, or until ctx ends.
func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(max(d, 0))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// proved has the CA look at the record of a, unless it has already.
func (i *Issuer) proved(ctx context.Context, o Order, a Asked) error {
	authz, err := i.CA.GetAuthorization(ctx, a.Authz)
	if err != nil {
		f := caFailure(StageCheck, err)
		i.spent(ctx, o.Which, f)
		return f
	}
	if authz.Status != acme.StatusValid && authz.Status != acme.StatusPending {
		f := fail(StageCheck, ReasonNoRecord, nil)
		i.spent(ctx, o.Which, f)
		return f
	}
	chal, value, err := i.challenge(authz, o)
	if err != nil || chal != nil && value != a.Value {
		f := fail(StageCheck, ReasonCA, err)
		i.spent(ctx, o.Which, f)
		return f
	}
	if chal == nil {
		return nil
	}
	if _, err = i.CA.Accept(ctx, chal); err == nil {
		_, err = i.CA.WaitAuthorization(ctx, authz.URI)
	}
	if err != nil {
		f := caFailure(StageCheck, err)
		i.spent(ctx, o.Which, f)
		return f
	}
	return nil
}

// spent forgets which's order when f leaves it of no use. The next record is
// for a new order.
func (i *Issuer) spent(ctx context.Context, which Which, f *Failure) {
	if ctx.Err() == nil && f.Spent() {
		_ = i.keep(which, Asked{}) // one that stays is refused by the CA, and goes then
	}
}

// Spent reports whether the record a person wrote is of no use after f, so
// another has to be written: the CA was asked, and did not say to ask later.
func (f *Failure) Spent() bool {
	switch f.Reason {
	case ReasonNoRecord:
		return true
	case ReasonCAUnreachable, ReasonCALimit, ReasonStopped:
		return false
	}
	return f.Stage == StageCheck || f.Stage == StageFinish
}
