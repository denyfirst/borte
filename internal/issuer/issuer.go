// Package issuer gets the gate's two certificates from Let's Encrypt by
// DNS-01 ([ADR 0009]): the pages', for their name alone, and the web
// places', for the wildcard under it alone. It is `borte-certd`'s core,
// without its socket or files.
//
// One order runs at a time, for one certificate, step by step:
//
//  1. the provider's token is checked: one that can manage tokens is
//     refused;
//  2. the ACME account is found, or made when the CA's terms are the ones
//     root said yes to; only the pages' order makes one;
//  3. the order is placed, with the tlsserver profile when the CA offers it;
//  4. _acme-challenge.<name>, the same record for both certificates, is
//     followed through at most eight CNAMEs, and the provider says which of
//     the token's zones holds where it leads; a token whose policies let it
//     write more than that record is refused there;
//  5. the value is noted, then written there;
//  6. every name server of that zone is asked until each answers with it,
//     for at most ten minutes, and then the copies of them this host cannot
//     see are given five minutes more;
//  7. the CA is told to check, and the order is finalised with the request
//     the key's holder made;
//  8. the value is removed, also after a failure; one a crash left behind
//     is removed before the next order, since it was noted first.
//
// A failure is one Stage and one Reason, both small numbers with plain
// words, so nothing the CA, the provider or DNS sent travels further.
//
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
package issuer

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/hostname"
)

// Profile is the CA's order profile asked for when it offers it: Let's
// Encrypt's for TLS servers, with 45-day certificates.
const Profile acme.ProfileName = "tlsserver"

// Times.
const (
	// DefaultPatience is how long a written record may take to reach every
	// name server of its zone.
	DefaultPatience = 10 * time.Minute
	// DefaultPoll is the time between looks at the name servers.
	DefaultPoll = 5 * time.Second
	// DefaultSettle is how long the CA is kept waiting once every name
	// server answers with the record. deSEC's name servers are anycast:
	// each is a copy in many places, and this host asks only the nearest.
	// A copy elsewhere may have the record minutes later, and the CA looks
	// from several places at once. deSEC gives no sign that every copy has
	// it. Five minutes outlasts the slowest copies deSEC's users have
	// measured, and the five minutes for which deSEC's zones let a
	// resolver keep an earlier try's "no such name".
	DefaultSettle = 5 * time.Minute
	// removeTimeout bounds removing one record, also after the order's own
	// context ended.
	removeTimeout = time.Minute
)

// Stage is a step of an order.
type Stage uint8

// The stages, in order. The numbers are part of borte-certd's wire form:
// never reuse or reorder one.
const (
	StageRequest Stage = iota + 1
	StageToken
	StageAccount
	StageOrder
	StageFind
	StageWrite
	StageVisible
	StageCheck
	StageRemove
	StageFinish
)

var stageWords = [...]string{
	StageRequest: "Checking the request",
	StageToken:   "Checking the DNS token",
	StageAccount: "Checking the account at Let's Encrypt",
	StageOrder:   "Ordering the certificate",
	StageFind:    "Finding where the challenge record lives",
	StageWrite:   "Writing the challenge record",
	StageVisible: "Waiting a few minutes until every name server has the record",
	StageCheck:   "Let's Encrypt is checking the record",
	StageRemove:  "Removing the challenge record",
	StageFinish:  "Collecting the certificate",
}

// Valid reports whether s is one of the stages.
func (s Stage) Valid() bool { return s >= StageRequest && s <= StageFinish }

func (s Stage) String() string {
	if !s.Valid() {
		return "An unknown step"
	}
	return stageWords[s]
}

// Reason is why an order failed.
type Reason uint8

// The reasons. The numbers are part of borte-certd's wire form: never
// reuse or reorder one.
const (
	ReasonBusy Reason = iota + 1
	ReasonRequest
	ReasonToken
	ReasonTokenPower
	ReasonNoZone
	ReasonCNAME
	ReasonDNS
	ReasonNotVisible
	ReasonProvider
	ReasonProviderBusy
	ReasonCAUnreachable
	ReasonCALimit
	ReasonCAName
	ReasonCAA
	ReasonCAChallenge
	ReasonCATerms
	ReasonCA
	ReasonCertificate
	ReasonStopped
	ReasonJournal
	ReasonCANoTerms
	ReasonNoToken
	ReasonCAOther
	ReasonTokenWide
	ReasonTokenID
	ReasonTokenUnreadable
	ReasonNoAccount
	ReasonTooSoon
	ReasonNoRecord
	ReasonNotWritten
)

var reasonWords = [...]string{
	ReasonBusy:            "another order is running",
	ReasonRequest:         "the certificate request is not one for this gate's name",
	ReasonToken:           "deSEC refused the token: it may be wrong or expired, not allowed from this address, or not allowed to write this record",
	ReasonTokenPower:      "the token can manage deSEC tokens, so it could give itself any power; make one that can only write the challenge record",
	ReasonNoZone:          "none of the token's zones at deSEC holds the challenge record",
	ReasonCNAME:           "the challenge record's name leads through more than eight CNAMEs, in a circle, or to a name that cannot be one",
	ReasonDNS:             "DNS did not answer: the host's resolvers, or the zone's name servers",
	ReasonNotVisible:      "the record did not reach every name server of its zone within ten minutes",
	ReasonProvider:        "deSEC could not be reached, or refused the change",
	ReasonProviderBusy:    "deSEC asks to wait before the next change",
	ReasonCAUnreachable:   "Let's Encrypt could not be reached, or failed",
	ReasonCALimit:         "a Let's Encrypt rate limit was reached",
	ReasonCAName:          "Let's Encrypt will not issue for this name",
	ReasonCAA:             "the domain's CAA record does not allow this Let's Encrypt account",
	ReasonCAChallenge:     "Let's Encrypt did not find the challenge record",
	ReasonCATerms:         "Let's Encrypt's subscriber agreement is not the one root said yes to; root must agree to it again",
	ReasonCA:              "Let's Encrypt refused the order",
	ReasonCertificate:     "the certificate Let's Encrypt sent is not one for this request",
	ReasonStopped:         "the order was stopped",
	ReasonJournal:         "the note of the record written could not be kept",
	ReasonCANoTerms:       "Let's Encrypt's directory names no subscriber agreement that can be shown",
	ReasonNoToken:         "no deSEC token was given yet",
	ReasonCAOther:         "borte-certd orders from another CA than the one root said yes to, so root must say yes again",
	ReasonTokenWide:       "the token's policies let it write more than the challenge record; make a new one with sudo borte certificate --lets-encrypt",
	ReasonTokenID:         "the token's ID is not this token's; give the token again with sudo borte certificate --lets-encrypt",
	ReasonTokenUnreadable: "the token kept cannot be read, so it is not used; give it again with sudo borte certificate --lets-encrypt",
	ReasonNoAccount:       "there is no account at Let's Encrypt yet; it comes with the pages' certificate",
	ReasonTooSoon:         "the last order for the web places' certificate began less than fifteen minutes ago",
	ReasonNoRecord:        "no DNS record waits to be written by hand, or the one that did held for a week only; ask for a new one with sudo borte certificate --lets-encrypt",
	ReasonNotWritten:      "the DNS record written by hand is not there yet",
}

// Valid reports whether r is one of the reasons.
func (r Reason) Valid() bool { return r >= ReasonBusy && r <= ReasonNotWritten }

func (r Reason) String() string {
	if !r.Valid() {
		return "an unknown reason"
	}
	return reasonWords[r]
}

// Failure is a failed order: the stage it failed at and why.
type Failure struct {
	Stage  Stage
	Reason Reason
	// Wait is how long the CA or the provider asked to wait, when it said.
	Wait time.Duration
	err  error
}

func (f *Failure) Error() string { return "issuer: " + f.Stage.String() + ": " + f.Reason.String() }

// Unwrap gives the error underneath, for tests; it is never shown.
func (f *Failure) Unwrap() error { return f.err }

func fail(s Stage, r Reason, err error) *Failure { return &Failure{Stage: s, Reason: r, err: err} }

// Provider writes the challenge record. *desec.Client is one.
type Provider interface {
	// Check refuses a token with more power than it needs.
	Check(ctx context.Context) error
	// Zone returns the token's zone that holds name.
	Zone(ctx context.Context, name string) (string, error)
	// Narrow refuses a token that may write anything but name's TXT
	// record set in zone.
	Narrow(ctx context.Context, zone, name string) error
	// Add adds value to name's TXT records in zone.
	Add(ctx context.Context, zone, name, value string) error
	// Remove takes value out of name's TXT records in zone.
	Remove(ctx context.Context, zone, name, value string) error
}

// ErrNoToken is every answer of NoToken.
var ErrNoToken = errors.New("issuer: no DNS token was given")

// NoToken is the provider while root has given no token: every order stops
// at the token's check, and nothing is written.
type NoToken struct{}

func (NoToken) Check(context.Context) error                          { return ErrNoToken }
func (NoToken) Zone(context.Context, string) (string, error)         { return "", ErrNoToken }
func (NoToken) Narrow(context.Context, string, string) error         { return ErrNoToken }
func (NoToken) Add(context.Context, string, string, string) error    { return ErrNoToken }
func (NoToken) Remove(context.Context, string, string, string) error { return ErrNoToken }

// ErrTokenUnreadable is every answer of Unreadable.
var ErrTokenUnreadable = errors.New("issuer: the DNS token kept cannot be read")

// Unreadable is the provider while the token kept cannot be read: it is
// not used, and every order stops at the token's check and writes nothing.
// borte-certd still runs, so root can read the CA's agreement and give the
// token again.
type Unreadable struct{}

func (Unreadable) Check(context.Context) error                          { return ErrTokenUnreadable }
func (Unreadable) Zone(context.Context, string) (string, error)         { return "", ErrTokenUnreadable }
func (Unreadable) Narrow(context.Context, string, string) error         { return ErrTokenUnreadable }
func (Unreadable) Add(context.Context, string, string, string) error    { return ErrTokenUnreadable }
func (Unreadable) Remove(context.Context, string, string, string) error { return ErrTokenUnreadable }

// providerFailure names a provider's error.
func providerFailure(s Stage, err error) *Failure {
	switch {
	case errors.Is(err, ErrNoToken):
		return fail(s, ReasonNoToken, err)
	case errors.Is(err, ErrTokenUnreadable):
		return fail(s, ReasonTokenUnreadable, err)
	case errors.Is(err, desec.ErrToken):
		return fail(s, ReasonToken, err)
	case errors.Is(err, desec.ErrTokenPower):
		return fail(s, ReasonTokenPower, err)
	case errors.Is(err, desec.ErrTokenWide):
		return fail(s, ReasonTokenWide, err)
	case errors.Is(err, desec.ErrTokenID):
		return fail(s, ReasonTokenID, err)
	case errors.Is(err, desec.ErrNoZone):
		return fail(s, ReasonNoZone, err)
	case errors.Is(err, desec.ErrBusy):
		return fail(s, ReasonProviderBusy, err)
	}
	return fail(s, ReasonProvider, err)
}

// Record is a challenge value written at the provider.
type Record struct {
	Zone  string `json:"zone"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// valid reports whether r can be removed: a name inside its zone and an
// ACME value.
func (r Record) valid() bool {
	_, under := hostname.Under(r.Name, r.Zone)
	return under && hostname.ValidRecord(r.Zone) && hostname.ValidRecord(r.Name) && validValue(r.Value)
}

// validValue reports whether v is an ACME DNS-01 value: the base64url form
// of a SHA-256 hash, 43 characters.
func validValue(v string) bool {
	if len(v) != 43 {
		return false
	}
	for i := range len(v) {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Journal keeps the records written and not yet removed, so a crash does
// not leave one behind for long. borte-certd keeps it in a file of its own.
type Journal interface {
	Load() ([]Record, error)
	Save([]Record) error
}

// Issuer runs orders.
type Issuer struct {
	// CA is the ACME client. Its Key is the account key, its DirectoryURL
	// the CA's directory, and its HTTPClient one from HTTPClient.
	CA       *acme.Client
	Provider Provider
	DNS      DNS
	Journal  Journal
	// Waiting keeps the orders whose record a person writes by hand.
	Waiting Waiting
	// Patience, Poll and Settle replace DefaultPatience, DefaultPoll and
	// DefaultSettle when set.
	Patience, Poll, Settle time.Duration

	busy   sync.Mutex // held by the one order running
	waitMu sync.Mutex // held while Waiting is read or changed
	seen   sightings
	ariMu  sync.Mutex
	ari    ariState
	acctMu sync.Mutex
	acct   string // the account's address at the CA, once known
	now    func() time.Time
	random func(n int64) int64 // in [0, n)
}

// Order is what one order asks for.
type Order struct {
	// Which is the certificate ordered, Name the pages' name, and Request
	// the certificate request, in DER, that the key's holder made.
	Which   Which
	Name    string
	Request []byte
	// Yes is what root said yes to. The order runs only when its
	// directory is the one this issuer orders from. An account is made
	// only by the pages' order, and only when the CA's terms are exactly
	// its terms; an account that exists needs none.
	Yes Yes
}

// Yes is what root said yes to: one CA, by its directory, and the
// subscriber agreement that CA named then. Let's Encrypt's staging service
// names the same agreement as Let's Encrypt, so the agreement alone does
// not say which CA root chose. Hand is that a person writes each record by
// hand, so that the gate keeps no key to anybody's DNS.
type Yes struct {
	Directory string
	Terms     string
	Hand      bool
}

// Valid reports whether y is one root could have said yes to: a CA's
// directory and an agreement, each in shape.
func (y Yes) Valid() bool { return ValidAddress(y.Directory) && ValidTerms(y.Terms) }

// ErrBusy is Recover called while an order runs.
var ErrBusy = errors.New("issuer: an order is running")

func (i *Issuer) clock() time.Time {
	if i.now != nil {
		return i.now()
	}
	return time.Now()
}

// uniform returns a number in [0, n), n > 0, no one outside can guess.
func (i *Issuer) uniform(n int64) int64 {
	if i.random != nil {
		return i.random(n)
	}
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0
	}
	return v.Int64()
}

// Issue runs one order and returns the chain, leaf first. stage, when set,
// is told each stage as it begins. A failure is a *Failure.
func (i *Issuer) Issue(ctx context.Context, o Order, stage func(Stage)) ([][]byte, error) {
	if !i.busy.TryLock() {
		return nil, fail(StageRequest, ReasonBusy, nil)
	}
	defer i.busy.Unlock()
	if stage == nil {
		stage = func(Stage) {}
	}
	chain, err := i.issue(ctx, o, stage)
	if f := (*Failure)(nil); errors.As(err, &f) && ctx.Err() != nil {
		f.Reason = ReasonStopped
	}
	return chain, err
}

func (i *Issuer) issue(ctx context.Context, o Order, stage func(Stage)) ([][]byte, error) {
	stage(StageRequest)
	req, err := CheckRequest(o.Request, o.Which, o.Name)
	if err != nil {
		return nil, fail(StageRequest, ReasonRequest, err)
	}
	if i.CA == nil || !ValidAddress(o.Yes.Directory) || o.Yes.Directory != i.CA.DirectoryURL {
		return nil, fail(StageRequest, ReasonCAOther, nil)
	}
	if o.Yes.Hand {
		order, err := i.issueHand(ctx, o, stage)
		if err != nil {
			return nil, err
		}
		chain, err := i.collect(ctx, o, req, order)
		if f := (*Failure)(nil); err == nil {
			_ = i.keep(o.Which, Asked{}) // a spent one that stays is refused by the CA, and goes then
		} else if errors.As(err, &f) {
			i.spent(ctx, o.Which, f)
		}
		return chain, err
	}
	// What an earlier order left behind goes first; what cannot go yet
	// stays noted, and holds this order up no more than the provider does.
	_ = i.recover(ctx)

	stage(StageToken)
	if err := i.Provider.Check(ctx); err != nil {
		return nil, providerFailure(StageToken, err)
	}
	stage(StageAccount)
	dir, err := i.CA.Discover(ctx)
	if err != nil {
		return nil, caFailure(StageAccount, err)
	}
	if err := i.account(ctx, dir, o); err != nil {
		return nil, err
	}

	stage(StageOrder)
	var opts []acme.OrderOption
	if _, ok := dir.Profiles[Profile]; ok {
		opts = append(opts, acme.WithOrderIssuanceProfile(Profile))
	}
	order, err := i.CA.AuthorizeOrder(ctx, acme.DomainIDs(o.Which.Holds(o.Name)), opts...)
	if err != nil {
		return nil, caFailure(StageOrder, err)
	}
	if len(order.AuthzURLs) != 1 {
		return nil, fail(StageOrder, ReasonCA, nil)
	}
	if err := i.authorize(ctx, o, order.AuthzURLs[0], stage); err != nil {
		return nil, err
	}

	stage(StageFinish)
	if order, err = i.CA.WaitOrder(ctx, order.URI); err != nil {
		return nil, caFailure(StageFinish, err)
	}
	return i.collect(ctx, o, req, order)
}

// collect has the CA issue for the request of o under order, whose name is
// proved, and holds what it sends to the request.
func (i *Issuer) collect(ctx context.Context, o Order, req *x509.CertificateRequest, order *acme.Order) ([][]byte, error) {
	chain, _, err := i.CA.CreateCertFromOrder(ctx, order, o.Request, true)
	if err != nil {
		return nil, caFailure(StageFinish, err)
	}
	if err := checkChain(chain, o.Which.Holds(o.Name), req, i.clock()); err != nil {
		return nil, fail(StageFinish, ReasonCertificate, err)
	}
	return chain, nil
}

// account finds the account of the CA client's key, or makes one when the
// CA's terms are the ones root said yes to. Only the pages' order makes
// one: the yes comes with it from borted, which keeps it, and never from
// borte-proxy, which orders the web places' certificate.
func (i *Issuer) account(ctx context.Context, dir acme.Directory, o Order) error {
	a, err := i.CA.GetReg(ctx, "")
	if err == nil {
		i.known(a.URI)
		return nil
	}
	if !errors.Is(err, acme.ErrNoAccount) {
		return caFailure(StageAccount, err)
	}
	if o.Which != Pages {
		return fail(StageAccount, ReasonNoAccount, nil)
	}
	terms := o.Yes.Terms
	if terms == "" || dir.Terms != terms {
		return fail(StageAccount, ReasonCATerms, nil)
	}
	a, err = i.CA.Register(ctx, &acme.Account{}, func(t string) bool { return t == terms })
	switch {
	case err == nil:
		i.known(a.URI)
	case errors.Is(err, acme.ErrAccountAlreadyExists):
		i.known(string(i.CA.KID))
	default:
		return caFailure(StageAccount, err)
	}
	return nil
}

// known keeps the account's address, when the CA named one that can be
// passed on.
func (i *Issuer) known(uri string) {
	if !ValidAddress(uri) {
		return
	}
	i.acctMu.Lock()
	defer i.acctMu.Unlock()
	i.acct = uri
}

// Account returns the account's address at the CA, once an order found or
// made it, or "".
func (i *Issuer) Account() string {
	i.acctMu.Lock()
	defer i.acctMu.Unlock()
	return i.acct
}

// Terms returns the subscriber agreement the CA's directory names, for
// root to read before saying yes. A failure is a *Failure.
func (i *Issuer) Terms(ctx context.Context) (string, error) {
	dir, err := i.CA.Discover(ctx)
	if err != nil {
		return "", caFailure(StageAccount, err)
	}
	if !ValidTerms(dir.Terms) {
		return "", fail(StageAccount, ReasonCANoTerms, nil)
	}
	return dir.Terms, nil
}

// authorize proves control of o's name for one authorization, by DNS-01. A
// wildcard's authorization names what it is under, and says it is for the
// wildcard, so both certificates are proved by the same record.
func (i *Issuer) authorize(ctx context.Context, o Order, url string, stage func(Stage)) error {
	authz, err := i.CA.GetAuthorization(ctx, url)
	if err != nil {
		return caFailure(StageOrder, err)
	}
	chal, value, err := i.challenge(authz, o)
	if err != nil || chal == nil {
		return err
	}

	stage(StageFind)
	record, err := follow(ctx, i.DNS.CNAME, "_acme-challenge."+o.Name)
	if err != nil {
		return err
	}
	zone, err := i.Provider.Zone(ctx, record)
	if err != nil {
		return providerFailure(StageFind, err)
	}
	// The token lives on the gate: one that may write more than this
	// record is refused before anything is written.
	if err := i.Provider.Narrow(ctx, zone, record); err != nil {
		return providerFailure(StageFind, err)
	}

	stage(StageWrite)
	rec := Record{Zone: zone, Name: record, Value: value}
	if !rec.valid() {
		return fail(StageFind, ReasonNoZone, nil)
	}
	if err := i.note(rec); err != nil {
		return fail(StageWrite, ReasonJournal, err)
	}
	defer func() {
		stage(StageRemove)
		_ = i.remove(ctx, rec) // a record that stays is noted, and goes before the next order
	}()
	if err := i.Provider.Add(ctx, zone, record, value); err != nil {
		return providerFailure(StageWrite, err)
	}

	stage(StageVisible)
	if err := i.visible(ctx, zone, record, value); err != nil {
		return err
	}

	stage(StageCheck)
	if _, err := i.CA.Accept(ctx, chal); err != nil {
		return caFailure(StageCheck, err)
	}
	if _, err := i.CA.WaitAuthorization(ctx, authz.URI); err != nil {
		return caFailure(StageCheck, err)
	}
	return nil
}

// challenge returns what authz asks for o's name: the challenge the CA is told
// of once the record holds value. It is nil when authz is valid already.
func (i *Issuer) challenge(authz *acme.Authorization, o Order) (chal *acme.Challenge, value string, err error) {
	if authz.Status == acme.StatusValid {
		return nil, "", nil
	}
	if authz.Status != acme.StatusPending || authz.Identifier.Type != "dns" || authz.Identifier.Value != o.Name ||
		authz.Wildcard != (o.Which == Places) {
		return nil, "", fail(StageOrder, ReasonCA, nil)
	}
	at := slices.IndexFunc(authz.Challenges, func(c *acme.Challenge) bool { return c != nil && c.Type == "dns-01" })
	if at < 0 {
		return nil, "", fail(StageOrder, ReasonCA, nil)
	}
	value, err = i.CA.DNS01ChallengeRecord(authz.Challenges[at].Token)
	if err != nil || !validValue(value) {
		return nil, "", fail(StageOrder, ReasonCA, err)
	}
	return authz.Challenges[at], value, nil
}

// note adds rec to the journal before it is written.
func (i *Issuer) note(rec Record) error {
	recs, err := i.Journal.Load()
	if err != nil {
		return err
	}
	if slices.Contains(recs, rec) {
		return nil
	}
	return i.Journal.Save(append(recs, rec))
}

// remove removes rec at the provider, also after ctx ended, and then from
// the journal.
func (i *Issuer) remove(ctx context.Context, rec Record) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), removeTimeout)
	defer cancel()
	if err := i.Provider.Remove(ctx, rec.Zone, rec.Name, rec.Value); err != nil {
		return err
	}
	recs, err := i.Journal.Load()
	if err != nil {
		return err
	}
	return i.Journal.Save(slices.DeleteFunc(recs, func(r Record) bool { return r == rec }))
}

// Recover removes every record an earlier order wrote and did not remove,
// as after a crash. borte-certd calls it when it starts; each order calls
// it too.
func (i *Issuer) Recover(ctx context.Context) error {
	if !i.busy.TryLock() {
		return ErrBusy
	}
	defer i.busy.Unlock()
	return i.recover(ctx)
}

func (i *Issuer) recover(ctx context.Context) error {
	recs, err := i.Journal.Load()
	if err != nil {
		return err
	}
	// A note that could never be removed is dropped: no order wrote it.
	if bad := slices.DeleteFunc(slices.Clone(recs), Record.valid); len(bad) > 0 {
		recs = slices.DeleteFunc(recs, func(r Record) bool { return !r.valid() })
		if err := i.Journal.Save(recs); err != nil {
			return err
		}
	}
	var left error
	for _, r := range recs {
		if err := i.remove(ctx, r); err != nil {
			left = err
		}
	}
	return left
}

// caFailure names an error from the CA.
func caFailure(s Stage, err error) *Failure {
	if wait, ok := acme.RateLimit(err); ok {
		f := fail(s, ReasonCALimit, err)
		f.Wait = wait
		return f
	}
	var authz *acme.AuthorizationError
	if errors.As(err, &authz) {
		for _, e := range authz.Errors {
			if problemIs(e, "caa") {
				return fail(s, ReasonCAA, err)
			}
		}
		return fail(s, ReasonCAChallenge, err)
	}
	var order *acme.OrderError
	if errors.As(err, &order) {
		if order.Problem == nil {
			return fail(s, ReasonCA, err)
		}
		err = order.Problem
	}
	var problem *acme.Error
	if !errors.As(err, &problem) {
		// The CA did not answer: no connection, a timeout, an answer that
		// is not ACME's.
		return fail(s, ReasonCAUnreachable, err)
	}
	switch {
	case problemIs(problem, "rejectedIdentifier"):
		return fail(s, ReasonCAName, err)
	case problemIs(problem, "caa"):
		return fail(s, ReasonCAA, err)
	case problemIs(problem, "userActionRequired"), problemIs(problem, "agreementRequired"):
		return fail(s, ReasonCATerms, err)
	case problemIs(problem, "unauthorized"), problemIs(problem, "dns"), problemIs(problem, "incorrectResponse"):
		if s == StageCheck {
			return fail(s, ReasonCAChallenge, err)
		}
	case problem.StatusCode >= 500:
		return fail(s, ReasonCAUnreachable, err)
	}
	return fail(s, ReasonCA, err)
}

// problemIs reports whether err is an ACME problem of the given type, in
// the IETF namespace.
func problemIs(err error, kind string) bool {
	var p *acme.Error
	return errors.As(err, &p) && p.ProblemType == "urn:ietf:params:acme:error:"+kind
}

// checkChain holds what the CA sent to the request: certificates only,
// leaf first, each signed by the next; the leaf for name alone, for the
// request's key, not a CA's, and valid now.
func checkChain(chain [][]byte, name string, req *x509.CertificateRequest, now time.Time) error {
	if len(chain) < 1 || len(chain) > MaxChain {
		return errChain
	}
	certs := make([]*x509.Certificate, len(chain))
	for n, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return errChain
		}
		certs[n] = c
	}
	leaf := certs[0]
	key, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	switch {
	case !ok || !key.Equal(req.PublicKey):
		return errChain
	case !slices.Equal(leaf.DNSNames, []string{name}) || len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0:
		return errChain
	case leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter):
		return errChain
	case len(leaf.ExtKeyUsage) != 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth):
		return errChain
	}
	for n := range len(certs) - 1 {
		if certs[n].CheckSignatureFrom(certs[n+1]) != nil {
			return errChain
		}
	}
	return nil
}
