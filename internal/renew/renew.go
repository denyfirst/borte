// Package renew is borted's side of the gate's two certificates from
// Let's Encrypt: the pages' and the web places'. borted decides when to
// renew each. The holder of the certificate's key orders it: borted itself
// for the pages, borte-proxy for the web places. Each time, the holder
// makes a new key, sends borte-certd only a certificate request for the
// one name the certificate holds, and keeps what comes back only after the
// checks an uploaded certificate passes (package keypair). Each new
// certificate, failure and refusal is written to the audit log.
package renew

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/store"
)

// Every is how often borted asks when to renew when nothing is due sooner,
// and the least time between two orders the loop starts.
const Every = time.Hour

// An admin's Renew now waits TrySpacing after the last try and GotSpacing
// after the last certificate Borte got. They keep clear Let's Encrypt's
// limits of five failed checks an hour and five certificates a week for
// one name. Root's own order is not held to them.
const (
	TrySpacing = 15 * time.Minute
	GotSpacing = 7 * 24 * time.Hour
)

// BusyWait is how long the web places' order waits when borte-certd runs
// another order: the pages' goes first.
const BusyWait = time.Minute

var (
	// ErrBusy is an order asked for while another runs.
	ErrBusy = errors.New("renew: an order is running")
	// ErrTerms is a yes root could not have given: no CA, or no
	// agreement that can be shown.
	ErrTerms = errors.New("renew: not a yes root could have given")
	// ErrNoYes is a renewal asked for while root has said yes to no CA's
	// agreement, or one that cannot be read.
	ErrNoYes = errors.New("renew: root has said yes to no CA's agreement")
	// ErrHand is a renewal asked for while root writes the DNS records by
	// hand: it starts with a record, not with an order.
	ErrHand = errors.New("renew: the next record is written by hand")
	// ErrStopping is a renewal asked for once borted's loop has ended.
	ErrStopping = errors.New("renew: borted is stopping")
)

// Later is an admin's Renew now asked for too soon: it may start at At.
// Week says the wait is the week after the last certificate Borte got,
// not the fifteen minutes after the last try.
type Later struct {
	At   time.Time
	Week bool
}

func (l *Later) Error() string {
	return "renew: too soon, until " + l.At.UTC().Format(time.RFC3339)
}

// Certd is what borted asks borte-certd on its own socket.
// *certclient.Client is it.
type Certd interface {
	When(ctx context.Context, h issuer.Held) (issuer.Renewal, error)
	State(ctx context.Context, which issuer.Which) (certwire.Status, error)
	Hand(ctx context.Context, which issuer.Which, yes issuer.Yes, fresh bool) (issuer.Hand, error)
}

// Renewer keeps one of the gate's certificates from Let's Encrypt.
type Renewer struct {
	// Which is the certificate: the pages' or the web places'.
	Which issuer.Which
	// Name is the one name it holds: the pages' name from root's unit, or
	// the wildcard under it.
	Name  string
	Certd Certd
	// Agreed returns what root said yes to: a CA and its subscriber
	// agreement, or the zero Yes while root has said yes to none.
	Agreed func() (issuer.Yes, error)
	// Current returns the certificate in use now, or nil when there is
	// none. An error says its holder did not say, and then nothing is
	// ordered.
	Current func(ctx context.Context) (*x509.Certificate, error)
	// Get has the holder of the key make a new one, order a certificate
	// for it under yes and put it in use, telling stage each stage as it
	// begins: keypair.Getter.Get in borted for the pages, borte-proxy for
	// the web places. It returns the new certificate or why there is none,
	// as keypair.Getter.Get does. Until it returns one, the certificate in
	// use stays.
	Get func(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error)
	// Kept, when not nil, notes a new certificate Get put in place as the
	// one Borte got, from the CA whose directory is given; if it fails,
	// the certificate still serves, and the gate's page only says less of
	// it.
	Kept func(leaf *x509.Certificate, directory string) error
	// From, when not nil, returns the directory of the CA Borte got leaf
	// from, or "" when Borte did not get it or does not know. A
	// certificate from another CA than the one root says yes to now is due
	// at once: root has moved from Let's Encrypt's staging service, say.
	From func(leaf *x509.Certificate) string
	// Ahead, when not nil, reports whether another of this gate's orders goes
	// first, whose record a person wrote too: the pages', for the web places'
	// loop (see GoesFirst).
	Ahead func() bool
	// Record writes a record to the audit log.
	Record func(audit.Record) error
	Now    func() time.Time // time.Now when nil
	Log    *slog.Logger     // nil discards

	busy      sync.Mutex     // held while an order runs
	asked     sync.WaitGroup // admins' orders and looks, which Run waits for
	mu        sync.Mutex
	failures  int           // failed orders in a row
	notBefore time.Time     // the loop starts no order before this
	owed      bool          // the last order failed or gave way, so the loop orders at notBefore, due or not
	idle      bool          // the loop has said it waits for root's yes
	stopped   bool          // Run has ended, so no admin's order may start
	quiet     time.Time     // the loop looks for no record written by hand before this
	hurried   time.Time     // when GoesFirst last had the loop look at once
	got       time.Time     // when borte-certd last gave a certificate, as far as borted knows
	pic       Picture       // what the gate's page shows
	woken     chan struct{} // Wake's, made on first use
}

// Picture is what borted knows of its orders now, for the gate's page.
type Picture struct {
	// Running is the step of the order running, or 0 when none runs.
	Running issuer.Stage
	// Last is how the last order ended: borte-certd says at start, and
	// borted's own orders after. Its time is zero before any.
	Last Try
	// Next is when the loop means to order: the time borte-certd suggests
	// for the certificate in use, or the end of the wait after a failure.
	// While borte-certd does not say, it is when the loop asks again. It is
	// zero while the loop has not asked, or orders nothing.
	Next time.Time
	// Untold is when the loop last asked borte-certd when to renew the
	// certificate in use, or its holder which one it is, and heard no
	// answer; zero once it hears one. Until then the loop orders nothing,
	// so the gate's page says so. UntoldBy names the one that did not say:
	// borte-certd, or borte-proxy.
	Untold   time.Time
	UntoldBy string
	// Hand is the record somebody writes by hand, as it was last seen; zero
	// while none is asked for. Next is then when the next one is due.
	Hand issuer.Hand
	// Looking is true while borted asks for it because an admin did, and Look
	// is how that last ended: Err is why Hand could not be told. Its time is
	// zero until somebody looked for a record that was shown before.
	Looking bool
	Look    Try
	// After is when the loop may start its next order; it may now when that is
	// zero or past.
	After time.Time
	// Directory is the CA borte-certd orders from, and Account its account
	// there, as borte-certd last said; Account is "" while it has none.
	Directory, Account string
}

// Try is how an order ended: Err is nil when it gave a certificate.
type Try struct {
	At  time.Time
	Err error
}

// Picture returns what borted knows of its orders now.
func (r *Renewer) Picture() Picture {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pic
	p.After = r.notBefore
	return p
}

// saw keeps what borte-certd said of its CA and account.
func (r *Renewer) saw(st certwire.Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pic.Directory, r.pic.Account = st.Directory, st.Account
}

func (r *Renewer) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

func (r *Renewer) log() *slog.Logger {
	if r.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Log
}

// Run renews until ctx ends. It asks when to renew at once, then when that
// is due, at least every hour, and when woken.
func (r *Renewer) Run(ctx context.Context) {
	// An admin's order runs on ctx too, so it ends with it. Once the loop
	// ends, none starts.
	defer func() {
		r.mu.Lock()
		r.stopped = true
		r.mu.Unlock()
		r.asked.Wait()
	}()
	r.resume(ctx)
	woken := r.wakes()
	for {
		t := time.NewTimer(min(max(r.Step(ctx), time.Second), Every))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-woken:
			t.Stop()
		}
	}
}

// wakes is the channel Wake signals.
func (r *Renewer) wakes() chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.wakesHeld()
}

func (r *Renewer) wakesHeld() chan struct{} {
	if r.woken == nil {
		r.woken = make(chan struct{}, 1)
	}
	return r.woken
}

// Wake has the loop look again at once. borted wakes the web places' loop
// when the pages' order has got a certificate: an account comes with the
// first, and the web places' order waits for none other. A wait after an
// order that found no account ends then too, and so does one for somebody who
// writes a record by hand.
func (r *Renewer) Wake() {
	r.mu.Lock()
	r.quiet = time.Time{}
	var f *issuer.Failure
	if errors.As(r.pic.Last.Err, &f) && f.Reason == issuer.ReasonNoAccount {
		r.failures, r.notBefore = 0, time.Time{}
	}
	r.mu.Unlock()
	r.poke()
}

// poke has the loop take its next step now.
func (r *Renewer) poke() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pokes()
}

// pokes is poke with r.mu held.
func (r *Renewer) pokes() {
	select {
	case r.wakesHeld() <- struct{}{}:
	default:
	}
}

// resume carries over a failure from before borted started: the next
// order waits as after one failure, so restarting borted never hurries
// one, and it is owed. After a certificate it does not wait: if borted
// stopped before keeping it, there may be none.
func (r *Renewer) resume(ctx context.Context) {
	st, err := r.Certd.State(ctx, r.Which)
	if err != nil {
		// While root has said yes to no CA's agreement, borte-certd's
		// sockets are off: its silence is as it should be, and Step says
		// why nothing is ordered.
		if yes, unread := r.Agreed(); unread == nil && yes == (issuer.Yes{}) {
			return
		}
		r.log().Warn("borte-certd did not say how its last order ended", "error", err.Error())
		return
	}
	r.saw(st)
	last := st.Last
	if last.At.IsZero() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if last.Issued() {
		r.pic.Last = Try{At: last.At}
		r.got = last.At
		return
	}
	r.pic.Last = Try{At: last.At, Err: &issuer.Failure{Stage: last.Stage, Reason: last.Reason}}
	r.owed = true
	r.failures = 1
	r.notBefore = last.At.Add(issuer.Backoff(1))
	r.pic.Next = r.notBefore
}

// gaveWay is how long the web places' order waits when borte-certd began
// none: BusyWait while another order waits or runs, and the wait
// borte-certd names, at least a minute, when the last began too soon. Such
// an order asked nothing of the CA or of deSEC, so it is no failure:
// nothing is recorded, and the next waits only as long as borte-certd
// would. It is 0 for any other end, and for the pages' order, which never
// gives way. An order the pages' one stopped once it began is a failure
// like any other, so that no order that began is ever left unsaid.
func (r *Renewer) gaveWay(err error) time.Duration {
	var f *issuer.Failure
	if r.Which != issuer.Places || !errors.As(err, &f) {
		return 0
	}
	switch f.Reason {
	case issuer.ReasonBusy:
		return BusyWait
	case issuer.ReasonTooSoon:
		return min(max(f.Wait, time.Minute), TrySpacing)
	}
	return 0
}

// words names the certificate and the holder of its key, for sentences.
func (r *Renewer) words() (whose, holder string) {
	return wordsFor(r.Which)
}

func wordsFor(which issuer.Which) (whose, holder string) {
	if which == issuer.Places {
		return "the web places", "borte-proxy"
	}
	return "the pages", "borted"
}

// sayIdle logs why nothing is ordered while root has said yes to no CA's
// agreement. Only pages with no certificate are something root must see to:
// one in use then is root's own.
func (r *Renewer) sayIdle(ctx context.Context) {
	if r.Which == issuer.Places {
		r.log().Info("no certificate is ordered for the web places: there is none yet, root gave a wildcard of its own, or root has said yes to no CA's agreement")
		return
	}
	if leaf, err := r.Current(ctx); err == nil && leaf != nil {
		r.log().Info("no certificate is ordered for the pages: root gave the one in use, so root gives the next one too")
		return
	}
	r.log().Warn("no certificate is ordered until root says yes to Let's Encrypt's subscriber agreement: sudo borte certificate --lets-encrypt")
}

// Step orders a certificate when one is due, and returns how long until
// the next step. One is due when there is none, when the last order failed
// or gave way, when the one in use came from another CA than the one root
// says yes to, or when borte-certd says it should be renewed now: at a
// time inside the window the CA suggests, or two thirds into its life.
func (r *Renewer) Step(ctx context.Context) time.Duration {
	now := r.now()
	if wait := r.wait(now); wait > 0 {
		return wait
	}
	yes, err := r.Agreed()
	switch {
	case err != nil:
		r.log().Error("the subscriber agreement root said yes to cannot be read", "error", err.Error())
		return Every
	case yes == (issuer.Yes{}):
		if !r.idle {
			r.sayIdle(ctx)
		}
		r.idle = true
		r.mu.Lock()
		r.owed = false
		r.mu.Unlock()
		r.next(time.Time{})
		r.untold(time.Time{}, "")
		r.wrote(issuer.Hand{})
		return Every
	}
	r.idle = false
	if yes.Hand {
		return r.byHand(ctx, yes, now)
	}
	r.wrote(issuer.Hand{})
	if ren, due := r.due(ctx, yes, now); !due {
		return ren
	}
	if _, err := r.Order(ctx, yes, nil); errors.Is(err, ErrBusy) {
		// Root's order runs; the loop looks again when it may have ended.
		return time.Minute
	}
	return r.wait(r.now())
}

// due reports whether an order is due now, and when it is not, how long
// until the next step.
func (r *Renewer) due(ctx context.Context, yes issuer.Yes, now time.Time) (time.Duration, bool) {
	r.mu.Lock()
	owed := r.owed
	r.mu.Unlock()
	if owed {
		return 0, true
	}
	_, holder := r.words()
	cur, err := r.Current(ctx)
	if err != nil {
		r.log().Warn(holder+" did not say which certificate it holds", "error", err.Error())
		r.untold(now, holder)
		return Every, false
	}
	if cur == nil {
		return 0, true
	}
	if r.fromAnother(cur, yes) {
		return 0, true
	}
	ren, err := r.Certd.When(ctx, issuer.HeldOf(cur))
	if err != nil {
		r.log().Warn("borte-certd did not say when to renew", "error", err.Error())
		r.untold(now, "borte-certd")
		return Every, false
	}
	r.untold(time.Time{}, "")
	if now.Before(ren.At) {
		r.next(ren.At)
		return ren.At.Sub(now), false
	}
	return 0, true
}

// fromAnother reports whether cur came from another CA than yes's.
func (r *Renewer) fromAnother(cur *x509.Certificate, yes issuer.Yes) bool {
	if r.From == nil {
		return false
	}
	from := r.From(cur)
	return from != "" && from != yes.Directory
}

// Idle waits until no order runs, then runs f while none can start. It
// gives up with ErrBusy when ctx ends first.
func (r *Renewer) Idle(ctx context.Context, f func() error) error {
	for !r.busy.TryLock() {
		t := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return ErrBusy
		case <-t.C:
		}
	}
	defer r.busy.Unlock()
	return f()
}

// next keeps when the loop means to order, for the gate's page.
func (r *Renewer) next(t time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pic.Next = t
}

// untold notes that by did not say, asked at at, when to renew the
// certificate in use or which it is, so the loop asks again in an hour;
// the zero time notes that it said.
func (r *Renewer) untold(at time.Time, by string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pic.Untold, r.pic.UntoldBy = at, by
	if !at.IsZero() {
		r.pic.Next = at.Add(Every)
	}
}

// Why says in plain words, for root's terminal, why an order under yes ended
// without a certificate, and when the loop tries again.
func (r *Renewer) Why(yes issuer.Yes, err error) string {
	said := Said(r.Which, err) + ". "
	if spent(yes, err) {
		return said + newRecord
	}
	return said + "Borte tries again on its own in " + inWords(max(r.wait(r.now()), 0)) + "."
}

// newRecord is what has to be done once a record written by hand is used up.
// The audit log is read on the pages, and says it in their words.
const (
	newRecord      = "The next try takes a new DNS record: sudo borte certificate --lets-encrypt"
	newRecordShown = "The next try takes a new DNS record, which the gate's page shows."
)

// Said says in plain words why an order for which ended without a
// certificate.
func Said(which issuer.Which, err error) string {
	whose, holder := wordsFor(which)
	why := "borte-certd did not answer; see: journalctl -u borte-certd"
	if which == issuer.Places {
		why = "borte-proxy did not answer, or borte-certd did not answer it; see: journalctl -u borte-proxy"
	}
	var f *issuer.Failure
	switch {
	case errors.As(err, &f):
		why = fmt.Sprintf("at the step \"%s\": %s", f.Stage, f.Reason)
	case errors.Is(err, certwire.ErrMalformed):
		why = "borte-certd answered in a form Borte does not take"
	case errors.Is(err, keypair.ErrKey):
		why = holder + " could not make a key for " + whose
	case errors.Is(err, keypair.ErrKeep):
		why = "the certificate came, but " + holder + " could not write it, so the one in use stays"
	case errors.Is(err, keypair.ErrCertificate):
		why = "Borte refused the certificate the CA sent: " + refusedWhy(err)
	}
	return why
}

// wait is how long until the loop may start an order.
func (r *Renewer) wait(now time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.notBefore.Sub(now)
}

// Order runs one order under yes, what root said yes to, and keeps its
// certificate; borte-certd runs it only when it orders from yes's CA.
// stage, when not nil, hears each stage as it begins. The certificate in
// use stays unless the new one passes every check and is written. An
// order stopped by ctx counts as nothing.
func (r *Renewer) Order(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
	if !r.busy.TryLock() {
		return nil, ErrBusy
	}
	defer r.busy.Unlock()
	return r.run(ctx, yes, stage)
}

// run is an order, while it holds the lock.
func (r *Renewer) run(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
	r.running(issuer.StageRequest)
	leaf, err := r.order(ctx, yes, func(s issuer.Stage) {
		r.running(s)
		if stage != nil {
			stage(s)
		}
	})
	r.ended(ctx, err)
	return leaf, err
}

// AskFrom is when an admin's Renew now may start: TrySpacing after the
// last try, GotSpacing after the last certificate Borte got, and for the
// web places when borte-certd takes their next order. got is when the
// certificate in use began, when it is Borte's own, and zero otherwise;
// borted also counts one that came but was never put in place. The wait
// ends on a whole minute, the time the gate's page names.
func (r *Renewer) AskFrom(got time.Time) Later {
	r.mu.Lock()
	defer r.mu.Unlock()
	var l Later
	if !r.pic.Last.At.IsZero() {
		l.At = r.pic.Last.At.Add(TrySpacing)
	}
	if r.owed && r.failures == 0 && r.notBefore.After(l.At) {
		// The last order gave way: the next waits as borte-certd would.
		l.At = r.notBefore
	}
	if r.got.After(got) {
		got = r.got
	}
	if week := got.Add(GotSpacing); !got.IsZero() && week.After(l.At) {
		l = Later{At: week, Week: true}
	}
	if m := l.At.Truncate(time.Minute); m.Before(l.At) {
		l.At = m.Add(time.Minute)
	}
	return l
}

// Ask is an admin's Renew now: an order under root's yes, unless none is
// kept, one runs, or it is too soon (see AskFrom). record keeps who asked
// first, and nothing starts without it. The order runs on ctx, borted's
// own, and ends as any other; done closes when it has.
func (r *Renewer) Ask(ctx context.Context, got time.Time, record func() error) (done <-chan struct{}, err error) {
	if !r.busy.TryLock() {
		return nil, ErrBusy
	}
	// Counted before anything is written, so Run never ends with an order
	// of ours about to start.
	r.mu.Lock()
	stopped := r.stopped
	if !stopped {
		r.asked.Add(1)
	}
	r.mu.Unlock()
	if stopped {
		r.busy.Unlock()
		return nil, ErrStopping
	}
	yes, err := r.Agreed()
	switch {
	case err != nil || yes == (issuer.Yes{}):
		err = ErrNoYes
	case yes.Hand:
		err = ErrHand
	default:
		if l := r.AskFrom(got); r.now().Before(l.At) {
			err = &l
		} else {
			err = record()
		}
	}
	if err != nil {
		r.asked.Done()
		r.busy.Unlock()
		return nil, err
	}
	r.running(issuer.StageRequest)
	ended := make(chan struct{})
	go func() {
		defer r.asked.Done()
		defer close(ended)
		defer r.busy.Unlock()
		_, _ = r.run(ctx, yes, nil)
	}()
	return ended, nil
}

// running keeps the step of the order running, for the gate's page.
func (r *Renewer) running(s issuer.Stage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pic.Running = s
}

// ended keeps how an order ended, for the gate's page; one stopped by ctx,
// or a web places' order that gave way, counts as nothing. It then asks
// borte-certd about its account again, which the order may have made.
func (r *Renewer) ended(ctx context.Context, err error) {
	r.mu.Lock()
	r.pic.Running = 0
	stopped := ctx.Err() != nil
	if err == nil || !stopped && r.gaveWay(err) == 0 {
		r.pic.Last = Try{At: r.now(), Err: err}
	}
	r.mu.Unlock()
	if stopped {
		return
	}
	if st, err := r.Certd.State(ctx, r.Which); err == nil {
		r.saw(st)
	}
}

// errNone is a holder that said it got a certificate but gave none.
var errNone = fmt.Errorf("%w: none came", keypair.ErrCertificate)

// order is Order's work, while it holds the lock.
func (r *Renewer) order(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
	ca := r.ca(ctx)
	whose, _ := r.words()
	// then says what comes after a failure, for the audit log.
	then := func(wait string) string { return "It tries again in " + wait + "." }
	leaf, err := r.Get(ctx, yes, stage)
	if err == nil && leaf == nil {
		err = errNone
	}
	if err != nil && spent(yes, err) {
		then = func(string) string { return newRecordShown }
		r.wrote(issuer.Hand{})
	}
	// A certificate the CA gave counts toward its weekly limit whether or
	// not it was kept.
	if err == nil || errors.Is(err, keypair.ErrCertificate) && err != errNone || errors.Is(err, keypair.ErrKeep) {
		r.mu.Lock()
		r.got = r.now()
		r.mu.Unlock()
	}
	switch {
	case err == nil:
	case errors.Is(err, keypair.ErrKey):
		r.record(audit.Failed, r.failed(0), func(wait string) []string {
			return []string{
				fmt.Sprintf("Borte could not make a key for %s. %s", r.Name, then(wait)),
				fmt.Sprintf("Borte could not make a key for %s. %s", whose, then(wait)),
			}
		})
		return nil, err
	case errors.Is(err, keypair.ErrCertificate):
		r.record(audit.Refused, r.failed(0), func(wait string) []string { return refused(r.Name, whose, ca, err, then(wait)) })
		return nil, err
	case errors.Is(err, keypair.ErrKeep):
		r.record(audit.Failed, r.failed(0), func(wait string) []string {
			return []string{
				fmt.Sprintf("Borte got a new certificate for %s from %s, but could not write it, so the one in use stays. %s", r.Name, ca, then(wait)),
				fmt.Sprintf("Borte got a new certificate for %s, but could not write it, so the one in use stays. %s", whose, then(wait)),
			}
		})
		return nil, err
	case ctx.Err() != nil:
		return nil, ctx.Err()
	default:
		if wait := r.gaveWay(err); wait > 0 {
			r.yield(wait)
			r.log().Info("the web places' order gave way and waits", "why", Said(r.Which, err), "wait", wait.String())
			return nil, err
		}
		var f *issuer.Failure
		asked := time.Duration(0)
		if errors.As(err, &f) {
			asked = f.Wait
		}
		r.record(audit.Failed, r.failed(asked), func(wait string) []string { return couldNot(r.Name, whose, r.Which, ca, err, then(wait)) })
		return nil, err
	}
	if r.Kept != nil {
		if err := r.Kept(leaf, yes.Directory); err != nil {
			r.log().Error("the new certificate serves, but was not noted as the one Borte got", "error", err.Error())
		}
	}
	r.issued(yes, leaf)
	until := leaf.NotAfter.UTC().Format("2 January 2006, 15:04 UTC")
	r.record(audit.Done, 0, func(string) []string {
		return []string{
			fmt.Sprintf("Borte got a new certificate for %s from %s, valid until %s.", r.Name, ca, until),
			fmt.Sprintf("Borte got a new certificate for %s, valid until %s.", whose, until),
		}
	})
	return leaf, nil
}

// failed counts a failed order and returns the wait before the loop's
// next: an hour, doubling to a day, or longer when the CA or deSEC asked.
// The next order is owed: it runs then, due or not.
func (r *Renewer) failed(asked time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures++
	r.owed = true
	wait := max(issuer.Backoff(r.failures), asked)
	r.notBefore = r.now().Add(wait)
	r.pic.Next = r.notBefore
	return wait
}

// yield notes a web places' order that gave way: the next waits wait, is
// owed, and no failure is counted.
func (r *Renewer) yield(wait time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.owed = true
	r.notBefore = r.now().Add(wait)
	r.pic.Next = r.notBefore
}

// issued ends a run of failures. The loop's next order waits an hour, so
// it never starts two orders within one.
func (r *Renewer) issued(yes issuer.Yes, leaf *x509.Certificate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures, r.owed = 0, false
	r.notBefore = r.now().Add(Every)
	// Until the loop asks borte-certd when the new one is due, the gate's
	// page says when it would be without the CA's word.
	r.pic.Next = issuer.HeldOf(leaf).TwoThirds()
	if yes.Hand {
		r.pic.Next, r.pic.Hand, r.pic.Look = HandDue(leaf), issuer.Hand{}, Try{}
	}
	// Whatever borte-certd did not say was of the certificate before.
	r.pic.Untold = time.Time{}
}

// record writes the first of say's sentences that the audit log takes. say
// is given the wait in words; the last sentence names nothing outside
// Borte's own words, so one always fits.
func (r *Renewer) record(o audit.Outcome, wait time.Duration, say func(wait string) []string) {
	sentence := fit(say(inWords(wait)))
	level := slog.LevelWarn
	if o == audit.Done {
		level = slog.LevelInfo
	}
	r.log().Log(context.Background(), level, sentence)
	if err := r.Record(audit.Record{Time: r.now().Unix(), Actor: "Borte", Action: "certificate", Outcome: o, Say: sentence}); err != nil {
		r.log().Error("the audit log did not take the certificate's record", "error", err.Error())
	}
}

// fit returns the first sentence the audit log takes: printable, short
// enough, and with nothing in it that looks like a secret. The last is
// taken in any case.
func fit(sentences []string) string {
	for _, s := range sentences[:len(sentences)-1] {
		if len(s) <= audit.MaxSay && shown(s, audit.MaxSay) && !logsafe.Secret(s) {
			return s
		}
	}
	return sentences[len(sentences)-1]
}

// shown reports whether s is 1 to max characters of printable ASCII.
func shown(s string, max int) bool {
	return s != "" && len(s) <= max && strings.IndexFunc(s, func(c rune) bool { return c < ' ' || c > '~' }) < 0
}

// couldNot says why an order for name, the certificate of whose, failed, and
// then what comes after.
func couldNot(name, whose string, which issuer.Which, ca string, err error, then string) []string {
	why := "borte-certd did not answer"
	if which == issuer.Places {
		why = "borte-proxy did not answer, or borte-certd did not answer it"
	}
	var f *issuer.Failure
	switch {
	case errors.As(err, &f):
		why = fmt.Sprintf("At the step \"%s\": %s", f.Stage, f.Reason)
	case errors.Is(err, certwire.ErrMalformed):
		why = "borte-certd answered in a form Borte does not take"
	}
	short := why
	if f != nil {
		short = f.Reason.String()
	}
	return []string{
		fmt.Sprintf("Borte could not get a new certificate for %s from %s. %s. %s", name, ca, why, then),
		fmt.Sprintf("Borte could not get a new certificate for %s: %s. %s", name, short, then),
		fmt.Sprintf("Borte could not get a new certificate for %s: %s. %s", whose, short, then),
	}
}

// refusedWhy says why the holder did not keep what borte-certd sent.
func refusedWhy(err error) string {
	why := strings.TrimPrefix(err.Error(), keypair.ErrCertificate.Error()+": ")
	if !shown(why, 200) {
		why = "it is not one for this gate's name and key, or not valid now"
	}
	return why
}

// refused says why the holder did not keep what borte-certd sent for name,
// the certificate of whose, and then what comes after.
func refused(name, whose, ca string, err error, then string) []string {
	why := refusedWhy(err)
	return []string{
		fmt.Sprintf("Borte refused the certificate %s sent for %s: %s. The one in use stays. %s", ca, name, why, then),
		fmt.Sprintf("Borte refused the new certificate for %s: %s. The one in use stays. %s", whose, why, then),
		fmt.Sprintf("Borte refused the new certificate for %s. The one in use stays. %s", whose, then),
	}
}

// ca names the CA borte-certd orders from, for the audit log.
func (r *Renewer) ca(ctx context.Context) string {
	st, err := r.Certd.State(ctx, r.Which)
	if err != nil {
		return "the CA"
	}
	r.saw(st)
	return CAName(st.Directory)
}

// CAName names the CA whose directory is given: Let's Encrypt and its
// staging service by name, any other by its host, when that is short and
// plain.
func CAName(directory string) string {
	u, err := url.Parse(directory)
	if err != nil {
		return "the CA"
	}
	switch u.Host {
	case "acme-v02.api.letsencrypt.org":
		return "Let's Encrypt"
	case "acme-staging-v02.api.letsencrypt.org":
		return "Let's Encrypt's staging service"
	}
	if !hostname.Valid(u.Hostname()) || len(u.Host) > 64 || !shown(u.Host, 64) {
		return "the CA"
	}
	return "the CA at " + u.Host
}

// inWords says a wait in whole minutes, hours or days, rounded up: a
// wait a moment short of an hour is an hour, not 60 minutes.
func inWords(d time.Duration) string {
	if m := ceil(d, time.Minute); m < 60 {
		return count(max(1, m), "minute")
	}
	if h := ceil(d, time.Hour); h < 48 {
		return count(h, "hour")
	}
	return count(ceil(d, 24*time.Hour), "day")
}

func ceil(d, unit time.Duration) int64 { return int64((d + unit - 1) / unit) }

func count(n int64, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// keyTerms and keyCA are where the store's Meta bucket keeps what root
// said yes to: the agreement, the directory of the CA that named it, and
// whether a person writes the DNS records by hand.
var (
	keyTerms = []byte("lets-encrypt-terms")
	keyCA    = []byte("lets-encrypt-directory")
	keyHand  = []byte("lets-encrypt-by-hand")
)

// Agreed reads what root said yes to: the zero Yes when nothing.
func Agreed(tx *bolt.Tx) (issuer.Yes, error) {
	b := tx.Bucket(store.Meta)
	terms, ca := b.Get(keyTerms), b.Get(keyCA)
	if terms == nil && ca == nil {
		return issuer.Yes{}, nil
	}
	yes := issuer.Yes{Directory: string(ca), Terms: string(terms), Hand: b.Get(keyHand) != nil}
	if !yes.Valid() {
		return issuer.Yes{}, ErrTerms
	}
	return yes, nil
}

// keyPlacesOwn is where the store's Meta bucket notes that root gave the
// web places a wildcard of its own. While it is there, Borte orders none
// for them, whatever root said yes to.
var keyPlacesOwn = []byte("places-own")

// PlacesOwn reports whether root gave the web places a wildcard of its own.
func PlacesOwn(tx *bolt.Tx) bool { return tx.Bucket(store.Meta).Get(keyPlacesOwn) != nil }

// KeepPlacesOwn notes that root is giving the web places a wildcard of its
// own, with its record in the audit log. Borte then orders none for them
// until root says yes to the CA's agreement again; the pages' certificate
// is renewed as before. Only root's steps call it.
func KeepPlacesOwn(tx *bolt.Tx, now time.Time) error {
	if err := tx.Bucket(store.Meta).Put(keyPlacesOwn, []byte{1}); err != nil {
		return err
	}
	_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "certificate", Outcome: audit.Done,
		Say: "Root is giving the web places a certificate of their own, so Borte orders none for them until root says yes to the CA's agreement again. The pages' certificate is renewed as before."})
	return err
}

// AgreedFor reads what root said yes to, as Agreed does, for which: for
// the web places, the zero Yes while root's own wildcard is noted, so
// their renewer orders nothing and the gate's page says Borte does not.
func AgreedFor(tx *bolt.Tx, which issuer.Which) (issuer.Yes, error) {
	if which == issuer.Places && PlacesOwn(tx) {
		return issuer.Yes{}, nil
	}
	return Agreed(tx)
}

// Agree keeps yes as what root said yes to. The zero Yes forgets it, and
// then no order runs. Only root's steps call it.
func Agree(tx *bolt.Tx, yes issuer.Yes) error {
	b := tx.Bucket(store.Meta)
	if yes == (issuer.Yes{}) {
		return errors.Join(b.Delete(keyTerms), b.Delete(keyCA), b.Delete(keyHand))
	}
	if !yes.Valid() {
		return ErrTerms
	}
	hand := b.Delete(keyHand)
	if yes.Hand {
		hand = b.Put(keyHand, []byte{1})
	}
	return errors.Join(b.Put(keyTerms, []byte(yes.Terms)), b.Put(keyCA, []byte(yes.Directory)), hand)
}

// SayYes keeps yes as what root said yes to, and writes it in the audit
// log, in one transaction. The yes is for both certificates, so a note of
// root's own wildcard for the web places goes with it.
func SayYes(tx *bolt.Tx, yes issuer.Yes, now time.Time) error {
	if !yes.Valid() {
		return ErrTerms
	}
	if err := Agree(tx, yes); err != nil {
		return err
	}
	// Root's yes is for both certificates: the web places' too, even when
	// root had given them one of its own.
	if err := tx.Bucket(store.Meta).Delete(keyPlacesOwn); err != nil {
		return err
	}
	ca, terms, way := CAName(yes.Directory), yes.Terms, "so Borte gets the gate's certificates from it."
	if yes.Hand {
		way = "so Borte gets the gate's certificates from it, with DNS records written by hand."
	}
	_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "certificate", Outcome: audit.Done, Say: fit([]string{
		fmt.Sprintf("Root said yes to the subscriber agreement of %s, %s, %s", ca, terms, way),
		fmt.Sprintf("Root said yes to the subscriber agreement of %s, %s", ca, way),
		"Root said yes to the CA's subscriber agreement, " + way,
	})})
	return err
}

// Withdraw forgets the agreement root said yes to, and writes it in the
// audit log, in one transaction: root is giving the pages a certificate of
// its own. It reports whether there was one to forget; when there was
// none, nothing is written.
func Withdraw(tx *bolt.Tx, now time.Time) (bool, error) {
	if b := tx.Bucket(store.Meta); b.Get(keyTerms) == nil && b.Get(keyCA) == nil {
		return false, nil
	}
	if err := Agree(tx, issuer.Yes{}); err != nil {
		return false, err
	}
	_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "certificate", Outcome: audit.Done,
		Say: "Root is giving the pages a certificate of their own, so Borte orders none until root says yes to the CA's agreement again."})
	return err == nil, err
}

// keyLeaf is where the store's Meta bucket keeps the last certificate
// Borte got for which: its SHA-256, then the directory of the CA it came
// from. A store from before the web places holds the pages' SHA-256 alone.
func keyLeaf(which issuer.Which) []byte {
	if which == issuer.Places {
		return []byte("lets-encrypt-places-leaf")
	}
	return []byte("lets-encrypt-leaf")
}

// Mark keeps leaf as the last certificate Borte got for which, from the CA
// whose directory is given.
func Mark(tx *bolt.Tx, which issuer.Which, leaf *x509.Certificate, directory string) error {
	if !which.Valid() || !issuer.ValidAddress(directory) {
		return ErrTerms
	}
	sum := sha256.Sum256(leaf.Raw)
	return tx.Bucket(store.Meta).Put(keyLeaf(which), append(sum[:], directory...))
}

// Ours reports whether leaf is the last certificate Borte got for which:
// one whose key its holder made and never sent anywhere.
func Ours(tx *bolt.Tx, which issuer.Which, leaf *x509.Certificate) bool {
	_, ours := marked(tx, which, leaf)
	return ours
}

// From returns the directory of the CA Borte got leaf from, when leaf is
// the last certificate Borte got for which; "" when it is not, or the
// store does not say.
func From(tx *bolt.Tx, which issuer.Which, leaf *x509.Certificate) string {
	directory, _ := marked(tx, which, leaf)
	return directory
}

func marked(tx *bolt.Tx, which issuer.Which, leaf *x509.Certificate) (directory string, ours bool) {
	if leaf == nil || !which.Valid() {
		return "", false
	}
	sum := sha256.Sum256(leaf.Raw)
	v := tx.Bucket(store.Meta).Get(keyLeaf(which))
	if len(v) < len(sum) || !bytes.Equal(v[:len(sum)], sum[:]) {
		return "", false
	}
	if d := string(v[len(sum):]); issuer.ValidAddress(d) {
		directory = d
	}
	return directory, true
}

// CAA is the value of the CAA record that lets only account, at the CA
// whose directory is given, issue for the pages' name, and only by
// DNS-01. It is "" unless that CA is Let's Encrypt itself and the account
// one of its own that a record can carry: a record naming an account at
// Let's Encrypt's staging service would stop Let's Encrypt from issuing.
func CAA(directory, account string) string {
	d, errD := url.Parse(directory)
	a, errA := url.Parse(account)
	if CAName(directory) != "Let's Encrypt" || errD != nil || errA != nil || !issuer.ValidAddress(account) ||
		a.Host != d.Host || a.RawQuery != "" || strings.ContainsAny(account, "\";\\") {
		return ""
	}
	return `0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=` + account + `"`
}
