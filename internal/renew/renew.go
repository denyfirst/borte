// Package renew is borted's side of the pages' certificate from Let's
// Encrypt. borted decides when to renew. Each time, it makes a new key,
// sends borte-certd only a certificate request for the pages' name, and
// keeps what comes back only after the checks an uploaded certificate
// passes, with a chain whose every certificate the next one signed. Each
// new certificate, failure and refusal is written to the audit log.
package renew

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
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
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/pages"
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

var (
	// ErrBusy is an order asked for while another runs.
	ErrBusy = errors.New("renew: an order is running")
	// ErrTerms is a yes root could not have given: no CA, or no
	// agreement that can be shown.
	ErrTerms = errors.New("renew: not a yes root could have given")
	// ErrKey is a key for the pages that could not be made.
	ErrKey = errors.New("renew: no key could be made for the pages")
	// ErrKeep is a new certificate that passed every check but could not
	// be written; the one in use stays.
	ErrKeep = errors.New("renew: the new certificate could not be written")
	// ErrNoYes is a renewal asked for while root has said yes to no CA's
	// agreement, or one that cannot be read.
	ErrNoYes = errors.New("renew: root has said yes to no CA's agreement")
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

// Certd is what borted asks borte-certd. *certclient.Client is it.
type Certd interface {
	When(ctx context.Context, h issuer.Held) (issuer.Renewal, error)
	Issue(ctx context.Context, csr []byte, yes issuer.Yes, stage func(issuer.Stage)) ([][]byte, error)
	State(ctx context.Context, which issuer.Which) (certwire.Status, error)
}

// Renewer keeps the pages' certificate from Let's Encrypt.
type Renewer struct {
	// Name is the pages' name, from root's unit.
	Name  string
	Certd Certd
	// Agreed returns what root said yes to: a CA and its subscriber
	// agreement, or the zero Yes while root has said yes to none.
	Agreed func() (issuer.Yes, error)
	// Current returns the certificate the pages serve now, or nil.
	Current func() *tls.Certificate
	// Keep writes the new certificate and its key in borted's directory and
	// serves it. Until it returns nil, the certificate in use stays.
	Keep func(chainPEM, keyPEM []byte, cert *tls.Certificate) error
	// Kept, when not nil, notes a new certificate Keep put in place as the
	// one Borte got; if it fails, the certificate still serves, and the
	// gate's page only says less of it.
	Kept func(leaf *x509.Certificate) error
	// Record writes a record to the audit log.
	Record func(audit.Record) error
	Now    func() time.Time // time.Now when nil
	Log    *slog.Logger     // nil discards

	busy      sync.Mutex     // held while an order runs
	asked     sync.WaitGroup // admins' orders, which Run waits for
	mu        sync.Mutex
	failures  int       // failed orders in a row
	notBefore time.Time // the loop starts no order before this
	idle      bool      // the loop has said it waits for root's yes
	stopped   bool      // Run has ended, so no admin's order may start
	got       time.Time // when borte-certd last gave a certificate, as far as borted knows
	pic       Picture   // what the gate's page shows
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
	// certificate in use and heard no answer; zero once it hears one.
	// Until then the loop orders nothing, so the gate's page says so.
	Untold time.Time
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
	return r.pic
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
// is due, and at least every hour.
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
	for {
		t := time.NewTimer(min(max(r.Step(ctx), time.Second), Every))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// resume carries over a failure from before borted started: the next
// order waits as after one failure, so restarting borted never hurries
// one. After a certificate it does not wait: if borted stopped before
// keeping it, the pages may have none.
func (r *Renewer) resume(ctx context.Context) {
	st, err := r.Certd.State(ctx, issuer.Pages)
	if err != nil {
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
	r.pic.Last = Try{At: last.At}
	if last.Issued() {
		r.got = last.At
	} else {
		r.failures = 1
		r.notBefore = last.At.Add(issuer.Backoff(1))
		r.pic.Last.Err = &issuer.Failure{Stage: last.Stage, Reason: last.Reason}
		r.pic.Next = r.notBefore
	}
}

// Step orders a certificate when one is due, and returns how long until
// the next step. One is due when the pages have none, or when borte-certd
// says the one in use should be renewed now: at a time inside the window
// the CA suggests, or two thirds into its life.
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
			r.idle = true
			r.log().Warn("no certificate is ordered until root says yes to Let's Encrypt's subscriber agreement: sudo borte certificate --lets-encrypt")
		}
		r.next(time.Time{})
		r.untold(time.Time{})
		return Every
	}
	r.idle = false
	if cur := r.Current(); cur != nil && cur.Leaf != nil {
		ren, err := r.Certd.When(ctx, issuer.HeldOf(cur.Leaf))
		if err != nil {
			r.log().Warn("borte-certd did not say when to renew", "error", err.Error())
			r.untold(now)
			return Every
		}
		r.untold(time.Time{})
		if now.Before(ren.At) {
			r.next(ren.At)
			return ren.At.Sub(now)
		}
	}
	if _, err := r.Order(ctx, yes, nil); errors.Is(err, ErrBusy) {
		// Root's order runs; the loop looks again when it may have ended.
		return time.Minute
	}
	return r.wait(r.now())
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

// untold notes that borte-certd did not say, asked at at, when to renew the
// certificate in use, so the loop asks again in an hour; the zero time
// notes that it said.
func (r *Renewer) untold(at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pic.Untold = at
	if !at.IsZero() {
		r.pic.Next = at.Add(Every)
	}
}

// Why says in plain words, for root's terminal, why an order ended without
// a certificate, and when the loop tries again.
func (r *Renewer) Why(err error) string {
	return Said(err) + ". Borte tries again on its own in " + inWords(max(r.wait(r.now()), 0)) + "."
}

// Said says in plain words why an order ended without a certificate.
func Said(err error) string {
	why := "borte-certd did not answer; see: journalctl -u borte-certd"
	var f *issuer.Failure
	switch {
	case errors.As(err, &f):
		why = fmt.Sprintf("at the step \"%s\": %s", f.Stage, f.Reason)
	case errors.Is(err, certwire.ErrMalformed):
		why = "borte-certd answered in a form Borte does not take"
	case errors.Is(err, ErrKey):
		why = "borted could not make a key for the pages"
	case errors.Is(err, ErrKeep):
		why = "the certificate came, but borted could not write it, so the one in use stays"
	case errors.Is(err, pages.ErrCertificate):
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
// stage, when not nil, hears each stage as it begins. The certificate in use stays unless the new one passes every
// check and is written. An order stopped by ctx counts as nothing.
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
// last try, and GotSpacing after the last certificate Borte got. got is
// when the certificate in use began, when it is Borte's own, and zero
// otherwise; borted also counts one that came but was never put in place.
// The wait ends on a whole minute, the time the gate's page names.
func (r *Renewer) AskFrom(got time.Time) Later {
	r.mu.Lock()
	defer r.mu.Unlock()
	var l Later
	if !r.pic.Last.At.IsZero() {
		l.At = r.pic.Last.At.Add(TrySpacing)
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

// ended keeps how an order ended, for the gate's page; one stopped by ctx
// counts as nothing. It then asks borte-certd about its account again,
// which the order may have made.
func (r *Renewer) ended(ctx context.Context, err error) {
	r.mu.Lock()
	r.pic.Running = 0
	stopped := ctx.Err() != nil
	if err == nil || !stopped {
		r.pic.Last = Try{At: r.now(), Err: err}
	}
	r.mu.Unlock()
	if stopped {
		return
	}
	if st, err := r.Certd.State(ctx, issuer.Pages); err == nil {
		r.saw(st)
	}
}

// order is Order's work, while it holds the lock.
func (r *Renewer) order(ctx context.Context, yes issuer.Yes, stage func(issuer.Stage)) (*x509.Certificate, error) {
	ca := r.ca(ctx)
	key, csr, err := Request(r.Name)
	if err != nil {
		r.record(audit.Failed, r.failed(0), func(wait string) []string {
			return []string{fmt.Sprintf("Borte could not make a key for %s. It tries again in %s.", r.Name, wait)}
		})
		return nil, fmt.Errorf("%w: %w", ErrKey, err)
	}
	chain, err := r.Certd.Issue(ctx, csr, yes, stage)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var f *issuer.Failure
		asked := time.Duration(0)
		if errors.As(err, &f) {
			asked = f.Wait
		}
		r.record(audit.Failed, r.failed(asked), func(wait string) []string { return couldNot(r.Name, ca, err, wait) })
		return nil, err
	}
	// The CA has given a certificate, so it counts toward its weekly limit
	// whether or not borted keeps it.
	r.mu.Lock()
	r.got = r.now()
	r.mu.Unlock()
	chainPEM, keyPEM, cert, err := Accept(chain, key, r.Name, r.now())
	if err != nil {
		r.record(audit.Refused, r.failed(0), func(wait string) []string { return refused(r.Name, ca, err, wait) })
		return nil, err
	}
	if err := r.Keep(chainPEM, keyPEM, cert); err != nil {
		r.record(audit.Failed, r.failed(0), func(wait string) []string {
			return []string{
				fmt.Sprintf("Borte got a new certificate for %s from %s, but could not write it, so the one in use stays. It tries again in %s.", r.Name, ca, wait),
				fmt.Sprintf("Borte got a new certificate for the pages, but could not write it, so the one in use stays. It tries again in %s.", wait),
			}
		})
		return nil, fmt.Errorf("%w: %w", ErrKeep, err)
	}
	if r.Kept != nil {
		if err := r.Kept(cert.Leaf); err != nil {
			r.log().Error("the new certificate serves, but was not noted as the one Borte got", "error", err.Error())
		}
	}
	r.issued(cert.Leaf)
	until := cert.Leaf.NotAfter.UTC().Format("2 January 2006, 15:04 UTC")
	r.record(audit.Done, 0, func(string) []string {
		return []string{
			fmt.Sprintf("Borte got a new certificate for %s from %s, valid until %s.", r.Name, ca, until),
			fmt.Sprintf("Borte got a new certificate for the pages, valid until %s.", until),
		}
	})
	return cert.Leaf, nil
}

// failed counts a failed order and returns the wait before the loop's
// next: an hour, doubling to a day, or longer when the CA or deSEC asked.
func (r *Renewer) failed(asked time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures++
	wait := max(issuer.Backoff(r.failures), asked)
	r.notBefore = r.now().Add(wait)
	r.pic.Next = r.notBefore
	return wait
}

// issued ends a run of failures. The loop's next order waits an hour, so
// it never starts two orders within one.
func (r *Renewer) issued(leaf *x509.Certificate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = 0
	r.notBefore = r.now().Add(Every)
	// Until the loop asks borte-certd when the new one is due, the gate's
	// page says when it would be without the CA's word.
	r.pic.Next = issuer.HeldOf(leaf).TwoThirds()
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

// couldNot says why an order failed.
func couldNot(name, ca string, err error, wait string) []string {
	why := "borte-certd did not answer"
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
		fmt.Sprintf("Borte could not get a new certificate for %s from %s. %s. It tries again in %s.", name, ca, why, wait),
		fmt.Sprintf("Borte could not get a new certificate for %s: %s. It tries again in %s.", name, short, wait),
		fmt.Sprintf("Borte could not get a new certificate for the pages: %s. It tries again in %s.", short, wait),
	}
}

// refusedWhy says why borted did not keep what borte-certd sent.
func refusedWhy(err error) string {
	why := strings.TrimPrefix(err.Error(), pages.ErrCertificate.Error()+": ")
	if !shown(why, 200) {
		why = "it is not one for this gate's name and key, or not valid now"
	}
	return why
}

// refused says why borted did not keep what borte-certd sent.
func refused(name, ca string, err error, wait string) []string {
	why := refusedWhy(err)
	return []string{
		fmt.Sprintf("Borte refused the certificate %s sent for %s: %s. The one in use stays; Borte tries again in %s.", ca, name, why, wait),
		fmt.Sprintf("Borte refused the new certificate for the pages: %s. The one in use stays; Borte tries again in %s.", why, wait),
		fmt.Sprintf("Borte refused the new certificate for the pages. The one in use stays; Borte tries again in %s.", wait),
	}
}

// ca names the CA borte-certd orders from, for the audit log.
func (r *Renewer) ca(ctx context.Context) string {
	st, err := r.Certd.State(ctx, issuer.Pages)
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

// Request makes a new ECDSA P-256 key for the pages and a certificate
// request for name alone, signed by it. Only the request leaves borted.
func Request(name string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{name}, SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	if err != nil {
		return nil, nil, err
	}
	return key, csr, nil
}

// Accept turns the chain borte-certd sent, leaf first, into the files
// borted keeps, and takes it only as borted takes an uploaded certificate:
// for name alone and key, and valid now. It also takes it only when each
// certificate of the chain was signed by the one after it.
func Accept(chain [][]byte, key *ecdsa.PrivateKey, name string, now time.Time) (chainPEM, keyPEM []byte, cert *tls.Certificate, err error) {
	for _, der := range chain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if cert, err = pages.ParseCertificate(chainPEM, keyPEM, name, now); err != nil {
		return nil, nil, nil, err
	}
	certs := make([]*x509.Certificate, len(chain))
	for n, der := range chain {
		if certs[n], err = x509.ParseCertificate(der); err != nil {
			return nil, nil, nil, err
		}
	}
	for n := range len(certs) - 1 {
		if certs[n].CheckSignatureFrom(certs[n+1]) != nil {
			return nil, nil, nil, fmt.Errorf("%w: certificate %d of the chain did not sign the one before it", pages.ErrCertificate, n+2)
		}
	}
	return chainPEM, keyPEM, cert, nil
}

// keyTerms and keyCA are where the store's Meta bucket keeps what root
// said yes to: the agreement, and the directory of the CA that named it.
var (
	keyTerms = []byte("lets-encrypt-terms")
	keyCA    = []byte("lets-encrypt-directory")
)

// Agreed reads what root said yes to: the zero Yes when nothing.
func Agreed(tx *bolt.Tx) (issuer.Yes, error) {
	b := tx.Bucket(store.Meta)
	terms, ca := b.Get(keyTerms), b.Get(keyCA)
	if terms == nil && ca == nil {
		return issuer.Yes{}, nil
	}
	yes := issuer.Yes{Directory: string(ca), Terms: string(terms)}
	if !yes.Valid() {
		return issuer.Yes{}, ErrTerms
	}
	return yes, nil
}

// Agree keeps yes as what root said yes to. The zero Yes forgets it, and
// then no order runs. Only root's steps call it.
func Agree(tx *bolt.Tx, yes issuer.Yes) error {
	b := tx.Bucket(store.Meta)
	if yes == (issuer.Yes{}) {
		if err := b.Delete(keyTerms); err != nil {
			return err
		}
		return b.Delete(keyCA)
	}
	if !yes.Valid() {
		return ErrTerms
	}
	if err := b.Put(keyTerms, []byte(yes.Terms)); err != nil {
		return err
	}
	return b.Put(keyCA, []byte(yes.Directory))
}

// SayYes keeps yes as what root said yes to, and writes it in the audit
// log, in one transaction.
func SayYes(tx *bolt.Tx, yes issuer.Yes, now time.Time) error {
	if !yes.Valid() {
		return ErrTerms
	}
	if err := Agree(tx, yes); err != nil {
		return err
	}
	ca, terms := CAName(yes.Directory), yes.Terms
	_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "certificate", Outcome: audit.Done, Say: fit([]string{
		fmt.Sprintf("Root said yes to the subscriber agreement of %s, %s, so Borte gets the pages' certificate from it.", ca, terms),
		fmt.Sprintf("Root said yes to the subscriber agreement of %s, so Borte gets the pages' certificate from it.", ca),
		"Root said yes to the CA's subscriber agreement, so Borte gets the pages' certificate from it.",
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

// keyLeaf holds the SHA-256 of the last certificate Borte got for the
// pages, whose key borted made.
var keyLeaf = []byte("lets-encrypt-leaf")

// Mark keeps leaf as the last certificate Borte got for the pages.
func Mark(tx *bolt.Tx, leaf *x509.Certificate) error {
	sum := sha256.Sum256(leaf.Raw)
	return tx.Bucket(store.Meta).Put(keyLeaf, sum[:])
}

// Ours reports whether leaf is the last certificate Borte got for the
// pages: one whose key borted made and never sent anywhere.
func Ours(tx *bolt.Tx, leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	sum := sha256.Sum256(leaf.Raw)
	return bytes.Equal(tx.Bucket(store.Meta).Get(keyLeaf), sum[:])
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
