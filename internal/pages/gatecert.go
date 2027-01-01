package pages

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/issuer"
)

// Cert is what borted says of one of the gate's certificates, the pages'
// or the web places', for the gate's page and the menu: the certificate in
// use, root's yes and borted's orders.
type Cert struct {
	// Places is true for the web places' wildcard, whose key borte-proxy
	// makes, and false for the pages' certificate.
	Places bool
	// Leaf is the certificate in use; nil before the first. The pages
	// always have one; the web places' card says when there is none yet.
	Leaf *x509.Certificate
	// Unheard is true until the certificate's holder first said which one
	// it serves: a nil Leaf then says nothing. borted hears it within a
	// second of starting.
	Unheard bool
	// Ours is true when Borte got Leaf, with a key its holder made.
	Ours bool
	// Orders names the CA Borte orders from under root's yes; it is ""
	// while root has said yes to none, so Borte orders nothing.
	Orders string
	// Hand is true while a person writes the DNS records by hand, so nothing is
	// ordered on its own: Next is then when the next record is due. Record is
	// the one Borte showed and looks for; zero while there is none.
	Hand   bool
	Record issuer.Hand
	// Looking is true while borted asks for the record or looks for it, because
	// an admin did. Looked is when that last ended without it, and LookFailed
	// says in words why, when it could not be looked for at all.
	Looking    bool
	Looked     time.Time
	LookFailed string
	// After is when Borte may order next; it may now when that is zero or past.
	After time.Time
	// Running is the step of the order running, in words; "" when none.
	Running string
	// Failed says in words why the last order failed, at FailedAt; it is ""
	// when that order gave a certificate, or none ran.
	Failed   string
	FailedAt time.Time
	// Next is when Borte means to order next; zero when not known.
	Next time.Time
	// CAA is the value of the CAA record that lets only Borte's account
	// issue for the pages' name, by DNS-01; "" when none is offered.
	CAA string
	// CAARefused is true when the last order failed because the domain's
	// CAA record does not allow Borte's account.
	CAARefused bool
	// WaitsForPages is true when the web places' last order found no ACME
	// account: it comes with the pages' certificate, so the card says the
	// web places' waits for that one, and offers no Renew now.
	WaitsForPages bool
	// Renew is true when an admin may ask Borte to renew now: root's yes
	// is kept and borted runs with borte-certd. RenewFrom is when that may
	// start, zero or past when it may now; RenewWeek says the wait is the
	// week after Borte's last certificate, not the minutes after a try.
	Renew     bool
	RenewFrom time.Time
	RenewWeek bool
}

// Why borted did not start an admin's Renew now, besides RenewLater.
var (
	// ErrRenewRunning is an order already running.
	ErrRenewRunning = errors.New("pages: an order is running")
	// ErrRenewOff is no yes kept, or no borte-certd: Borte orders nothing.
	ErrRenewOff = errors.New("pages: Borte orders no certificate")
	// ErrRenewHand is a certificate whose record a person writes first.
	ErrRenewHand = errors.New("pages: the next record is written by hand")
	// ErrRecordEarly is a record asked for while none is due.
	ErrRecordEarly = errors.New("pages: no record is due")
)

// RenewLater is a Renew now asked for before it may start, at At. Week is
// as Cert's RenewWeek.
type RenewLater struct {
	At   time.Time
	Week bool
}

func (l *RenewLater) Error() string { return "pages: Renew now waits until " + clock(l.At) }

// The days before a certificate ends when the gate's page warns: a
// certificate root put in place at the first, and at the second also one Borte
// failed to renew.
const (
	warnDays   = 30
	urgentDays = 14
	handDays   = 7 // one whose record a person writes, due for a week by then
)

// Why the web places do not open in a browser yet, as webWait says it.
const (
	waitComing = "coming" // an order runs, or starts on its own at once
	waitFailed = "failed" // the last order failed
	waitNone   = "none"   // nothing is on its way now
)

// webWait says why no browser opens a web place yet: c, their wildcard's
// certificate, never came. It is "" once there is one, also one that ended,
// which the gate's page and the menu say, and while borted has not heard.
func webWait(c Cert, now time.Time) string {
	switch {
	case c.Leaf != nil:
		return ""
	case c.Running != "":
		return waitComing
	case c.WaitsForPages:
		return waitNone
	case c.Failed != "":
		return waitFailed
	case c.Unheard:
		return ""
	case c.Orders == "" || c.Hand || c.Next.After(now.Add(time.Minute)):
		return waitNone
	}
	return waitComing
}

// webWaitIn is webWait for what borted says in tx; "" when it says nothing.
func webWaitIn(tx *bolt.Tx, said func(*bolt.Tx) (Cert, bool), now time.Time) string {
	if said == nil {
		return ""
	}
	c, ok := said(tx)
	if !ok {
		return ""
	}
	return webWait(c, now)
}

// Urgent reports whether somebody has to see to c now, by its certificate:
// it ended, or it ends within days and Borte does not renew it or could not.
// One whose record a person writes has a week for that first (see Due).
// The card is red then, and a notice says so ([ADR 0016]).
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
func (c Cert) Urgent(now time.Time) bool {
	if c.Leaf == nil {
		return false
	}
	left := c.Leaf.NotAfter.Sub(now)
	if c.Hand {
		return left <= handDays*24*time.Hour
	}
	return left <= 0 || left <= urgentDays*24*time.Hour && (c.Own() || c.Failed != "" && !c.waits())
}

// Due reports whether c needs a record that a person writes by hand.
func (c Cert) Due(now time.Time) bool {
	return c.Hand && (c.Leaf == nil || !c.Next.IsZero() && !now.Before(c.Next))
}

// Waits reports whether Borte looks for a record it showed.
func (c Cert) Waits() bool { return !c.Record.Zero() }

// Found reports whether that record is there.
func (c Cert) Found() bool { return c.Record.Seen.Ready() }

// Asks reports whether an admin may ask for c's record on the gate's page, or
// have Borte look for it: one is due, or waits, or the last try failed.
func (c Cert) Asks(now time.Time) bool {
	return c.Hand && !c.Unheard && !c.Halted() && (c.Waits() || c.Due(now) || c.Failed != "" && !c.waits())
}

// Halted reports whether Borte cannot order it at all now, other than after a
// try that failed.
func (c Cert) Halted() bool { return c.Failed != "" && c.FailedAt.IsZero() }

// Own reports whether c is root's own: Borte orders none in its place.
func (c Cert) Own() bool { return c.Orders == "" }

// waits reports whether c's last order only waits for the pages' account.
func (c Cert) waits() bool { return c.Places && c.WaitsForPages }

// certView is the gate's page's certificate card.
type certView struct {
	Cert
	Tone    string // "ok", "warn" or "bad": the card's mark, and the menu's
	Until   time.Time
	Expired bool
	Ends    string // how long it has left, in words
	Left    string // and as the card's title says it: "62 days left"
	// Life is how much of its life it has left, in thousandths, which the
	// card draws as a bar that shortens to its end.
	Life   int
	Near   bool   // it ends within the days the page warns of
	From   string // who issued it, in words
	Names  string
	Key    string
	SHA256 string
	Name   string // the pages' name
	// None is a web places' card with no certificate yet: it says what
	// Borte does to get the first.
	None bool
	// Eyebrow names the card above its title, when the page shows two.
	Eyebrow bool
	// RenewOpen shows Renew now; RenewLater shows it off until RenewFrom.
	// Neither while an order runs.
	RenewOpen, RenewLater bool
	// Stuck is Borte unable to renew it at all, not a try that failed, so
	// the card does not say it renews on its own.
	Stuck bool
	// Wants is that it needs a record, which a person writes by hand. Show is
	// the button that asks for it, and Beside that the card before this one has
	// that button for both.
	Wants, Show, Beside bool
}

// certOf draws the card for c at now, for the pages named name; nil for
// the pages' when they have no certificate. A web places' order that waits
// for the pages' certificate is no failure, and no Renew now could help it.
func certOf(c Cert, name string, now time.Time) *certView {
	c.WaitsForPages = c.waits()
	if c.WaitsForPages {
		c.Failed, c.FailedAt, c.CAARefused, c.Renew = "", time.Time{}, false, false
	}
	if c.Places {
		// Its record is the pages' one; the card offers none of its own.
		c.CAA = ""
	}
	if c.Leaf == nil {
		if !c.Places {
			return nil
		}
		return noneOf(c, name, now)
	}
	v := &certView{Cert: c, Tone: "ok", Until: c.Leaf.NotAfter, Name: name,
		From: issuerOf(c.Leaf), Names: namesOf(c.Leaf), Key: keyOf(c.Leaf), SHA256: fingerprint(c.Leaf.Raw),
		Stuck: c.Halted(), Wants: c.Due(now)}
	left := c.Leaf.NotAfter.Sub(now)
	v.Ends = endsIn(left)
	v.Left = strings.TrimPrefix(v.Ends, "in ") + " left"
	// In whole seconds, so a certificate of many years, root's own, cannot
	// overflow the thousandths; one that ends before it begins has none.
	if whole := c.Leaf.NotAfter.Sub(c.Leaf.NotBefore) / time.Second; whole > 0 && left > 0 {
		v.Life = int(min(left/time.Second, whole) * 1000 / whole)
	}
	switch {
	case c.Urgent(now):
		v.Tone, v.Expired, v.Near = "bad", left <= 0, left > 0
	case c.Failed != "" || v.Wants:
		v.Tone = "warn"
	case c.Own() && left <= warnDays*24*time.Hour:
		v.Tone, v.Near = "warn", true
	}
	v.renew(now)
	return v
}

// noneOf draws the web places' card while they have no certificate:
// waiting, as for its first, for the pages' account or for a record a person
// writes, or failed, when browsers refuse every web place until one comes.
func noneOf(c Cert, name string, now time.Time) *certView {
	v := &certView{Cert: c, Tone: "wait", Name: name, None: true, Names: "*." + name, Key: "ECDSA P-256",
		Stuck: c.Halted(), Wants: c.Hand}
	switch {
	case c.Failed != "":
		v.Tone = "bad"
	case v.Wants:
		v.Tone = "warn"
	}
	v.renew(now)
	return v
}

// renew sets whether the card shows Renew now, and whether off until when.
func (v *certView) renew(now time.Time) {
	if v.Renew && v.Running == "" {
		v.RenewLater = now.Before(v.RenewFrom)
		v.RenewOpen = !v.RenewLater
	}
}

// The words Renew now's refusals say.
const (
	sayRenewRunning = "Borte is getting a new certificate already. The card follows it."
	sayRenewOff     = "Borte does not renew this certificate. Root turns renewals on with: sudo borte certificate --lets-encrypt"
	sayRenewHand    = "The DNS record for the next certificate is written by hand. The card shows it once it is due."
	sayRecordEarly  = "No record is due now. The card says from when the next one is."
)

// renewNow asks borted to renew the pages' certificate now, and
// renewPlaces the web places'. The audit log says who asked before the
// order starts; it says how the order ended once it has.
func (a *adminPages) renewNow(w http.ResponseWriter, r *http.Request, in signedIn) {
	a.renewBy(w, r, in, a.RenewNow, "certificate-renew", "asked Borte to renew the pages' certificate now.")
}

func (a *adminPages) renewPlaces(w http.ResponseWriter, r *http.Request, in signedIn) {
	a.renewBy(w, r, in, a.RenewPlaces, "certificate-renew", "asked Borte to renew the web places' certificate now.")
}

// askRecord asks for the DNS records that somebody writes by hand, or has Borte
// look for them. The card follows it: the CA may take longer to answer than a
// page waits. The audit log says who asked for a record, and not who looked.
func (a *adminPages) askRecord(w http.ResponseWriter, r *http.Request, in signedIn) {
	a.renewBy(w, r, in, a.AskRecord, "certificate-record", "asked for the DNS record of the next certificate.")
}

// renewBy has ask begin something for a certificate, once the audit log has it
// as action: the admin's name, and then did.
func (a *adminPages) renewBy(w http.ResponseWriter, r *http.Request, in signedIn, ask func(record func() error) error, action, did string) {
	if _, ok := object(r); !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	if ask == nil {
		answer(w, http.StatusConflict, reply{Say: sayRenewOff})
		return
	}
	now := a.Now()
	err := ask(func() error {
		return a.Store.Update(func(tx *bolt.Tx) error {
			_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: action,
				Outcome: audit.Done, Say: in.admin.Name + " " + did})
			return err
		})
	})
	var later *RenewLater
	switch {
	case err == nil:
		answer(w, http.StatusOK, reply{})
	case errors.Is(err, ErrRenewRunning):
		answer(w, http.StatusConflict, reply{Say: sayRenewRunning})
	case errors.Is(err, ErrRenewOff):
		answer(w, http.StatusConflict, reply{Say: sayRenewOff})
	case errors.Is(err, ErrRenewHand):
		answer(w, http.StatusConflict, reply{Say: sayRenewHand})
	case errors.Is(err, ErrRecordEarly):
		answer(w, http.StatusConflict, reply{Say: sayRecordEarly})
	case errors.As(err, &later) && later.Week:
		answer(w, http.StatusConflict, reply{Say: "Borte got its last certificate less than a week ago, so Renew now waits until " + clock(later.At) +
			". That keeps Let's Encrypt's weekly limit clear.", Until: later.At.Unix()})
	case errors.As(err, &later):
		answer(w, http.StatusConflict, reply{Say: "The last try was less than fifteen minutes ago, so Renew now waits until " + clock(later.At) +
			". That keeps Let's Encrypt's limit on failed checks clear.", Until: later.At.Unix()})
	default:
		a.Log.Error("asking for a renewal", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// endsIn says how long a certificate has left, in whole days.
func endsIn(left time.Duration) string {
	switch days := int(left / (24 * time.Hour)); {
	case days < 1:
		return "in less than a day"
	case days == 1:
		return "in 1 day"
	default:
		return fmt.Sprintf("in %d days", days)
	}
}

// issuerOf names who issued c: its organisation, or its name, when either
// is short plain text.
func issuerOf(c *x509.Certificate) string {
	for _, s := range append(append([]string{}, c.Issuer.Organization...), c.Issuer.CommonName) {
		if plainName(s) {
			return s
		}
	}
	return "a CA that gives no name"
}

func plainName(s string) bool {
	if s == "" || len(s) > 64 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if !unicode.IsGraphic(r) {
			return false
		}
	}
	return true
}

// namesOf lists the names c is for, the first six and how many more.
func namesOf(c *x509.Certificate) string {
	const most = 6
	if n := len(c.DNSNames); n > most {
		return strings.Join(c.DNSNames[:most], ", ") + fmt.Sprintf(", and %d more", n-most)
	}
	return strings.Join(c.DNSNames, ", ")
}

// keyOf names the kind of c's key.
func keyOf(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA, %d bits", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "A kind Borte does not name"
}

// fingerprint is der's SHA-256 as browsers and root's terminal show it:
// pairs of capital hex digits joined by colons.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(pairs, ":")
}
