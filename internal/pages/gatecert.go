package pages

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Cert is what borted says of the pages' certificate, for the gate's page
// and the menu: the certificate in use, root's yes and borted's orders.
type Cert struct {
	// Leaf is the certificate the pages serve; nil before the first.
	Leaf *x509.Certificate
	// Ours is true when Borte got Leaf, with a key borted made.
	Ours bool
	// Orders names the CA Borte orders from under root's yes; it is ""
	// while root has said yes to none, so Borte orders nothing.
	Orders string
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
}

// The days before a certificate ends when the gate's page warns: a
// certificate root put in place at the first, and at the second also one
// Borte failed to renew.
const (
	warnDays   = 30
	urgentDays = 14
)

// certView is the gate's page's certificate card.
type certView struct {
	Cert
	Tone    string // "ok", "warn" or "bad": the card's mark, and the menu's
	Until   time.Time
	Expired bool
	Ends    string // how long it has left, in words
	Near    bool   // it ends within the days the page warns of
	From    string // who issued it, in words
	Names   string
	Key     string
	SHA256  string
	Name    string // the pages' name
}

// certOf draws the card for c at now, for the pages named name; nil when
// the pages have no certificate.
func certOf(c Cert, name string, now time.Time) *certView {
	if c.Leaf == nil {
		return nil
	}
	v := &certView{Cert: c, Tone: "ok", Until: c.Leaf.NotAfter, Name: name,
		From: issuerOf(c.Leaf), Names: namesOf(c.Leaf), Key: keyOf(c.Leaf), SHA256: fingerprint(c.Leaf.Raw)}
	left := c.Leaf.NotAfter.Sub(now)
	v.Ends = endsIn(left)
	own := c.Orders == ""
	switch {
	case left <= 0:
		v.Tone, v.Expired = "bad", true
	case left <= urgentDays*24*time.Hour && (own || c.Failed != ""):
		v.Tone, v.Near = "bad", true
	case c.Failed != "":
		v.Tone = "warn"
	case own && left <= warnDays*24*time.Hour:
		v.Tone, v.Near = "warn", true
	}
	return v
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
