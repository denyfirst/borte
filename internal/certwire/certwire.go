// Package certwire is the protocol `borte-certd` answers ([ADR 0009]):
// borted's on one socket, borte-proxy's on another.
//
// The asker connects to its socket and sends one request; the connection
// carries that request and its answer, then ends. Each message is
// one Unix seqpacket message with a fixed shape for its kind: a version
// byte, the kind, then exactly the fields that kind takes, each in one
// binary form. Anything else is refused: a short or long message, a byte
// past the last field, a time, stage, reason or address outside its range.
// What Decode takes, Encode writes back byte for byte.
//
// The answers:
//
//   - When gets one Renew.
//   - Issue carries root's yes, the CA's directory and its agreement. It
//     gets a Stage as each stage of the order begins, in order, and then
//     either the Chain or Failed. It does not say which certificate it is
//     for: the socket it comes on does.
//   - State names one of the two certificates and gets one Status.
//   - Terms gets the CA's Terms, or Failed.
//   - Hand names one of the two certificates and root's yes, and gets the
//     record a person has to write for it ([ADR 0022]), or Failed.
//
// borted may ask all five; borte-proxy only Issue.
//
// Nothing the CA, deSEC or DNS said travels here but the chain, the
// subscriber agreement's address and the account's, and the names and the
// value of a record to write, each checked first: a failure is a stage and a
// reason, small numbers with plain words.
//
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
// [ADR 0022]: https://github.com/denyfirst/borte/blob/main/docs/adr/0022-the-dns-you-have.md
package certwire

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
)

// Version is the protocol version every message starts with.
const Version = 4

// Bounds.
const (
	// MaxMessage bounds every message.
	MaxMessage = 64 << 10
	// MaxTime is the latest time a message carries: 2100-01-01 UTC.
	MaxTime = 4102444800
	// MaxCert bounds one certificate of a chain.
	MaxCert = 8 << 10
	// MaxWait bounds how long a failure may say to wait.
	MaxWait = 7 * 24 * time.Hour
)

// ErrMalformed is any message this protocol refuses.
var ErrMalformed = errors.New("certwire: malformed message")

// Verb names what is asked.
type Verb uint8

const (
	When  Verb = 1 // when to renew the certificate in use
	Issue Verb = 2 // run an order for this request
	State Verb = 3 // the CA, the account, one certificate's order running and its last one
	Terms Verb = 4 // the subscriber agreement the CA names now
	Hand  Verb = 5 // the record a person writes for one certificate, and how far it has come
)

// Request is one request. Only the fields its verb takes are set.
type Request struct {
	Verb Verb
	// Held is the certificate in use (When).
	Held issuer.Held
	// CSR is the key holder's certificate request in DER, and Yes what
	// root said yes to: the CA, by its directory, and its agreement
	// (Issue; Hand takes Yes as well).
	CSR []byte
	Yes issuer.Yes
	// Which is the certificate asked about (State, Hand).
	Which issuer.Which
	// Fresh asks for an order to be placed when none waits (Hand).
	Fresh bool
}

// Kind names an answer.
type Kind uint8

const (
	KindRenew  Kind = 1 // When's answer
	KindStage  Kind = 2 // a stage of the order, as it begins
	KindChain  Kind = 3 // the order's certificates, leaf first
	KindFailed Kind = 4 // the order, or reading the terms, failed
	KindStatus Kind = 5 // State's answer
	KindTerms  Kind = 6 // Terms' answer
	KindHand   Kind = 7 // Hand's answer
)

// Takes reports whether k is an answer to v.
func (v Verb) Takes(k Kind) bool {
	switch v {
	case When:
		return k == KindRenew
	case Issue:
		return k == KindStage || k == KindChain || k == KindFailed
	case State:
		return k == KindStatus
	case Terms:
		return k == KindTerms || k == KindFailed
	case Hand:
		return k == KindHand || k == KindFailed
	}
	return false
}

// Final reports whether k ends its request's answer.
func (k Kind) Final() bool { return k != KindStage }

// Reply is one answer. Only the fields its kind takes are set.
type Reply struct {
	Kind Kind
	// Renewal is when to renew (KindRenew).
	Renewal issuer.Renewal
	// Stage is the stage that begins (KindStage) or failed (KindFailed).
	Stage issuer.Stage
	// Reason is why, and Wait how long the CA or deSEC asked to wait, in
	// whole seconds up to MaxWait (KindFailed).
	Reason issuer.Reason
	Wait   time.Duration
	// Chain is the certificates, leaf first (KindChain).
	Chain [][]byte
	// Status is the state (KindStatus).
	Status Status
	// Terms is the subscriber agreement's address (KindTerms).
	Terms string
	// Hand is the record to write (KindHand).
	Hand issuer.Hand
}

// Status is `borte-certd`'s state, as far as it is about one certificate.
type Status struct {
	// Directory is the CA's directory it orders from.
	Directory string
	// Account is the account's address at the CA, or "" while unknown.
	Account string
	// Running is the stage of the certificate's order running, or 0 when
	// none runs for it.
	Running issuer.Stage
	// Last is how the certificate's last order ended.
	Last Outcome
}

// Outcome is how an order ended.
type Outcome struct {
	// At is when it ended; zero for no order yet.
	At time.Time
	// Stage and Reason say where and why it failed; both are 0 when it
	// gave a certificate.
	Stage  issuer.Stage
	Reason issuer.Reason
}

// Issued reports whether the order gave a certificate.
func (o Outcome) Issued() bool { return !o.At.IsZero() && o.Reason == 0 }

// Encode writes a request in its one form. It refuses a request that sets
// a field its verb does not take, or a field out of its range.
func Encode(r Request) ([]byte, error) {
	b := []byte{Version, byte(r.Verb)}
	ok := false
	if r.Fresh && r.Verb != Hand {
		return nil, ErrMalformed
	}
	switch r.Verb {
	case When:
		b, ok = putHeld(b, r.Held)
		ok = ok && r.CSR == nil && r.Yes == (issuer.Yes{}) && r.Which == 0
	case Issue:
		ok = len(r.CSR) > 0 && len(r.CSR) <= issuer.MaxRequest && r.Yes.Valid() && r.Held == (issuer.Held{}) && r.Which == 0
		b = putYes(putBytes(b, r.CSR), r.Yes)
	case State:
		b = append(b, byte(r.Which))
		ok = r.Which.Valid() && r.Held == (issuer.Held{}) && r.CSR == nil && r.Yes == (issuer.Yes{})
	case Terms:
		ok = r.Held == (issuer.Held{}) && r.CSR == nil && r.Yes == (issuer.Yes{}) && r.Which == 0
	case Hand:
		ok = r.Which.Valid() && r.Yes.Valid() && r.Yes.Hand && r.Held == (issuer.Held{}) && r.CSR == nil
		b = append(putYes(append(b, byte(r.Which)), r.Yes), flag(r.Fresh))
	}
	if !ok || len(b) > MaxMessage {
		return nil, ErrMalformed
	}
	return b, nil
}

// Decode reads one request. It takes only what Encode writes.
func Decode(data []byte) (Request, error) {
	if len(data) < 2 || len(data) > MaxMessage || data[0] != Version {
		return Request{}, ErrMalformed
	}
	r := Request{Verb: Verb(data[1])}
	in := reader{b: data[2:]}
	switch r.Verb {
	case When:
		r.Held = in.held()
	case Issue:
		r.CSR, r.Yes = in.bytes(), in.yes()
		in.check(len(r.CSR) > 0 && len(r.CSR) <= issuer.MaxRequest)
	case State:
		r.Which = issuer.Which(in.u8())
		in.check(r.Which.Valid())
	case Terms:
	case Hand:
		r.Which, r.Yes, r.Fresh = issuer.Which(in.u8()), in.yes(), in.flag()
		in.check(r.Which.Valid() && r.Yes.Hand)
	default:
		return Request{}, ErrMalformed
	}
	if !in.done() {
		return Request{}, ErrMalformed
	}
	return r, nil
}

// EncodeReply writes an answer to verb in its one form. It refuses an
// answer the verb does not take, a field the kind does not take, or a
// field out of its range.
func EncodeReply(verb Verb, r Reply) ([]byte, error) {
	if !verb.Takes(r.Kind) || !onlyTaken(r) {
		return nil, ErrMalformed
	}
	b := []byte{Version, byte(r.Kind)}
	ok := false
	switch r.Kind {
	case KindRenew:
		b, ok = putRenewal(b, r.Renewal)
	case KindStage:
		b, ok = append(b, byte(r.Stage)), r.Stage.Valid()
	case KindChain:
		b, ok = putChain(b, r.Chain)
	case KindFailed:
		b = append(b, byte(r.Stage), byte(r.Reason))
		b = binary.BigEndian.AppendUint32(b, uint32(r.Wait/time.Second)) // #nosec G115 -- checked to be 0..MaxWait.
		ok = r.Stage.Valid() && r.Reason.Valid() && r.Wait >= 0 && r.Wait <= MaxWait && r.Wait%time.Second == 0
	case KindStatus:
		b, ok = putStatus(b, r.Status)
	case KindTerms:
		b, ok = putBytes(b, []byte(r.Terms)), issuer.ValidTerms(r.Terms)
	case KindHand:
		b, ok = putHand(b, r.Hand)
	}
	if !ok || len(b) > MaxMessage {
		return nil, ErrMalformed
	}
	return b, nil
}

// DecodeReply reads one answer to verb. It takes only what EncodeReply
// writes.
func DecodeReply(verb Verb, data []byte) (Reply, error) {
	if len(data) < 2 || len(data) > MaxMessage || data[0] != Version {
		return Reply{}, ErrMalformed
	}
	r := Reply{Kind: Kind(data[1])}
	if !verb.Takes(r.Kind) {
		return Reply{}, ErrMalformed
	}
	in := reader{b: data[2:]}
	switch r.Kind {
	case KindRenew:
		r.Renewal = in.renewal()
	case KindStage:
		r.Stage = issuer.Stage(in.u8())
		in.check(r.Stage.Valid())
	case KindChain:
		r.Chain = in.chain()
	case KindFailed:
		r.Stage, r.Reason = issuer.Stage(in.u8()), issuer.Reason(in.u8())
		r.Wait = time.Duration(in.u32()) * time.Second
		in.check(r.Stage.Valid() && r.Reason.Valid() && r.Wait <= MaxWait)
	case KindStatus:
		r.Status = in.status()
	case KindTerms:
		r.Terms = string(in.bytes())
		in.check(issuer.ValidTerms(r.Terms))
	case KindHand:
		r.Hand = in.hand()
	}
	if !in.done() {
		return Reply{}, ErrMalformed
	}
	return r, nil
}

// onlyTaken reports whether every field r's kind does not take is zero.
func onlyTaken(r Reply) bool {
	k := r.Kind
	return (k == KindRenew || r.Renewal == (issuer.Renewal{})) &&
		(k == KindStage || k == KindFailed || r.Stage == 0) &&
		(k == KindFailed || r.Reason == 0 && r.Wait == 0) &&
		(k == KindChain || r.Chain == nil) &&
		(k == KindStatus || r.Status == (Status{})) &&
		(k == KindTerms || r.Terms == "") &&
		(k == KindHand || r.Hand.Zero())
}

// validTime reports whether t is whole seconds from 1 to MaxTime.
func validTime(t time.Time) bool {
	s := t.Unix()
	return s >= 1 && s <= MaxTime && t.Equal(time.Unix(s, 0))
}

// putTime writes t as Unix seconds; ok when validTime holds.
func putTime(b []byte, t time.Time) ([]byte, bool) {
	return binary.BigEndian.AppendUint64(b, uint64(t.Unix())), validTime(t) // #nosec G115 -- checked to be 1..MaxTime when used.
}

func putBytes(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(v))) // #nosec G115 -- every caller bounds v below MaxMessage.
	return append(b, v...)
}

// putYes writes root's yes, which its caller holds to its form.
func putYes(b []byte, y issuer.Yes) []byte {
	b = putBytes(b, []byte(y.Directory))
	b = putBytes(b, []byte(y.Terms))
	return append(b, flag(y.Hand))
}

func putHand(b []byte, h issuer.Hand) ([]byte, bool) {
	if !h.Valid() {
		return b, false
	}
	b = putBytes(b, []byte(h.At.Name))
	b = putBytes(b, []byte(h.At.Zone))
	b = append(b, flag(h.At.AtDeSEC), byte(len(h.Servers))) // #nosec G115 -- Valid bounds them to two.
	for _, s := range h.Servers {
		b = putBytes(b, []byte(s))
	}
	b = putBytes(b, []byte(h.Value))
	b, ok := putTime(b, h.Until)
	return append(b, byte(h.Seen)), ok
}

func putHeld(b []byte, h issuer.Held) ([]byte, bool) {
	b, ok1 := putTime(b, h.NotBefore)
	b, ok2 := putTime(b, h.NotAfter)
	b = append(b, byte(len(h.ID))) // #nosec G115 -- ValidCertID bounds the length to MaxCertID (128).
	b = append(b, h.ID...)
	return b, ok1 && ok2 && h.NotBefore.Before(h.NotAfter) && (h.ID == "" || issuer.ValidCertID(h.ID))
}

func putRenewal(b []byte, r issuer.Renewal) ([]byte, bool) {
	b, ok1 := putTime(b, r.At)
	b, ok2 := putTime(b, r.Ask)
	return append(b, flag(r.FromCA)), ok1 && ok2
}

func putChain(b []byte, chain [][]byte) ([]byte, bool) {
	ok := len(chain) >= 1 && len(chain) <= issuer.MaxChain
	b = append(b, byte(len(chain))) // #nosec G115 -- checked to be at most MaxChain when used.
	for _, c := range chain {
		ok = ok && len(c) >= 1 && len(c) <= MaxCert
		b = putBytes(b, c)
	}
	return b, ok
}

func putStatus(b []byte, s Status) ([]byte, bool) {
	ok := issuer.ValidAddress(s.Directory) && (s.Account == "" || issuer.ValidAddress(s.Account)) &&
		(s.Running == 0 || s.Running.Valid()) && ValidOutcome(s.Last)
	b = putBytes(b, []byte(s.Directory))
	b = putBytes(b, []byte(s.Account))
	b = append(b, byte(s.Running))
	if s.Last.At.IsZero() {
		b = binary.BigEndian.AppendUint64(b, 0)
	} else {
		var okAt bool
		b, okAt = putTime(b, s.Last.At)
		ok = ok && okAt
	}
	return append(b, byte(s.Last.Stage), byte(s.Last.Reason)), ok
}

// ValidOutcome reports whether o has one of three forms: no order yet, a
// certificate, or a stage and a reason, each at a time a message carries.
func ValidOutcome(o Outcome) bool {
	switch {
	case o.At.IsZero():
		return o.Stage == 0 && o.Reason == 0
	case !validTime(o.At):
		return false
	case o.Reason == 0:
		return o.Stage == 0
	}
	return o.Stage.Valid() && o.Reason.Valid()
}

func flag(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// reader takes fields from the front of a message; any short or
// out-of-range field marks it bad.
type reader struct {
	b   []byte
	bad bool
}

func (in *reader) check(ok bool) {
	if !ok {
		in.bad = true
	}
}

func (in *reader) done() bool { return !in.bad && len(in.b) == 0 }

func (in *reader) take(n int) []byte {
	if in.bad || len(in.b) < n {
		in.bad = true
		return nil
	}
	out := in.b[:n:n]
	in.b = in.b[n:]
	return out
}

func (in *reader) u8() uint8 {
	if v := in.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (in *reader) u16() uint16 {
	if v := in.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

func (in *reader) u32() uint32 {
	if v := in.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

func (in *reader) u64() uint64 {
	if v := in.take(8); v != nil {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

// time reads a time from 1 to MaxTime.
func (in *reader) time() time.Time {
	s := in.u64()
	if s < 1 || s > MaxTime {
		in.bad = true
		return time.Time{}
	}
	return time.Unix(int64(s), 0).UTC() // #nosec G115 -- checked to be at most MaxTime.
}

func (in *reader) bytes() []byte {
	n := in.u16()
	v := in.take(int(n))
	if v == nil {
		return nil
	}
	return append([]byte(nil), v...)
}

func (in *reader) flag() bool {
	v := in.u8()
	in.check(v <= 1)
	return v == 1
}

// yes reads root's yes, in its form alone.
func (in *reader) yes() issuer.Yes {
	y := issuer.Yes{Directory: string(in.bytes()), Terms: string(in.bytes()), Hand: in.flag()}
	in.check(y.Valid())
	return y
}

// hand reads a record to write, in its form alone.
func (in *reader) hand() issuer.Hand {
	h := issuer.Hand{At: issuer.Place{Name: string(in.bytes()), Zone: string(in.bytes()), AtDeSEC: in.flag()}}
	for range in.u8() {
		if in.bad {
			return issuer.Hand{}
		}
		h.Servers = append(h.Servers, string(in.bytes()))
	}
	h.Value, h.Until, h.Seen = string(in.bytes()), in.time(), issuer.Seen(in.u8())
	in.check(h.Valid())
	return h
}

func (in *reader) held() issuer.Held {
	h := issuer.Held{NotBefore: in.time(), NotAfter: in.time()}
	h.ID = string(in.take(int(in.u8())))
	in.check(h.NotBefore.Before(h.NotAfter) && (h.ID == "" || issuer.ValidCertID(h.ID)))
	return h
}

func (in *reader) renewal() issuer.Renewal {
	return issuer.Renewal{At: in.time(), Ask: in.time(), FromCA: in.flag()}
}

func (in *reader) chain() [][]byte {
	n := int(in.u8())
	in.check(n >= 1 && n <= issuer.MaxChain)
	var chain [][]byte
	for range n {
		if in.bad {
			return nil
		}
		c := in.bytes()
		in.check(len(c) >= 1 && len(c) <= MaxCert)
		chain = append(chain, c)
	}
	return chain
}

func (in *reader) status() Status {
	s := Status{Directory: string(in.bytes()), Account: string(in.bytes()), Running: issuer.Stage(in.u8())}
	switch at := in.u64(); {
	case at > MaxTime:
		in.bad = true
	case at != 0:
		s.Last.At = time.Unix(int64(at), 0).UTC() // #nosec G115 -- checked to be at most MaxTime.
	}
	s.Last.Stage, s.Last.Reason = issuer.Stage(in.u8()), issuer.Reason(in.u8())
	in.check(issuer.ValidAddress(s.Directory) && (s.Account == "" || issuer.ValidAddress(s.Account)) &&
		(s.Running == 0 || s.Running.Valid()) && ValidOutcome(s.Last))
	return s
}
