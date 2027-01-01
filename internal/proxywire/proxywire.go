// Package proxywire is the protocol `borte-proxy` answers on the socket
// that only borted may use ([ADR 0012]). borted asks; borte-proxy never
// asks borted anything.
//
// borted connects and sends one request; the connection carries that
// request and its answer, then ends. Each message is one Unix seqpacket
// message with a fixed shape for its kind: a version byte, the kind, then
// exactly the fields that kind takes, each in one binary form. Anything else
// is refused: a short or long message, a byte past the last field, a field
// out of its range, a table out of order. What Decode takes, Encode writes
// back byte for byte.
//
// The answers:
//
//   - Table carries one part of the web places' table. It gets Served: the
//     table borte-proxy serves now, which is the new one once its last part
//     came, and never half of one.
//   - Wait carries the table borted last heard served. It gets News at once
//     when borte-proxy serves another, as after a restart, or has stops to
//     report; otherwise after WaitFor, with none.
//   - Look carries an app's address and a web place's name in the browser.
//     It gets Shown, the certificate the app showed, or LookFailed.
//   - Holds gets Held: the leaf of the wildcard borte-proxy serves, or none.
//   - Order carries root's yes. It gets a Stage as each stage of the order
//     begins, in order, then Held with the new leaf, or Failed.
//
// No key travels here, and nothing an app or the CA said but a certificate
// Borte already reads in one plain form: a failure is a class, and for the
// CA's a stage and a reason.
//
// [ADR 0012]: https://github.com/denyfirst/borte/blob/main/docs/adr/0012-borte-proxy.md
package proxywire

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/names"
)

// Version is the protocol version every message starts with.
const Version = 2

// Bounds.
const (
	// MaxMessage bounds every message.
	MaxMessage = 64 << 10
	// MaxPlaces is the most web places a table holds: the most places
	// Borte keeps.
	MaxPlaces = 256
	// PerPart is how many places each part of a table holds but its last.
	PerPart = 32
	// MaxParts is the most parts a table comes in.
	MaxParts = MaxPlaces / PerPart
	// MaxStops is the most stops one News carries. More wait for the next.
	MaxStops = 32
	// MaxLabel is the longest name a web place has in the browser.
	MaxLabel = 40
	// MaxLeaf bounds the wildcard's leaf certificate.
	MaxLeaf = certwire.MaxCert
	// WaitFor is how long borte-proxy holds a Wait that has no news.
	WaitFor = 30 * time.Second
)

// ErrMalformed is any message this protocol refuses.
var ErrMalformed = errors.New("proxywire: malformed message")

// Verb names what borted asks.
type Verb uint8

const (
	Table Verb = 1 // take one part of the web places' table
	Wait  Verb = 2 // say what changed: the table served, stops
	Look  Verb = 3 // look at an app's certificate
	Holds Verb = 4 // say which wildcard is served
	Order Verb = 5 // order a new wildcard from borte-certd
)

// Place is one web place as borte-proxy serves it.
type Place struct {
	// Number is how borte-netd knows the place: borte-proxy asks May under
	// it. No two places share one, and none is 0.
	Number uint32
	// Label is its name in the browser, one label under the pages' name.
	Label string
	// Name is what people call it, and Icon its icon, one of Icons: its
	// pages show both.
	Name string
	Icon string
	// App is where its app is, and TLS whether it speaks HTTPS.
	App netip.AddrPort
	TLS bool
	// Cert is the certificate an HTTPS app is held to; zero for a plain one.
	Cert appcert.Cert
	// Stopped is a place opened for no one until an admin decides. Only an
	// HTTPS place stops.
	Stopped bool
}

// Icons are the icons a place may have, by their IDs in web/icons.svg. A
// message carries an icon as its place here, from 1.
var Icons = [...]string{"i-globe", "i-doc", "i-git", "i-chart", "i-monitor",
	"i-database", "i-folder", "i-terminal", "i-printer", "i-places"}

// Request is one request. Only the fields its verb takes are set.
type Request struct {
	Verb Verb
	// Table is the table a part belongs to, from 1, a newer one larger
	// (Table); or the one borted last heard served, 0 for none (Wait).
	Table uint64
	// Part is this part, from 0, of Parts, and Places its places (Table).
	Part   int
	Parts  int
	Places []Place
	// App is the app to look at, and Label the place's name in the
	// browser, under which it is asked for (Look).
	App   netip.AddrPort
	Label string
	// Yes is what root said yes to: the CA and its agreement (Order).
	Yes issuer.Yes
}

// Kind names an answer.
type Kind uint8

const (
	KindServed     Kind = 1 // Table's answer: the table served
	KindNews       Kind = 2 // Wait's answer: the table served and stops
	KindShown      Kind = 3 // the certificate an app showed
	KindLookFailed Kind = 4 // why no certificate was read
	KindHeld       Kind = 5 // the wildcard's leaf served, or none
	KindStage      Kind = 6 // a stage of the order, as it begins
	KindFailed     Kind = 7 // the order failed
)

// Takes reports whether k is an answer to v.
func (v Verb) Takes(k Kind) bool {
	switch v {
	case Table:
		return k == KindServed
	case Wait:
		return k == KindNews
	case Look:
		return k == KindShown || k == KindLookFailed
	case Holds:
		return k == KindHeld
	case Order:
		return k == KindStage || k == KindHeld || k == KindFailed
	}
	return false
}

// Final reports whether k ends its request's answer.
func (k Kind) Final() bool { return k != KindStage }

// Stop is a web place borte-proxy stopped opening: its app showed another
// certificate than the one it is held to.
type Stop struct {
	Number uint32
	Shown  appcert.Cert
}

// LookWhy says why a look read no certificate.
type LookWhy uint8

const (
	NoAnswer   LookWhy = 1 // appcert.ErrNoAnswer
	NotHTTPS   LookWhy = 2 // appcert.ErrNotHTTPS
	LookFailed LookWhy = 3 // anything else
)

// Fail is the class of an order's failure, as borted's renewer tells them
// apart.
type Fail uint8

const (
	FailCA          Fail = 1 // the CA or deSEC refused, at a stage, for a reason: *issuer.Failure
	FailCertd       Fail = 2 // borte-certd answered in a form not taken: certwire.ErrMalformed
	FailKey         Fail = 3 // no key could be made: keypair.ErrKey
	FailKeep        Fail = 4 // the certificate came, but could not be written: keypair.ErrKeep
	FailCertificate Fail = 5 // the certificate that came was refused: keypair.ErrCertificate
	FailNoAnswer    Fail = 6 // borte-certd did not answer
)

// Reply is one answer. Only the fields its kind takes are set.
type Reply struct {
	Kind Kind
	// Table is the table served now, 0 for none (KindServed, KindNews).
	Table uint64
	// Stops are places stopped, by number, none twice (KindNews).
	Stops []Stop
	// Cert is what the app showed (KindShown).
	Cert appcert.Cert
	// Why is why no certificate was read (KindLookFailed).
	Why LookWhy
	// Leaf is the wildcard's leaf certificate in DER: the one served, or
	// none (KindHeld for Holds); the new one (KindHeld for Order).
	Leaf []byte
	// Stage is the stage that begins (KindStage), or where the CA's
	// failure came (KindFailed with FailCA).
	Stage issuer.Stage
	// Fail is the failure's class; Reason and Wait are the CA's, in whole
	// seconds up to certwire.MaxWait (KindFailed).
	Fail   Fail
	Reason issuer.Reason
	Wait   time.Duration
}

// ValidLabel reports whether l can be a web place's name in the browser:
// 1 to MaxLabel small letters, digits and hyphens, with no hyphen at either
// end, so it is one DNS label under the pages' name. The admin pages add
// rules of their own for what people may type.
func ValidLabel(l string) bool {
	if l == "" || len(l) > MaxLabel || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := range len(l) {
		if c := l[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// validApp reports whether a is an address an app can have: a plain
// unicast address and a port.
func validApp(a netip.AddrPort) bool {
	ip := a.Addr()
	return ip.IsValid() && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast() && a.Port() != 0
}

// Valid reports whether p is a web place borte-proxy can serve.
func (p Place) Valid() bool {
	return p.Number != 0 && ValidLabel(p.Label) && names.Valid(p.Name) && slices.Contains(Icons[:], p.Icon) && validApp(p.App) &&
		(p.TLS && validCert(p.Cert) || !p.TLS && p.Cert == appcert.Cert{} && !p.Stopped)
}

// validCert reports whether c is one Look returns, with an end a message
// carries.
func validCert(c appcert.Cert) bool { return c.Valid() && c.Until >= 0 }

// ValidTable reports whether places is a whole table: at most MaxPlaces,
// each valid, by number, and no two with one name in the browser.
func ValidTable(places []Place) bool {
	if len(places) > MaxPlaces {
		return false
	}
	labels := make(map[string]bool, len(places))
	for i, p := range places {
		if !p.Valid() || labels[p.Label] || i > 0 && p.Number <= places[i-1].Number {
			return false
		}
		labels[p.Label] = true
	}
	return true
}

// Split cuts a whole table into its parts: PerPart places to each but the
// last, and one empty part for an empty table.
func Split(places []Place) [][]Place {
	if len(places) == 0 {
		return [][]Place{nil}
	}
	var parts [][]Place
	for len(places) > PerPart {
		parts = append(parts, places[:PerPart:PerPart])
		places = places[PerPart:]
	}
	return append(parts, places)
}

// validPart reports whether a part has as many places as Split gives that
// part, and is a valid table on its own.
func validPart(table uint64, part, parts int, places []Place) bool {
	last := part == parts-1
	switch {
	case table == 0 || parts < 1 || parts > MaxParts || part < 0 || part >= parts:
		return false
	case !last && len(places) != PerPart, last && len(places) > PerPart, last && parts > 1 && len(places) == 0:
		return false
	}
	return ValidTable(places)
}

// Encode writes a request in its one form. It refuses a request that sets a
// field its verb does not take, or a field out of its range.
func Encode(r Request) ([]byte, error) {
	b := []byte{Version, byte(r.Verb)}
	ok := false
	none := r.App == netip.AddrPort{} && r.Label == "" && r.Yes == issuer.Yes{}
	switch r.Verb {
	case Table:
		ok = none && validPart(r.Table, r.Part, r.Parts, r.Places)
		b = binary.BigEndian.AppendUint64(b, r.Table)
		b = append(b, byte(r.Part), byte(r.Parts), byte(len(r.Places))) // #nosec G115 -- validPart bounds all three below 256.
		for _, p := range r.Places {
			b = putPlace(b, p)
		}
	case Wait:
		ok = none && r.Part == 0 && r.Parts == 0 && r.Places == nil
		b = binary.BigEndian.AppendUint64(b, r.Table)
	case Look:
		ok = r.Table == 0 && r.Part == 0 && r.Parts == 0 && r.Places == nil && r.Yes == issuer.Yes{} &&
			validApp(r.App) && ValidLabel(r.Label)
		b = putApp(b, r.App)
		b = putString(b, r.Label)
	case Holds:
		ok = none && r.Table == 0 && r.Part == 0 && r.Parts == 0 && r.Places == nil
	case Order:
		ok = r.Table == 0 && r.Part == 0 && r.Parts == 0 && r.Places == nil && r.App == netip.AddrPort{} && r.Label == "" && r.Yes.Valid()
		b = putBytes(b, []byte(r.Yes.Directory))
		b = putBytes(b, []byte(r.Yes.Terms))
		b = append(b, flag(r.Yes.Hand))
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
	case Table:
		r.Table = in.u64()
		r.Part, r.Parts = int(in.u8()), int(in.u8())
		n := int(in.u8())
		in.check(n <= PerPart)
		for range n {
			if in.bad {
				break
			}
			r.Places = append(r.Places, in.place())
		}
		in.check(validPart(r.Table, r.Part, r.Parts, r.Places))
	case Wait:
		r.Table = in.u64()
	case Look:
		r.App = in.app()
		r.Label = in.string()
		in.check(validApp(r.App) && ValidLabel(r.Label))
	case Holds:
	case Order:
		r.Yes.Directory = string(in.bytes())
		r.Yes.Terms = string(in.bytes())
		r.Yes.Hand = in.flag()
		in.check(r.Yes.Valid())
	default:
		return Request{}, ErrMalformed
	}
	if !in.done() {
		return Request{}, ErrMalformed
	}
	return r, nil
}

// EncodeReply writes an answer to verb in its one form. It refuses an
// answer the verb does not take, a field the kind does not take, or a field
// out of its range.
func EncodeReply(verb Verb, r Reply) ([]byte, error) {
	if !verb.Takes(r.Kind) || !onlyTaken(r) {
		return nil, ErrMalformed
	}
	b := []byte{Version, byte(r.Kind)}
	ok := false
	switch r.Kind {
	case KindServed:
		b, ok = binary.BigEndian.AppendUint64(b, r.Table), true
	case KindNews:
		b = binary.BigEndian.AppendUint64(b, r.Table)
		b = append(b, byte(len(r.Stops))) // #nosec G115 -- validStops bounds the count to MaxStops.
		for _, s := range r.Stops {
			b = binary.BigEndian.AppendUint32(b, s.Number)
			b = putCert(b, s.Shown)
		}
		ok = validStops(r.Stops)
	case KindShown:
		b, ok = putCert(b, r.Cert), validCert(r.Cert)
	case KindLookFailed:
		b, ok = append(b, byte(r.Why)), r.Why >= NoAnswer && r.Why <= LookFailed
	case KindHeld:
		b = putBytes(b, r.Leaf)
		ok = len(r.Leaf) <= MaxLeaf && (verb != Order || len(r.Leaf) > 0)
	case KindStage:
		b, ok = append(b, byte(r.Stage)), r.Stage.Valid()
	case KindFailed:
		b = append(b, byte(r.Fail), byte(r.Stage), byte(r.Reason))
		b = binary.BigEndian.AppendUint32(b, uint32(r.Wait/time.Second)) // #nosec G115 -- validFailure bounds it to MaxWait.
		ok = validFailure(r.Fail, r.Stage, r.Reason, r.Wait)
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
	case KindServed:
		r.Table = in.u64()
	case KindNews:
		r.Table = in.u64()
		n := int(in.u8())
		in.check(n <= MaxStops)
		for range n {
			if in.bad {
				break
			}
			r.Stops = append(r.Stops, Stop{Number: in.u32(), Shown: in.cert()})
		}
		in.check(validStops(r.Stops))
	case KindShown:
		r.Cert = in.cert()
		in.check(validCert(r.Cert))
	case KindLookFailed:
		r.Why = LookWhy(in.u8())
		in.check(r.Why >= NoAnswer && r.Why <= LookFailed)
	case KindHeld:
		r.Leaf = in.bytes()
		in.check(len(r.Leaf) <= MaxLeaf && (verb != Order || len(r.Leaf) > 0))
		if len(r.Leaf) == 0 {
			r.Leaf = nil
		}
	case KindStage:
		r.Stage = issuer.Stage(in.u8())
		in.check(r.Stage.Valid())
	case KindFailed:
		r.Fail, r.Stage, r.Reason = Fail(in.u8()), issuer.Stage(in.u8()), issuer.Reason(in.u8())
		r.Wait = time.Duration(in.u32()) * time.Second
		in.check(validFailure(r.Fail, r.Stage, r.Reason, r.Wait))
	}
	if !in.done() {
		return Reply{}, ErrMalformed
	}
	return r, nil
}

// onlyTaken reports whether every field r's kind does not take is zero.
func onlyTaken(r Reply) bool {
	k := r.Kind
	return (k == KindServed || k == KindNews || r.Table == 0) &&
		(k == KindNews || r.Stops == nil) &&
		(k == KindShown || r.Cert == appcert.Cert{}) &&
		(k == KindLookFailed || r.Why == 0) &&
		(k == KindHeld || r.Leaf == nil) &&
		(k == KindStage || k == KindFailed || r.Stage == 0) &&
		(k == KindFailed || r.Fail == 0 && r.Reason == 0 && r.Wait == 0)
}

// validStops reports whether stops are at most MaxStops, by number, each
// with what the app showed.
func validStops(stops []Stop) bool {
	if len(stops) > MaxStops {
		return false
	}
	for i, s := range stops {
		if s.Number == 0 || !validCert(s.Shown) || i > 0 && s.Number <= stops[i-1].Number {
			return false
		}
	}
	return true
}

// validFailure reports whether a failure has its class's one form: the
// CA's with a stage, a reason and a wait in whole seconds, any other with
// none of them.
func validFailure(f Fail, st issuer.Stage, why issuer.Reason, wait time.Duration) bool {
	if f == FailCA {
		return st.Valid() && why.Valid() && wait >= 0 && wait <= certwire.MaxWait && wait%time.Second == 0
	}
	return f >= FailCertd && f <= FailNoAnswer && st == 0 && why == 0 && wait == 0
}

func putString(b []byte, s string) []byte {
	return append(append(b, byte(len(s))), s...) // #nosec G115 -- every caller bounds s below 256 bytes.
}

func putBytes(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(v))) // #nosec G115 -- every caller bounds v below MaxMessage.
	return append(b, v...)
}

func putApp(b []byte, a netip.AddrPort) []byte {
	ip := a.Addr()
	if ip.Is4() {
		v := ip.As4()
		b = append(append(b, 4), v[:]...)
	} else {
		v := ip.As16()
		b = append(append(b, 6), v[:]...)
	}
	return binary.BigEndian.AppendUint16(b, a.Port())
}

// putCert writes c: kind 0 for none, 1 for a name, 2 for a SHA-256 with
// what the certificate says of itself.
func putCert(b []byte, c appcert.Cert) []byte {
	switch {
	case c == appcert.Cert{}:
		return append(b, 0)
	case c.Public():
		return putString(append(b, 1), c.Name)
	}
	b = append(append(b, 2), c.SHA256[:]...)
	b = putString(putString(b, c.For), c.By)
	return binary.BigEndian.AppendUint64(b, uint64(c.Until)) // #nosec G115 -- validCert holds it at 0 and above.
}

func putPlace(b []byte, p Place) []byte {
	b = binary.BigEndian.AppendUint32(b, p.Number)
	b = putString(putString(b, p.Label), p.Name)
	b = append(b, byte(slices.Index(Icons[:], p.Icon)+1)) // #nosec G115 -- 0 for an icon that is none, which Valid refuses, to 10.
	b = putApp(b, p.App)
	b = append(b, flag(p.TLS))
	b = putCert(b, p.Cert)
	return append(b, flag(p.Stopped))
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

func (in *reader) flag() bool {
	v := in.u8()
	in.check(v <= 1)
	return v == 1
}

func (in *reader) string() string { return string(in.take(int(in.u8()))) }

func (in *reader) bytes() []byte {
	v := in.take(int(in.u16()))
	if v == nil {
		return nil
	}
	return append([]byte(nil), v...)
}

func (in *reader) app() netip.AddrPort {
	var ip netip.Addr
	switch in.u8() {
	case 4:
		if v := in.take(4); v != nil {
			ip = netip.AddrFrom4([4]byte(v))
		}
	case 6:
		if v := in.take(16); v != nil {
			ip = netip.AddrFrom16([16]byte(v))
			in.check(!ip.Is4In6()) // an IPv4 address has one form: family 4
		}
	default:
		in.bad = true
	}
	return netip.AddrPortFrom(ip, in.u16())
}

func (in *reader) cert() appcert.Cert {
	var c appcert.Cert
	switch in.u8() {
	case 0:
	case 1:
		c.Name = in.string()
		in.check(c.Name != "")
	case 2:
		if v := in.take(sha256.Size); v != nil {
			c.SHA256 = [sha256.Size]byte(v)
		}
		c.For, c.By = in.string(), in.string()
		u := in.u64()
		in.check(u <= math.MaxInt64)
		c.Until = int64(u) // #nosec G115 -- checked to be at most MaxInt64.
	default:
		in.bad = true
	}
	return c
}

func (in *reader) place() Place {
	p := Place{Number: in.u32(), Label: in.string(), Name: in.string()}
	if i := int(in.u8()); i >= 1 && i <= len(Icons) {
		p.Icon = Icons[i-1]
	}
	p.App, p.TLS = in.app(), in.flag()
	p.Cert = in.cert()
	p.Stopped = in.flag()
	return p
}
