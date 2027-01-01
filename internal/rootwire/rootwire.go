// Package rootwire is the message form of borted's root socket ([ADR 0007]):
// root's command line asks, borted answers, one request on each
// connection. Each verb has one reply, but an order for the pages'
// certificate is answered with each stage as it begins, then one final
// reply ([ADR 0009]).
//
// systemd makes the socket root's alone and borted admits UID 0 alone, so
// the messages are JSON, but decoded strictly: an unknown field, anything
// after the message, or a field the verb does not use is refused, so each
// verb, and each verb's reply, has one form. Requests and replies carry
// secrets (a sign-in key, a preshared key, recovery codes) and never print.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
package rootwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/notice"
)

// MaxMessage bounds a message both ways.
const MaxMessage = 16 << 10

// Bounds on what a message holds.
const (
	MaxName = 64
	MaxWhy  = 400
	// MaxNoteWhy leaves the audit log's sentence room around the reason.
	MaxNoteWhy = 300
	MaxAdmins  = 64
	keySize    = 32
	seedText   = 32 // a 20-byte key in base32
	codeSize   = 6
	recovery   = 10
)

// Verb is what root asks.
type Verb string

const (
	// AdminAdd enrols an admin's device, puts it in the admin-device set
	// and keeps the admin's sign-in key, proven by a code from their app.
	AdminAdd Verb = "admin-add"
	// AdminList lists the admins.
	AdminList Verb = "admin-list"
	// AdminRemove removes an admin: their device leaves the admin-device
	// set, or with Revoke is revoked. The reply says what became of it.
	AdminRemove Verb = "admin-remove"
	// AdminCodes gives an admin ten new recovery codes in place of theirs.
	AdminCodes Verb = "admin-codes"
	// CertTerms asks, through borted, for the subscriber agreement the CA
	// names now, and the directory of the CA borte-certd orders from.
	CertTerms Verb = "certificate-terms"
	// CertOrder keeps Terms, the agreement of the CA at Directory, as what
	// root said yes to, and orders the pages' certificate at once from that
	// CA alone. Each stage is told as it begins; the final reply says when
	// the new certificate ends.
	CertOrder Verb = "certificate-order"
	// CertHand keeps Terms and Directory as CertOrder does, with DNS records
	// that root writes by hand, and asks for the record of each certificate the
	// gate needs, and whether it is there yet. It orders nothing.
	CertHand Verb = "certificate-hand"
	// CertForget forgets the agreement root said yes to, once no order
	// runs, so borted orders none until root says yes again.
	CertForget Verb = "certificate-forget"
	// CertPlacesOwn notes that root is giving the web places a wildcard of
	// its own, once no order for theirs runs, so borted orders none for them
	// until root says yes again; the pages' certificate is renewed as before.
	CertPlacesOwn Verb = "certificate-places-own"
	// StoreCopy asks for a copy of borted's store, for root's backup
	// ([ADR 0014]). The reply says how many bytes follow it on the same
	// connection, in packets of at most MaxPacket.
	//
	// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
	StoreCopy Verb = "store-copy"
	// BackupNote has the audit log say what became of root's backup.
	BackupNote Verb = "backup-note"
	// NoticeNote has the audit log say that root turned notices on by
	// Channel, where Name says they go, or off ([ADR 0016]).
	//
	// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
	NoticeNote Verb = "notice-note"
	// DeviceCheck asks how far each device gets on its way ([ADR 0017]), or
	// the one at Device alone. It changes nothing.
	//
	// [ADR 0017]: https://github.com/denyfirst/borte/blob/main/docs/adr/0017-why-it-does-not-connect.md
	DeviceCheck Verb = "device-check"
	// AuditCopy asks how the audit log's copy stands ([ADR 0018]), or tells
	// with a Note what root did with it.
	//
	// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
	AuditCopy Verb = "audit-copy"
	// CeilingTry asks which places another ceiling would leave outside
	// ([ADR 0020]). It changes nothing: only root can, on the server.
	//
	// [ADR 0020]: https://github.com/denyfirst/borte/blob/main/docs/adr/0020-the-first-ten-minutes.md
	CeilingTry Verb = "ceiling-try"
)

// MaxPacket bounds each packet of a copy.
const MaxPacket = 64 << 10

// Note is what BackupNote says, NoticeNote or AuditCopy.
type Note string

const (
	// NoteCode: root made a recovery code for the backups made from now on.
	NoteCode Note = "code"
	// NoteMade: root made a backup.
	NoteMade Note = "made"
	// NoteFailed: a backup was begun and not made, for the reason in Why.
	NoteFailed Note = "failed"
	// NoteDailyOn: a backup is made every day from now on.
	NoteDailyOn Note = "daily-on"
	// NoteDailyOff: none is made every day any more.
	NoteDailyOff Note = "daily-off"

	// NoteNoticesOn: notices go out by a channel, from now on or to
	// somewhere else than before.
	NoteNoticesOn Note = "notices-on"
	// NoteNoticesOff: none goes out by it any more.
	NoteNoticesOff Note = "notices-off"

	// NoteCopyTo: borte-log sends to a log server that root named, so the
	// whole log goes there. The copy is on once all of it arrived.
	NoteCopyTo Note = "copy-to"
	// NoteCopyBack: root took that log server back before all of it arrived.
	NoteCopyBack Note = "copy-back"
	// NoteCopyOff: nothing is sent any more.
	NoteCopyOff Note = "copy-off"
)

// ErrMessage is returned for a message that is not one this package writes.
var ErrMessage = errors.New("rootwire: not a message of borted's root socket")

// Request is one of root's requests.
type Request struct {
	Verb   Verb       `json:"verb"`
	Name   string     `json:"name,omitempty"`
	Device netip.Addr `json:"device,omitzero"`
	Key    []byte     `json:"key,omitempty"`  // the device's public key
	PSK    bool       `json:"psk,omitempty"`  // make a preshared key: the device's QR code is shown on root's terminal
	Seed   string     `json:"seed,omitempty"` // the sign-in key's text
	Code   string     `json:"code,omitempty"` // the code the admin's app showed for it
	Revoke bool       `json:"revoke,omitempty"`
	Terms  string     `json:"terms,omitempty"` // the subscriber agreement root said yes to
	// Directory is the CA whose agreement root read and said yes to.
	Directory string `json:"directory,omitempty"`
	// Hand says that root writes the DNS records by hand (CertOrder).
	Hand  bool   `json:"hand,omitempty"`
	Note  Note   `json:"note,omitempty"`
	Why   string `json:"why,omitempty"`   // why a backup was not made, in plain words
	Bytes int64  `json:"bytes,omitempty"` // how large the backup is that was made
	Daily bool   `json:"daily,omitempty"` // it was the day's own, which Borte makes
	// Channel is the way notices go, turned on or off.
	Channel notice.Channel `json:"channel,omitempty"`
	// Ceiling is the other ceiling, as its file has it.
	Ceiling string `json:"ceiling,omitempty"`
}

// Format keeps a request's secrets out of every log and error text.
func (Request) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[root request redacted]") }

// Reply is borted's answer.
type Reply struct {
	OK        bool       `json:"ok"`
	Why       string     `json:"why,omitempty"` // in plain words, when not OK
	ServerKey []byte     `json:"server_key,omitempty"`
	PSK       []byte     `json:"psk,omitempty"`
	Recovery  []string   `json:"recovery,omitempty"`
	Device    netip.Addr `json:"device,omitzero"`
	Fate      Fate       `json:"fate,omitempty"` // what became of a removed admin's device
	Admins    []Admin    `json:"admins,omitempty"`
	// Terms is the subscriber agreement the CA names now, Directory the
	// CA's directory borte-certd orders from, and Account its account
	// there, or "" while it has none (CertTerms).
	Terms     string `json:"terms,omitempty"`
	Directory string `json:"directory,omitempty"`
	Account   string `json:"account,omitempty"`
	// ByHand says that root writes the DNS records by hand, as root last chose
	// (CertTerms).
	ByHand bool `json:"by_hand,omitempty"`
	// Records are what root has to write: the pages' record and, when the gate
	// has web places, theirs (CertHand).
	Records []issuer.Hand `json:"records,omitempty"`
	// Stage is a stage of root's order as it begins. A reply that holds it
	// holds nothing else, and more replies follow (CertOrder).
	Stage issuer.Stage `json:"stage,omitempty"`
	// Until is when the new certificate ends, in Unix seconds, and SHA256
	// its fingerprint (CertOrder).
	Until  int64  `json:"until,omitempty"`
	SHA256 []byte `json:"sha256,omitempty"`
	// Size is how many bytes of the store's copy follow (StoreCopy).
	Size int64 `json:"size,omitempty"`
	// Check is how far the devices get (DeviceCheck).
	Check *Check `json:"check,omitempty"`
	// Copy is how the audit log's copy stands, and nil when there is none
	// (AuditCopy).
	Copy *Copy `json:"copy,omitempty"`
	// Outside are the places the other ceiling leaves out (CeilingTry).
	Outside *Outside `json:"outside,omitempty"`
}

// Staged reports whether r tells a stage of an order, so more follow.
func (r Reply) Staged() bool { return r.Stage != 0 }

// Fate is what became of a removed admin's device: its address with the
// public key it had when the admin was added.
type Fate string

const (
	// LeftSet: the device left the admin-device set and stays enrolled.
	LeftSet Fate = "left-set"
	// WasOut: the device was already out of the admin-device set, and
	// stays enrolled.
	WasOut Fate = "was-out"
	// Revoked: the device was revoked.
	Revoked Fate = "revoked"
	// WasGone: borte-netd no longer held the device. It was revoked before,
	// or its enrolment ended.
	WasGone Fate = "was-gone"
)

// fits reports whether f can follow a removal asked with or without
// revoking the device.
func (f Fate) fits(revoke bool) bool {
	if revoke {
		return f == Revoked || f == WasGone
	}
	return f == LeftSet || f == WasOut || f == WasGone
}

// Format keeps a reply's secrets out of every log and error text.
func (Reply) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[root reply redacted]") }

// Admin is one admin as AdminList shows them.
type Admin struct {
	Name         string     `json:"name"`
	Device       netip.Addr `json:"device"`
	Added        int64      `json:"added"`
	RecoveryLeft int        `json:"recovery_left"`
	// InSet says borte-netd held the device in the admin-device set when
	// borted last read it.
	InSet bool `json:"in_set"`
}

// Check is what borted knows of the devices. It names them as the pages do,
// and holds no key of theirs, and no address but the tunnel's.
type Check struct {
	Devices []Checked `json:"devices,omitempty"`
	More    int       `json:"more,omitempty"` // how many devices did not fit
	// Reached is that a device's packets came in at some time, and Last when
	// they last did, in Unix seconds, or 0 when that is not known.
	Reached bool  `json:"reached,omitempty"`
	Last    int64 `json:"last,omitempty"`
	// CertEnds is when the pages' certificate ends, in Unix seconds; 0 while
	// they have none.
	CertEnds int64 `json:"cert_ends,omitempty"`
}

// Checked is one device and how far it gets.
type Checked struct {
	Called string     `json:"called"` // "Aysel's phone"
	Addr   netip.Addr `json:"addr"`
	Say    string     `json:"say"`            // how its tunnel is
	At     int64      `json:"at,omitempty"`   // when, in Unix seconds, to say after Say; 0 for no time
	More   string     `json:"more,omitempty"` // what else stops it
	Calls  bool       `json:"calls,omitempty"`
	On     bool       `json:"on,omitempty"`
}

// Copy is how the audit log's copy stands. Each time is in Unix seconds, and 0
// when there is none.
type Copy struct {
	Server string `json:"server"`          // as borte-log's file has it
	Trial  bool   `json:"trial,omitempty"` // it is on once the whole log arrived
	Since  int64  `json:"since"`           // when it was on, or for a trial begun
	Sent   uint64 `json:"sent,omitempty"`  // the last record that arrived
	Last   uint64 `json:"last,omitempty"`  // the log's last record
	// Arrived is when a record arrived last. Unsure is that the log server
	// never confirmed that it read what it got.
	Arrived int64 `json:"arrived,omitempty"`
	Unsure  bool  `json:"unsure,omitempty"`
	// Tries is how many calls failed since something was taken last, Failing
	// when the first did, Wrong why the last one did, and Waiting what becomes
	// of the records meanwhile.
	Tries   int    `json:"tries,omitempty"`
	Failing int64  `json:"failing,omitempty"`
	Wrong   string `json:"wrong,omitempty"`
	Waiting string `json:"waiting,omitempty"`
}

func (c *Copy) valid() bool {
	if _, err := logserver.ParseServer(c.Server); err != nil || c.Since <= 0 || c.Arrived < 0 {
		return false
	}
	if c.Tries == 0 {
		return c.Failing == 0 && c.Wrong == "" && c.Waiting == ""
	}
	return c.Tries > 0 && c.Failing > 0 && line(c.Wrong, maxTrouble) && line(c.Waiting, maxTrouble)
}

const (
	// maxSaid bounds each sentence of a device's.
	maxSaid = 256
	// maxTrouble bounds what is said of a copy's trouble, which names the log
	// server.
	maxTrouble = 1024
)

// Hold puts as many of all into c as one reply has room for, in their order,
// and counts the others.
func (c *Check) Hold(all []Checked) {
	room := MaxMessage - 256 // for the rest of the reply
	for i, d := range all {
		b, err := json.Marshal(d)
		if room -= len(b) + 1; err != nil || room < 0 {
			c.More += len(all) - i
			return
		}
		c.Devices = append(c.Devices, d)
	}
}

// valid reports whether c answers a check of the device at only, or of all
// when only is the zero address.
func (c *Check) valid(only netip.Addr) bool {
	if c.More < 0 || c.Last < 0 || c.Last != 0 && !c.Reached || c.CertEnds < 0 || only.IsValid() && (len(c.Devices) > 1 || c.More != 0) {
		return false
	}
	return !slices.ContainsFunc(c.Devices, func(d Checked) bool {
		return !line(d.Called, maxSaid) || !device(d.Addr) || only.IsValid() && d.Addr != only || !line(d.Say, maxSaid) || d.At < 0 ||
			d.More != "" && !line(d.More, maxSaid) || d.On && !d.Calls
	})
}

// Outside are the places another ceiling would leave outside, that the one
// there is does not.
type Outside struct {
	Places []Left `json:"places,omitempty"`
	More   int    `json:"more,omitempty"` // how many did not fit
}

// Left is one of them.
type Left struct {
	Name   string `json:"name"`
	Where  string `json:"where"`            // "10.30.0.5, TCP 5432"
	People int    `json:"people,omitempty"` // how many people reach it now
}

// Hold puts as many of all into o as one reply has room for, in their order,
// and counts the others.
func (o *Outside) Hold(all []Left) {
	room := MaxMessage - 256 // for the rest of the reply
	for i, p := range all {
		b, err := json.Marshal(p)
		if room -= len(b) + 1; err != nil || room < 0 {
			o.More += len(all) - i
			return
		}
		o.Places = append(o.Places, p)
	}
}

func (o *Outside) valid() bool {
	return o.More >= 0 && !slices.ContainsFunc(o.Places, func(p Left) bool {
		return !line(p.Name, MaxName) || !line(p.Where, maxTrouble) || p.People < 0
	})
}

// line is one line of printable UTF-8 of 1 to max bytes.
func line(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func device(a netip.Addr) bool { return a.IsValid() && a.Zone() == "" && !a.Is4In6() }

// recoveryCodes reports whether codes are the ten an admin gets.
func recoveryCodes(codes []string) bool {
	return len(codes) == recovery && !slices.ContainsFunc(codes, func(c string) bool { return !line(c, 32) })
}

// fields is a set of a message's fields, by whether each is set.
type fields uint32

// A request's fields.
const (
	fName fields = 1 << iota
	fDevice
	fKey
	fPSK
	fSeed
	fCode
	fRevoke
	fTerms
	fCA
	fNote
	fNoteWhy
	fBytes
	fDaily
	fChannel
	fCeiling
	fHand
)

// A reply's fields, besides OK and Why.
const (
	fServerKey fields = 1 << iota
	fReplyPSK
	fRecovery
	fReplyDevice
	fFate
	fAdmins
	fReplyTerms
	fDirectory
	fStage
	fUntil
	fSHA256
	fSize
	fCheck
	fCopy
	fOutside
	fAccount
	fByHand
	fRecords
)

func (r Request) fields() fields {
	var f fields
	for _, set := range []struct {
		on bool
		f  fields
	}{{r.Name != "", fName}, {r.Device.IsValid(), fDevice}, {r.Key != nil, fKey}, {r.PSK, fPSK}, {r.Seed != "", fSeed},
		{r.Code != "", fCode}, {r.Revoke, fRevoke}, {r.Terms != "", fTerms}, {r.Directory != "", fCA},
		{r.Note != "", fNote}, {r.Why != "", fNoteWhy}, {r.Bytes != 0, fBytes}, {r.Daily, fDaily}, {r.Channel != 0, fChannel},
		{r.Ceiling != "", fCeiling}, {r.Hand, fHand}} {
		if set.on {
			f |= set.f
		}
	}
	return f
}

func (r Reply) fields() fields {
	var f fields
	for _, set := range []struct {
		on bool
		f  fields
	}{{r.ServerKey != nil, fServerKey}, {r.PSK != nil, fReplyPSK}, {r.Recovery != nil, fRecovery}, {r.Device.IsValid(), fReplyDevice},
		{r.Fate != "", fFate}, {r.Admins != nil, fAdmins}, {r.Terms != "", fReplyTerms}, {r.Directory != "", fDirectory},
		{r.Stage != 0, fStage}, {r.Until != 0, fUntil}, {r.SHA256 != nil, fSHA256}, {r.Size != 0, fSize}, {r.Check != nil, fCheck},
		{r.Copy != nil, fCopy}, {r.Outside != nil, fOutside}, {r.Account != "", fAccount}, {r.ByHand, fByHand}, {r.Records != nil, fRecords}} {
		if set.on {
			f |= set.f
		}
	}
	return f
}

// valid holds a request to its verb's one form: the fields the verb uses,
// each in shape, and no other.
func (r Request) valid() bool {
	has := r.fields()
	switch r.Verb {
	case AdminAdd:
		return has&^fPSK == fName|fDevice|fKey|fSeed|fCode &&
			line(r.Name, MaxName) && device(r.Device) && len(r.Key) == keySize && len(r.Seed) == seedText && len(r.Code) == codeSize
	case AdminList, CertTerms, CertForget, CertPlacesOwn, StoreCopy:
		return has == 0
	case DeviceCheck:
		return has == 0 || has == fDevice && device(r.Device)
	case BackupNote:
		switch r.Note {
		case NoteFailed:
			return has&^fDaily == fNote|fNoteWhy && line(r.Why, MaxNoteWhy)
		case NoteMade:
			return has&^fDaily == fNote|fBytes && r.Bytes > 0
		}
		return has == fNote && (r.Note == NoteCode || r.Note == NoteDailyOn || r.Note == NoteDailyOff)
	case NoticeNote:
		switch r.Note {
		case NoteNoticesOn:
			return has == fNote|fChannel|fName && r.Channel.Valid() && r.Name == notice.Title(r.Name)
		case NoteNoticesOff:
			return has == fNote|fChannel && r.Channel.Valid()
		}
		return false
	case AuditCopy:
		return has == 0 || has == fNote && (r.Note == NoteCopyTo || r.Note == NoteCopyBack || r.Note == NoteCopyOff)
	case CeilingTry:
		_, err := ceiling.Parse([]byte(r.Ceiling))
		return has == fCeiling && err == nil
	case AdminRemove:
		return has&^fRevoke == fName && line(r.Name, MaxName)
	case AdminCodes:
		return has == fName && line(r.Name, MaxName)
	case CertOrder:
		return has&^fHand == fTerms|fCA && (issuer.Yes{Directory: r.Directory, Terms: r.Terms}).Valid()
	case CertHand:
		return has == fTerms|fCA && (issuer.Yes{Directory: r.Directory, Terms: r.Terms}).Valid()
	}
	return false
}

// valid holds a reply to the one form of its request's verb. A refusal
// says why and holds nothing else; a stage of an order holds the stage
// alone.
func (r Reply) valid(req Request) bool {
	has := r.fields()
	switch {
	case r.Stage != 0:
		return req.Verb == CertOrder && !r.OK && r.Why == "" && has == fStage && r.Stage.Valid()
	case !r.OK:
		return line(r.Why, MaxWhy) && has == 0
	case r.Why != "":
		return false
	}
	switch req.Verb {
	case AdminAdd:
		want := fServerKey | fRecovery
		if req.PSK {
			want |= fReplyPSK
		}
		return has == want && len(r.ServerKey) == keySize && (!req.PSK || len(r.PSK) == keySize) && recoveryCodes(r.Recovery)
	case AdminCodes:
		return has == fRecovery && recoveryCodes(r.Recovery)
	case AdminList:
		if has&^fAdmins != 0 || len(r.Admins) > MaxAdmins {
			return false
		}
		for _, a := range r.Admins {
			if !line(a.Name, MaxName) || !device(a.Device) || a.Added <= 0 || a.RecoveryLeft < 0 || a.RecoveryLeft > recovery {
				return false
			}
		}
		return true
	case AdminRemove:
		return has == fReplyDevice|fFate && device(r.Device) && r.Fate.fits(req.Revoke)
	case CertTerms:
		return has&^(fAccount|fByHand) == fReplyTerms|fDirectory && issuer.ValidTerms(r.Terms) && issuer.ValidAddress(r.Directory) &&
			(r.Account == "" || issuer.ValidAddress(r.Account))
	case CertHand:
		// Both go to one place, since they are shown as one errand.
		return has == fRecords && len(r.Records) >= 1 && len(r.Records) <= issuer.MaxAsked &&
			!slices.ContainsFunc(r.Records, func(h issuer.Hand) bool { return !h.Valid() || h.At != r.Records[0].At })
	case CertOrder:
		return has == fUntil|fSHA256 && r.Until > 0 && len(r.SHA256) == sha256.Size
	case StoreCopy:
		return has == fSize && r.Size > 0
	case DeviceCheck:
		return has == fCheck && r.Check.valid(req.Device)
	case AuditCopy:
		return has == 0 || req.Note == "" && has == fCopy && r.Copy.valid()
	case CeilingTry:
		return has == fOutside && r.Outside.valid()
	case CertForget, CertPlacesOwn, BackupNote, NoticeNote:
		return has == 0
	}
	return false
}

func encode(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil || len(b) > MaxMessage {
		return nil, ErrMessage
	}
	return b, nil
}

// strict decodes exactly one JSON object with no unknown field and nothing
// after it.
func strict(data []byte, v any) error {
	if len(data) > MaxMessage {
		return ErrMessage
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return ErrMessage
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrMessage
	}
	return nil
}

// EncodeRequest writes a request in its verb's one form.
func EncodeRequest(r Request) ([]byte, error) {
	if !r.valid() {
		return nil, ErrMessage
	}
	return encode(r)
}

// DecodeRequest reads a request in its verb's one form.
func DecodeRequest(data []byte) (Request, error) {
	var r Request
	if err := strict(data, &r); err != nil || !r.valid() {
		return Request{}, ErrMessage
	}
	return r, nil
}

// EncodeReply writes the reply to req.
func EncodeReply(req Request, r Reply) ([]byte, error) {
	if !r.valid(req) {
		return nil, ErrMessage
	}
	return encode(r)
}

// DecodeReply reads the reply to req.
func DecodeReply(req Request, data []byte) (Reply, error) {
	var r Reply
	if err := strict(data, &r); err != nil || !r.valid(req) {
		return Reply{}, ErrMessage
	}
	return r, nil
}
