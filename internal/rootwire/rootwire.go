// Package rootwire is the message form of borted's root socket ([ADR 0007]):
// root's command line asks, borted answers, one request and one reply on
// each connection.
//
// systemd makes the socket root's alone and borted admits UID 0 alone, so
// the messages are JSON, but decoded strictly: an unknown field, anything
// after the message, or a field the verb does not use is refused, so each
// verb, and each verb's reply, has one form. Requests and replies carry
// secrets (a sign-in key, a preshared key, recovery codes) and never print.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package rootwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// MaxMessage bounds a message both ways.
const MaxMessage = 16 << 10

// Bounds on what a message holds.
const (
	MaxName   = 64
	MaxWhy    = 400
	MaxAdmins = 64
	keySize   = 32
	seedText  = 32 // a 20-byte key in base32
	codeSize  = 6
	recovery  = 10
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
}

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

// line is one line of printable UTF-8 of 1 to max bytes.
func line(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func device(a netip.Addr) bool { return a.IsValid() && a.Zone() == "" && !a.Is4In6() }

func (r Request) valid() bool {
	switch r.Verb {
	case AdminAdd:
		return line(r.Name, MaxName) && device(r.Device) && len(r.Key) == keySize && len(r.Seed) == seedText && len(r.Code) == codeSize && !r.Revoke
	case AdminList:
		return r.Name == "" && !r.Device.IsValid() && r.Key == nil && !r.PSK && r.Seed == "" && r.Code == "" && !r.Revoke
	case AdminRemove:
		return line(r.Name, MaxName) && !r.Device.IsValid() && r.Key == nil && !r.PSK && r.Seed == "" && r.Code == ""
	}
	return false
}

func (r Reply) valid(req Request) bool {
	if !r.OK {
		return line(r.Why, MaxWhy) && r.ServerKey == nil && r.PSK == nil && r.Recovery == nil && !r.Device.IsValid() && r.Fate == "" && r.Admins == nil
	}
	if r.Why != "" || (req.Verb != AdminRemove && r.Fate != "") {
		return false
	}
	switch req.Verb {
	case AdminAdd:
		if len(r.ServerKey) != keySize || (req.PSK != (len(r.PSK) == keySize)) || (!req.PSK && r.PSK != nil) ||
			len(r.Recovery) != recovery || r.Device.IsValid() || r.Admins != nil {
			return false
		}
		for _, c := range r.Recovery {
			if !line(c, 32) {
				return false
			}
		}
		return true
	case AdminList:
		if r.ServerKey != nil || r.PSK != nil || r.Recovery != nil || r.Device.IsValid() || len(r.Admins) > MaxAdmins {
			return false
		}
		for _, a := range r.Admins {
			if !line(a.Name, MaxName) || !device(a.Device) || a.Added <= 0 || a.RecoveryLeft < 0 || a.RecoveryLeft > recovery {
				return false
			}
		}
		return true
	case AdminRemove:
		return device(r.Device) && r.Fate.fits(req.Revoke) && r.ServerKey == nil && r.PSK == nil && r.Recovery == nil && r.Admins == nil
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
