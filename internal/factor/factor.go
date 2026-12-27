// Package factor holds the admin sign-in factor's two forms ([ADR 0007]):
// codes from an authenticator app, and recovery codes.
//
// An app's code is RFC 6238's TOTP over RFC 4226's HOTP: HMAC-SHA1, six
// digits, 30-second steps, which every authenticator app makes. The
// standard library is enough, so there is no OTP dependency. A code is
// taken in its own step or the steps either side, and only in a step after
// the last one taken, so a code works once.
//
// A recovery code is 12 random letters from an alphabet of 32 that leaves
// out 0, 1, I and O, written in three groups of four: 60 bits, typed by hand
// when the app is lost. The package only makes and reads them; borted keeps
// them as keyed hashes ([seal.Keys.Digest]).
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package factor

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 4226 and 6238 fix HMAC-SHA1 for authenticator apps; HMAC does not rely on SHA-1's collision resistance.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
)

// SeedSize is the key's length: RFC 4226's recommended 160 bits.
const SeedSize = 20

// Step is TOTP's time step in seconds, and Digits a code's length.
const (
	Step   = 30
	Digits = 6
)

// Recovery codes: how many an admin gets, and their letters.
const (
	RecoveryCodes  = 10
	RecoveryLength = 12
	// Alphabet is what every code of Borte's is written in: no 0, 1, I or O,
	// and 32 letters, so five random bits pick one evenly.
	Alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
)

// Issuer is the name an authenticator app shows above the code.
const Issuer = "Borte"

// ErrSeed is returned for a key that is not one this package made.
var ErrSeed = errors.New("factor: not a sign-in key")

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Seed is an admin's TOTP key. It never prints.
type Seed [SeedSize]byte

// Format keeps the key out of every log and error text.
func (Seed) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[sign-in key redacted]") }

// NewSeed makes a random key.
func NewSeed() (Seed, error) {
	var s Seed
	if _, err := rand.Read(s[:]); err != nil {
		return Seed{}, err
	}
	return s, nil
}

// Text is the key as an app takes it typed: 32 letters of base32.
func (s Seed) Text() string { return b32.EncodeToString(s[:]) }

// ParseSeed reads a key's text, exactly as Text writes it.
func ParseSeed(text string) (Seed, error) {
	var s Seed
	b, err := b32.DecodeString(text)
	if err != nil || len(b) != SeedSize || b32.EncodeToString(b) != text {
		return Seed{}, ErrSeed
	}
	copy(s[:], b)
	clear(b)
	return s, nil
}

// URI is the key URI an app scans: the issuer, the account it is for, and
// the key. SHA1, six digits and 30 seconds are the format's defaults, so
// they stay implicit and the QR code stays small. The label's one colon
// parts the issuer from the account, so a colon in the account is escaped.
func URI(s Seed, account string) string {
	return "otpauth://totp/" + url.PathEscape(Issuer) + ":" + strings.ReplaceAll(url.PathEscape(account), ":", "%3A") +
		"?secret=" + s.Text() + "&issuer=" + url.QueryEscape(Issuer)
}

// hotp is RFC 4226's one-time password: HMAC-SHA1 of the big-endian
// counter, dynamic truncation to 31 bits, the low six decimal digits.
func hotp(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key) // #nosec G401 -- RFC 4226 HMAC-SHA1, as authenticator apps compute it.
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:at+4])&0x7fffffff)%1000000)
}

// Code is the code an app shows for s at t. Tests and the terminal's own
// check of a typed code use it.
func Code(s Seed, t time.Time) string {
	return hotp(s[:], uint64(t.Unix()/Step)) // #nosec G115 -- times before 1970 are refused by Check and never asked for.
}

// Check takes a typed code for s at now. It tries the step now falls in
// and the one either side, compares in constant time, and returns the
// latest matching step after last, which the caller keeps so the code is
// not taken again. A new key has last -1.
func Check(s Seed, code string, now time.Time, last int64) (int64, bool) {
	if len(code) != Digits || now.Unix() < Step {
		return 0, false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	current := now.Unix() / Step
	matched := int64(-1)
	for _, step := range []int64{current - 1, current, current + 1} {
		if subtle.ConstantTimeCompare([]byte(hotp(s[:], uint64(step))), []byte(code)) == 1 && step > last { // #nosec G115 -- step is at least 0: now is past the first step.
			matched = max(matched, step)
		}
	}
	return matched, matched >= 0
}

// Codes are recovery codes. They never print.
type Codes []string

// Format keeps the codes out of every log and error text.
func (Codes) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[recovery codes redacted]") }

// NewRecovery makes an admin's recovery codes: RecoveryCodes of them, no two
// alike, each written as ParseRecovery reads it back.
func NewRecovery() (Codes, error) {
	codes := make(Codes, 0, RecoveryCodes)
	for len(codes) < RecoveryCodes {
		var raw [RecoveryLength]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, err
		}
		var b strings.Builder
		for i, r := range raw {
			if i > 0 && i%4 == 0 {
				b.WriteByte('-')
			}
			b.WriteByte(Alphabet[r&31])
		}
		code := b.String()
		if !slices.Contains(codes, code) {
			codes = append(codes, code)
		}
	}
	return codes, nil
}

// ParseRecovery reads a typed recovery code: its 12 letters in any case,
// with or without the dashes and spaces between groups. It returns the
// letters alone, in capitals, which is what borted hashes.
func ParseRecovery(typed string) (string, bool) { return ParseLetters(typed, RecoveryLength) }

// Setup is a person's setup code: SetupLength random letters from the
// recovery codes' alphabet, 50 bits, written in two groups of five. An
// admin passes it on so the person can set up their code from afar
// ([ADR 0010]); borted keeps only its keyed hash. It never prints.
//
// [ADR 0010]: https://github.com/denyfirst/borte/blob/main/docs/adr/0010-unlocking.md
type Setup string

// SetupLength is a setup code's number of letters.
const SetupLength = 10

// Format keeps the code out of every log and error text.
func (Setup) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[setup code redacted]") }

// NewSetup makes a setup code, written as ParseSetup reads it back. It
// holds at least one digit, as the log filter asks of a setup code before
// it withholds one: drawing again the one code in 18 that has none costs
// less than a tenth of a bit.
func NewSetup() (Setup, error) {
	for {
		var raw [SetupLength]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		var b strings.Builder
		for i, r := range raw {
			if i == SetupLength/2 {
				b.WriteByte(' ')
			}
			b.WriteByte(Alphabet[r&31])
		}
		clear(raw[:])
		if s := b.String(); strings.ContainsAny(s, "23456789") {
			return Setup(s), nil
		}
	}
}

// ParseSetup reads a typed setup code as ParseRecovery reads a recovery
// code: its ten letters in any case, with or without a space or dash.
func ParseSetup(typed string) (string, bool) { return ParseLetters(typed, SetupLength) }

// ParseLetters reads n letters of the alphabet, typed in any case, with
// dashes and spaces anywhere, and nothing else.
func ParseLetters(typed string, n int) (string, bool) {
	if len(typed) > 2*n {
		return "", false
	}
	var b strings.Builder
	for i := range len(typed) {
		c := typed[i]
		switch {
		case c == '-' || c == ' ':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		if strings.IndexByte(Alphabet, c) < 0 {
			return "", false
		}
		b.WriteByte(c)
	}
	if b.Len() != n {
		return "", false
	}
	return b.String(), true
}
