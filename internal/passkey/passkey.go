// Package passkey checks and keeps passkeys ([ADR 0011]) with the Go
// standard library alone. The browser hands a new passkey's public key over
// in SPKI form (getPublicKey()) and its authenticator data on its own
// (getAuthenticatorData()), so Borte never reads the authenticator's CBOR.
// Borte asks for no attestation and trusts no claim about the device: a new
// passkey proves only that it was made, at the gate's name, by someone the
// caller had already let add one.
//
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md
package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/names"
)

// The algorithms Borte takes, by their COSE numbers.
const (
	ES256 = -7   // ECDSA on P-256 with SHA-256
	EdDSA = -8   // Ed25519
	RS256 = -257 // RSA PKCS#1 v1.5 with SHA-256, which Windows Hello may make
)

// Limits.
const (
	Max           = 10   // passkeys per person or admin
	IDMax         = 1023 // bytes: WebAuthn's own limit on a credential ID
	KeyMax        = 1024 // bytes of SPKI a request may carry: a 4096-bit RSA key needs 550
	RSAMin        = 2048
	RSAMax        = 4096 // a larger key only slows each check
	HandleSize    = 32
	ChallengeSize = 32
	NameMax       = 40   // characters
	ClientMax     = 4096 // bytes of client data
	AuthMax       = 4096 // bytes of authenticator data
	SignatureMax  = 1024 // bytes of signature a request may carry: a 4096-bit RSA one is 512
)

// The authenticator data's flags.
const (
	FlagPresent  = 0x01 // UP: someone touched the device
	FlagVerified = 0x04 // UV: their PIN, fingerprint or face unlocked it
	FlagEligible = 0x08 // BE: the passkey may be synced
	FlagSynced   = 0x10 // BS: it is synced now
	FlagAttested = 0x40 // AT: a new passkey's ID and key follow
)

// ErrRefused is any passkey that does not check. It says no more, so an
// answer cannot tell which check failed.
var ErrRefused = errors.New("the passkey was refused")

// ErrCounter is a passkey whose signature verified, but whose counter went
// back, which suggests a copy. It is refused, and the caller records it.
var ErrCounter = errors.New("the passkey's counter went back")

// Creation is what the browser returns for a new passkey.
type Creation struct {
	ID, ClientData, AuthData []byte
	PublicKey                []byte // SPKI
	Algorithm                int
}

// Assertion is what the browser returns when a passkey signs.
type Assertion struct {
	ID, ClientData, AuthData, Signature, UserHandle []byte
}

// Party is where passkeys are made and used: the gate's name, which is the
// relying party, and the exact origin the pages answer at.
type Party struct {
	Name   string
	Origin string
}

// NewParty returns the party for the pages' name, at https:// and that
// name. A name the pages could not have is no party.
func NewParty(name string) (Party, bool) {
	if !hostname.Valid(name) {
		return Party{}, false
	}
	return Party{Name: name, Origin: "https://" + name}, true
}

func (p Party) valid() bool { return hostname.Valid(p.Name) && p.Origin != "" }

// ValidAlg reports whether alg is one Borte takes.
func ValidAlg(alg int) bool { return alg == ES256 || alg == EdDSA || alg == RS256 }

// ValidName reports whether name can be a passkey's ("Work laptop"): a
// name by Borte's one rule, which holds it to names.Max bytes, and of at
// most NameMax characters.
func ValidName(name string) bool {
	return names.Valid(name) && utf8.RuneCountInString(name) <= NameMax
}

// ClientChallenge reads the challenge out of the browser's client data, so
// the caller can find it among those it gave. Nothing else is checked here:
// CheckCreation and CheckAssertion check it all again.
func ClientChallenge(raw []byte) ([]byte, bool) {
	var c struct {
		Challenge string `json:"challenge"`
	}
	if len(raw) == 0 || len(raw) > ClientMax || !utf8.Valid(raw) || json.Unmarshal(raw, &c) != nil {
		return nil, false
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(c.Challenge)
	if err != nil || len(got) != ChallengeSize {
		return nil, false
	}
	return got, true
}

// checkClientData checks the browser's own record of the request. Unknown
// fields are allowed, as browsers add some; crossOrigin and topOrigin are
// not, so a passkey is never used from inside another site's frame.
func checkClientData(raw []byte, kind string, challenge []byte, origin string) error {
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	if len(raw) == 0 || len(raw) > ClientMax || !utf8.Valid(raw) || json.Unmarshal(raw, &c) != nil {
		return ErrRefused
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(c.Challenge)
	if err != nil || c.Type != kind || c.Origin != origin || c.CrossOrigin || c.TopOrigin != "" ||
		len(challenge) != ChallengeSize || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return ErrRefused
	}
	return nil
}

type authData struct {
	rpHash     []byte
	flags      byte
	count      uint32
	credential []byte // a new passkey's ID
}

// parseAuthData reads the relying party's hash, the flags and the counter,
// and for a new passkey its credential ID, which a key must follow.
func parseAuthData(raw []byte, attested bool) (authData, error) {
	var d authData
	if len(raw) < 37 || len(raw) > AuthMax {
		return d, ErrRefused
	}
	d.rpHash, d.flags, d.count = raw[:32], raw[32], binary.BigEndian.Uint32(raw[33:37])
	if !attested {
		return d, nil
	}
	// After the counter: the authenticator's 16-byte AAGUID, the ID's
	// length in two bytes, the ID, then its key.
	if d.flags&FlagAttested == 0 || len(raw) < 55 {
		return d, ErrRefused
	}
	n := int(binary.BigEndian.Uint16(raw[53:55]))
	if n == 0 || n > IDMax || len(raw) <= 55+n {
		return d, ErrRefused
	}
	d.credential = raw[55 : 55+n]
	return d, nil
}

// check: made for this exact name, touched and unlocked by the person, and
// never synced without being eligible to be.
func (d authData) check(rp string) error {
	want := sha256.Sum256([]byte(rp))
	if subtle.ConstantTimeCompare(d.rpHash, want[:]) != 1 || d.flags&FlagPresent == 0 || d.flags&FlagVerified == 0 ||
		d.flags&FlagSynced != 0 && d.flags&FlagEligible == 0 {
		return ErrRefused
	}
	return nil
}

// PublicKey parses an SPKI public key for one of the three algorithms and
// returns it with its canonical encoding.
func PublicKey(spki []byte, alg int) (crypto.PublicKey, []byte, error) {
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, nil, ErrRefused
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if alg != ES256 || k.Curve != elliptic.P256() {
			return nil, nil, ErrRefused
		}
	case ed25519.PublicKey:
		if alg != EdDSA {
			return nil, nil, ErrRefused
		}
	case *rsa.PublicKey:
		if alg != RS256 || k.N.BitLen() < RSAMin || k.N.BitLen() > RSAMax {
			return nil, nil, ErrRefused
		}
	default:
		return nil, nil, ErrRefused
	}
	canonical, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, nil, ErrRefused
	}
	return key, canonical, nil
}

// verify checks a signature over the authenticator data and the hash of
// the client data. Each verifier takes only its own form and size: DER for
// ECDSA, the modulus's size for RSA, 64 bytes for Ed25519.
func verify(key crypto.PublicKey, alg int, authData, clientData, signature []byte) bool {
	clientHash := sha256.Sum256(clientData)
	signed := append(append(make([]byte, 0, len(authData)+len(clientHash)), authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return alg == ES256 && ecdsa.VerifyASN1(k, digest[:], signature)
	case ed25519.PublicKey:
		return alg == EdDSA && ed25519.Verify(k, signed, signature)
	case *rsa.PublicKey:
		return alg == RS256 && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], signature) == nil
	}
	return false
}

// CheckCreation checks a new passkey made at the party for challenge. The
// passkey it returns has no name and no time: those are the caller's.
func CheckCreation(p Party, challenge []byte, c Creation) (Passkey, error) {
	if !p.valid() || checkClientData(c.ClientData, "webauthn.create", challenge, p.Origin) != nil {
		return Passkey{}, ErrRefused
	}
	d, err := parseAuthData(c.AuthData, true)
	if err != nil || d.check(p.Name) != nil || !bytes.Equal(d.credential, c.ID) {
		return Passkey{}, ErrRefused
	}
	_, key, err := PublicKey(c.PublicKey, c.Algorithm)
	if err != nil {
		return Passkey{}, ErrRefused
	}
	return Passkey{ID: bytes.Clone(c.ID), Key: key, Alg: c.Algorithm, Synced: d.flags&FlagEligible != 0, Count: d.count}, nil
}

// CheckAssertion checks that passkey k, of the owner with handle, signed
// challenge at the party, and returns its new counter. A counter that went
// back is ErrCounter, and only after the signature verified.
//
// A user handle the browser sends must be the owner's. It may send none:
// the page lists the passkeys it takes, and when one is used from another
// device, as an iPhone's from a Windows computer, the browser may leave the
// handle out. The handle is not signed, so it never proved anything the
// passkey's ID and signature do not.
func CheckAssertion(p Party, challenge, handle []byte, k Passkey, a Assertion) (uint32, error) {
	if !p.valid() || len(handle) != HandleSize || len(a.UserHandle) != 0 && subtle.ConstantTimeCompare(a.UserHandle, handle) != 1 ||
		len(a.ID) == 0 || !bytes.Equal(a.ID, k.ID) || checkClientData(a.ClientData, "webauthn.get", challenge, p.Origin) != nil {
		return 0, ErrRefused
	}
	d, err := parseAuthData(a.AuthData, false)
	// Whether a passkey may be synced is fixed when it is made.
	if err != nil || d.check(p.Name) != nil || (d.flags&FlagEligible != 0) != k.Synced {
		return 0, ErrRefused
	}
	key, _, err := PublicKey(k.Key, k.Alg)
	if err != nil || !verify(key, k.Alg, a.AuthData, a.ClientData, a.Signature) {
		return 0, ErrRefused
	}
	if !forward(k.Count, d.count) {
		return d.count, ErrCounter
	}
	return d.count, nil
}

// forward: a counter must grow, unless both the record and the passkey keep
// 0, as synced passkeys do.
func forward(stored, got uint32) bool {
	return stored == 0 && got == 0 || got > stored
}
