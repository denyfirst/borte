// Package seal keeps borted's secrets at rest under one key that the
// database never holds ([ADR 0007]).
//
// The key is 32 random bytes that root's installer makes and gives systemd
// to keep as an encrypted credential, bound to the host's TPM2 when it has
// one. systemd decrypts it for borted alone at each start, into a directory
// no other process sees. A copy of borted's database without that key gives
// away no admin's sign-in key, and cannot even test a guess at a recovery
// code.
//
// Two keys are derived from it, one per use, with HKDF-SHA256:
//   - sealing: AES-256-GCM with a random nonce for each sealing, its
//     additional data naming what is sealed and whose it is, so a sealed
//     value moved to another admin or another use does not open;
//   - recovery codes: HMAC-SHA256, so a code is kept as a keyed hash.
//     Recovery codes are random, not chosen, so a slow hash would add
//     nothing; the key is what stops guessing from a copy of the database.
//
// No cryptography of Borte's own: the standard library's.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// Credential is the name systemd gives the key, and KeySize its length.
const (
	Credential = "seal"
	KeySize    = 32
)

// MaxPlain bounds what is sealed: a sign-in key is 20 bytes.
const MaxPlain = 64

// Overhead is what sealing adds to a value: the nonce and the tag.
const Overhead = 12 + 16

var (
	// ErrKey is returned for a key that is not KeySize bytes, or a
	// credential that is not one.
	ErrKey = errors.New("seal: the key is not 32 bytes from systemd's credential")
	// ErrSealed is returned for a sealed value that does not open: changed,
	// moved, or sealed under another key.
	ErrSealed = errors.New("seal: the sealed value does not open")
	// ErrInput is returned for a value too large, or an owner or use that
	// could run into the next field.
	ErrInput = errors.New("seal: not a value this package seals")
)

const (
	infoSeal     = "borte seal v1 sealing"
	infoRecovery = "borte seal v1 recovery codes"
	adSeal       = "borte sealed v1\x00"
	adRecovery   = "borte recovery v1\x00"
)

// Keys are the two derived keys. They never print.
type Keys struct {
	aead     cipher.AEAD
	recovery []byte
}

// Format keeps the keys out of every log and error text.
func (*Keys) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[keys redacted]") }

// New derives the keys from the credential's 32 bytes.
func New(secret []byte) (*Keys, error) {
	if len(secret) != KeySize {
		return nil, ErrKey
	}
	sealKey, err := hkdf.Key(sha256.New, secret, nil, infoSeal, 32)
	if err != nil {
		return nil, err
	}
	defer clear(sealKey)
	recovery, err := hkdf.Key(sha256.New, secret, nil, infoRecovery, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(sealKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Keys{aead: aead, recovery: recovery}, nil
}

// plainField is one field of the additional data or the hashed message: no
// NUL byte, which parts the fields, and not empty.
func plainField(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		if s[i] == 0 {
			return false
		}
	}
	return true
}

func additional(use, owner string) []byte { return []byte(adSeal + use + "\x00" + owner) }

// Seal seals plain for one use and one owner, such as "sign-in key" and an
// admin's ID.
func (k *Keys) Seal(use, owner string, plain []byte) ([]byte, error) {
	if !plainField(use) || !plainField(owner) || len(plain) == 0 || len(plain) > MaxPlain {
		return nil, ErrInput
	}
	return k.aead.Seal(nil, nil, plain, additional(use, owner)), nil // #nosec G407 -- NewGCMWithRandomNonce draws a random nonce for each seal and takes no other.
}

// Open opens what Seal sealed for the same use and owner.
func (k *Keys) Open(use, owner string, sealed []byte) ([]byte, error) {
	if !plainField(use) || !plainField(owner) || len(sealed) > MaxPlain+k.aead.Overhead() {
		return nil, ErrInput
	}
	plain, err := k.aead.Open(nil, nil, sealed, additional(use, owner))
	if err != nil {
		return nil, ErrSealed
	}
	return plain, nil
}

// Digest is a recovery code's keyed hash for one owner: the same code of
// another admin hashes apart.
func (k *Keys) Digest(owner, code string) ([32]byte, error) {
	if !plainField(owner) || !plainField(code) {
		return [32]byte{}, ErrInput
	}
	mac := hmac.New(sha256.New, k.recovery)
	_, _ = io.WriteString(mac, adRecovery+owner+"\x00"+code)
	var d [32]byte
	mac.Sum(d[:0])
	return d, nil
}
