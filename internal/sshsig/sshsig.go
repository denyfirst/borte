// Package sshsig checks an SSH signature as ssh-keygen does, for the one kind
// Denyfirst makes: an Ed25519 key that signed a file.
//
// The format is OpenSSH's [PROTOCOL.sshsig]. The maintainer signs a release's
// SHA256SUMS with ssh-keygen, for a namespace that says which product it is
// for. borte-updates has no shell and no program to ask, so it makes the check
// itself: the standard library has Ed25519 and SHA-512, and what is around
// them is a few strings, each after its length.
//
// It takes one type of key, one hash (sha512, which ssh-keygen chooses by
// itself), one namespace and one key, both given by the caller. A second type
// or hash would make it as strong as the weaker of the two. Input is bounded
// before it is read, every length is held against what is left, and nothing
// may follow the signature.
//
// Porch, Keybash and Mohur have the same check.
//
// [PROTOCOL.sshsig]: https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

// MaxArmored bounds a signature as ssh-keygen writes it. One by an Ed25519 key
// is a little over 300 bytes.
const MaxArmored = 4 << 10

const (
	magic      = "SSHSIG"
	version    = 1
	keyType    = "ssh-ed25519"
	hashName   = "sha512"
	beginArmor = "-----BEGIN SSH SIGNATURE-----"
	endArmor   = "-----END SSH SIGNATURE-----"
)

var (
	// ErrInvalid is every signature that does not hold. It says no more: what
	// follows is the same for each.
	ErrInvalid = errors.New("sshsig: the signature does not hold for this key")
	// ErrKey is a public key this package does not take.
	ErrKey = errors.New("sshsig: not an ssh-ed25519 public key")
)

// ParseKey reads the base64 of an OpenSSH ed25519 public key, the field after
// "ssh-ed25519" in .allowed_signers.
func ParseKey(b64 string) (ed25519.PublicKey, error) {
	blob, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return nil, ErrKey
	}
	key, ok := publicKey(blob)
	if !ok {
		return nil, ErrKey
	}
	return key, nil
}

// Verify returns nil only when armored is a signature by key over message, in
// that namespace, and ErrInvalid otherwise.
func Verify(key ed25519.PublicKey, namespace string, message, armored []byte) error {
	if namespace == "" || len(armored) > MaxArmored {
		return ErrInvalid
	}
	blob, ok := unarmor(armored)
	if !ok {
		return ErrInvalid
	}
	r := reader{b: blob}
	if !r.literal(magic) {
		return ErrInvalid
	}
	if v, ok := r.uint32(); !ok || v != version {
		return ErrInvalid
	}
	signer, ok := r.string()
	if !ok {
		return ErrInvalid
	}
	if by, ok := publicKey(signer); !ok || !bytes.Equal(by, key) {
		return ErrInvalid
	}
	ns, ok := r.string()
	if !ok || string(ns) != namespace {
		return ErrInvalid
	}
	reserved, ok := r.string() // the format says to ignore what it holds
	if !ok {
		return ErrInvalid
	}
	hash, ok := r.string()
	if !ok || string(hash) != hashName {
		return ErrInvalid
	}
	inner, ok := r.string()
	if !ok || len(r.b) != 0 {
		return ErrInvalid
	}
	s := reader{b: inner}
	typ, ok1 := s.string()
	sig, ok2 := s.string()
	if !ok1 || !ok2 || string(typ) != keyType || len(sig) != ed25519.SignatureSize || len(s.b) != 0 {
		return ErrInvalid
	}
	if !ed25519.Verify(key, Signed(ns, reserved, message), sig) {
		return ErrInvalid
	}
	return nil
}

// Signed is what a signature over message is made of: the magic, then the
// namespace, the reserved field, the hash's name and the message's hash, each
// after its length.
func Signed(namespace, reserved, message []byte) []byte {
	digest := sha512.Sum512(message)
	b := []byte(magic)
	for _, field := range [][]byte{namespace, reserved, []byte(hashName), digest[:]} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(field))) // #nosec G115 -- each is part of a signature of at most MaxArmored, or a constant's length
		b = append(b, field...)
	}
	return b
}

// publicKey reads an ssh-ed25519 key as SSH writes it, and nothing after it.
func publicKey(blob []byte) (ed25519.PublicKey, bool) {
	r := reader{b: blob}
	typ, ok1 := r.string()
	key, ok2 := r.string()
	if !ok1 || !ok2 || string(typ) != keyType || len(key) != ed25519.PublicKeySize || len(r.b) != 0 {
		return nil, false
	}
	return ed25519.PublicKey(key), true
}

// unarmor takes the base64 between the two lines ssh-keygen writes around it.
// Nothing but white space may stand before or after them.
func unarmor(armored []byte) ([]byte, bool) {
	text := strings.TrimSpace(string(armored))
	body, ok1 := strings.CutPrefix(text, beginArmor)
	body, ok2 := strings.CutSuffix(body, endArmor)
	if !ok1 || !ok2 {
		return nil, false
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(strings.Join(strings.Fields(body), ""))
	return blob, err == nil
}

// reader takes fields off the front of b as SSH writes them.
type reader struct{ b []byte }

func (r *reader) literal(s string) bool {
	rest, ok := bytes.CutPrefix(r.b, []byte(s))
	if ok {
		r.b = rest
	}
	return ok
}

func (r *reader) uint32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

// string reads a field after its length, which is somebody else's word and may
// not go past what is left.
func (r *reader) string() ([]byte, bool) {
	n, ok := r.uint32()
	if !ok || uint64(n) > uint64(len(r.b)) {
		return nil, false
	}
	s := r.b[:n:n]
	r.b = r.b[n:]
	return s, true
}
