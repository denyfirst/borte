// Package backup is the form of Borte's backup file ([ADR 0014]).
//
// Root's recovery code opens a backup, and the server does not have it. The
// server keeps Keys, made from the code: the public half of a key pair, which
// closes a backup, and a key that marks a backup as this gate's. So the
// server makes backups with nobody there and can open none of them, and a
// backup somebody else made to the same public half is refused.
//
// A file is, in this order:
//   - the format's name and version, in plain text;
//   - which keys it was made with, so that another gate's code is told from
//     a damaged file;
//   - HPKE's encapsulated key (ML-KEM-768 with X25519, HKDF-SHA256,
//     AES-256-GCM);
//   - what the backup holds, in chunks, each sealed at its place in the file
//     and the last one sealed as the last;
//   - the mark: HMAC-SHA256 over everything before it.
//
// Sealed inside are About, as JSON behind its length, and then each part's
// bytes. Which parts a gate needs is for the caller to say.
//
// No cryptography of Borte's own: the standard library's.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
package backup

import (
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/denyfirst/borte/internal/factor"
)

const (
	secretSize  = 20 // 160 random bits: 32 letters
	codeLetters = 32
	slipLetters = 4 // 20 bits: a slip passes once in a million
	idSize      = 16
	markSize    = 32
	publicSize  = 1216 // ML-KEM-768's 1184 bytes and X25519's 32
)

// What each value derived from the code is for.
const (
	infoPair = "borte backup v1 key pair"
	infoMark = "borte backup v1 mark"
	infoSlip = "borte backup v1 code\x00"
	infoID   = "borte backup v1 keys\x00"
)

var (
	// ErrCode is returned for what is not 36 letters of the codes' alphabet.
	ErrCode = errors.New("a backup's recovery code has 36 letters and digits, and never 0, 1, I or O")
	// ErrSlip is returned for a code with a letter wrong or out of place.
	ErrSlip = errors.New("the recovery code has a slip in it: a letter is wrong or out of place")
	// ErrKeys is returned for what is not Keys as Encode writes them.
	ErrKeys = errors.New("backup: not the backup keys Borte wrote")
)

var letters = base32.NewEncoding(factor.Alphabet).WithPadding(base32.NoPadding)

// Code is the recovery code: 160 random bits. It never prints but by Text.
type Code struct{ secret [secretSize]byte }

// Format keeps the code out of every log and error text.
func (Code) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[recovery code redacted]") }

// NewCode makes a recovery code.
func NewCode() (Code, error) {
	var c Code
	_, err := rand.Read(c.secret[:])
	return c, err
}

// Text writes the code for a person to keep: nine groups of four, of which
// the last catches a slip of the pen.
func (c Code) Text() string {
	all := letters.EncodeToString(c.secret[:]) + c.slip()
	var b strings.Builder
	for i := 0; i < len(all); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(all[i : i+4])
	}
	return b.String()
}

// slip is the code's last group, made from the others.
func (c Code) slip() string {
	sum := sha256.Sum256(append([]byte(infoSlip), c.secret[:]...))
	return letters.EncodeToString(sum[:])[:slipLetters]
}

// ParseCode reads a typed code, in any case, with or without its dashes.
func ParseCode(typed string) (Code, error) {
	all, ok := factor.ParseLetters(strings.TrimSpace(typed), codeLetters+slipLetters)
	if !ok {
		return Code{}, ErrCode
	}
	raw, err := letters.DecodeString(all[:codeLetters])
	if err != nil || len(raw) != secretSize {
		return Code{}, ErrCode
	}
	var c Code
	copy(c.secret[:], raw)
	clear(raw)
	if subtle.ConstantTimeCompare([]byte(c.slip()), []byte(all[codeLetters:])) != 1 {
		return Code{}, ErrSlip
	}
	return c, nil
}

// Keys are what the server keeps of the code: enough to make a backup, not
// to open one. The mark's key is a secret, so they never print.
type Keys struct {
	public hpke.PublicKey
	mark   [markSize]byte
}

// Format keeps the keys out of every log and error text.
func (*Keys) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[backup keys redacted]") }

// Keys derives what the server keeps.
func (c Code) Keys() (*Keys, error) {
	_, k, err := c.derive()
	return k, err
}

// derive makes the code's private key, which only a restore needs, and Keys.
func (c Code) derive() (hpke.PrivateKey, *Keys, error) {
	ikm, err := hkdf.Key(sha256.New, c.secret[:], nil, infoPair, 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(ikm)
	private, err := hpke.MLKEM768X25519().DeriveKeyPair(ikm)
	if err != nil {
		return nil, nil, err
	}
	mark, err := hkdf.Key(sha256.New, c.secret[:], nil, infoMark, markSize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(mark)
	k := &Keys{public: private.PublicKey()}
	copy(k.mark[:], mark)
	return private, k, nil
}

// id names the keys in a backup's plain text. It is a hash of the public
// half, so it tells nothing of the code.
func (k *Keys) id() [idSize]byte {
	sum := sha256.Sum256(append([]byte(infoID), k.public.Bytes()...))
	return [idSize]byte(sum[:idSize])
}

// keysHead begins the keys' one line of text.
const keysHead = "borte-backup-keys-1 "

// Encode writes the keys for root's private file.
func (k *Keys) Encode() []byte {
	raw := append(k.public.Bytes(), k.mark[:]...)
	defer clear(raw)
	return []byte(keysHead + base64.StdEncoding.EncodeToString(raw) + "\n")
}

// ParseKeys reads exactly what Encode writes.
func ParseKeys(b []byte) (*Keys, error) {
	text, ok := strings.CutPrefix(string(b), keysHead)
	if !ok {
		return nil, ErrKeys
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(text, "\n"))
	if err != nil || len(raw) != publicSize+markSize {
		return nil, ErrKeys
	}
	defer clear(raw)
	public, err := hpke.MLKEM768X25519().NewPublicKey(raw[:publicSize])
	if err != nil {
		return nil, ErrKeys
	}
	k := &Keys{public: public}
	copy(k.mark[:], raw[publicSize:])
	if k.mark == ([markSize]byte{}) || string(k.Encode()) != string(b) {
		return nil, ErrKeys
	}
	return k, nil
}
