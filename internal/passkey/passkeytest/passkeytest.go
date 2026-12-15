// Package passkeytest is a software authenticator for tests: it makes real
// passkeys of the three algorithms Borte takes, synced or on one device,
// and answers as a browser would, so the checks are tested against true
// signatures and not against themselves. Its parts are exported, so a test
// can make each check fail on its own.
package passkeytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"sync"

	"github.com/denyfirst/borte/internal/passkey"
)

// Authenticator holds passkeys for one party, all of one algorithm.
type Authenticator struct {
	Party  passkey.Party
	Alg    int
	Synced bool // eligible and backed up, as a password manager's are

	mu      sync.Mutex
	keys    map[string]crypto.Signer
	handles map[string][]byte
	counts  map[string]uint32
}

// New returns an authenticator with no passkeys yet.
func New(p passkey.Party, alg int, synced bool) *Authenticator {
	return &Authenticator{Party: p, Alg: alg, Synced: synced,
		keys: map[string]crypto.Signer{}, handles: map[string][]byte{}, counts: map[string]uint32{}}
}

// Key makes a private key for alg. RSA keys are 2048 bits.
func Key(alg int) (crypto.Signer, error) {
	switch alg {
	case passkey.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case passkey.EdDSA:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case passkey.RS256:
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	return nil, fmt.Errorf("no algorithm %d", alg)
}

// SPKI is a public key in the form the browser's getPublicKey() gives.
func SPKI(k crypto.PublicKey) []byte {
	b, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		panic(err)
	}
	return b
}

// ClientData is the browser's client data for a request of kind
// ("webauthn.create" or "webauthn.get").
func ClientData(kind string, challenge []byte, origin string) []byte {
	b, err := json.Marshal(map[string]any{
		"type": kind, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin, "crossOrigin": false,
	})
	if err != nil {
		panic(err)
	}
	return b
}

// AuthData is authenticator data for the name, with these flags and
// counter; with a credential ID, a new passkey's, followed by a stand-in
// for its CBOR key, which Borte never reads.
func AuthData(name string, flags byte, count uint32, id []byte) []byte {
	h := sha256.Sum256([]byte(name))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, count)
	if id != nil {
		n := len(id)
		if n > math.MaxUint16 {
			panic("a credential ID longer than its length field")
		}
		out = append(out, make([]byte, 16)...) // the AAGUID: none, as Borte asks for no attestation
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, id...)
		out = append(out, 0xa5, 0x01, 0x02, 0x03, 0x26) // the start of a COSE key
	}
	return out
}

// Sign signs authenticator data and the hash of client data with key, as
// an authenticator does.
func Sign(key crypto.Signer, authData, clientData []byte) []byte {
	ch := sha256.Sum256(clientData)
	signed := append(append([]byte{}, authData...), ch[:]...)
	var sig []byte
	var err error
	switch k := key.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, signed)
	case *ecdsa.PrivateKey:
		d := sha256.Sum256(signed)
		sig, err = ecdsa.SignASN1(rand.Reader, k, d[:])
	case *rsa.PrivateKey:
		d := sha256.Sum256(signed)
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
	default:
		err = fmt.Errorf("no signer for %T", key)
	}
	if err != nil {
		panic(err)
	}
	return sig
}

// Flags are the flags this authenticator sets: present and verified, and
// eligible and backed up when synced.
func (a *Authenticator) Flags() byte {
	f := byte(passkey.FlagPresent | passkey.FlagVerified)
	if a.Synced {
		f |= passkey.FlagEligible | passkey.FlagSynced
	}
	return f
}

// Create makes a new passkey for the owner with handle, and returns what
// the browser returns.
func (a *Authenticator) Create(challenge, handle []byte) passkey.Creation {
	key, err := Key(a.Alg)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		panic(err)
	}
	a.mu.Lock()
	a.keys[string(id)], a.handles[string(id)] = key, append([]byte{}, handle...)
	a.mu.Unlock()
	cd := ClientData("webauthn.create", challenge, a.Party.Origin)
	return passkey.Creation{ID: id, ClientData: cd, AuthData: AuthData(a.Party.Name, a.Flags()|passkey.FlagAttested, 0, id),
		PublicKey: SPKI(key.Public()), Algorithm: a.Alg}
}

// Get signs challenge with the passkey id, and returns what the browser
// returns. A passkey on one device counts each signature; a synced one
// keeps 0.
func (a *Authenticator) Get(challenge, id []byte) passkey.Assertion {
	a.mu.Lock()
	key, handle := a.keys[string(id)], a.handles[string(id)]
	if key == nil {
		a.mu.Unlock()
		panic("no such passkey")
	}
	var count uint32
	if !a.Synced {
		a.counts[string(id)]++
		count = a.counts[string(id)]
	}
	a.mu.Unlock()
	cd := ClientData("webauthn.get", challenge, a.Party.Origin)
	ad := AuthData(a.Party.Name, a.Flags(), count, nil)
	return passkey.Assertion{ID: append([]byte{}, id...), ClientData: cd, AuthData: ad, Signature: Sign(key, ad, cd), UserHandle: handle}
}

// Signer is the private key of the passkey id, for a test that signs
// something of its own.
func (a *Authenticator) Signer(id []byte) crypto.Signer {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keys[string(id)]
}
