// Package sshsigtest signs for tests as ssh-keygen does.
package sshsigtest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"

	"github.com/denyfirst/borte/internal/sshsig"
)

// Key is key as .allowed_signers has it.
func Key(key ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(public(key)) }

// Sign is key's signature over message, for that namespace.
func Sign(key ed25519.PrivateKey, namespace string, message []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	b = put(b, public(key.Public().(ed25519.PublicKey)))
	b = put(b, []byte(namespace))
	b = put(b, nil)
	b = put(b, []byte("sha512"))
	return Armor(put(b, put(put(nil, []byte("ssh-ed25519")), ed25519.Sign(key, sshsig.Signed([]byte(namespace), nil, message)))))
}

// Armor writes blob between the lines ssh-keygen writes around a signature.
func Armor(blob []byte) []byte {
	var b bytes.Buffer
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for s := base64.StdEncoding.EncodeToString(blob); s != ""; {
		n := min(70, len(s))
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	b.WriteString("-----END SSH SIGNATURE-----\n")
	return b.Bytes()
}

func public(key ed25519.PublicKey) []byte { return put(put(nil, []byte("ssh-ed25519")), key) }

func put(b, field []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(field))), field...) // #nosec G115 -- a test's field
}
