package sshsig_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/sshsig"
	"github.com/denyfirst/borte/internal/sshsig/sshsigtest"
)

// Made with ssh-keygen (OpenSSH) and keys thrown away since, forKeybash with
// Keybash's namespace and overSHA256 with -O hashalg=sha256:
//
//	ssh-keygen -Y sign -f KEY -n borte-release@denyfirst.dev < message
const (
	message   = "what a release holds\n"
	namespace = "borte-release@denyfirst.dev"
	keyOne    = "AAAAC3NzaC1lZDI1NTE5AAAAIMe6teVzcGu511GSIMvoVw6Rw2WUfynfgCofC8EPzlMA"
	keyTwo    = "AAAAC3NzaC1lZDI1NTE5AAAAII/cBBLpZq6s2nFBi3rEdo1jCQ6KaWjQn+LrlpCrnygZ"
)

const signed = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgx7q15XNwa7nXUZIgy+hXDpHDZZ
R/Kd+AKh8LwQ/OUwAAAAAbYm9ydGUtcmVsZWFzZUBkZW55Zmlyc3QuZGV2AAAAAAAAAAZz
aGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5AAAAQAawVFPxgIM7UJ3uJjBIQ2n7pLa9sbLv6w
j64QC8jkIXJVPWv1p4xNQszvtrHz1Gqw5VPQNP4512EZ+mKywATQo=
-----END SSH SIGNATURE-----
`

const byKeyTwo = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgj9wEEulmrqzacUGLesR2jWMJDo
ppaNCf4uuWkKufKBkAAAAbYm9ydGUtcmVsZWFzZUBkZW55Zmlyc3QuZGV2AAAAAAAAAAZz
aGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5AAAAQIO4zFMRCmFB12Lfv09gqga4zudfS2NNdi
2loTAUW1czs2lXpfctGg7DliMQGPKbLwlgiZ9zudgpfCpQ6jK65gE=
-----END SSH SIGNATURE-----
`

const forKeybash = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgx7q15XNwa7nXUZIgy+hXDpHDZZ
R/Kd+AKh8LwQ/OUwAAAAAda2V5YmFzaC1yZWxlYXNlQGRlbnlmaXJzdC5kZXYAAAAAAAAA
BnNoYTUxMgAAAFMAAAALc3NoLWVkMjU1MTkAAABAle1sA3wG37r82FWKgY/Gmvxixejpxd
k9JgZqbe70wwSxDgQCJPNKJFahkEBWwSy4t7OCSuI9kNJ6wZmokV91Bg==
-----END SSH SIGNATURE-----
`

const overSHA256 = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgx7q15XNwa7nXUZIgy+hXDpHDZZ
R/Kd+AKh8LwQ/OUwAAAAAbYm9ydGUtcmVsZWFzZUBkZW55Zmlyc3QuZGV2AAAAAAAAAAZz
aGEyNTYAAABTAAAAC3NzaC1lZDI1NTE5AAAAQDLDgpByTMuQn6t9UwduuXGTIY4pyWoJX+
oB1iSO+HklNgLXNxs07kLktsK1Na3Gh0UL79I2ChZLcxiHUEMARwE=
-----END SSH SIGNATURE-----
`

const byECDSA = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAE
EEP+VC4aMYwZOAS4oVzdXpNXQaVykI/yPIs1xnDrwi8CW9Oi8fP1ZHTxHj4vrS376AGKzV
Tco4ZBMm0xu/joji3gAAABtib3J0ZS1yZWxlYXNlQGRlbnlmaXJzdC5kZXYAAAAAAAAABn
NoYTUxMgAAAGQAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAEkAAAAgZ0LSL8zGJO/kZ3fR
vB4QeMIEERE6w9ojnu1lKF3PKLsAAAAhAPHH79Z8x7JsjbIk/IuoWGatGCzN3VxpEvFZdq
P+EcPz
-----END SSH SIGNATURE-----
`

func key(t testing.TB, b64 string) ed25519.PublicKey {
	t.Helper()
	k, err := sshsig.ParseKey(b64)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestWhatSSHKeygenSignedHolds(t *testing.T) {
	if err := sshsig.Verify(key(t, keyOne), namespace, []byte(message), []byte(signed)); err != nil {
		t.Fatal(err)
	}
	if err := sshsig.Verify(key(t, keyTwo), namespace, []byte(message), []byte(byKeyTwo)); err != nil {
		t.Fatal(err)
	}
	if err := sshsig.Verify(key(t, keyOne), "keybash-release@denyfirst.dev", []byte(message), []byte(forKeybash)); err != nil {
		t.Fatal(err)
	}
	// The mail or the terminal it came through may have changed the lines' ends.
	if err := sshsig.Verify(key(t, keyOne), namespace, []byte(message), []byte("\r\n"+strings.ReplaceAll(signed, "\n", "\r\n"))); err != nil {
		t.Fatal(err)
	}
}

func TestAnyOtherSignatureIsRefused(t *testing.T) {
	one := key(t, keyOne)
	for name, c := range map[string]struct {
		key                     ed25519.PublicKey
		namespace, message, sig string
	}{
		"another message":              {one, namespace, message + "\n", signed},
		"no message":                   {one, namespace, "", signed},
		"by another key":               {one, namespace, message, byKeyTwo},
		"held against another key":     {key(t, keyTwo), namespace, message, signed},
		"for another product":          {one, namespace, message, forKeybash},
		"held for another product":     {one, "keybash-release@denyfirst.dev", message, signed},
		"for the namespace's start":    {one, namespace[:10], message, signed},
		"for no namespace":             {one, "", message, signed},
		"over another hash":            {one, namespace, message, overSHA256},
		"by another type of key":       {one, namespace, message, byECDSA},
		"no signature":                 {one, namespace, message, ""},
		"without its first line":       {one, namespace, message, strings.TrimPrefix(signed, "-----BEGIN SSH SIGNATURE-----")},
		"without its last line":        {one, namespace, message, strings.TrimSuffix(signed, "-----END SSH SIGNATURE-----\n")},
		"something before it":          {one, namespace, message, "x" + signed},
		"something after it":           {one, namespace, message, signed + "x"},
		"two of them":                  {one, namespace, message, signed + signed},
		"not base64":                   {one, namespace, message, strings.Replace(signed, "U1NI", "U1N!", 1)},
		"longer than a signature is":   {one, namespace, message, signed + strings.Repeat("\n", sshsig.MaxArmored)},
		"a key that is none":           {nil, namespace, message, signed},
		"a key that is half of itself": {one[:16], namespace, message, signed},
	} {
		if err := sshsig.Verify(c.key, c.namespace, []byte(c.message), []byte(c.sig)); err != sshsig.ErrInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each byte of a signature counts: with any one of them changed it is another,
// or none.
func TestNoByteOfASignatureMayChange(t *testing.T) {
	one := key(t, keyOne)
	body := strings.Join(strings.Fields(strings.NewReplacer("-----BEGIN SSH SIGNATURE-----", "", "-----END SSH SIGNATURE-----", "").Replace(signed)), "")
	blob, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshsig.Verify(one, namespace, []byte(message), sshsigtest.Armor(blob)); err != nil {
		t.Fatalf("armored again: %v", err)
	}
	for i := range blob {
		for _, bit := range []byte{0x01, 0x80} {
			blob[i] ^= bit
			if sshsig.Verify(one, namespace, []byte(message), sshsigtest.Armor(blob)) == nil {
				t.Errorf("byte %d changed by %#x, and it holds", i, bit)
			}
			blob[i] ^= bit
		}
	}
	for n := range blob {
		if sshsig.Verify(one, namespace, []byte(message), sshsigtest.Armor(blob[:n])) == nil {
			t.Errorf("the first %d bytes hold", n)
		}
	}
	if sshsig.Verify(one, namespace, []byte(message), sshsigtest.Armor(append(blob, 0))) == nil {
		t.Error("with a byte after it, it holds")
	}
}

// The tests of other packages sign with sshsigtest. It writes what ssh-keygen
// does: Ed25519 has one signature for each message, so the bytes are the same.
func TestTheTestsSignAsSSHKeygenDoes(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := sshsigtest.Key(public)
	if !bytes.Equal(key(t, b64), public) || !strings.HasPrefix(b64, "AAAAC3NzaC1lZDI1NTE5AAAAI") {
		t.Errorf("the key is written as %s", b64)
	}
	sig := sshsigtest.Sign(private, namespace, []byte(message))
	if err := sshsig.Verify(public, namespace, []byte(message), sig); err != nil {
		t.Fatal(err)
	}
	if len(sig) != len(signed) || !bytes.HasPrefix(sig, []byte(signed[:60])) {
		t.Errorf("it is written as\n%s", sig)
	}
}

// What ssh-keygen never writes, by a key that is right.
func TestASignatureInAnotherShapeIsRefused(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if sshsig.Verify(public, "", []byte(message), sshsigtest.Sign(private, "", []byte(message))) == nil {
		t.Error("one for no namespace holds")
	}
	put := func(b []byte, field string) []byte {
		return append(binary.BigEndian.AppendUint32(b, uint32(len(field))), field...) // #nosec G115 -- a test's field
	}
	// blob is a signature of these parts; the last is what stands after the
	// signature's own bytes, inside its field.
	blob := func(magic string, version uint32, keyType, reserved, hash, sigType, after string) []byte {
		sig := ed25519.Sign(private, sshsig.Signed([]byte(namespace), []byte(reserved), []byte(message)))
		b := binary.BigEndian.AppendUint32([]byte(magic), version)
		b = put(b, string(put(put(nil, keyType), string(public))))
		b = put(put(put(b, namespace), reserved), hash)
		return sshsigtest.Armor(put(b, string(put(put(nil, sigType), string(sig)))+after))
	}
	const ed = "ssh-ed25519"
	for name, c := range map[string]struct {
		sig   []byte
		holds bool
	}{
		"as it should be":                  {blob("SSHSIG", 1, ed, "", "sha512", ed, ""), true},
		"with a reserved field":            {blob("SSHSIG", 1, ed, "for later", "sha512", ed, ""), true},
		"another magic":                    {blob("SSHSIX", 1, ed, "", "sha512", ed, ""), false},
		"another version":                  {blob("SSHSIG", 2, ed, "", "sha512", ed, ""), false},
		"another type of key":              {blob("SSHSIG", 1, "ssh-ed25518", "", "sha512", ed, ""), false},
		"another hash's name":              {blob("SSHSIG", 1, ed, "", "sha256", ed, ""), false},
		"another type of signature":        {blob("SSHSIG", 1, ed, "", "sha512", "ssh-ed25518", ""), false},
		"something after the signature":    {blob("SSHSIG", 1, ed, "", "sha512", ed, "x"), false},
		"a field longer than what is left": {sshsigtest.Armor([]byte("SSHSIG\x00\x00\x00\x01\xff\xff\xff\xffx")), false},
	} {
		if err := sshsig.Verify(public, namespace, []byte(message), c.sig); (err == nil) != c.holds {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOnlyAnEd25519KeyIsRead(t *testing.T) {
	blob, err := base64.StdEncoding.DecodeString(keyOne)
	if err != nil {
		t.Fatal(err)
	}
	long := binary.BigEndian.AppendUint32(bytes.Clone(blob[:15]), 33)
	long = append(append(long, blob[19:]...), 0)
	for name, b := range map[string]string{
		"none":                 "",
		"not base64":           "AAAA!",
		"a space before it":    " " + keyOne,
		"its first half":       base64.StdEncoding.EncodeToString(blob[:30]),
		"a byte after it":      base64.StdEncoding.EncodeToString(append(bytes.Clone(blob), 0)),
		"a byte too long":      base64.StdEncoding.EncodeToString(long),
		"another type's":       base64.StdEncoding.EncodeToString(bytes.Replace(blob, []byte("ed25519"), []byte("ed25510"), 1)),
		"with bits left over":  "AAAAB3NzaC1yc2F=",
		"the type and nothing": base64.StdEncoding.EncodeToString(blob[:15]),
	} {
		if k, err := sshsig.ParseKey(b); err != sshsig.ErrKey || k != nil {
			t.Errorf("%s: %x, %v", name, k, err)
		}
	}
}

func FuzzSignatureHoldsOnlyWhenSigned(f *testing.F) {
	for _, s := range []string{signed, byKeyTwo, forKeybash, overSHA256, byECDSA, ""} {
		f.Add([]byte(message), []byte(s))
	}
	one := key(f, keyOne)
	f.Fuzz(func(t *testing.T, msg, sig []byte) {
		if sshsig.Verify(one, namespace, msg, sig) != nil {
			return
		}
		// The key is thrown away, so nothing but its one signature holds,
		// however its lines are broken.
		if string(msg) != message || strings.Join(strings.Fields(string(sig)), "") != strings.Join(strings.Fields(signed), "") {
			t.Fatalf("%q holds for %q", sig, msg)
		}
	})
}
