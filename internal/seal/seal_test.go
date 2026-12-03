package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func keys(t *testing.T, fill byte) *Keys {
	t.Helper()
	k, err := New(bytes.Repeat([]byte{fill}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOnlyA32ByteKeyIsTaken(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := New(make([]byte, n)); !errors.Is(err, ErrKey) {
			t.Errorf("a key of %d bytes: %v", n, err)
		}
	}
}

func TestASealedValueOpensOnlyForItsUseAndOwner(t *testing.T) {
	k := keys(t, 7)
	plain := []byte("a sign-in key of 20b")
	sealed, err := k.Seal("sign-in key", "a1", plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("the sealed value holds the plain one")
	}
	if len(sealed) != len(plain)+Overhead || k.aead.Overhead() != Overhead {
		t.Fatalf("sealing added %d bytes, not %d", len(sealed)-len(plain), Overhead)
	}
	again, _ := k.Seal("sign-in key", "a1", plain)
	if bytes.Equal(again, sealed) {
		t.Fatal("sealing twice gave the same bytes: the nonce is not fresh")
	}
	got, err := k.Open("sign-in key", "a1", sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("it did not open: %v", err)
	}

	// Moved to another admin, to another use, opened under another key,
	// or changed by a single bit: it does not open.
	for name, open := range map[string]func() ([]byte, error){
		"another owner": func() ([]byte, error) { return k.Open("sign-in key", "a2", sealed) },
		"another use":   func() ([]byte, error) { return k.Open("other", "a1", sealed) },
		"another key":   func() ([]byte, error) { return keys(t, 8).Open("sign-in key", "a1", sealed) },
		"cut short":     func() ([]byte, error) { return k.Open("sign-in key", "a1", sealed[:len(sealed)-1]) },
		"empty":         func() ([]byte, error) { return k.Open("sign-in key", "a1", nil) },
	} {
		if _, err := open(); err == nil {
			t.Errorf("%s: it opened", name)
		}
	}
	for i := range sealed {
		changed := bytes.Clone(sealed)
		changed[i] ^= 1
		if _, err := k.Open("sign-in key", "a1", changed); !errors.Is(err, ErrSealed) {
			t.Fatalf("byte %d changed: %v", i, err)
		}
	}
	// The fields cannot run into each other: "a" + "\x00b" is refused, not
	// read as "a\x00" + "b".
	if _, err := k.Open("sign-in key\x00a", "1", sealed); err == nil {
		t.Error("a use holding the separator opened it")
	}
}

func TestSealRefusesWhatItDoesNotSeal(t *testing.T) {
	k := keys(t, 7)
	for name, try := range map[string]func() ([]byte, error){
		"nothing":       func() ([]byte, error) { return k.Seal("u", "o", nil) },
		"too much":      func() ([]byte, error) { return k.Seal("u", "o", make([]byte, MaxPlain+1)) },
		"no use":        func() ([]byte, error) { return k.Seal("", "o", []byte{1}) },
		"no owner":      func() ([]byte, error) { return k.Seal("u", "", []byte{1}) },
		"a NUL in use":  func() ([]byte, error) { return k.Seal("u\x00", "o", []byte{1}) },
		"a long owner":  func() ([]byte, error) { return k.Seal("u", strings.Repeat("o", 129), []byte{1}) },
		"opening a lot": func() ([]byte, error) { return k.Open("u", "o", make([]byte, MaxPlain+k.aead.Overhead()+1)) },
	} {
		if _, err := try(); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := k.Seal("u", "o", make([]byte, MaxPlain)); err != nil {
		t.Errorf("the largest value: %v", err)
	}
}

func TestRecoveryDigestsDependOnTheKeyTheOwnerAndTheCode(t *testing.T) {
	k := keys(t, 7)
	d, err := k.Digest("a1", "7KQ4M2XDP9TA")
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := k.Digest("a1", "7KQ4M2XDP9TA"); again != d {
		t.Fatal("the same code hashed apart")
	}
	for name, other := range map[string]func() ([32]byte, error){
		"another code":  func() ([32]byte, error) { return k.Digest("a1", "7KQ4M2XDP9TB") },
		"another owner": func() ([32]byte, error) { return k.Digest("a2", "7KQ4M2XDP9TA") },
		"another key":   func() ([32]byte, error) { return keys(t, 8).Digest("a1", "7KQ4M2XDP9TA") },
		"moved letters": func() ([32]byte, error) { return k.Digest("a17", "KQ4M2XDP9TA") },
	} {
		if o, err := other(); err != nil || o == d {
			t.Errorf("%s: the same digest (%v)", name, err)
		}
	}
	for _, bad := range [][2]string{{"", "c"}, {"o", ""}, {"o\x00", "c"}, {"o", "c\x00"}} {
		if _, err := k.Digest(bad[0], bad[1]); !errors.Is(err, ErrInput) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// The sealing key and the recovery key are two keys.
	if bytes.Equal(k.recovery, bytes.Repeat([]byte{7}, KeySize)) {
		t.Fatal("the recovery key is the credential itself")
	}
}

func TestKeysNeverPrint(t *testing.T) {
	k := keys(t, 0x41)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		if out := fmt.Sprintf(verb, k); !strings.Contains(out, "redacted") {
			t.Errorf("%s printed %s", verb, out)
		}
	}
}

// The two keys come from the credential by HKDF-SHA256, each under its own
// name: neither is the other or the credential. What Seal seals opens with
// AES-256-GCM under the sealing key alone, the nonce first and the
// additional data naming the use and the owner.
func TestTheTwoKeysAreDerivedApart(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, KeySize)
	k, err := New(secret)
	if err != nil {
		t.Fatal(err)
	}
	sealKey, err := hkdf.Key(sha256.New, secret, nil, "borte seal v1 sealing", 32)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := hkdf.Key(sha256.New, secret, nil, "borte seal v1 recovery codes", 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.recovery, recovery) || bytes.Equal(recovery, sealKey) || bytes.Equal(recovery, secret) {
		t.Fatal("the recovery key is not its own")
	}
	sealed, err := k.Seal("sign-in key", "0123", []byte("twenty bytes of key."))
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(sealKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, sealed[:12], sealed[12:], []byte("borte sealed v1\x00sign-in key\x000123"))
	if err != nil || string(plain) != "twenty bytes of key." {
		t.Fatalf("the sealed value does not open under the sealing key: %v", err)
	}
	mac := hmac.New(sha256.New, recovery)
	_, _ = mac.Write([]byte("borte recovery v1\x000123\x00ABCDEFGHJKLM"))
	if d, err := k.Digest("0123", "ABCDEFGHJKLM"); err != nil || !hmac.Equal(d[:], mac.Sum(nil)) {
		t.Fatalf("a recovery code's digest is not its HMAC under the recovery key: %v", err)
	}
}
