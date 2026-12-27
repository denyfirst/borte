package logsafe

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// secrets returns one value of every shape Borte's secrets take, made from
// src, so a fuzzer's failure repeats.
func secrets(src io.Reader) map[string]string {
	random := func(n int) []byte {
		b := make([]byte, n)
		_, _ = io.ReadFull(src, b)
		return b
	}
	totp := base32.StdEncoding.EncodeToString(random(20))
	return map[string]string{
		"a WireGuard key":      base64.StdEncoding.EncodeToString(random(32)),
		"a preshared key":      base64.StdEncoding.EncodeToString(random(32)),
		"a session token":      base64.RawURLEncoding.EncodeToString(random(32)),
		"a hex key":            hex.EncodeToString(random(32)),
		"a TOTP secret":        totp,
		"an otpauth address":   "otpauth://totp/borte:Nigar?secret=" + totp + "&issuer=borte",
		"a recovery code":      "7KQ4-M2XD-P9TA",
		"a setup code":         "K7QFM 2XR9P",
		"a setup code, dashed": "K7QFM-2XR9P",
		"a six-digit code":     "407291",
		"a PEM private key":    "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIG\n-----END PRIVATE KEY-----",
		"a 16-byte hex token":  hex.EncodeToString(random(16)),
		"a bot's token":        "12345:" + base64.RawURLEncoding.EncodeToString(random(26)),
		"a bot's address":      "/bot9876543210:" + base64.RawURLEncoding.EncodeToString(random(26)) + "/sendMessage",
	}
}

// Every shape is withheld wherever it stands in a text.
func TestCleanWithholdsEverySecretShape(t *testing.T) {
	for range 50 { // fresh random values each round
		for name, s := range secrets(rand.Reader) {
			for _, text := range []string{s, "key " + s, s + " was used", "a=" + s + ";", "(" + s + ")"} {
				got := Clean(text)
				if strings.Contains(got, s) || !strings.Contains(got, Withheld) {
					t.Fatalf("%s: Clean(%q) = %q", name, text, got)
				}
				if again := Clean(got); again != got {
					t.Fatalf("%s: cleaning twice changed %q to %q", name, got, again)
				}
			}
		}
	}
}

// What logs are made of passes untouched.
func TestCleanLeavesOrdinaryTextAlone(t *testing.T) {
	for _, s := range []string{
		"netd: refused a grant outside the ceiling",
		"10.77.0.5", "fd77::5", "203.0.113.77:51820", "[2001:db8::1]:65535", "10.20.0.0/16",
		"/var/lib/borte-netd/state.json", "/etc/borte/ceiling", "/usr/local/lib/borte/borte-netd-relay-helper-process",
		"Aysel Karimova", "Leyla's laptop", "RemovePeer", "gate.example.org", "keybash.gate.example.org",
		"2026-12-02T09:15:00Z", "14:32:05", "12345", "1234567", "1,284 records", "65535", "TCP 22, 80, 443, 445, 631",
		"WIREGUARD", "the chain is whole", "record 1283", "v1.5.0", "go1.27.4",
		"TURAL ASLAN", "NIGAR QULIYEVA", "ADMIN GROUP", "BUILD SERVERS 22", "K7QFM 2XR9PA",
		"borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,443",
		"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz", // long, but no capitals or digits
	} {
		if got := Clean(s); got != s {
			t.Errorf("Clean(%q) = %q", s, got)
		}
		if Secret(s) {
			t.Errorf("Secret(%q)", s)
		}
	}
}

type stringer string

func (s stringer) String() string { return string(s) }

type valuer string

func (v valuer) LogValue() slog.Value { return slog.StringValue(string(v)) }

// The handler cleans the message, every text attribute, groups, errors,
// Stringers, values that resolve late, and attributes bound in advance.
func TestTheHandlerWithholdsSecretsEverywhere(t *testing.T) {
	all := secrets(rand.Reader)
	key, token := all["a WireGuard key"], all["a session token"]
	var buf bytes.Buffer
	log := slog.New(NewHandler(slog.NewTextHandler(&buf, nil)))
	log.With("bound", key).WithGroup("g").Info("enrolled with key "+key,
		"psk", key,
		"err", errors.New("could not use "+token),
		"device", stringer("phone "+token),
		"late", valuer(key),
		slog.Group("inner", "token", token, "code", "407291"),
		"addr", "10.77.0.5",
		"count", 407291, // a number, not a code in text: kept
	)
	out := buf.String()
	for _, s := range []string{key, token, "code=407291"} {
		if strings.Contains(out, s) {
			t.Errorf("the log holds %q:\n%s", s, out)
		}
	}
	for _, s := range []string{"10.77.0.5", "count=407291", Withheld} {
		if !strings.Contains(out, s) {
			t.Errorf("the log lost %q:\n%s", s, out)
		}
	}
}

// FuzzClean holds, for any text: a secret put into it never comes out,
// cleaning twice changes nothing more, and nothing panics.
func FuzzClean(f *testing.F) {
	f.Add("prefix ", " suffix", uint64(1), byte(0))
	f.Add("", "", uint64(2), byte(3))
	f.Add("AAAA", "aaaa1", uint64(3), byte(1))
	f.Add("1234", "56", uint64(4), byte(7))
	f.Fuzz(func(t *testing.T, before, after string, seed uint64, which byte) {
		var s32 [32]byte
		binary.LittleEndian.PutUint64(s32[:], seed)
		all := secrets(mrand.NewChaCha8(s32))
		names := make([]string, 0, len(all))
		for n := range all {
			names = append(names, n)
		}
		slices.Sort(names) // a fixed order, so a failure repeats
		s := all[names[int(which)%len(names)]]
		text := before + " " + s + " " + after
		got := Clean(text)
		if strings.Contains(got, s) {
			t.Fatalf("Clean(%q) kept the secret: %q", text, got)
		}
		if Clean(got) != got {
			t.Fatalf("cleaning %q twice changed it", got)
		}
		_ = Clean(before + after)
		_ = fmt.Sprint(Secret(after))
	})
}

// A key whose base64 holds no digit, or only capitals and small letters, is
// withheld all the same; so is a padded run of one kind of character.
func TestCleanWithholdsKeysWithoutDigits(t *testing.T) {
	for _, s := range []string{
		strings.Repeat("Ab", 21) + "c=",              // a 32-byte key with no digit
		strings.Repeat("xy", 21) + "z=",              // with padding, one kind is enough
		strings.Repeat("A1", 21) + "B",               // capitals and digits, unpadded
		strings.Repeat("xY", 22),                     // a base64url token with no digit
		"Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eHF1dQ", // a real 32-byte token's shape
	} {
		if got := Clean("token " + s); strings.Contains(got, s) {
			t.Errorf("Clean kept %q: %q", s, got)
		}
	}
}

// An otpauth address is withheld whole, whatever case its secret is in.
func TestCleanWithholdsOtpauthAddresses(t *testing.T) {
	for _, secret := range []string{"jbswy3dpehpk3pxpjbswy3dp", "JBSWY3DPEHPK3PXP"} {
		uri := "otpauth://totp/borte:Nigar%20Rzayeva?secret=" + secret + "&issuer=borte"
		if got := Clean("scan " + uri + " now"); strings.Contains(got, secret) || strings.Contains(got, "otpauth") {
			t.Errorf("Clean kept %q: %q", secret, got)
		}
	}
}
