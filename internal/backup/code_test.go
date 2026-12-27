package backup

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/logsafe"
)

// fixed is a code whose secret is one byte again and again.
func fixed(fill byte) Code {
	return Code{secret: [secretSize]byte(bytes.Repeat([]byte{fill}, secretSize))}
}

func keysOf(t testing.TB, c Code) *Keys {
	t.Helper()
	k, err := c.Keys()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestARecoveryCodeIsReadBackAsItWasWritten(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		c, err := NewCode()
		if err != nil {
			t.Fatal(err)
		}
		text := c.Text()
		if len(text) != 44 || strings.Count(text, "-") != 8 || strings.ContainsAny(text, "01IO") {
			t.Fatalf("a code of %d letters and %d dashes", len(text), strings.Count(text, "-"))
		}
		if seen[text] {
			t.Fatal("the same code twice")
		}
		seen[text] = true
		for _, typed := range []string{
			text, strings.ToLower(text), strings.ReplaceAll(text, "-", ""),
			strings.ReplaceAll(text, "-", " "), " " + text + "\r\n",
		} {
			got, err := ParseCode(typed)
			if err != nil || got != c {
				t.Fatalf("it was not read back: %v", err)
			}
		}
	}
}

// Every letter written wrong, and every two neighbours swapped, are caught
// before anything is tried with the code.
func TestASlipInTheRecoveryCodeIsSaidToBeOne(t *testing.T) {
	good := strings.ReplaceAll(fixed(0x5c).Text(), "-", "")
	tries := 0
	try := func(b []byte) {
		tries++
		if _, err := ParseCode(string(b)); !errors.Is(err, ErrSlip) {
			t.Errorf("a slip gave %v", err)
		}
	}
	for i := range good {
		for _, l := range []byte(factor.Alphabet) {
			if l != good[i] {
				b := []byte(good)
				b[i] = l
				try(b)
			}
		}
		if i > 0 && good[i] != good[i-1] {
			b := []byte(good)
			b[i], b[i-1] = b[i-1], b[i]
			try(b)
		}
	}
	if tries < 36*31 {
		t.Fatalf("only %d slips were tried", tries)
	}
}

func TestWhatIsNotARecoveryCodeIsRefused(t *testing.T) {
	good := fixed(0x5c).Text()
	for name, typed := range map[string]string{
		"nothing":         "",
		"a letter less":   good[:len(good)-1],
		"a letter more":   good + "A",
		"a zero":          "0" + good[1:],
		"an O":            "O" + good[1:],
		"another script":  "Ş" + good[1:],
		"a line in it":    good[:9] + "\n" + good[9:],
		"a flood":         strings.Repeat("A", 1<<16),
		"an admin's code": "7KQ4-M2XD-P9TA",
		"many dashes":     strings.Repeat("-", 100) + good,
	} {
		if _, err := ParseCode(typed); !errors.Is(err, ErrCode) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheRecoveryCodeAndTheKeysNeverPrint(t *testing.T) {
	c := fixed(0x5c)
	k := keysOf(t, c)
	letters := strings.ReplaceAll(c.Text(), "-", "")
	mark := base64.StdEncoding.EncodeToString(k.mark[:])
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, out := range []string{fmt.Sprintf(verb, c), fmt.Sprintf(verb, &c), fmt.Sprintf(verb, k)} {
			if !strings.HasSuffix(out, "redacted]") || strings.Contains(out, letters) || strings.Contains(out, mark) {
				t.Errorf("%s printed %q", verb, out)
			}
		}
	}
	// Were either to reach a log as text, the log's filter withholds it.
	for _, text := range []string{c.Text(), string(k.Encode())} {
		for part := range strings.FieldsFuncSeq(logsafe.Clean("it is "+text), func(r rune) bool { return r == ' ' || r == '-' }) {
			if len(part) >= 4 && strings.Contains(text, part) && part != "borte" && part != "backup" && part != "keys" {
				t.Errorf("the filter let %q through", part)
			}
		}
	}
}

func TestTheServersKeysAreReadOnlyAsTheyWereWritten(t *testing.T) {
	k := keysOf(t, fixed(0x5c))
	text := k.Encode()
	if !bytes.Equal(k.Encode(), text) {
		t.Fatal("writing the keys changed them")
	}
	again, err := ParseKeys(text)
	if err != nil || again.id() != k.id() || again.mark != k.mark {
		t.Fatalf("they were not read back: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(string(text), keysHead)))
	if err != nil || len(raw) != publicSize+markSize {
		t.Fatalf("%d bytes: %v", len(raw), err)
	}
	wrote := func(raw []byte) string { return keysHead + base64.StdEncoding.EncodeToString(raw) + "\n" }
	outside := bytes.Clone(raw)
	copy(outside, bytes.Repeat([]byte{0xff}, 1152)) // no number of ML-KEM's is this large
	for name, s := range map[string]string{
		"nothing":          "",
		"no first word":    string(text[len(keysHead):]),
		"another version":  strings.Replace(string(text), "keys-1", "keys-2", 1),
		"no end of line":   strings.TrimSpace(string(text)),
		"two ends":         string(text) + "\n",
		"a line before":    "\n" + string(text),
		"a byte less":      wrote(raw[:len(raw)-1]),
		"a byte more":      wrote(append(bytes.Clone(raw), 1)),
		"no mark":          wrote(append(bytes.Clone(raw[:publicSize]), make([]byte, markSize)...)),
		"not a public key": wrote(outside),
		"a broken line":    string(text[:100]) + "\n" + string(text[100:]),
	} {
		if _, err := ParseKeys([]byte(s)); !errors.Is(err, ErrKeys) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What the server keeps holds nothing of the code, and differs for each.
func TestTheServersKeysDoNotHoldTheCode(t *testing.T) {
	c := fixed(0x5c)
	private, k, err := c.derive()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := private.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	kept := append(k.public.Bytes(), k.mark[:]...)
	for name, secret := range map[string][]byte{"the code": c.secret[:], "the private key": seed} {
		if bytes.Contains(kept, secret[:8]) {
			t.Errorf("the server keeps %s", name)
		}
	}
	other := keysOf(t, fixed(0x5d))
	if other.id() == k.id() || other.mark == k.mark {
		t.Error("two codes gave the same keys")
	}
}

func FuzzParseBackupCode(f *testing.F) {
	f.Add(fixed(0x5c).Text())
	f.Add("7KQ4-M2XD-P9TA")
	f.Fuzz(func(t *testing.T, typed string) {
		c, err := ParseCode(typed)
		if err != nil {
			if c != (Code{}) {
				t.Fatal("a refused code came back")
			}
			return
		}
		if again, err := ParseCode(c.Text()); err != nil || again != c {
			t.Fatalf("a code taken is not the code written: %v", err)
		}
	})
}

func FuzzParseBackupKeys(f *testing.F) {
	f.Add(keysOf(f, fixed(0x5c)).Encode())
	f.Add([]byte(keysHead + "\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if k, err := ParseKeys(b); err == nil && !bytes.Equal(k.Encode(), b) {
			t.Fatal("keys were read from a form Encode does not write")
		}
	})
}
