package factor

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/logsafe"
)

// rfcSeed is the key of RFC 4226's and RFC 6238's SHA-1 test vectors.
var rfcSeed = Seed([]byte("12345678901234567890"))

func TestCodesAreTheOnesTheRFCsGive(t *testing.T) {
	// RFC 4226, appendix D: counters 0 to 9.
	for counter, want := range []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"} {
		if got := hotp(rfcSeed[:], uint64(counter)); got != want {
			t.Errorf("HOTP at %d: %s; RFC 4226 gives %s", counter, got, want)
		}
	}
	// RFC 6238, appendix B, SHA-1, each code's last six digits.
	for at, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := Code(rfcSeed, time.Unix(at, 0)); got != want {
			t.Errorf("TOTP at %d: %s; RFC 6238 gives %s", at, got, want)
		}
	}
}

func TestACodeIsTakenOnceInItsStepOrTheOnesBeside(t *testing.T) {
	now := time.Unix(1_800_000_015, 0) // in the middle of a step
	step := now.Unix() / Step
	for _, d := range []int64{-1, 0, 1} {
		code := Code(rfcSeed, now.Add(time.Duration(d*Step)*time.Second))
		got, ok := Check(rfcSeed, code, now, -1)
		if !ok || got != step+d {
			t.Errorf("the code of step %+d: step %d, %v", d, got, ok)
		}
		// Taken once: not again, and not after a later step was taken.
		if _, ok := Check(rfcSeed, code, now, got); ok {
			t.Errorf("the code of step %+d was taken twice", d)
		}
		if _, ok := Check(rfcSeed, code, now, step+1); ok {
			t.Errorf("the code of step %+d was taken after a later one", d)
		}
	}
	// Two steps away is too far.
	for _, d := range []int64{-2, 2} {
		if _, ok := Check(rfcSeed, Code(rfcSeed, now.Add(time.Duration(d*Step)*time.Second)), now, -1); ok {
			t.Errorf("the code of step %+d was taken", d)
		}
	}
	// Another key's code.
	other := Seed([]byte("abcdefghijabcdefghij"))
	if _, ok := Check(rfcSeed, Code(other, now), now, -1); ok {
		t.Error("another key's code was taken")
	}
}

// Anything but six ASCII digits is refused before any code is made.
func TestCheckRefusesWhatIsNotACode(t *testing.T) {
	now := time.Unix(1_800_000_015, 0)
	code := Code(rfcSeed, now)
	for _, typed := range []string{
		"", "12345", "1234567", code + " ", " " + code, code[:5] + "a", "٣٣٣٣٣٣", "１２３４５６", code + "\x00", "-12345", "+12345",
	} {
		if _, ok := Check(rfcSeed, typed, now, -1); ok {
			t.Errorf("%q was taken", typed)
		}
	}
	// Before the first whole step there is no step before it.
	if _, ok := Check(rfcSeed, Code(rfcSeed, time.Unix(10, 0)), time.Unix(10, 0), -1); ok {
		t.Error("a code was taken in the first step after 1970")
	}
}

func TestSeedsAreReadOnlyAsTextWritesThem(t *testing.T) {
	s, err := NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	if s == (Seed{}) {
		t.Fatal("a new key is all zeros")
	}
	if t2, _ := NewSeed(); t2 == s {
		t.Fatal("two new keys are alike")
	}
	text := s.Text()
	if len(text) != 32 || strings.ToUpper(text) != text {
		t.Fatalf("the key's text: %q", text)
	}
	back, err := ParseSeed(text)
	if err != nil || back != s {
		t.Fatalf("the key did not read back: %v", err)
	}
	for _, bad := range []string{
		"", strings.ToLower(text), text + "=", text[:31], text + "A", text[:16] + " " + text[16:], text[:31] + "1", text[:31] + "8",
	} {
		if _, err := ParseSeed(bad); err == nil {
			t.Errorf("%q was read as a key", bad)
		}
	}
}

func TestTheKeyURIIsWhatAppsScan(t *testing.T) {
	got := URI(rfcSeed, "Leyla@gate.example.org")
	want := "otpauth://totp/Borte:Leyla@gate.example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Borte"
	if got != want {
		t.Fatalf("URI:\n%s\nwant\n%s", got, want)
	}
	// The label's one colon is the issuer's: one in the account is escaped,
	// as are spaces and anything that would end the label.
	if got := URI(rfcSeed, "a:b c/d?e#f"); !strings.HasPrefix(got, "otpauth://totp/Borte:a%3Ab%20c%2Fd%3Fe%23f?secret=") {
		t.Fatalf("an account with a colon: %s", got)
	}
}

func TestSecretsNeverPrint(t *testing.T) {
	codes, err := NewRecovery()
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
		for _, v := range []any{rfcSeed, codes, &codes} {
			out := fmt.Sprintf(verb, v)
			if strings.Contains(out, "GEZDG") || strings.Contains(out, "3132") || strings.Contains(out, "49") || strings.Contains(out, codes[0]) {
				t.Errorf("%s printed a secret: %s", verb, out)
			}
		}
	}
}

func TestRecoveryCodesAreRandomLettersReadBackAsTyped(t *testing.T) {
	seen := map[byte]bool{}
	for range 50 {
		codes, err := NewRecovery()
		if err != nil {
			t.Fatal(err)
		}
		if len(codes) != RecoveryCodes {
			t.Fatalf("%d codes", len(codes))
		}
		for i, c := range codes {
			if len(c) != 14 || c[4] != '-' || c[9] != '-' {
				t.Fatalf("not three groups of four: %q", c)
			}
			for j := range i {
				if codes[j] == c {
					t.Fatalf("two codes alike: %q", c)
				}
			}
			letters, ok := ParseRecovery(c)
			if !ok || letters != strings.ReplaceAll(c, "-", "") {
				t.Fatalf("%q read back as %q, %v", c, letters, ok)
			}
			for k := range len(letters) {
				seen[letters[k]] = true
			}
			// As people type it.
			for _, typed := range []string{strings.ToLower(c), letters, strings.ReplaceAll(c, "-", " "), strings.ToLower(letters)} {
				if back, ok := ParseRecovery(typed); !ok || back != letters {
					t.Fatalf("%q read back as %q, %v", typed, back, ok)
				}
			}
		}
	}
	// 6,000 letters drawn: every one of the 32 shows, and no other.
	if len(seen) != len(recoveryAlphabet) {
		t.Fatalf("only %d letters of %d were drawn", len(seen), len(recoveryAlphabet))
	}
	for c := range seen {
		if strings.IndexByte(recoveryAlphabet, c) < 0 {
			t.Fatalf("%q is not in the alphabet", c)
		}
	}
}

func TestRecoveryRefusesWhatIsNotACode(t *testing.T) {
	for _, typed := range []string{
		"", "7KQ4-M2XD-P9T", "7KQ4-M2XD-P9TAA", "7KQ4-M2XD-P9T0", "7KQ4-M2XD-P9T1", "7KQ4-M2XD-P9TO", "7KQ4-M2XD-P9TI",
		"7kq4-m2xd-p9ti", "7KQ4_M2XD_P9TA", "7KQ4.M2XD.P9TA", "7KQ4-M2XD-P9TÄ", "7KQ4\tM2XD\tP9TA", "7KQ4-M2XD-P9TA\n",
		"------------------------7KQ4M2XDP9TA", strings.Repeat(" ", 30) + "7KQ4M2XDP9TA",
	} {
		if got, ok := ParseRecovery(typed); ok {
			t.Errorf("%q was read as %q", typed, got)
		}
	}
}

func FuzzParseRecovery(f *testing.F) {
	for _, s := range []string{"7KQ4-M2XD-P9TA", "7kq4 m2xd p9ta", "", "OOOO-OOOO-OOOO", "7KQ4M2XDP9TA-"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		letters, ok := ParseRecovery(typed)
		if !ok {
			return
		}
		if len(letters) != RecoveryLength {
			t.Fatalf("%q read as %q", typed, letters)
		}
		for i := range len(letters) {
			if strings.IndexByte(recoveryAlphabet, letters[i]) < 0 {
				t.Fatalf("%q read as %q", typed, letters)
			}
		}
		if again, ok := ParseRecovery(letters); !ok || again != letters {
			t.Fatalf("%q does not read back", letters)
		}
	})
}

func FuzzCheckTakesOnlySixDigits(f *testing.F) {
	now := time.Unix(1_800_000_015, 0)
	for _, s := range []string{Code(rfcSeed, now), "000000", "12345a", "١٢٣٤٥٦"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		if _, ok := Check(rfcSeed, typed, now, -1); !ok {
			return
		}
		if len(typed) != Digits || strings.Trim(typed, "0123456789") != "" {
			t.Fatalf("%q was taken", typed)
		}
	})
}

func TestSetupCodesAreRandomLettersReadBackAsTyped(t *testing.T) {
	seen := map[byte]bool{}
	alike := map[Setup]bool{}
	for range 1000 {
		s, err := NewSetup()
		if err != nil {
			t.Fatal(err)
		}
		c := string(s)
		if len(c) != 11 || c[5] != ' ' {
			t.Fatalf("not two groups of five: %q", c)
		}
		if !strings.ContainsAny(c, "23456789") || logsafe.Clean(c) != logsafe.Withheld {
			t.Fatalf("the log filter would not withhold %q", c)
		}
		if alike[s] {
			t.Fatalf("two codes alike: %q", c)
		}
		alike[s] = true
		letters, ok := ParseSetup(c)
		if !ok || letters != strings.ReplaceAll(c, " ", "") {
			t.Fatalf("%q read back as %q, %v", c, letters, ok)
		}
		for k := range len(letters) {
			seen[letters[k]] = true
		}
		for _, typed := range []string{strings.ToLower(c), letters, strings.ReplaceAll(c, " ", "-"), " " + c + " ", c[:2] + " " + c[2:]} {
			if back, ok := ParseSetup(typed); !ok || back != letters {
				t.Fatalf("%q read back as %q, %v", typed, back, ok)
			}
		}
		// A setup code is not a recovery code, nor the other way round.
		if _, ok := ParseRecovery(c); ok {
			t.Fatalf("%q read as a recovery code", c)
		}
	}
	if len(seen) != len(recoveryAlphabet) {
		t.Fatalf("only %d letters of %d were drawn", len(seen), len(recoveryAlphabet))
	}
	for c := range seen {
		if strings.IndexByte(recoveryAlphabet, c) < 0 {
			t.Fatalf("%q is not in the alphabet", c)
		}
	}
	codes, err := NewRecovery()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ParseSetup(codes[0]); ok {
		t.Fatalf("a recovery code read as a setup code")
	}
	// It never prints.
	s, _ := NewSetup()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		for _, v := range []any{s, &s} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, string(s)[:5]) || strings.Contains(out, fmt.Sprintf("%x", string(s)[:5])) {
				t.Errorf("%s printed a setup code: %s", verb, out)
			}
		}
	}
}

func TestSetupRefusesWhatIsNotACode(t *testing.T) {
	for _, typed := range []string{
		"", "K7QFM 2XR9", "K7QFM 2XR9PA", "K7QFM 2XR90", "K7QFM 2XR91", "K7QFM 2XR9O", "K7QFM 2XR9I", "k7qfm 2xr9i",
		"K7QFM_2XR9P", "K7QFM.2XR9P", "K7QFM 2XR9Ä", "K7QFM\t2XR9P", "K7QFM 2XR9P\n", "K7QFM\x002XR9P",
		"-----------K7QFM2XR9P", strings.Repeat(" ", 11) + "K7QFM2XR9P",
	} {
		if got, ok := ParseSetup(typed); ok {
			t.Errorf("%q was read as %q", typed, got)
		}
	}
}

func FuzzParseSetup(f *testing.F) {
	for _, s := range []string{"K7QFM 2XR9P", "k7qfm-2xr9p", "", "OOOOO OOOOO", "K7QFM2XR9P-"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		letters, ok := ParseSetup(typed)
		if !ok {
			return
		}
		if len(letters) != SetupLength {
			t.Fatalf("%q read as %q", typed, letters)
		}
		for i := range len(letters) {
			if strings.IndexByte(recoveryAlphabet, letters[i]) < 0 {
				t.Fatalf("%q read as %q", typed, letters)
			}
		}
		if again, ok := ParseSetup(letters); !ok || again != letters {
			t.Fatalf("%q does not read back", letters)
		}
	})
}
