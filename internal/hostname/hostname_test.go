package hostname

import (
	"strings"
	"testing"
)

func TestValidRecordTakesUnderscoresAndNothingElseMore(t *testing.T) {
	for n, ok := range map[string]bool{
		"_acme-challenge.gate.example.org":    true,
		"gate.acme.dedyn.io":                  true,
		"_a._acme-challenge.example.org":      true,
		"10.77.0.2":                           true, // a record name, not a host to reach
		"gate":                                false,
		"_acme-challenge.gate.example.org.":   false,
		"_ACME-challenge.gate.example.org":    false,
		"-x.example.org":                      false,
		"x-.example.org":                      false,
		"x..example.org":                      false,
		"*.example.org":                       false,
		"x y.example.org":                     false,
		"x\x00.example.org":                   false,
		"x/../example.org":                    false,
		"x%2f.example.org":                    false,
		"":                                    false,
		strings.Repeat("a", 64) + ".org":      false,
		strings.Repeat("_bc.", 62) + "org":    true,
		strings.Repeat("abcd.", 51) + "org":   false,
		"_acme-challenge.gäte.example.org":    false,
		"_acme-challenge.gate.example.org:53": false,
	} {
		if ValidRecord(n) != ok {
			t.Errorf("ValidRecord(%q) = %v", n, !ok)
		}
	}
	// The pages' name keeps its own, narrower rule.
	for _, n := range []string{"_acme-challenge.example.org", "10.77.0.2"} {
		if Valid(n) {
			t.Errorf("Valid(%q) = true", n)
		}
	}
}

func TestUnderFindsTheNameInsideAZoneOnALabelBoundary(t *testing.T) {
	for _, c := range []struct {
		name, zone, sub string
		ok              bool
	}{
		{"_acme-challenge.gate.example.org", "example.org", "_acme-challenge.gate", true},
		{"gate.acme.dedyn.io", "acme.dedyn.io", "gate", true},
		{"acme.dedyn.io", "acme.dedyn.io", "", true},
		{"_acme-challenge.badexample.org", "example.org", "", false},
		{"example.org", "_acme-challenge.example.org", "", false},
		{".example.org", "example.org", "", false},
		{"other.org", "example.org", "", false},
	} {
		sub, ok := Under(c.name, c.zone)
		if sub != c.sub || ok != c.ok {
			t.Errorf("Under(%q, %q) = %q, %v", c.name, c.zone, sub, ok)
		}
	}
}
