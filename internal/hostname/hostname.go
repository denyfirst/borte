// Package hostname holds the rules for DNS names the gate takes as its own:
// the pages' name root chooses at install, and the names of the records
// `borte-certd` follows and writes for a certificate.
//
// Both are plain DNS names in small letters, as browsers and DNS servers
// send them, with no trailing dot, so they are compared exactly.
package hostname

import "strings"

// MaxName is the longest name, in bytes, without the trailing dot.
const MaxName = 253

// Valid reports whether name can be the pages' name: a DNS name of at
// least two labels, in small letters, digits and hyphens, with no trailing
// dot, and not an address in disguise.
func Valid(name string) bool {
	if !labels(name, false) {
		return false
	}
	// A name of digits and dots alone is an address in disguise.
	return strings.ContainsFunc(name, func(r rune) bool { return r >= 'a' && r <= 'z' })
}

// ValidRecord reports whether name can own a record `borte-certd` follows
// or writes: Valid's rule, but labels may also hold underscores, as in
// _acme-challenge, and a name of digits alone is not refused.
func ValidRecord(name string) bool { return labels(name, true) }

// labels holds name to the shared rule: two labels or more, each of 1 to
// 63 bytes of small letters, digits and hyphens (and underscores when
// underscore is set), neither starting nor ending with a hyphen.
func labels(name string, underscore bool) bool {
	if len(name) > MaxName || !strings.Contains(name, ".") {
		return false
	}
	for l := range strings.SplitSeq(name, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.ContainsFunc(l, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || underscore && r == '_')
			}) {
			return false
		}
	}
	return true
}

// Under reports whether name is zone itself or a name inside it, and
// returns the part of name before zone: "" for zone itself, "_acme-challenge"
// for _acme-challenge.example.org in example.org.
func Under(name, zone string) (string, bool) {
	if name == zone {
		return "", true
	}
	sub, ok := strings.CutSuffix(name, "."+zone)
	if !ok || sub == "" {
		return "", false
	}
	return sub, true
}
