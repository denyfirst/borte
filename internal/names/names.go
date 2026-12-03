// Package names holds the one rule for what people call things in Borte:
// admins and places now, people and groups later. A name reaches the audit
// log, the pages and root's terminal, so it is one plain line that the log
// filter cannot mistake for a secret.
package names

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/logsafe"
)

// Max is the longest name, in bytes.
const Max = 64

// Valid reports whether name can be one: 1 to Max bytes of UTF-8 on one
// line, no control or format character, no space at either end, and
// nothing the log filter would take for a secret.
func Valid(name string) bool {
	if name == "" || len(name) > Max || !utf8.ValidString(name) || strings.TrimSpace(name) != name || logsafe.Secret(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// Same reports whether two names are one name to a reader: equal in any
// case. Names of one kind are unique by it.
func Same(a, b string) bool { return strings.EqualFold(a, b) }
