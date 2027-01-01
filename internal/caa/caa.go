// Package caa reads CAA records as a certificate authority does (RFC 8659 and
// RFC 8657), so Borte can say before it orders a certificate whether the domain
// lets that order through, and which record does not.
//
// The rules are those Let's Encrypt applies, seen in its own source on 1
// January 2027: the records at the name itself or the closest name above it are
// the only ones that count, a record of issue or issuewild that cannot be read
// lets nobody in, and a critical property nobody knows stops everyone.
package caa

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Type is the CAA record's type number.
const Type = 257

// LetsEncrypt is the name Let's Encrypt goes by in a CAA record.
const LetsEncrypt = "letsencrypt.org"

// Method is how Borte proves its name.
const Method = "dns-01"

// Opens is the value that lets Let's Encrypt in for Borte, and only by
// [Method]: what a new gate needs, whose account is not made yet.
const Opens = LetsEncrypt + "; validationmethods=" + Method

// Bounds on one record. A longer one is refused.
const (
	maxTag   = 15
	MaxValue = 512
)

// ErrMalformed is a record that is not one.
var ErrMalformed = errors.New("caa: malformed record")

// Record is one CAA record.
type Record struct {
	Flags uint8  `json:"flags,omitempty"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

// Parse reads a record's data as DNS carries it.
func Parse(data []byte) (Record, error) {
	if len(data) < 2 {
		return Record{}, ErrMalformed
	}
	size, rest := int(data[1]), data[2:]
	if size > len(rest) {
		return Record{}, ErrMalformed
	}
	r := Record{Flags: data[0], Tag: string(rest[:size]), Value: string(rest[size:])}
	if !r.Valid() {
		return Record{}, ErrMalformed
	}
	return r, nil
}

// Valid reports whether r can be shown as it is: a tag of letters and digits,
// and a value of printable ASCII. Whoever runs the domain wrote it, and it is
// shown on root's terminal.
func (r Record) Valid() bool {
	return r.Tag != "" && len(r.Tag) <= maxTag && !strings.ContainsFunc(r.Tag, func(c rune) bool { return !alnum(c) }) &&
		len(r.Value) <= MaxValue && !strings.ContainsFunc(r.Value, func(c rune) bool { return c < ' ' || c > '~' })
}

func alnum(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// Account is the address of the one account at the CA that r lets in, or "".
func (r Record) Account() string {
	_, limits, _ := r.read() // a value that cannot be read has none
	if a := limits["accounturi"]; len(a) == 1 {
		return a[0]
	}
	return ""
}

// String is r as a zone file and a DNS host's page write it.
func (r Record) String() string {
	return fmt.Sprintf(`%d %s "%s"`, r.Flags, r.Tag, strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(r.Value))
}

// Asker is who asks for a certificate, and how they prove the name.
type Asker struct {
	// Account is the address of the account at the CA, or "" while there is
	// none: a record that names an account then names another's.
	Account string
	// Wildcard is set for a certificate of every name under the name.
	Wildcard bool
}

// Allows reports whether records, all those of the closest name that has any,
// let Let's Encrypt issue to a, who proves the name by [Method].
func Allows(records []Record, a Asker) bool {
	var issue, wild []Record
	for _, r := range records {
		switch strings.ToLower(r.Tag) {
		case "issue":
			issue = append(issue, r)
		case "issuewild":
			wild = append(wild, r)
		default:
			if r.stops() {
				return false
			}
		}
	}
	if a.Wildcard && len(wild) > 0 {
		issue = wild
	}
	return len(issue) == 0 || slices.ContainsFunc(issue, func(r Record) bool { return r.lets(a.Account) })
}

// stops reports whether r is a critical property no CA knows. The bit is 128,
// and 1 is taken for it too, since many have read the standard so.
func (r Record) stops() bool {
	switch strings.ToLower(r.Tag) {
	case "issue", "issuewild", "iodef", "issuemail", "issuevmc":
		return false
	}
	return r.Flags&(128|1) != 0
}

// lets reports whether r, of issue or issuewild, lets Let's Encrypt issue to
// account by [Method].
func (r Record) lets(account string) bool {
	who, limits, err := r.read()
	if err != nil || who != LetsEncrypt {
		return false
	}
	accounts, methods := limits["accounturi"], limits["validationmethods"]
	if len(accounts) > 1 || len(methods) > 1 {
		return false // nobody can be two accounts, and nobody knows what two lists mean
	}
	if len(accounts) == 1 && (account == "" || accounts[0] != account) {
		return false
	}
	return len(methods) == 0 || lists(methods[0])
}

// lists reports whether a list of methods holds [Method]. It is read from its
// start, and only as far as it is one.
func lists(methods string) bool {
	for m := range strings.SplitSeq(methods, ",") {
		switch {
		case m == Method:
			return true
		case m == "" || strings.ContainsFunc(m, func(c rune) bool { return !alnum(c) && c != '-' }):
			return false
		}
	}
	return false
}

// read splits r's value into the CA it names, "" for none, and the limits set
// on it.
func (r Record) read() (who string, limits map[string][]string, err error) {
	parts := strings.Split(r.Value, ";")
	who = strings.Trim(parts[0], " \t")
	if parts = parts[1:]; len(parts) == 1 && strings.Trim(parts[0], " \t") == "" {
		return who, nil, nil // a semicolon with nothing after it limits nothing
	}
	limits = make(map[string][]string)
	for _, p := range parts {
		tag, value, ok := strings.Cut(p, "=")
		tag, value = strings.Trim(tag, " \t"), strings.Trim(value, " \t")
		if !ok || !tagged(tag) || strings.ContainsFunc(value, func(c rune) bool { return c <= ' ' || c > '~' }) {
			return "", nil, ErrMalformed
		}
		limits[tag] = append(limits[tag], value)
	}
	return who, limits, nil
}

// tagged reports whether tag is letters and digits, with hyphens only between
// them.
func tagged(tag string) bool {
	return tag != "" && tag[0] != '-' && tag[len(tag)-1] != '-' &&
		!strings.ContainsFunc(tag, func(c rune) bool { return !alnum(c) && c != '-' })
}

// Mend is what a name's records have to be so that Let's Encrypt lets a gate
// in for its pages' name and for the names under it, whatever its account. Every
// record that is about something else stays as it is.
func Mend(records []Record) []Record {
	var kept []Record
	wild := false
	for _, r := range records {
		tag := strings.ToLower(r.Tag)
		if tag == "issue" || tag == "issuewild" {
			if who, _, err := r.read(); err != nil || who == LetsEncrypt || who == "" {
				continue
			}
			wild = wild || tag == "issuewild"
		} else if r.stops() {
			continue
		}
		kept = append(kept, r)
	}
	kept = append(kept, Record{Tag: "issue", Value: Opens})
	if wild {
		kept = append(kept, Record{Tag: "issuewild", Value: Opens})
	}
	return kept
}
