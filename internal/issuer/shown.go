package issuer

import "net/url"

// Bounds on the CA's words that borte-certd passes on to borted, and borted
// to root's terminal and the gate's page.
const (
	// MaxTerms bounds the subscriber agreement's address.
	MaxTerms = 1024
	// MaxAddress bounds an HTTPS address: the account's, the CA's directory.
	MaxAddress = 512
)

// ValidTerms reports whether terms can be shown to root: an absolute URL of
// 1 to MaxTerms printable ASCII characters and no space, so nothing in it
// can move a terminal's cursor or change its colours.
func ValidTerms(terms string) bool {
	if !printable(terms, MaxTerms) {
		return false
	}
	u, err := url.Parse(terms)
	return err == nil && u.Scheme != ""
}

// ValidAddress reports whether uri can be an account's address or a CA's
// directory: an HTTPS URL of 1 to MaxAddress printable ASCII characters,
// with a host and no user or fragment.
func ValidAddress(uri string) bool {
	if !printable(uri, MaxAddress) {
		return false
	}
	u, err := url.Parse(uri)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

// printable reports whether s holds 1 to max characters from '!' to '~'.
func printable(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := range len(s) {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}
