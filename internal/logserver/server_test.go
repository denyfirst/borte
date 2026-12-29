package logserver

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/appcert"
)

const theSum = "3a2e0000000000000000000000000000000000000000000000000000000000ff"

// A log server is one word in borte-log's unit, and reads back as it was. The
// words are written out by hand: a gate keeps its own over an upgrade.
func TestAServerIsOneWordAndReadsBack(t *testing.T) {
	for want, s := range map[string]Server{
		"10.20.0.9:6514,logs.example.org,name,*.example.org": {At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org",
			Cert: appcert.Cert{Name: "*.example.org"}},
		"[2001:db8::9]:7000,2001:db8::9,sha256," + theSum + ",1830000000": {At: netip.MustParseAddrPort("[2001:db8::9]:7000"), Name: "2001:db8::9",
			Cert: appcert.Cert{SHA256: [32]byte{0: 0x3a, 1: 0x2e, 31: 0xff}, Until: 1830000000}},
	} {
		if got := s.String(); got != want {
			t.Errorf("%q\nwant %q", got, want)
		}
		if got, err := ParseServer(want); err != nil || got != s {
			t.Errorf("%q reads as %+v (%v)", want, got, err)
		}
	}
	// What the certificate says of itself is shown to root once and not kept.
	s := Server{At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org",
		Cert: appcert.Cert{SHA256: sha256.Sum256([]byte("one")), For: "logs", By: "Our own", Until: 1830000000}}
	want := s
	want.Cert.For, want.Cert.By = "", ""
	if got, err := ParseServer(s.String()); err != nil || got != want {
		t.Errorf("%+v (%v)", got, err)
	}
}

// Root types it back into sudo borte audit --to as it is shown.
func TestAServerIsNamedAsRootTypesIt(t *testing.T) {
	for want, s := range map[string]Server{
		"logs.example.org":      {At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org"},
		"logs.example.org:7000": {At: netip.MustParseAddrPort("10.20.0.9:7000"), Name: "logs.example.org"},
		"10.20.0.9":             {At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "10.20.0.9"},
		"10.20.0.9:7000":        {At: netip.MustParseAddrPort("10.20.0.9:7000"), Name: "10.20.0.9"},
		"2001:db8::9":           {At: netip.MustParseAddrPort("[2001:db8::9]:6514"), Name: "2001:db8::9"},
		"[2001:db8::9]:7000":    {At: netip.MustParseAddrPort("[2001:db8::9]:7000"), Name: "2001:db8::9"},
	} {
		if got := s.Host(); got != want {
			t.Errorf("%s is named %q, not %q", s.At, got, want)
		}
	}
}

func TestWhatNamesNoServerIsRefused(t *testing.T) {
	const byName, bySum = "10.20.0.9:6514,logs.example.org,name,logs.example.org", "10.20.0.9:6514,logs.example.org,sha256," + theSum + ",1830000000"
	for _, good := range []string{byName, bySum} {
		if _, err := ParseServer(good); err != nil {
			t.Fatal(err)
		}
	}
	swap := func(whole, from, to string) string { return strings.Replace(whole, from, to, 1) }
	for name, text := range map[string]string{
		"nothing":                   "",
		"an address alone":          "10.20.0.9:6514",
		"no certificate":            "10.20.0.9:6514,logs.example.org,name,",
		"a certificate of any kind": swap(byName, "name,logs.example.org", "any,logs.example.org"),
		"no kind":                   "10.20.0.9:6514,logs.example.org,,",
		"no port":                   swap(byName, ":6514", ""),
		"port 0":                    swap(byName, ":6514", ":0"),
		"a port with a zero":        swap(byName, ":6514", ":06514"),
		"a name for its address":    swap(byName, "10.20.0.9", "logs.example.org"),
		"every address":             swap(byName, "10.20.0.9", "0.0.0.0"),
		"every IPv6 address":        swap(byName, "10.20.0.9", "[::]"),
		"many addresses":            swap(byName, "10.20.0.9", "224.0.0.9"),
		"an address of a link":      swap(byName, "10.20.0.9", "[fe80::9%eth0]"),
		"IPv4 written as IPv6":      swap(byName, "10.20.0.9", "[::ffff:10.20.0.9]"),
		"an address written long":   swap(byName, "10.20.0.9", "[2001:db8:0::9]"),
		"no name":                   swap(byName, "logs.example.org", ""),
		"another address as name":   swap(byName, "logs.example.org", "10.20.0.8"),
		"a name in capitals":        swap(byName, "logs.example.org", "Logs.example.org"),
		"a name with a space":       swap(byName, "logs.example.org", "logs.example.org x"),
		"a short sum":               swap(bySum, "3a2e", "3a"),
		"a sum in capitals":         swap(bySum, "3a2e", "3A2E"),
		"a sum that is none":        swap(bySum, "3a2e", "3a2g"),
		"a sum of zeros":            swap(bySum, theSum, strings.Repeat("0", 64)),
		"no end":                    swap(bySum, ",1830000000", ""),
		"an end that is none":       swap(bySum, "1830000000", "2027"+"-12-29"),
		"an end with a sign":        swap(bySum, "1830000000", "+1830000000"),
		"an end before time":        swap(bySum, "1830000000", "-1"),
		"a name with an end":        byName + ",1830000000",
		"one thing more":            bySum + ",1",
		"a line behind it":          byName + "\n",
		"a space before it":         " " + byName,
		"two servers":               byName + " " + byName,
	} {
		if s, err := ParseServer(text); !errors.Is(err, ErrServer) || s != (Server{}) {
			t.Errorf("%s: %q reads as %+v (%v)", name, text, s, err)
		}
	}
}

// FuzzParseServer holds, for any text: reading never panics, and what it takes
// is a server that is written as that text, in one word.
func FuzzParseServer(f *testing.F) {
	f.Add("10.20.0.9:6514,logs.example.org,name,*.example.org")
	f.Add("[2001:db8::9]:7000,2001:db8::9,sha256," + theSum + ",1830000000")
	f.Fuzz(func(t *testing.T, text string) {
		s, err := ParseServer(text)
		if err != nil {
			return
		}
		if !s.Valid() || s.String() != text || strings.ContainsAny(text, " \t\r\n\"'\\%$;#") {
			t.Fatalf("%q reads as %+v", text, s)
		}
	})
}

// The journal says of each end what it was, and none of them is another's.
func TestEveryResultHasItsOwnWords(t *testing.T) {
	seen := map[string]Result{}
	for r := range Result(255) {
		says := r.String()
		if (says != "") != r.Valid() {
			t.Errorf("result %d says %q", r, says)
		}
		if other, there := seen[says]; there && says != "" {
			t.Errorf("results %d and %d say the same", r, other)
		}
		seen[says] = r
		if r.Took() != (r == Arrived || r == Closed) {
			t.Errorf("result %d: the server took the records: %t", r, r.Took())
		}
	}
}
