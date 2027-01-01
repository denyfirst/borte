package caa

import (
	"slices"
	"strings"
	"testing"
)

const mine, other = "https://acme-v02.api.letsencrypt.org/acme/acct/7", "https://acme-v02.api.letsencrypt.org/acme/acct/77"

func issue(v string) Record { return Record{Tag: "issue", Value: v} }
func wild(v string) Record  { return Record{Tag: "issuewild", Value: v} }

// TestALetsEncryptOrderIsLetThroughAsTheCAWould: each case is one Let's
// Encrypt's own source decides the same way.
func TestALetsEncryptOrderIsLetThroughAsTheCAWould(t *testing.T) {
	for name, tc := range map[string]struct {
		records      []Record
		plain, stars bool // for the name, and for every name under it
	}{
		"no records":                       {nil, true, true},
		"only a place to complain":         {[]Record{{Tag: "iodef", Value: "mailto:it@example.org"}}, true, true},
		"Let's Encrypt":                    {[]Record{issue("letsencrypt.org")}, true, true},
		"with a semicolon":                 {[]Record{issue("letsencrypt.org;")}, true, true},
		"with spaces":                      {[]Record{issue(" letsencrypt.org ; validationmethods = dns-01 ")}, true, true},
		"Borte's own value":                {[]Record{issue(Opens)}, true, true},
		"another CA":                       {[]Record{issue("ca.example.net")}, false, false},
		"another CA and Let's Encrypt":     {[]Record{issue("ca.example.net"), issue("letsencrypt.org")}, true, true},
		"nobody":                           {[]Record{issue(";")}, false, false},
		"an empty value":                   {[]Record{issue("")}, false, false},
		"a CA in capitals":                 {[]Record{issue("LetsEncrypt.org")}, false, false},
		"a tag in capitals":                {[]Record{{Tag: "ISSUE", Value: "ca.example.net"}}, false, false},
		"this account":                     {[]Record{issue("letsencrypt.org; accounturi=" + mine)}, true, true},
		"another account":                  {[]Record{issue("letsencrypt.org; accounturi=" + other)}, false, false},
		"another account, and anyone":      {[]Record{issue("letsencrypt.org; accounturi=" + other), issue("letsencrypt.org")}, true, true},
		"this account twice":               {[]Record{issue("letsencrypt.org; accounturi=" + mine + "; accounturi=" + mine)}, false, false},
		"this account by another method":   {[]Record{issue("letsencrypt.org; accounturi=" + mine + "; validationmethods=http-01")}, false, false},
		"by another method":                {[]Record{issue("letsencrypt.org; validationmethods=http-01")}, false, false},
		"by two methods":                   {[]Record{issue("letsencrypt.org; validationmethods=http-01,dns-01")}, true, true},
		"by a list that breaks before it":  {[]Record{issue("letsencrypt.org; validationmethods=http-01,,dns-01")}, false, false},
		"by a list that breaks after it":   {[]Record{issue("letsencrypt.org; validationmethods=dns-01,!")}, true, true},
		"by two lists":                     {[]Record{issue("letsencrypt.org; validationmethods=dns-01; validationmethods=dns-01")}, false, false},
		"by no method":                     {[]Record{issue("letsencrypt.org; validationmethods=")}, false, false},
		"a limit nobody knows":             {[]Record{issue("letsencrypt.org; colour=blue")}, true, true},
		"a limit that is none":             {[]Record{issue("letsencrypt.org; validationmethods")}, false, false},
		"a limit with a space in it":       {[]Record{issue("letsencrypt.org; colour=light blue")}, false, false},
		"a limit named with a hyphen":      {[]Record{issue("letsencrypt.org; -colour=blue")}, false, false},
		"a semicolon too many":             {[]Record{issue("letsencrypt.org; validationmethods=dns-01;")}, false, false},
		"names under it for nobody":        {[]Record{issue("letsencrypt.org"), wild(";")}, true, false},
		"names under it for Let's Encrypt": {[]Record{issue("ca.example.net"), wild("letsencrypt.org")}, false, true},
		"names under it alone":             {[]Record{wild("ca.example.net")}, true, false},
		"a critical one nobody knows":      {[]Record{issue("letsencrypt.org"), {Flags: 128, Tag: "future", Value: "x"}}, false, false},
		"critical by the other bit":        {[]Record{issue("letsencrypt.org"), {Flags: 1, Tag: "future", Value: "x"}}, false, false},
		"one nobody knows":                 {[]Record{issue("letsencrypt.org"), {Flags: 2, Tag: "future", Value: "x"}}, true, true},
		"a critical one that is known": {[]Record{{Flags: 128, Tag: "issue", Value: "letsencrypt.org"}, {Flags: 128, Tag: "iodef", Value: "x"},
			{Flags: 128, Tag: "issuemail", Value: ";"}, {Flags: 128, Tag: "issuevmc", Value: ";"}}, true, true},
	} {
		if got := Allows(tc.records, Asker{Account: mine}); got != tc.plain {
			t.Errorf("%s: the name: %v", name, got)
		}
		if got := Allows(tc.records, Asker{Account: mine, Wildcard: true}); got != tc.stars {
			t.Errorf("%s: the names under it: %v", name, got)
		}
	}
	// A gate that has no account yet is let in by no record that names one.
	for _, r := range []Record{issue("letsencrypt.org; accounturi=" + mine), issue("letsencrypt.org; accounturi=")} {
		if Allows([]Record{r}, Asker{}) {
			t.Errorf("without an account %s lets it in", r)
		}
	}
}

// TestMendKeepsWhatIsAboutSomethingElse: what root is told to write lets Borte
// in, and takes nothing from anybody else.
func TestMendKeepsWhatIsAboutSomethingElse(t *testing.T) {
	report, rival := Record{Tag: "iodef", Value: "mailto:it@example.org"}, issue("ca.example.net")
	for name, tc := range map[string]struct{ was, want []Record }{
		"nothing":                  {nil, []Record{issue(Opens)}},
		"another account's":        {[]Record{issue("letsencrypt.org; accounturi=" + other)}, []Record{issue(Opens)}},
		"nobody at all":            {[]Record{issue(";"), wild(";")}, []Record{issue(Opens)}},
		"one that cannot be read":  {[]Record{issue("letsencrypt.org; x")}, []Record{issue(Opens)}},
		"others beside it":         {[]Record{report, rival, issue("letsencrypt.org; validationmethods=http-01")}, []Record{report, rival, issue(Opens)}},
		"another's names under it": {[]Record{wild("ca.example.net")}, []Record{wild("ca.example.net"), issue(Opens), wild(Opens)}},
		"a critical one nobody knows": {[]Record{{Flags: 128, Tag: "future", Value: "x"}, {Tag: "future", Value: "y"}},
			[]Record{{Tag: "future", Value: "y"}, issue(Opens)}},
	} {
		if got := Mend(tc.was); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestARecordIsReadAsDNSCarriesIt(t *testing.T) {
	data := func(flags byte, tag, value string) []byte {
		return append(append([]byte{flags, byte(len(tag))}, tag...), value...)
	}
	for _, r := range []Record{issue("letsencrypt.org"), {Flags: 128, Tag: "iodef", Value: ""}, {Tag: "issue", Value: strings.Repeat("v", MaxValue)}} {
		if got, err := Parse(data(r.Flags, r.Tag, r.Value)); err != nil || got != r {
			t.Errorf("%+v is read as %+v (%v)", r, got, err)
		}
	}
	for name, b := range map[string][]byte{
		"nothing":                       {},
		"flags alone":                   {0},
		"no tag":                        data(0, "", "letsencrypt.org"),
		"a tag longer than all":         {0, 9, 'i', 's'},
		"a tag too long":                data(0, strings.Repeat("a", 16), "x"),
		"a tag of 254 bytes, all there": data(0, strings.Repeat("a", 254), "x"),
		"a tag of 255 bytes, all there": data(0, strings.Repeat("a", 255), "x"),
		"a tag with a space":            data(0, "is sue", "x"),
		"a value too long":              data(0, "issue", strings.Repeat("v", MaxValue+1)),
		"a value that moves a screen":   data(0, "issue", "\x1b[2J"),
		"a value with a new line":       data(0, "issue", "a\nb"),
		"a value not in ASCII":          data(0, "issue", "ə"),
	} {
		if got, err := Parse(b); err == nil {
			t.Errorf("%s is read as %+v", name, got)
		}
	}
	if got := (Record{Flags: 128, Tag: "issue", Value: `a"b\c`}).String(); got != `128 issue "a\"b\\c"` {
		t.Errorf("shown as %s", got)
	}
}

func FuzzCAARecord(f *testing.F) {
	f.Add([]byte("\x00\x05issueletsencrypt.org; validationmethods=dns-01"), []byte("\x80\x09issuewild;"), true)
	f.Add([]byte("\x01\x06futurex"), []byte("\x00\x05iodefmailto:it@example.org"), false)
	f.Fuzz(func(t *testing.T, a, b []byte, stars bool) {
		var records []Record
		for _, data := range [][]byte{a, b} {
			r, err := Parse(data)
			if err != nil {
				continue
			}
			if !r.Valid() || strings.ContainsFunc(r.String(), func(c rune) bool { return c < ' ' || c > '~' }) {
				t.Fatalf("%q is shown as %q", data, r)
			}
			records = append(records, r)
		}
		// What root is told to write lets Borte in, whoever it is by then.
		for _, account := range []string{"", mine} {
			if m := Mend(records); !Allows(m, Asker{Account: account, Wildcard: stars}) {
				t.Fatalf("%v, mended to %v, lets nobody in", records, m)
			}
		}
	})
}

func TestTheOneAccountARecordLetsIn(t *testing.T) {
	for v, want := range map[string]string{
		"letsencrypt.org; accounturi=" + mine:                           mine,
		"letsencrypt.org; validationmethods=dns-01; accounturi=" + mine: mine,
		"letsencrypt.org": "",
		"letsencrypt.org; accounturi=" + mine + "; accounturi=" + other:           "",
		"letsencrypt.org; accounturi=" + mine + "; and something else that is no": "",
	} {
		if got := issue(v).Account(); got != want {
			t.Errorf("%s: %q", v, got)
		}
	}
}
