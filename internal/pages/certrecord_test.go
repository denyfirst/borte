package pages

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/issuer"
)

// recordUntil is when what handShown returns is over.
var recordUntil = time.Date(2027, 1, 22, 9, 0, 0, 0, time.UTC)

// handShown is the record of the pages' certificate, or of the web places' when
// n is 1, as Borte shows it, and as it was last seen.
func handShown(n int, seen issuer.Seen) issuer.Hand {
	h := issuer.Hand{At: issuer.Place{Name: "_acme-challenge.gate.example.org", Zone: "example.org"}, Servers: []string{"ns1.example.net", "ns2.example.net"},
		Value: strings.Repeat([]string{"a", "b"}[n], 43), Until: recordUntil.Add(time.Duration(n) * 24 * time.Hour), Seen: seen}
	if seen == issuer.SeenNeedless {
		h.Value = ""
	}
	return h
}

var tags = regexp.MustCompile(`<svg.*?</svg>|<[^>]*>`)

// TestTheRecordsCardSaysWhatToWrite: with each part to copy beside its button,
// and how far it has come once somebody looked.
func TestTheRecordsCardSaysWhatToWrite(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	looked := l.now.Add(-time.Minute)
	const (
		where    = "Where the DNS of example.org is kept, at ns1.example.net and ns2.example.net."
		one, two = "_acme-challenge.gate Copy the name", " Copy the value"
		hosts    = " With some DNS hosts a change takes a few minutes, with a few up to an hour. Borte looked at "
		closes   = "You can close this page: Borte looks every ten minutes too, and goes on once it is there. This value holds until 22 January 2027. After that, Borte shows a new one."
	)
	a, b := strings.Repeat("a", 43), strings.Repeat("b", 43)
	pages := func(seen issuer.Seen, edit ...func(*Cert)) *Cert {
		c := &Cert{Leaf: leafFrom(t, letsEncrypt, []string{name}, l.now.Add(13*day), nil), Ours: true, Orders: "Let's Encrypt", Hand: true, Next: l.now.Add(-day), Record: handShown(0, seen)}
		for _, e := range edit {
			e(c)
		}
		return c
	}
	places := func(seen issuer.Seen, edit ...func(*Cert)) *Cert {
		c := &Cert{Orders: "Let's Encrypt", Hand: true, Next: l.now, Record: handShown(1, seen)}
		for _, e := range edit {
			e(c)
		}
		return c
	}
	when := func(c *Cert) { c.Looked = looked }
	failed := func(after time.Duration) func(*Cert) {
		return func(c *Cert) { c.Failed, c.FailedAt, c.After = "no", l.now.Add(-time.Minute), l.now.Add(after) }
	}
	elsewhere := func(name, zone string) func(*Cert) {
		return func(c *Cert) { c.Record.At = issuer.Place{Name: name, Zone: zone} }
	}
	for what, tc := range map[string]struct {
		pages, places *Cert
		tone          string
		says, lacks   []string
	}{
		"the first": {pages(issuer.SeenNone), nil, "warn",
			[]string{"These pages Add this record " + where, "Type TXT Name " + one, "Value " + a + " Copy the value", "Look for it", closes}, []string{"Borte looked", "both", "Only its value", "There", "could not"}},
		"the next":               {pages(issuer.SeenOther), nil, "warn", []string{"These pages Change this record " + where + " Only its value is new.", "Look for it"}, []string{"Borte looked", "Another value"}},
		"one not there yet":      {pages(issuer.SeenNone, when), nil, "warn", []string{"It is not there yet." + hosts + utc(looked), "Look again"}, []string{"Look for it"}},
		"one with the old value": {pages(issuer.SeenOther, when), nil, "warn", []string{"Another value stands there." + hosts + utc(looked), "Look again"}, nil},
		"one on some servers":    {pages(issuer.SeenSome, when), nil, "warn", []string{"Write this record", "Some of the name servers have it, and others not yet. That takes a few minutes. Borte looked at " + utc(looked)}, []string{"There"}},
		"while borted looks": {pages(issuer.SeenOther, func(c *Cert) { c.Looking = true }), nil, "warn",
			[]string{"Looking…", a}, []string{"Look for it", "Look again"}},
		"one that could not be looked for": {pages(issuer.SeenOther, func(c *Cert) { c.LookFailed = "no <b>name server</b> answers" }), nil, "warn",
			[]string{"Borte could not look for it: no &lt;b&gt;name server&lt;/b&gt; answers.", "Look again"}, []string{"Borte looked at"}},
		"asked for early": {pages(issuer.SeenOther, func(c *Cert) {
			c.Leaf, c.Next = leafFrom(t, letsEncrypt, []string{name}, l.now.Add(60*day), nil), l.now.Add(46*day)
		}), nil, "wait",
			[]string{"Change this record"}, nil},
		"with days left": {pages(issuer.SeenOther, when, func(c *Cert) { c.Leaf = leafFrom(t, letsEncrypt, []string{name}, l.now.Add(3*day), nil) }), nil, "bad",
			[]string{"Another value stands there."}, nil},
		"one there": {pages(issuer.SeenAll, when), nil, "wait",
			[]string{"The record is there Borte gets the new certificate now. That takes about seven minutes, and you can close this page. Leave the record where it is: next time only its value changes."},
			[]string{a, "Look", "Borte looked"}},
		"one there, and its order running": {pages(issuer.SeenOther, func(c *Cert) { c.Running = "Waiting" }), nil, "wait", []string{"The record is there"}, []string{a, "Look"}},
		"one the CA does not ask for":      {pages(issuer.SeenNeedless), nil, "wait", []string{"No record is needed this time Borte gets the new certificate now.", "you can close this page."}, []string{"Leave the record"}},
		"one there, minutes after a failure": {pages(issuer.SeenAll, failed(14*time.Minute)), nil, "wait",
			[]string{"Borte gets the new certificate from " + utc(l.now.Add(14*time.Minute)) + " on, since the last try failed. You can close this page. Leave the record"}, []string{"seven minutes"}},
		"one there, and the wait over": {pages(issuer.SeenAll, func(c *Cert) { c.Failed, c.FailedAt, c.After = "no", l.now.Add(-time.Hour), l.now.Add(time.Minute) }), nil, "wait",
			[]string{"seven minutes"}, []string{"since the last try"}},
		"both": {pages(issuer.SeenOther), places(issuer.SeenOther), "warn",
			[]string{"These pages and the web places Write these two records " + where + " They take the place of what stands there. Both have the same name.",
				"Type TXT, both Name " + one, "Pages " + a + two + " for the pages", "Web places " + b + two + " for the web places", "Look for them",
				"goes on once both are there. These values hold until 22 January 2027. After that, Borte shows new ones."}, []string{"Value a"}},
		"both, one of them there": {pages(issuer.SeenAll, when), places(issuer.SeenOther, when), "warn",
			[]string{"One of them is there already.", "One of the two values is there, and the other not yet.", a + " There" + two, b + two, "Look again"}, []string{b + " There"}},
		"both there": {pages(issuer.SeenAll), places(issuer.SeenAll), "wait",
			[]string{"Both records are there Borte gets both certificates now, one after the other. That takes about ten minutes, and you can close this page. Leave the records where they are: next time only their values change."}, []string{a, b}},
		"both, which could not be looked for": {pages(issuer.SeenOther, func(c *Cert) { c.LookFailed = "no name server answers" }), places(issuer.SeenOther), "warn",
			[]string{"Borte could not look for them: no name server answers.", "Look again"}, nil},
		"both, the second of them there": {pages(issuer.SeenOther), places(issuer.SeenAll), "warn",
			[]string{"One of them is there already.", a + two, b + " There"}, []string{"Both records are there"}},
		"both, the pages' with days left": {pages(issuer.SeenOther, func(c *Cert) { c.Leaf = leafFrom(t, letsEncrypt, []string{name}, l.now.Add(3*day), nil) }), places(issuer.SeenOther), "bad",
			[]string{"Write these two records"}, nil},
		"both there, minutes after a failure of each": {pages(issuer.SeenAll, failed(14*time.Minute)), places(issuer.SeenAll, failed(5*time.Minute)), "wait",
			[]string{"Borte gets both certificates from " + utc(l.now.Add(14*time.Minute)) + " on, since the last try failed. You can close this page. Leave the records"}, nil},
		"both there, the web places' minutes after a failure": {pages(issuer.SeenAll), places(issuer.SeenAll, failed(14*time.Minute)), "wait",
			[]string{"Borte gets both certificates now, one after the other."}, []string{"since the last try"}},
		"both there, the web places' order running": {pages(issuer.SeenAll, failed(14*time.Minute)), places(issuer.SeenAll, func(c *Cert) { c.Running = "Waiting" }), "wait",
			[]string{"Borte gets both certificates now, one after the other."}, []string{"since the last try"}},
		"one there, and root's own order running": {pages(issuer.SeenAll, failed(14*time.Minute), func(c *Cert) { c.Running = "Waiting" }), nil, "wait",
			[]string{"Borte gets the new certificate now."}, []string{"since the last try"}},
		"both, the pages' order running": {pages(issuer.SeenOther, func(c *Cert) { c.Running = "Waiting" }), places(issuer.SeenOther), "warn",
			[]string{a + " There", b + two, "Look for them"}, []string{b + " There"}},
		"both, one the CA does not ask for": {pages(issuer.SeenNeedless), places(issuer.SeenNone), "warn",
			[]string{"Add this record", "Value " + b + two, "Look for it"}, []string{"both", "No record is needed"}},
		"the web places' alone": {pages(0, func(c *Cert) { c.Record, c.Next = issuer.Hand{}, l.now.Add(day) }), places(issuer.SeenNone), "warn",
			[]string{"The web places Add this record", "Value " + b}, []string{"These pages and"}},
		"a CNAME into a domain's own name": {pages(issuer.SeenNone, elsewhere("acme.example.net", "acme.example.net")), nil, "warn",
			[]string{"Where the DNS of acme.example.net is kept", "Name acme.example.net the domain itself, which some write @ Copy the name"}, nil},
		"a DNS that names no server": {pages(issuer.SeenNone, func(c *Cert) { c.Record.Servers = nil }), nil, "warn", []string{"Where the DNS of example.org is kept."}, nil},
	} {
		l.cert = func(*bolt.Tx) Cert { return *tc.pages }
		l.placesCert = nil
		if tc.places != nil {
			l.placesCert = func(*bolt.Tx) (Cert, bool) { return *tc.places, true }
		}
		l.serve()
		gate := l.page(token, "/gate")
		card := gate[strings.Index(gate, `<div class="card cert"`):]
		tone := card[:strings.Index(card, ">")]
		card = card[:strings.Index(card, "\n          </div>\n")]
		text := strings.Join(strings.Fields(tags.ReplaceAllString(card, " ")), " ")
		text = strings.NewReplacer(" .", ".", " ,", ",").Replace(text)
		if tone != `<div class="card cert" data-tone="`+tc.tone+`"` {
			t.Errorf("%s: %s", what, tone)
		}
		for _, s := range tc.says {
			if !strings.Contains(text, s) {
				t.Errorf("%s: the card lacks %q:\n%s", what, s, text)
			}
		}
		for _, s := range tc.lacks {
			if strings.Contains(text, s) {
				t.Errorf("%s: the card says %q:\n%s", what, s, text)
			}
		}
		// It looks anew every two seconds while something is on its way, and not
		// for a quarter of an hour.
		if running := strings.Contains(card, "data-running"); running != (strings.Contains(text, "Looking…") || strings.Contains(text, " now, one after") || strings.Contains(text, " now. That takes")) {
			t.Errorf("%s: the page looks anew at once: %v", what, running)
		}
	}
}

// TestRecordsForTwoDomainsHaveACardEach: the DNS changed after one was shown.
func TestRecordsForTwoDomainsHaveACardEach(t *testing.T) {
	now := recordUntil.Add(-day)
	moved := handShown(1, issuer.SeenNone)
	moved.At = issuer.Place{Name: "gate.acme.example.net", Zone: "acme.example.net"}
	got := recordsOf([]*certView{{Cert: Cert{Hand: true, Record: handShown(0, issuer.SeenNone)}}, {Cert: Cert{Places: true, Hand: true, Record: moved}}}, now)
	if len(got) != 2 || got[0].Name != "_acme-challenge.gate" || got[1].Name != "gate" || got[0].Whose != "These pages" || got[1].Whose != "The web places" {
		t.Errorf("%+v", got)
	}
}

// TestOneButtonAsksForBothRecords: on the first card that needs one. While an
// order runs there is none.
func TestOneButtonAsksForBothRecords(t *testing.T) {
	now := recordUntil
	due := Cert{Hand: true, Leaf: leafFrom(t, letsEncrypt, []string{name}, now.Add(13*day), nil), Next: now}
	none := Cert{Places: true, Hand: true}
	with := func(c Cert, edit func(*Cert)) Cert { edit(&c); return c }
	later := with(due, func(c *Cert) { c.Next = now.Add(day) })
	for what, tc := range map[string]struct {
		pages, places Cert
		want          string // of each card: button, beside, or -
	}{
		"both need one":                        {due, none, "button beside"},
		"the web places' alone":                {later, none, "- button"},
		"the pages' alone":                     {due, with(later, func(c *Cert) { c.Places = true }), "button -"},
		"neither":                              {later, with(later, func(c *Cert) { c.Places = true }), "- -"},
		"the pages' waits for the record":      {with(due, func(c *Cert) { c.Record = handShown(0, issuer.SeenNone) }), none, "- button"},
		"the pages' order runs":                {with(due, func(c *Cert) { c.Running = "Waiting" }), none, "- -"},
		"borte-proxy has not said which":       {later, with(none, func(c *Cert) { c.Unheard = true }), "- -"},
		"borte-proxy does not answer":          {later, with(none, func(c *Cert) { c.Failed = "silent" }), "- -"},
		"a failure, with time left":            {with(later, func(c *Cert) { c.Failed, c.FailedAt = "no", now }), none, "button beside"},
		"the web places' waits for the pages'": {later, with(later, func(c *Cert) { c.Places, c.WaitsForPages, c.Failed, c.FailedAt = true, true, "no account", now }), "- -"},
		"renewed by itself":                    {with(due, func(c *Cert) { c.Hand, c.Failed, c.FailedAt = false, "no", now }), with(none, func(c *Cert) { c.Hand = false }), "- -"},
	} {
		cards := []*certView{{Cert: tc.pages}, {Cert: tc.places}}
		recordsOf(cards, now)
		var got []string
		for _, v := range cards {
			got = append(got, map[[2]bool]string{{true, false}: "button", {false, true}: "beside", {false, false}: "-"}[[2]bool{v.Show, v.Beside}])
		}
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s: %q, not %q", what, s, tc.want)
		}
	}
}

// TestAskingForARecordIsRecorded: with who asked, before the CA hears of it. A
// refusal is said as Renew now's are, and a body that is not an empty object
// reaches nothing.
func TestAskingForARecordIsRecorded(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	ask := func(body string) (int, reply) {
		t.Helper()
		w := l.change(token, csrf, "/api/certificate/record", body)
		return w.Code, said(t, w)
	}
	records := len(l.all())
	if code, r := ask(`{}`); code != http.StatusConflict || r != (reply{Say: sayRenewOff}) {
		t.Errorf("with no renewer: %d %+v", code, r)
	}
	asked := 0
	var refuse error
	l.askRecord = func(record func() error) error {
		if asked++; refuse != nil {
			return refuse
		}
		return record()
	}
	l.serve()
	for _, body := range []string{``, `[]`, `null`, `{"which":"pages"}`, `{} {}`} {
		if code, r := ask(body); code != http.StatusBadRequest || r.Say != sayRead {
			t.Errorf("%q: %d %+v", body, code, r)
		}
	}
	if asked != 0 {
		t.Fatalf("a malformed body reached borted %d times", asked)
	}
	for err, want := range map[error]string{
		ErrRecordEarly:       "No record is due now. The card says from when the next one is.",
		ErrRenewRunning:      sayRenewRunning,
		ErrRenewOff:          sayRenewOff,
		errors.New("closed"): sayFailed,
	} {
		refuse = err
		if code, r := ask(`{}`); r != (reply{Say: want}) || (code == http.StatusInternalServerError) != (want == sayFailed) {
			t.Errorf("%v: %d %+v", err, code, r)
		}
	}
	if got := len(l.all()); got != records {
		t.Fatalf("refusals wrote %d records", got-records)
	}
	refuse = nil
	if code, r := ask(`{}`); code != http.StatusOK || r != (reply{}) {
		t.Fatalf("%d %+v", code, r)
	}
	all := l.all()
	if got := all[len(all)-1]; len(all) != records+1 || got.Actor != "Leyla Aliyeva" || got.Device != leylaAt || got.Action != "certificate-record" ||
		got.Outcome != audit.Done || got.Say != "Leyla Aliyeva asked for the DNS record of the next certificate." {
		t.Errorf("the record: %+v", got)
	}
}

// utc is a time of day as the page is served with it, before the browser says
// it in its own zone.
func utc(t time.Time) string { return t.UTC().Format("15:04 UTC") }
