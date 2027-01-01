package proxywire

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
)

var (
	yes    = issuer.Yes{Directory: "https://acme.example/directory", Terms: "https://acme.example/terms/2026"}
	public = appcert.Cert{Name: "git.example.org"}
	own    = appcert.Cert{SHA256: [32]byte{0xab, 1, 2}, For: "wiki.lab", By: "Lab CA", Until: 1893456000}
	other  = appcert.Cert{SHA256: [32]byte{0xcd, 9}, Until: 253402300799} // 9999-12-31, as some apps' own say
)

// wiki, git and plain are one place of each kind: held to its own
// certificate, held to a public one's name, and a plain http:// app.
func wiki() Place {
	return Place{Number: 0x1a2b3c4d, Label: "wiki", Name: "Wiki", Icon: "i-doc", App: netip.MustParseAddrPort("10.20.5.10:443"), TLS: true, Cert: own}
}

func git() Place {
	return Place{Number: 0x2b3c4d5e, Label: "git", Name: "Git — the lab's", Icon: "i-git", App: netip.MustParseAddrPort("[fd20:1::5]:8443"), TLS: true, Cert: public}
}

func plain() Place {
	return Place{Number: 0x3c4d5e6f, Label: "grafana-2", Name: "Grafana", Icon: "i-places", App: netip.MustParseAddrPort("10.20.5.11:3000")}
}

// table makes n valid places, by number, each with its own label.
func table(n int) []Place {
	out := make([]Place, n)
	for i := range out {
		p := wiki()
		p.Number, p.Label, p.Name = uint32(i+1)*7, fmt.Sprintf("place-%d", i), fmt.Sprintf("Place %d", i)
		out[i] = p
	}
	return out
}

func samples() []Request {
	stopped := wiki()
	stopped.Stopped = true
	return []Request{
		{Verb: Table, Table: 1, Parts: 1, Places: []Place{wiki(), git(), plain()}},
		{Verb: Table, Table: 7, Parts: 1},
		{Verb: Table, Table: 1 << 40, Part: 0, Parts: 2, Places: table(PerPart)},
		{Verb: Table, Table: 1 << 40, Part: 1, Parts: 2, Places: []Place{stopped}},
		{Verb: Wait},
		{Verb: Wait, Table: 12},
		{Verb: Look, App: netip.MustParseAddrPort("10.20.5.10:443"), Label: "wiki"},
		{Verb: Look, App: netip.MustParseAddrPort("[fd20:1::5]:8443"), Label: "a"},
		{Verb: Holds},
		{Verb: Order, Yes: yes},
		{Verb: Order, Yes: issuer.Yes{Directory: yes.Directory, Terms: yes.Terms, Hand: true}},
	}
}

func mustEncode(t *testing.T, r Request) []byte {
	t.Helper()
	b, err := Encode(r)
	if err != nil {
		t.Fatalf("Encode(%+v): %v", r, err)
	}
	return b
}

func TestRequestsRoundTripInOneForm(t *testing.T) {
	seen := map[Verb]bool{}
	for _, s := range samples() {
		b := mustEncode(t, s)
		got, err := Decode(b)
		if err != nil || !reflect.DeepEqual(got, s) {
			t.Fatalf("verb %d: Decode = %+v, %v; want %+v", s.Verb, got, err, s)
		}
		if again := mustEncode(t, got); !bytes.Equal(again, b) {
			t.Fatalf("verb %d: not one form", s.Verb)
		}
		seen[s.Verb] = true
	}
	for v := Table; v <= Order; v++ {
		if !seen[v] {
			t.Errorf("verb %d has no sample", v)
		}
	}
	// A whole part of the largest places still fits one message.
	big := table(PerPart)
	for i := range big {
		big[i].Label = strings.Repeat("x", MaxLabel-3) + fmt.Sprintf("%03d", i)
		big[i].Name = strings.Repeat("ш", 32)
		big[i].App = netip.MustParseAddrPort("[fd20:1::5]:8443")
		big[i].Cert = appcert.Cert{SHA256: [32]byte{1}, For: "wiki-and-documents-of-the-whole-lab-team.lab.example.org", By: strings.Repeat("ш", 32), Until: 1893456000}
	}
	if _, err := Encode(Request{Verb: Table, Table: 1, Parts: 1, Places: big}); err != nil {
		t.Fatalf("a part of the largest places: %v", err)
	}
}

func TestDecodeRefusesMalformedRequests(t *testing.T) {
	refuse := func(name string, b []byte) {
		t.Helper()
		if r, err := Decode(b); !errors.Is(err, ErrMalformed) || !reflect.DeepEqual(r, Request{}) {
			t.Errorf("%s: got %+v, %v; want refused", name, r, err)
		}
	}
	// Every sample cut short at every length, and with one byte too many.
	for _, s := range samples() {
		b := mustEncode(t, s)
		for n := range len(b) {
			refuse(fmt.Sprintf("verb %d cut to %d bytes", s.Verb, n), b[:n])
		}
		refuse(fmt.Sprintf("verb %d with a trailing byte", s.Verb), append(bytes.Clone(b), 0))
	}
	refuse("empty", nil)
	refuse("oversized", append([]byte{Version, byte(Holds)}, make([]byte, MaxMessage)...))
	refuse("wrong version", []byte{1, byte(Holds)})
	for _, v := range []byte{0, 6, 32, 255} {
		refuse(fmt.Sprintf("unknown verb %d", v), []byte{Version, v})
	}

	// A table's parts are cut as Split cuts them, and each place is one
	// borte-proxy can serve. Each case is written as Encode would, past its
	// checks, so Decode alone refuses it.
	write := func(table uint64, part, parts int, places ...Place) []byte {
		b := []byte{Version, byte(Table)}
		b = append(b, byte(table>>56), byte(table>>48), byte(table>>40), byte(table>>32), byte(table>>24), byte(table>>16), byte(table>>8), byte(table))
		b = append(b, byte(part), byte(parts), byte(len(places)))
		for _, p := range places {
			b = putPlace(b, p)
		}
		return b
	}
	if _, err := Decode(write(1, 0, 1, wiki())); err != nil {
		t.Fatalf("the writer itself: %v", err)
	}
	refuse("table 0", write(0, 0, 1, wiki()))
	refuse("no parts", write(1, 0, 0))
	refuse("part past the last", write(1, 1, 1, wiki()))
	refuse("too many parts", write(1, 0, MaxParts+1, table(PerPart)...))
	refuse("a part short of PerPart before the last", write(1, 0, 2, wiki()))
	refuse("an empty last part of two", write(1, 1, 2))
	refuse("more than PerPart", write(1, 0, 1, table(PerPart+1)...))
	refuse("places out of order", write(1, 0, 1, git(), wiki()))
	refuse("one number twice", write(1, 0, 1, wiki(), wiki()))
	twice := git()
	twice.Label = wiki().Label
	refuse("one label twice", write(1, 0, 1, wiki(), twice))
	bad := func(name string, change func(*Place)) {
		t.Helper()
		p := wiki()
		change(&p)
		refuse(name, write(1, 0, 1, p))
	}
	bad("number 0", func(p *Place) { p.Number = 0 })
	for _, l := range []string{"", "Wiki", "wiki.lab", "-wiki", "wiki-", "wi_ki", "wiki ", strings.Repeat("a", MaxLabel+1), "wïki"} {
		bad(fmt.Sprintf("label %q", l), func(p *Place) { p.Label = l })
	}
	for _, n := range []string{"", " Wiki", "Wiki\n", "Wi\u202eki", strings.Repeat("a", 65), "\xff"} {
		bad(fmt.Sprintf("name %q", n), func(p *Place) { p.Name = n })
	}
	for _, i := range []string{"", "i-lock", "i-doc ", "doc"} {
		bad(fmt.Sprintf("icon %q", i), func(p *Place) { p.Icon = i })
	}
	// An icon is its place in Icons: one past the last is none.
	icon := write(1, 0, 1, wiki())
	at := bytes.Index(icon, []byte("Wiki\x02")) + len("Wiki")
	icon[at] = byte(len(Icons))
	if r, err := Decode(icon); err != nil || r.Places[0].Icon != Icons[len(Icons)-1] {
		t.Errorf("the last icon: %+v, %v", r, err)
	}
	icon[at]++
	refuse("an icon past the last", icon)
	for _, a := range []string{"10.20.5.10:0", "127.0.0.1:443", "0.0.0.0:443", "[fe80::1]:443", "[::ffff:10.20.5.10]:443", "224.0.0.1:443"} {
		bad("app "+a, func(p *Place) { p.App = netip.MustParseAddrPort(a) })
	}
	bad("an HTTPS app held to nothing", func(p *Place) { p.Cert = appcert.Cert{} })
	bad("an HTTPS app held to a damaged name", func(p *Place) { p.Cert = appcert.Cert{Name: "*.*.example"} })

	bad("its own certificate with no SHA-256", func(p *Place) { p.Cert.SHA256 = [32]byte{} })
	bad("its own certificate with no end", func(p *Place) { p.Cert.Until = 0 })
	bad("its own certificate saying two lines", func(p *Place) { p.Cert.By = "Lab\nCA" })
	bad("a plain app held to a certificate", func(p *Place) { p.TLS = false })
	bad("a plain app stopped", func(p *Place) { *p = plain(); p.Stopped = true })
	// A plain place ends with its TLS flag, its certificate's kind and its
	// Stopped flag.
	flagAt := func(name string, offset int, v byte) {
		t.Helper()
		b := write(1, 0, 1, plain())
		b[len(b)-offset] = v
		refuse(name, b)
	}
	flagAt("Stopped 2", 1, 2)
	flagAt("cert kind 3", 2, 3)
	flagAt("TLS 2", 3, 2)

	// Look carries an address, its port and a label.
	look := func(b ...byte) []byte { return append([]byte{Version, byte(Look)}, b...) }
	if _, err := Decode(look(4, 10, 20, 5, 10, 1, 187, 4, 'w', 'i', 'k', 'i')); err != nil {
		t.Fatalf("Look as written here: %v", err)
	}
	refuse("Look at family 5", look(5, 10, 20, 5, 10, 1, 187, 4, 'w', 'i', 'k', 'i'))
	refuse("Look at port 0", look(4, 10, 20, 5, 10, 0, 0, 4, 'w', 'i', 'k', 'i'))
	refuse("Look at 127.20.5.10", look(4, 127, 20, 5, 10, 1, 187, 4, 'w', 'i', 'k', 'i'))
	refuse("Look under no label", look(4, 10, 20, 5, 10, 1, 187, 0))
	refuse("Look under a capital", look(4, 10, 20, 5, 10, 1, 187, 4, 'W', 'i', 'k', 'i'))
	refuse("Look under a dot", look(4, 10, 20, 5, 10, 1, 187, 4, 'w', '.', 'k', 'i'))
	refuse("Look under a label longer than it says", look(4, 10, 20, 5, 10, 1, 187, 5, 'w', 'i', 'k', 'i'))
	mapped := append([]byte{6}, netip.MustParseAddr("::ffff:10.20.5.10").AsSlice()...)
	refuse("Look at a mapped address", look(append(mapped, 1, 187, 4, 'w', 'i', 'k', 'i')...))

	// Order carries the CA's directory and its agreement.
	order := func(dir, terms string, hand ...byte) []byte {
		return append(putBytes(putBytes([]byte{Version, byte(Order)}, []byte(dir)), []byte(terms)), hand...)
	}
	if _, err := Decode(order(yes.Directory, yes.Terms, 0)); err != nil {
		t.Fatalf("Order as written here: %v", err)
	}
	refuse("Order with no CA", order("", yes.Terms, 0))
	refuse("Order with no agreement", order(yes.Directory, "", 0))
	refuse("Order at a plain http CA", order("http://acme.example/directory", yes.Terms, 0))
	refuse("Order in version 1's form", order(yes.Directory, yes.Terms))
	refuse("Order by hand twice over", order(yes.Directory, yes.Terms, 2))
}

func TestEncodeRefusesFieldsTheVerbDoesNotTake(t *testing.T) {
	app := netip.MustParseAddrPort("10.20.5.10:443")
	for name, r := range map[string]Request{
		"an unknown verb":           {Verb: 9},
		"Wait with places":          {Verb: Wait, Places: []Place{wiki()}},
		"Wait with parts":           {Verb: Wait, Parts: 1},
		"Wait with an app":          {Verb: Wait, App: app},
		"Holds with a table":        {Verb: Holds, Table: 1},
		"Holds with a yes":          {Verb: Holds, Yes: yes},
		"Look with a table":         {Verb: Look, App: app, Label: "wiki", Table: 1},
		"Look with a yes":           {Verb: Look, App: app, Label: "wiki", Yes: yes},
		"Look with no app":          {Verb: Look, Label: "wiki"},
		"Look with no label":        {Verb: Look, App: app},
		"Order with no yes":         {Verb: Order},
		"Order with an app":         {Verb: Order, Yes: yes, App: app},
		"Order with a label":        {Verb: Order, Yes: yes, Label: "wiki"},
		"Table with a label":        {Verb: Table, Table: 1, Parts: 1, Label: "wiki"},
		"Table with a yes":          {Verb: Table, Table: 1, Parts: 1, Yes: yes},
		"Table with no table":       {Verb: Table, Parts: 1},
		"Table of 33 in one part":   {Verb: Table, Table: 1, Parts: 1, Places: table(PerPart + 1)},
		"Table with a damaged one":  {Verb: Table, Table: 1, Parts: 1, Places: []Place{{Number: 1}}},
		"Table with a part of -1":   {Verb: Table, Table: 1, Part: -1, Parts: 1},
		"Table of nine parts":       {Verb: Table, Table: 1, Part: 8, Parts: 9, Places: []Place{wiki()}},
		"Order at an unusable yes":  {Verb: Order, Yes: issuer.Yes{Directory: yes.Directory}},
		"Look under a long label":   {Verb: Look, App: app, Label: strings.Repeat("a", MaxLabel+1)},
		"Look at a link address":    {Verb: Look, App: netip.MustParseAddrPort("[fe80::1]:443"), Label: "wiki"},
		"Look at port 0":            {Verb: Look, App: netip.MustParseAddrPort("10.20.5.10:0"), Label: "wiki"},
		"Table part with no places": {Verb: Table, Table: 1, Part: 1, Parts: 2},
		"Table with a public name with an end": {Verb: Table, Table: 1, Parts: 1, Places: []Place{func() Place {
			p := git()
			p.Cert.Until = 5
			return p
		}()}},
	} {
		if b, err := Encode(r); !errors.Is(err, ErrMalformed) || b != nil {
			t.Errorf("%s: encoded %x, %v", name, b, err)
		}
	}
}

func TestRepliesCarryOnlyWhatTheirVerbTakes(t *testing.T) {
	leaf := bytes.Repeat([]byte{0x30}, 900)
	stops := []Stop{{Number: 3, Shown: other}, {Number: 9, Shown: public}}
	good := []struct {
		verb Verb
		r    Reply
	}{
		{Table, Reply{Kind: KindServed, Table: 7}},
		{Table, Reply{Kind: KindServed}},
		{Wait, Reply{Kind: KindNews, Table: 7}},
		{Wait, Reply{Kind: KindNews, Table: 7, Stops: stops}},
		{Look, Reply{Kind: KindShown, Cert: own}},
		{Look, Reply{Kind: KindShown, Cert: public}},
		{Look, Reply{Kind: KindLookFailed, Why: NoAnswer}},
		{Look, Reply{Kind: KindLookFailed, Why: LookFailed}},
		{Holds, Reply{Kind: KindHeld, Leaf: leaf}},
		{Holds, Reply{Kind: KindHeld}},
		{Order, Reply{Kind: KindStage, Stage: issuer.StageRequest}},
		{Order, Reply{Kind: KindHeld, Leaf: leaf}},
		{Order, Reply{Kind: KindFailed, Fail: FailCA, Stage: issuer.StageFinish, Reason: issuer.ReasonTooSoon, Wait: 3 * time.Hour}},
		{Order, Reply{Kind: KindFailed, Fail: FailCertificate}},
		{Order, Reply{Kind: KindFailed, Fail: FailNoAnswer}},
	}
	for _, g := range good {
		b, err := EncodeReply(g.verb, g.r)
		if err != nil {
			t.Fatalf("EncodeReply(%d, %+v): %v", g.verb, g.r, err)
		}
		got, err := DecodeReply(g.verb, b)
		if err != nil || !reflect.DeepEqual(got, g.r) {
			t.Fatalf("DecodeReply(%d) = %+v, %v; want %+v", g.verb, got, err, g.r)
		}
		for n := range len(b) {
			if _, err := DecodeReply(g.verb, b[:n]); err == nil {
				t.Fatalf("verb %d: an answer cut to %d bytes was read", g.verb, n)
			}
		}
		if _, err := DecodeReply(g.verb, append(b, 0)); err == nil {
			t.Fatalf("verb %d: a trailing byte was read", g.verb)
		}
		// It reads as an answer only to the verbs that take its kind; an
		// order's answer always carries a leaf.
		for v := Table; v <= Order; v++ {
			want := v.Takes(g.r.Kind) && !(v == Order && g.r.Kind == KindHeld && g.r.Leaf == nil)
			if _, err := DecodeReply(v, b); (err == nil) != want {
				t.Fatalf("an answer to verb %d, read as one to %d: %v", g.verb, v, err)
			}
		}
	}
	unordered := []Stop{{Number: 9, Shown: own}, {Number: 3, Shown: own}}
	many := make([]Stop, MaxStops+1)
	for i := range many {
		many[i] = Stop{Number: uint32(i + 1), Shown: own}
	}
	for name, bad := range map[string]struct {
		verb Verb
		r    Reply
	}{
		"Served to a Wait":                 {Wait, Reply{Kind: KindServed}},
		"News to a Table":                  {Table, Reply{Kind: KindNews}},
		"a leaf to a Look":                 {Look, Reply{Kind: KindHeld, Leaf: leaf}},
		"a stage to Holds":                 {Holds, Reply{Kind: KindStage, Stage: issuer.StageRequest}},
		"no leaf for an order":             {Order, Reply{Kind: KindHeld}},
		"a leaf past MaxLeaf":              {Holds, Reply{Kind: KindHeld, Leaf: make([]byte, MaxLeaf+1)}},
		"a table on a Look's answer":       {Look, Reply{Kind: KindShown, Cert: own, Table: 1}},
		"stops on Served":                  {Table, Reply{Kind: KindServed, Stops: stops}},
		"stops out of order":               {Wait, Reply{Kind: KindNews, Stops: unordered}},
		"one stop twice":                   {Wait, Reply{Kind: KindNews, Stops: []Stop{stops[0], stops[0]}}},
		"a stop of place 0":                {Wait, Reply{Kind: KindNews, Stops: []Stop{{Shown: own}}}},
		"a stop showing nothing":           {Wait, Reply{Kind: KindNews, Stops: []Stop{{Number: 1}}}},
		"more stops than MaxStops":         {Wait, Reply{Kind: KindNews, Stops: many}},
		"a damaged certificate shown":      {Look, Reply{Kind: KindShown, Cert: appcert.Cert{SHA256: [32]byte{1}}}},
		"no certificate shown":             {Look, Reply{Kind: KindShown}},
		"a look failed for no reason":      {Look, Reply{Kind: KindLookFailed}},
		"a look failed for reason 4":       {Look, Reply{Kind: KindLookFailed, Why: 4}},
		"a stage past the last":            {Order, Reply{Kind: KindStage, Stage: issuer.StageFinish + 1}},
		"a CA failure with no reason":      {Order, Reply{Kind: KindFailed, Fail: FailCA, Stage: issuer.StageFinish}},
		"a CA failure with no stage":       {Order, Reply{Kind: KindFailed, Fail: FailCA, Reason: issuer.ReasonTooSoon}},
		"a wait past MaxWait":              {Order, Reply{Kind: KindFailed, Fail: FailCA, Stage: issuer.StageFinish, Reason: issuer.ReasonTooSoon, Wait: certwire.MaxWait + time.Second}},
		"a wait in part of a second":       {Order, Reply{Kind: KindFailed, Fail: FailCA, Stage: issuer.StageFinish, Reason: issuer.ReasonTooSoon, Wait: 1500 * time.Millisecond}},
		"a key failure with a stage":       {Order, Reply{Kind: KindFailed, Fail: FailKey, Stage: issuer.StageRequest}},
		"a keep failure with a wait":       {Order, Reply{Kind: KindFailed, Fail: FailKeep, Wait: time.Hour}},
		"a failure of no class":            {Order, Reply{Kind: KindFailed}},
		"a failure of class 7":             {Order, Reply{Kind: KindFailed, Fail: 7}},
		"a stage on a held leaf":           {Order, Reply{Kind: KindHeld, Leaf: leaf, Stage: issuer.StageRequest}},
		"a reason on a stage":              {Order, Reply{Kind: KindStage, Stage: issuer.StageRequest, Reason: issuer.ReasonTooSoon}},
		"a certificate with a failed look": {Look, Reply{Kind: KindLookFailed, Why: NoAnswer, Cert: own}},
		"an unknown kind":                  {Order, Reply{Kind: 8}},
	} {
		if b, err := EncodeReply(bad.verb, bad.r); !errors.Is(err, ErrMalformed) || b != nil {
			t.Errorf("%s: encoded %x, %v", name, b, err)
		}
	}
	if _, err := DecodeReply(Holds, []byte{1, byte(KindHeld), 0, 0}); !errors.Is(err, ErrMalformed) {
		t.Fatal("an answer of another version was read")
	}
	if _, err := DecodeReply(Order, []byte{Version, byte(KindHeld), 0, 0}); !errors.Is(err, ErrMalformed) {
		t.Fatal("an order's answer with no leaf was read")
	}
}

// A whole table is cut into the one set of parts each part's checks take,
// and taken back whole only as it was.
func TestATableIsCutIntoItsOneSetOfParts(t *testing.T) {
	for _, n := range []int{0, 1, PerPart - 1, PerPart, PerPart + 1, 3*PerPart + 5, MaxPlaces} {
		places := table(n)
		if !ValidTable(places) {
			t.Fatalf("%d places: not a valid table", n)
		}
		parts := Split(places)
		var back []Place
		for i, part := range parts {
			b := mustEncode(t, Request{Verb: Table, Table: 3, Part: i, Parts: len(parts), Places: part})
			r, err := Decode(b)
			if err != nil {
				t.Fatalf("%d places, part %d: %v", n, i, err)
			}
			back = append(back, r.Places...)
		}
		if len(back) != n || n > 0 && !reflect.DeepEqual(back, places) {
			t.Fatalf("%d places came back as %d", n, len(back))
		}
	}
	if Split(table(MaxPlaces)) == nil || len(Split(table(MaxPlaces))) != MaxParts {
		t.Fatal("the most places do not come in MaxParts parts")
	}
	if ValidTable(table(MaxPlaces + 1)) {
		t.Fatal("a table past MaxPlaces was taken")
	}
	twice := table(3)
	twice[2].Label = twice[0].Label
	unordered := table(3)
	unordered[0], unordered[1] = unordered[1], unordered[0]
	damaged := table(3)
	damaged[1].Name = ""
	for name, places := range map[string][]Place{"one label twice": twice, "out of order": unordered, "a damaged place": damaged} {
		if ValidTable(places) {
			t.Errorf("%s: taken as a whole table", name)
		}
	}
}
