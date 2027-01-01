// Package notice is what Borte tells its admins outside the pages, by
// Telegram or mail ([ADR 0016]): which things are told, in which words, and
// where they go.
//
// The words are all here, and here only. borted names a thing by its Kind
// and says how often it happened; borte-notice, which holds the secrets and
// reaches the internet, writes the sentence. So no text of borted's leaves
// the gate, and a notice never holds a name, an address or a place.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
package notice

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Kind is one thing that is told. The numbers go between processes, so one
// is never used again for something else.
type Kind uint8

const (
	// Was it you?
	Admin        Kind = 1 // root added an admin, with the admin device
	AdminCodes   Kind = 2 // root made new recovery codes for an admin
	RecoveryUsed Kind = 3 // an admin signed in with a recovery code
	AdminClosed  Kind = 4 // wrong codes closed an admin's sign-in
	PersonClosed Kind = 5 // wrong codes closed a person's unlocking
	Device       Kind = 6 // a device was added
	Outside      Kind = 7 // a place outside the ceiling was asked for
	EveryoneOut  Kind = 8 // every device left, and the server has a new key
	Ceiling      Kind = 9 // root changed what devices may ever reach

	// The gate needs you. For the certificates and the backup, N is days.
	PagesCert     Kind = 20 // Borte cannot renew the pages' certificate
	PagesOwnCert  Kind = 21 // root's own certificate for the pages ends
	PlacesCert    Kind = 22 // Borte cannot renew the web places' certificate
	PlacesOwnCert Kind = 23 // root's own certificate for the web places ends
	NoBackup      Kind = 24 // no daily backup for N days
	PlaceStopped  Kind = 25 // a web place's app shows another certificate
	AuditBroken   Kind = 26 // the audit log's chain does not hold
	NoCopy        Kind = 27 // the audit log's copy did not arrive for N days
	Newer         Kind = 28 // a newer Borte than the one that runs is out
	PagesHand     Kind = 29 // the pages' certificate needs a record written by hand
	PlacesHand    Kind = 30 // the web places' certificate needs one
	PagesEarly    Kind = 31 // the pages' needs one weeks before it ends
	PlacesEarly   Kind = 32 // the web places' needs one weeks before it ends
)

const (
	// MaxTimes is the most times a notice counts. More read as "99 times or
	// more".
	MaxTimes = 99
	// MaxCertDays is how many days before its end a certificate is told.
	MaxCertDays = 14
	// MaxEvents is the most things one message tells: each kind once.
	MaxEvents = 22
)

// asks is what a notice wants of whoever reads it.
type asks uint8

const (
	askedYou  asks = iota // "Was it you?", and the audit log's page says more
	askedGate             // to look at the gate's page
	askedLog              // to look at the audit log's page
	askedNew              // to upgrade the gate
	askedHand             // to write a DNS record
)

// kind is how one Kind is told.
type kind struct {
	asks asks
	// least and most bound N.
	least, most uint8
	// short is for a mail's subject, and say the sentence.
	short, say func(n uint8) string
}

var kinds = map[Kind]kind{
	Admin:        {askedYou, 1, MaxTimes, is("new admin"), counted("A new admin was added.", "new admins were added.")},
	AdminCodes:   {askedYou, 1, MaxTimes, is("new recovery codes"), times("An admin got new recovery codes")},
	RecoveryUsed: {askedYou, 1, MaxTimes, is("recovery code used"), times("An admin signed in with a recovery code")},
	AdminClosed:  {askedYou, 1, MaxTimes, is("wrong codes closed a way in"), times("Wrong codes closed an admin's sign-in")},
	PersonClosed: {askedYou, 1, MaxTimes, is("wrong codes closed a way in"), times("Wrong codes closed someone's unlocking")},
	Device:       {askedYou, 1, MaxTimes, is("new device"), counted("A new device joined.", "new devices joined.")},
	Outside:      {askedYou, 1, MaxTimes, is("asked for a place outside the ceiling"), times("Somebody asked for a place outside the networks root allows")},
	EveryoneOut:  {askedYou, 1, MaxTimes, is("everyone out"), times("Everyone is out: every device left, and the server has a new key")},
	Ceiling:      {askedYou, 1, MaxTimes, is("the ceiling was changed"), times("The ceiling, what devices may ever reach, was changed on the server")},

	PagesCert:     {askedGate, 0, MaxCertDays, ends("the pages' certificate"), renews("The certificate of the gate's pages")},
	PagesOwnCert:  {askedGate, 0, MaxCertDays, ends("the pages' certificate"), owned("The certificate of the gate's pages")},
	PlacesCert:    {askedGate, 0, MaxCertDays, ends("the web places' certificate"), renews("The certificate of the web places")},
	PlacesOwnCert: {askedGate, 0, MaxCertDays, ends("the web places' certificate"), owned("The certificate of the web places")},
	PagesHand:     {askedHand, 0, MaxCertDays, ends("the pages' certificate"), byHand("The certificate of the gate's pages")},
	PlacesHand:    {askedHand, 0, MaxCertDays, ends("the web places' certificate"), byHand("The certificate of the web places")},
	PagesEarly:    {askedHand, 1, 1, is("the pages' certificate has to be renewed early"), early("The certificate of the gate's pages")},
	PlacesEarly:   {askedHand, 1, 1, is("the web places' certificate has to be renewed early"), early("The certificate of the web places")},
	NoBackup: {askedGate, 1, MaxTimes, func(n uint8) string { return "no backup for " + days(n) },
		func(n uint8) string { return "The gate made no backup for " + days(n) + "." }},
	PlaceStopped: {askedGate, 1, MaxTimes, is("web place stopped"), counted("A web place was stopped, because its app shows another certificate.",
		"web places were stopped, because their apps show other certificates.")},
	AuditBroken: {askedLog, 1, 1, is("the audit log does not hold together"), is("The audit log does not hold together.")},
	NoCopy: {askedLog, 1, MaxTimes, func(n uint8) string { return "no copy of the audit log for " + days(n) },
		func(n uint8) string { return "The audit log's copy has not arrived for " + days(n) + "." }},
	Newer: {askedNew, 1, 1, is("a newer Borte is out"), is("A newer Borte is out.")},
}

// Event is one thing that happened, N times. For a certificate N is the days
// left, 0 once it has ended, and for the backup the days without one.
type Event struct {
	Kind Kind
	N    uint8
}

// Valid reports whether e is a thing Borte tells, with an N it can have.
func (e Event) Valid() bool {
	k, ok := kinds[e.Kind]
	return ok && e.N >= k.least && e.N <= k.most
}

// Adds reports whether two of k are one with both counts, as two new devices
// are. The others say how something stands, so the newer one takes the
// older one's place.
func (k Kind) Adds() bool { return k.yours() || k == PlaceStopped }

// yours reports whether k is one of "Was it you?".
func (k Kind) yours() bool { known, ok := kinds[k]; return ok && known.asks == askedYou }

// Message is what goes out at one time. It holds nothing but which things
// happened, how often, and when.
type Message struct {
	// Events are in the order of their kinds, each kind once.
	Events []Event
	// Since is when the first of them happened, in whole seconds.
	Since time.Time
	// More is set when there is more than a message or an hour takes.
	More bool
}

// Valid reports whether m can be sent.
func (m Message) Valid() bool {
	if len(m.Events) == 0 || len(m.Events) > MaxEvents || !validTime(m.Since) {
		return false
	}
	for i, e := range m.Events {
		if !e.Valid() || i > 0 && e.Kind <= m.Events[i-1].Kind {
			return false
		}
	}
	return true
}

// maxTime is the latest time a message carries: 2100-01-01 UTC.
const maxTime = 4102444800

func validTime(t time.Time) bool {
	s := t.Unix()
	return s >= 1 && s <= maxTime && t.Equal(time.Unix(s, 0))
}

// Text is a message in words, for one gate.
type Text struct {
	Subject string // a mail's subject, in ASCII
	Gate    string // the gate's name
	Lines   []Line
}

// Line is a paragraph of it.
type Line struct {
	Text string
	// Strong marks what happened, apart from what to do about it.
	Strong bool
}

// late is how long after it happened a notice says when it did.
const late = 10 * time.Minute

const (
	askYou  = "Was it one of you? The audit log says who, and from which device."
	askGate = "The gate's page says why."
	askLog  = "The audit log's page says why."
	askBoth = "The gate's page and the audit log's page say why."
	askNew  = "Upgrade this gate soon. Its own page says how."
	askHand = "To see what to write, open the gate's page and press \"Show the record\"."
	// askHere is askHand once browsers refuse the gate's page.
	askHere = "Browsers refuse the gate's pages until then. On the server, sudo borte certificate --lets-encrypt shows what to write."
	sayMore = "There is more. The audit log has all of it."
	// Never is what every reader should know of a notice.
	Never = "They hold no link and never ask for a code. One that does is not from Borte."
)

// Say writes m, which is Valid, for the gate of that name.
func Say(m Message, gate string, now time.Time) Text {
	t := Text{Gate: gate, Subject: subject(m.Events)}
	var asked [askedHand + 1]bool
	for _, e := range m.Events {
		k := kinds[e.Kind]
		t.Lines = append(t.Lines, Line{Text: k.say(e.N), Strong: true})
		asked[k.asks] = true
	}
	if now.Sub(m.Since) >= late {
		t.Lines = append(t.Lines, Line{Text: "This is from " + m.Since.UTC().Format("15:04 UTC on 2 January") + ". It did not get through sooner."})
	}
	if asked[askedYou] {
		t.Lines = append(t.Lines, Line{Text: askYou})
	}
	switch {
	case asked[askedGate] && asked[askedLog]:
		t.Lines = append(t.Lines, Line{Text: askBoth})
	case asked[askedGate]:
		t.Lines = append(t.Lines, Line{Text: askGate})
	case asked[askedLog]:
		t.Lines = append(t.Lines, Line{Text: askLog})
	}
	switch {
	case slices.Contains(m.Events, Event{PagesHand, 0}):
		t.Lines = append(t.Lines, Line{Text: askHere})
	case asked[askedHand]:
		t.Lines = append(t.Lines, Line{Text: askHand})
	}
	if asked[askedNew] {
		t.Lines = append(t.Lines, Line{Text: askNew})
	}
	if m.More {
		t.Lines = append(t.Lines, Line{Text: sayMore})
	}
	return t
}

// Hello is the first message to a channel. Root turns the channel on once it
// arrived.
func Hello(gate string) Text {
	return Text{Gate: gate, Subject: "Notices from this gate come here",
		Lines: []Line{{Text: "Notices from this gate come here.", Strong: true}, {Text: Never}}}
}

// Test is root's own try.
func Test(gate string) Text {
	return Text{Gate: gate, Subject: "A test: notices from this gate come here",
		Lines: []Line{{Text: "This is a test: notices from this gate come here.", Strong: true}, {Text: Never}}}
}

func subject(events []Event) string {
	k := kinds[events[0].Kind]
	short := k.short(events[0].N)
	s := "The gate needs you: " + short
	if k.asks == askedYou {
		s = "Was it you? " + strings.ToUpper(short[:1]) + short[1:]
	}
	if rest := len(events) - 1; rest > 0 {
		s += ", and " + strconv.Itoa(rest) + " more"
	}
	return s
}

func is(s string) func(uint8) string { return func(uint8) string { return s } }

// times says a sentence, and how often when it was more than once.
func times(s string) func(uint8) string {
	return func(n uint8) string {
		switch {
		case n == 1:
			return s + "."
		case n == 2:
			return s + ", twice."
		case n == MaxTimes:
			return s + ", " + number(n) + " times or more."
		}
		return s + ", " + number(n) + " times."
	}
}

// counted says one of a thing, or how many.
func counted(one, many string) func(uint8) string {
	return func(n uint8) string {
		switch {
		case n == 1:
			return one
		case n == MaxTimes:
			return number(n) + " or more " + many
		}
		w := number(n)
		return strings.ToUpper(w[:1]) + w[1:] + " " + many
	}
}

func ends(what string) func(uint8) string {
	return func(n uint8) string {
		if n == 0 {
			return what + " has ended"
		}
		return what + " ends in " + days(n)
	}
}

func renews(what string) func(uint8) string {
	return func(n uint8) string { return ends(what)(n) + ", and Borte could not renew it." }
}

func owned(what string) func(uint8) string {
	return func(n uint8) string { return ends(what)(n) + ". It is root's own, so root puts a new one in place." }
}

func byHand(what string) func(uint8) string {
	return func(n uint8) string { return ends(what)(n) + ". Its DNS record is written by hand." }
}

// early is a record due long before the certificate ends: the CA asked for
// that, as it does before it takes certificates back, or root chose another CA.
func early(what string) func(uint8) string {
	return is(what + " has to be renewed now, weeks before it ends. Its DNS record is written by hand.")
}

func days(n uint8) string {
	if n == 1 {
		return "1 day"
	}
	return strconv.Itoa(int(n)) + " days"
}

var words = [...]string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"}

func number(n uint8) string {
	if int(n) < len(words) {
		return words[n]
	}
	return strconv.Itoa(int(n))
}
