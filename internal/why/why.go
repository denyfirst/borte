// Package why answers why a device does not connect (ADR 0017): from what
// the gate knows of a device it says how far the device gets on its way to
// a place, what stops it there, and what to try. It reads nothing and
// keeps nothing; the pages and root's terminal give it what they know.
package why

import (
	"strconv"
	"strings"
	"time"
)

// The times that decide a stop.
const (
	// OnWithin is how recent a device's latest handshake is while its
	// tunnel is on: WireGuard shakes hands every two minutes while traffic
	// flows, and drops a session after three.
	OnWithin = 3 * time.Minute
	// HeardWithin is how recently a device whose tunnel is on was heard:
	// its configuration has it send a packet every 25 seconds, so one of
	// them may be lost.
	HeardWithin = time.Minute
	// ReadWithin is how old the last whole read of borte-netd's devices may
	// be before the answer says that borte-netd does not answer.
	ReadWithin = 2 * time.Minute
)

// On reports whether a tunnel whose latest handshake was at handshake is on
// at now. The zero time is no handshake.
func On(handshake, now time.Time) bool {
	return now.Sub(handshake) < OnWithin
}

// Stop is one part of a device's way to a place, in the order it passes
// them.
type Stop uint8

const (
	LetIn    Stop = iota // it is somebody's, and its access has not ended
	Heard                // packets from it arrive
	Tunnel               // it takes the gate's answers
	Names                // it asks the gate where its names lead
	Unlocked             // its person typed their code
	// Everywhere is past the last stop: what the gate sees is well.
	Everywhere
)

// Stops is how many stops there are.
const Stops = int(Everywhere)

// String is what the page calls a stop.
func (s Stop) String() string {
	switch s {
	case LetIn:
		return "Let in"
	case Heard:
		return "Heard"
	case Tunnel:
		return "Tunnel"
	case Names:
		return "Names"
	case Unlocked:
		return "Unlocked"
	}
	return "Everywhere"
}

// Facts are what the gate knows of a device.
type Facts struct {
	Now time.Time

	Noun   string // what to call it: "phone", "tablet" or "device"
	Person string // what to call its person; "" while it has none
	Admin  bool   // an admin's device: it opens the admin pages with no person
	Name   string // the gate's name, such as gate.example.org
	Peer   string // where devices send their packets: the Endpoint, with its port

	End    time.Time // when its access ends or ended, the earlier of its own end and its person's; zero for none
	OwnEnd bool      // End is its own, not its person's
	Opens  int       // the places its person's groups open
	Inside int       // those of them the gate may open for it: the rest are outside the ceiling

	Signs
	Called    bool      // borte-netd counts bytes from it, whenever they came
	Handshake time.Time // its latest handshake; zero for never

	NeedsNames bool // it needs the gate's names: something it may open is found by one

	Coded    []string  // the places it opens only while unlocked, by name
	Open     []string  // the places it opens without a code, by name
	Until    time.Time // when its unlock window ends; zero while it is locked
	Code     bool      // its person has a code
	Closed   time.Time // no code is tried before then; zero for none
	SetupEnd time.Time // a setup code waits for its person until then; zero for none
	KeyEnd   time.Time // the key a setup code showed waits for its first code until then; zero for none
	KeyHere  bool      // and it waits on this device, not on another of theirs
}

// Signs are what borted remembers of a device, in memory alone.
type Signs struct {
	// Since is when borted first read every device, and Read when it last
	// did; zero for not yet.
	Since, Read time.Time
	Heard       time.Time // when bytes from it last arrived; zero for not since Since
	Asked       time.Time // when it asked the gate for one of the gate's names, since its tunnel came on; zero for not yet
}

// Part is a piece of a sentence: words, something to read letter by letter,
// or a time, which the page says in the reader's own zone.
type Part struct {
	Text string
	Code bool      // a name, address or command
	At   time.Time // a time instead of Text
	As   As        // how to say At
}

// As is how a time is said, by the words borte.js knows it by.
type As string

const (
	Lately As = "lately" // "14:06 today", "19:42 yesterday"
	Soon   As = "soon"   // "14:20", or "Fri 18:00" on another day
	Short  As = "short"  // "Fri 18:00", or "12 Jan" further off
	Ago    As = "ago"    // "14 hours ago": it changes with the clock alone
)

// Text is a sentence.
type Text []Part

// Mark is one stop as the page shows it.
type Mark struct {
	Stop Stop
	Lit  bool // the device got through it
	Say  Text // what the gate knows there; empty after the stop it ends at
}

// Try is one thing to try, and why it may help.
type Try struct{ Do, Hint Text }

// Answer is what the page says.
type Answer struct {
	Marks [Stops]Mark
	At    Stop // the first stop the device did not reach, or Everywhere
	Head  string
	Body  Text
	Tries []Try // in the order to try them
	Watch string
	// Blind says that borte-netd does not answer, so nothing after Let in
	// can be known.
	Blind bool

	line string // the same for root's terminal, in a few words
}

// Line is a device's way in one line, for root's terminal.
type Line struct {
	Say  string    // how its tunnel is
	At   time.Time // when, to say after Say as how long ago; zero for no time
	More string    // what else stops the device; "" for nothing
	// Calls is that packets from it arrive, and On that its tunnel is on.
	Calls, On bool
}

// LineOf says in one line what Of answers. The day root reads it no page may
// open, so it says how the tunnel is even for a device that reaches nothing.
func LineOf(f Facts) Line {
	var l Line
	first := func(steps ...func(Facts) (bool, Text, Answer)) string {
		for _, step := range steps {
			if lit, _, a := step(f); !lit {
				return a.line
			}
		}
		return ""
	}
	if l.Say = first(heard); l.Say != "" {
		if l.Say == lastHeard || l.Say == neverOn {
			l.At = f.lastHeard()
		}
		l.More = first(letIn)
		return l
	}
	l.Calls = true
	if l.Say = first(tunnel); l.Say != "" {
		l.More = first(letIn)
		return l
	}
	l.On, l.Say, l.More = true, "its tunnel is on", first(letIn, names, unlocked)
	return l
}

// The lines that end with when the device was last heard.
const (
	lastHeard = "last heard"
	neverOn   = "its tunnel never came on; last heard"
)

// says builds a sentence from its pieces: a string is words, a Part itself.
func says(pieces ...any) Text {
	t := make(Text, 0, len(pieces))
	for _, p := range pieces {
		switch p := p.(type) {
		case string:
			t = append(t, Part{Text: p})
		case Part:
			t = append(t, p)
		}
	}
	return t
}

func code(s string) Part         { return Part{Text: s, Code: true} }
func at(t time.Time, as As) Part { return Part{At: t, As: as} }
func try(pieces ...any) Try      { return Try{Do: says(pieces...)} }

// Of answers for the device f tells of.
func Of(f Facts) Answer {
	// Each step says whether the device got through its stop, what the gate
	// knows there, and the answer when it did not.
	steps := [Stops]func(Facts) (bool, Text, Answer){letIn, heard, tunnel, names, unlocked}
	var a Answer
	a.At = Everywhere
	for i, step := range steps {
		a.Marks[i].Stop = Stop(i)
		if a.At != Everywhere {
			continue
		}
		lit, say, ends := step(f)
		a.Marks[i].Lit, a.Marks[i].Say = lit, say
		if !lit {
			ends.Marks, ends.At = a.Marks, Stop(i)
			a = ends
		}
	}
	if a.At != Everywhere {
		return a
	}
	a.Head = "It does connect. Which place does not open?"
	a.Watch = "Watching. The gate asks an app only when you press the button."
	if f.Opens == 0 {
		a.Head = "It does connect"
		a.Body = says("It opens these pages, and no place: " + f.nobody())
		a.Watch = "Watching."
	}
	return a
}

// nobody says why an admin's device opens no place.
func (f Facts) nobody() string {
	if f.Person == "" {
		return "it has no person."
	}
	return f.Person + "'s groups open none yet."
}

// ended reports whether the device's access has ended.
func (f Facts) ended() bool { return !f.End.IsZero() && !f.End.After(f.Now) }

func letIn(f Facts) (bool, Text, Answer) {
	switch {
	case f.Person == "" && !f.Admin:
		return false, says("No person yet"), Answer{
			line:  "it has no person yet",
			Head:  "This " + f.Noun + " has no person yet",
			Body:  says("A device reaches nothing until it has one."),
			Tries: []Try{try("Assign it to a person on the Devices page.")},
		}
	case f.ended():
		whose, later := f.Person+"'s access", "Give "+f.Person+" a later end on the People page"
		if f.OwnEnd || f.Person == "" {
			whose, later = "This "+f.Noun+"'s own access", "Give it a later end on the Devices page"
		}
		return false, says("Ended ", at(f.End, Short)), Answer{
			line:  "its access has ended",
			Head:  whose + " has ended",
			Body:  says("It ended at ", at(f.End, Lately), ", and no place opens for it since."),
			Tries: []Try{try(later + ", if that was too early.")},
		}
	case f.Opens == 0 && !f.Admin:
		return false, says("No place yet"), Answer{
			line:  f.Person + "'s groups open no place yet",
			Head:  f.Person + "'s groups open no place yet",
			Body:  says("The tunnel can come on, and nothing opens behind it."),
			Tries: []Try{try("Put " + f.Person + " in a group that opens a place, on the People page.")},
		}
	case f.Inside == 0 && !f.Admin:
		return false, says("No place the gate may open"), Answer{
			line:  "the gate may open none of " + f.Person + "'s places",
			Head:  "The gate may open none of " + f.Person + "'s places",
			Body:  says("Each is outside the ceiling root set on the server, or has an IPv4 address where the device has an IPv6 one, or the other way round."),
			Tries: []Try{try("Look at the Places page: it says which ones are outside the ceiling.")},
		}
	case !f.End.IsZero():
		return true, says("Until ", at(f.End, Short)), Answer{}
	case f.Person == "":
		return true, says("An admin's device"), Answer{}
	}
	return true, says("No end date"), Answer{}
}

// mobile reports whether the device has mobile data to try.
func (f Facts) mobile() bool { return f.Noun == "phone" || f.Noun == "tablet" }

// elsewhere is the end of a sentence that leaves the network the device is
// on.
func (f Facts) elsewhere() string {
	if f.mobile() {
		return "turn Wi-Fi off and try mobile data."
	}
	return "try another network, such as a phone's hotspot."
}

const (
	switchOn = "In the WireGuard app, switch the tunnel on."
	every    = "A device whose tunnel is on is heard every 25 seconds."
)

// lastHeard is when the gate last knew of a packet of the device's: one that
// arrived, or its handshake. Zero for neither.
func (f Facts) lastHeard() time.Time {
	if f.Handshake.After(f.Heard) {
		return f.Handshake
	}
	return f.Heard
}

func heard(f Facts) (bool, Text, Answer) {
	last := f.lastHeard()
	switch {
	case f.Now.Sub(f.Read) >= ReadWithin:
		return false, says("Cannot be seen"), Answer{
			line:  "cannot be seen: borte-netd does not answer",
			Blind: true,
			Head:  "The gate cannot see its tunnels right now",
			Body:  says(code("borte-netd"), ", the part that runs them, does not answer. The tunnels themselves may still be on."),
			Tries: []Try{try("On the server, see how it is: ", code("sudo systemctl status borte-netd"))},
			Watch: "Watching. This page says so once it answers.",
		}
	case f.Now.Sub(last) < HeardWithin:
		return true, says("Just now"), Answer{}
	case f.Now.Sub(f.Since) < HeardWithin:
		// borted started less than a minute ago: silence proves nothing yet.
		return false, says("Listening"), Answer{
			line:  "the gate has only begun to listen",
			Head:  "The gate has only begun to listen",
			Body:  says("Its pages started a moment ago. " + every + " In a minute this page says whether this one is."),
			Watch: "Watching.",
		}
	case last.IsZero() && !f.Called:
		return false, says("Nothing yet"), Answer{
			line: "nothing heard, ever",
			Head: "Nothing from this " + f.Noun + " has reached the gate yet",
			Body: says("You are reading this page through the same port, so the gate's side is open. What is left is the " + f.Noun + ", or the network it is on."),
			Tries: []Try{
				try(switchOn),
				{Do: says("With it on, " + f.elsewhere()), Hint: says("Some guest, hotel and office networks let nothing out by UDP.")},
				try("In the app, see that the tunnel's Endpoint is ", code(f.Peer), "."),
				try("Still nothing? Its key may not be the one the gate knows. Remove the " + f.Noun + " and add it again."),
			},
			Watch: "Watching. Have " + f.who() + " switch the tunnel off and on: this page shows within seconds what arrives.",
		}
	case f.Handshake.IsZero():
		say, line := says("Earlier"), "it called before, and its tunnel never came on"
		if !f.Heard.IsZero() {
			say, line = says(at(f.Heard, Lately)), neverOn
		}
		return false, say, Answer{
			line:  line,
			Head:  "It is silent now, and its tunnel never came on",
			Body:  says("It called the gate before, and did not take the answers. " + every),
			Tries: []Try{try(switchOn + " This page then says how far it gets.")},
			Watch: "Watching. This page shows within seconds what arrives.",
		}
	}
	return false, says(at(last, Lately)), Answer{
		line:  lastHeard,
		Head:  "Its tunnel is off, or its network stops it",
		Body:  says(every+" This one was last heard ", at(last, Ago), "."),
		Tries: []Try{try(switchOn), try("With it on, " + f.elsewhere())},
		Watch: "Watching. This page shows within seconds what arrives.",
	}
}

// who is what to call whoever has the device in their hands.
func (f Facts) who() string {
	if f.Person == "" {
		return "its admin"
	}
	return f.Person
}

func tunnel(f Facts) (bool, Text, Answer) {
	if On(f.Handshake, f.Now) {
		return true, says("On now"), Answer{}
	}
	a := Answer{
		line: "it calls, and does not take the gate's answers",
		Head: "It calls the gate, and the gate's answers get nowhere",
		Body: says("The gate knows its key and answers its calls. Either the answers are lost on the way back, or the " + f.Noun + " holds another preshared key than the gate."),
		Tries: []Try{
			try("Leave the network it is on: " + f.elsewhere()),
			try("The same there? Remove the " + f.Noun + " and add it again, with a new QR code."),
		},
		Watch: "Watching. This page shows within seconds that the tunnel came on.",
	}
	if f.Handshake.IsZero() {
		return false, says("Never came on"), a
	}
	a.Body = says("Its tunnel was on ", at(f.Handshake, Ago), ", so its keys were right. The likeliest is that the answers are lost on the way back.")
	return false, says("Last on ", at(f.Handshake, Lately)), a
}

func names(f Facts) (bool, Text, Answer) {
	switch {
	case !f.NeedsNames:
		return true, says("Not needed"), Answer{}
	case !f.Asked.IsZero():
		return true, says("Asked ", at(f.Asked, Lately)), Answer{}
	}
	off := says("If it stays dark, turn off “Use secure DNS” in the browser, which Firefox calls “DNS over HTTPS”.")
	if f.mobile() {
		off = says("If it stays dark, turn these off: “Private DNS” in Android's settings, “Use secure DNS” in the browser, “Private Relay” on an iPhone.")
	}
	return false, says("Not asked yet"), Answer{
		line: "it has not asked the gate for a name yet",
		Head: "It has not asked the gate for a name yet",
		Body: says("Only the gate says where its own pages and web places are. A " + f.Noun + " or browser that asks another service for names does not find them."),
		Tries: []Try{
			try("On the "+f.Noun+", open ", code("https://"+f.Name), ". If the stop above lights up, all is well."),
			{Do: off},
		},
		Watch: "Watching. This page shows within seconds that it asked.",
	}
}

func unlocked(f Facts) (bool, Text, Answer) {
	open := try("On the "+f.Noun+", open ", code("https://"+f.Name), " and unlock it, with the code "+f.Person+"'s app shows or a passkey.")
	clock := try("Codes that are always wrong mean the clock of the phone with that app is off. Have it set the time by itself.")
	a := Answer{
		line:  f.Person + "'s code is what is missing",
		Head:  "It connects. " + f.Person + "'s code is what is missing",
		Body:  says(f.needs()),
		Tries: []Try{open, clock},
		Watch: "Watching. This page shows within seconds that it unlocked.",
	}
	switch {
	case len(f.Coded) == 0:
		return true, says("No code needed"), Answer{}
	case f.Until.After(f.Now):
		return true, says("Until ", at(f.Until, Soon)), Answer{}
	case f.Closed.After(f.Now):
		a.line = "wrong codes closed " + f.Person + "'s unlocking"
		a.Head = "It connects. Wrong codes closed " + f.Person + "'s unlocking"
		a.Body = says("Unlocking is closed until ", at(f.Closed, Soon), ". "+f.needs())
		a.Tries = []Try{try("Wait until then, or end the wait on the People page once you know that it was " + f.Person + ".")}
		if f.Code {
			a.Tries = append(a.Tries, open, clock)
		}
		return false, says("Closed until ", at(f.Closed, Soon)), a
	case !f.Code && f.SetupEnd.After(f.Now):
		a.line = f.Person + "'s setup code waits to be used"
		a.Head = "It connects. " + f.Person + "'s setup code waits to be used"
		a.Tries = []Try{try("On the "+f.Noun+", open ", code("https://"+f.Name), " and type the setup code you gave "+f.Person+". It is good until ", at(f.SetupEnd, Soon), ".")}
		return false, says("Setup code waits"), a
	case !f.Code && f.KeyEnd.After(f.Now):
		a.line = f.Person + " began to set up the code"
		a.Head = "It connects. " + f.Person + " began to set up the code"
		a.Tries = []Try{try("On the "+f.Noun+", type the code "+f.Person+"'s app shows. The page there waits for it until ", at(f.KeyEnd, Soon), ".")}
		if !f.KeyHere {
			a.Tries = []Try{try("Finish on the device where "+f.Person+" typed the setup code. The page there waits for the first code until ", at(f.KeyEnd, Soon), ".")}
		}
		return false, says("Setup has begun"), a
	case !f.Code:
		a.line = f.Person + " has no code yet"
		a.Head = "It connects. " + f.Person + " has no code yet"
		a.Tries = []Try{try("Set up " + f.Person + "'s code on the People page.")}
		return false, says("No code yet"), a
	}
	return false, says("Locked"), a
}

// needs says which of the device's places wait for the code.
func (f Facts) needs() string {
	s := list(f.Coded) + verb(f.Coded, " needs the code", " need the code")
	if len(f.Open) > 0 {
		s += "; " + list(f.Open) + verb(f.Open, " opens without it", " open without it")
	}
	return s + "."
}

func verb(names []string, one, more string) string {
	if len(names) == 1 {
		return one
	}
	return more
}

// named is how many places a sentence names before it counts the rest.
const named = 3

// list names the first few places and counts the rest: "Wiki", "Wiki and
// Git", "Wiki, Git, Files and 4 more".
func list(names []string) string {
	if n := len(names); n > named+1 {
		names = append(append([]string(nil), names[:named]...), strconv.Itoa(n-named)+" more")
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " and " + names[last]
}
