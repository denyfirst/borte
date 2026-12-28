package why

import (
	"strings"
	"testing"
	"time"
)

// t0 is noon, so what is said of a time stays on one day.
var t0 = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

func before(d time.Duration) time.Time { return t0.Add(-d) }

// plain is a sentence as the tests read it: a time as how it is said and
// how far from t0 it is.
func plain(t Text) string {
	var b strings.Builder
	for _, p := range t {
		switch {
		case !p.At.IsZero():
			b.WriteString("<" + string(p.As) + " " + p.At.Sub(t0).String() + ">")
		case p.Code:
			b.WriteString("`" + p.Text + "`")
		default:
			b.WriteString(p.Text)
		}
	}
	return b.String()
}

// well is a phone the gate sees nothing wrong with.
func well() Facts {
	return Facts{
		Now: t0, Noun: "phone", Person: "Aysel", Name: "gate.example.org", Peer: "gate.example.org:51820",
		Opens: 3, Inside: 3, Called: true, Handshake: before(100 * time.Second), NeedsNames: true,
		Signs: Signs{Since: before(24 * time.Hour), Read: before(4 * time.Second), Heard: before(4 * time.Second), Asked: before(10 * time.Minute)},
		Coded: []string{"Accounting", "Wiki"}, Open: []string{"Printer"}, Until: t0.Add(5 * time.Hour), Code: true,
	}
}

func TestEachStopSaysWhatStopsADeviceThere(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Facts)
		at     Stop
		say    string   // of the stop it ends at, or of the last one
		head   string   // whole
		body   string   // whole
		tries  []string // whole, each with its hint after a bar
	}{
		"all is well": {func(*Facts) {}, Everywhere, "Until <soon 5h0m0s>", "It does connect. Which place does not open?", "", nil},
		"no person": {func(f *Facts) { f.Person, f.Opens, f.Inside = "", 0, 0 }, LetIn, "No person yet",
			"This phone has no person yet", "A device reaches nothing until it has one.",
			[]string{"Assign it to a person on the Devices page."}},
		"the person's end has passed": {func(f *Facts) { f.End = before(time.Hour) }, LetIn, "Ended <short -1h0m0s>",
			"Aysel's access has ended", "It ended at <lately -1h0m0s>, and no place opens for it since.",
			[]string{"Give Aysel a later end on the People page, if that was too early."}},
		"it ends this second": {func(f *Facts) { f.End = t0 }, LetIn, "Ended <short 0s>",
			"Aysel's access has ended", "It ended at <lately 0s>, and no place opens for it since.",
			[]string{"Give Aysel a later end on the People page, if that was too early."}},
		"its own end has passed": {func(f *Facts) { f.End, f.OwnEnd = before(time.Hour), true }, LetIn, "Ended <short -1h0m0s>",
			"This phone's own access has ended", "It ended at <lately -1h0m0s>, and no place opens for it since.",
			[]string{"Give it a later end on the Devices page, if that was too early."}},
		"an admin's device with no person, ended": {func(f *Facts) { f.Person, f.Admin, f.End = "", true, before(time.Hour) }, LetIn, "Ended <short -1h0m0s>",
			"This phone's own access has ended", "It ended at <lately -1h0m0s>, and no place opens for it since.",
			[]string{"Give it a later end on the Devices page, if that was too early."}},
		"no group opens a place": {func(f *Facts) { f.Opens, f.Inside = 0, 0 }, LetIn, "No place yet",
			"Aysel's groups open no place yet", "The tunnel can come on, and nothing opens behind it.",
			[]string{"Put Aysel in a group that opens a place, on the People page."}},
		"every place is outside the ceiling": {func(f *Facts) { f.Inside = 0 }, LetIn, "No place the gate may open",
			"The gate may open none of Aysel's places",
			"Each is outside the ceiling root set on the server, or has an IPv4 address where the device has an IPv6 one, or the other way round.",
			[]string{"Look at the Places page: it says which ones are outside the ceiling."}},
		"borte-netd stopped answering": {func(f *Facts) { f.Read = before(ReadWithin) }, Heard, "Cannot be seen",
			"The gate cannot see its tunnels right now",
			"`borte-netd`, the part that runs them, does not answer. The tunnels themselves may still be on.",
			[]string{"On the server, see how it is: `sudo systemctl status borte-netd`"}},
		"borte-netd never answered": {func(f *Facts) { f.Read, f.Since = time.Time{}, time.Time{} }, Heard, "Cannot be seen",
			"The gate cannot see its tunnels right now",
			"`borte-netd`, the part that runs them, does not answer. The tunnels themselves may still be on.",
			[]string{"On the server, see how it is: `sudo systemctl status borte-netd`"}},
		"never heard": {func(f *Facts) { f.Heard, f.Called, f.Handshake = time.Time{}, false, time.Time{} }, Heard, "Nothing yet",
			"Nothing from this phone has reached the gate yet",
			"You are reading this page through the same port, so the gate's side is open. What is left is the phone, or the network it is on.",
			[]string{"In the WireGuard app, switch the tunnel on.",
				"With it on, turn Wi-Fi off and try mobile data.|Some guest, hotel and office networks let nothing out by UDP.",
				"In the app, see that the tunnel's Endpoint is `gate.example.org:51820`.",
				"Still nothing? Its key may not be the one the gate knows. Remove the phone and add it again."}},
		"never heard, and no phone": {func(f *Facts) {
			f.Noun, f.Heard, f.Called, f.Handshake = "device", time.Time{}, false, time.Time{}
		}, Heard, "Nothing yet",
			"Nothing from this device has reached the gate yet",
			"You are reading this page through the same port, so the gate's side is open. What is left is the device, or the network it is on.",
			[]string{"In the WireGuard app, switch the tunnel on.",
				"With it on, try another network, such as a phone's hotspot.|Some guest, hotel and office networks let nothing out by UDP.",
				"In the app, see that the tunnel's Endpoint is `gate.example.org:51820`.",
				"Still nothing? Its key may not be the one the gate knows. Remove the device and add it again."}},
		"borted has only just begun": {func(f *Facts) {
			f.Since, f.Heard, f.Handshake = before(HeardWithin-time.Second), time.Time{}, before(2*time.Hour)
		}, Heard, "Listening",
			"The gate has only begun to listen",
			"Its pages started a moment ago. A device whose tunnel is on is heard every 25 seconds. In a minute this page says whether this one is.", nil},
		"silent since this morning": {func(f *Facts) { f.Heard, f.Handshake = before(3*time.Hour), before(3*time.Hour+time.Minute) }, Heard, "<lately -3h0m0s>",
			"Its tunnel is off, or its network stops it",
			"A device whose tunnel is on is heard every 25 seconds. This one was last heard <ago -3h0m0s>.",
			[]string{"In the WireGuard app, switch the tunnel on.", "With it on, turn Wi-Fi off and try mobile data."}},
		"a tablet, silent since this morning": {func(f *Facts) { f.Noun, f.Heard, f.Handshake = "tablet", before(3*time.Hour), before(4*time.Hour) }, Heard, "<lately -3h0m0s>",
			"Its tunnel is off, or its network stops it",
			"A device whose tunnel is on is heard every 25 seconds. This one was last heard <ago -3h0m0s>.",
			[]string{"In the WireGuard app, switch the tunnel on.", "With it on, turn Wi-Fi off and try mobile data."}},
		"silent since before borted started": {func(f *Facts) { f.Heard, f.Handshake = time.Time{}, before(50*time.Hour) }, Heard, "<lately -50h0m0s>",
			"Its tunnel is off, or its network stops it",
			"A device whose tunnel is on is heard every 25 seconds. This one was last heard <ago -50h0m0s>.",
			[]string{"In the WireGuard app, switch the tunnel on.", "With it on, turn Wi-Fi off and try mobile data."}},
		"silent for a minute, its handshake still fresh": {func(f *Facts) { f.Heard = before(HeardWithin) }, Heard, "<lately -1m0s>",
			"Its tunnel is off, or its network stops it",
			"A device whose tunnel is on is heard every 25 seconds. This one was last heard <ago -1m0s>.",
			[]string{"In the WireGuard app, switch the tunnel on.", "With it on, turn Wi-Fi off and try mobile data."}},
		"it called once, and never got an answer": {func(f *Facts) { f.Heard, f.Handshake = before(time.Hour), time.Time{} }, Heard, "<lately -1h0m0s>",
			"It is silent now, and its tunnel never came on",
			"It called the gate before, and did not take the answers. A device whose tunnel is on is heard every 25 seconds.",
			[]string{"In the WireGuard app, switch the tunnel on. This page then says how far it gets."}},
		"it called before borted started, and never got an answer": {func(f *Facts) { f.Heard, f.Handshake = time.Time{}, time.Time{} }, Heard, "Earlier",
			"It is silent now, and its tunnel never came on",
			"It called the gate before, and did not take the answers. A device whose tunnel is on is heard every 25 seconds.",
			[]string{"In the WireGuard app, switch the tunnel on. This page then says how far it gets."}},
		"it calls and never got an answer": {func(f *Facts) { f.Handshake = time.Time{} }, Tunnel, "Never came on",
			"It calls the gate, and the gate's answers get nowhere",
			"The gate knows its key and answers its calls. Either the answers are lost on the way back, or the phone holds another preshared key than the gate.",
			[]string{"Leave the network it is on: turn Wi-Fi off and try mobile data.", "The same there? Remove the phone and add it again, with a new QR code."}},
		"it calls, and was on before": {func(f *Facts) { f.Handshake = before(OnWithin) }, Tunnel, "Last on <lately -3m0s>",
			"It calls the gate, and the gate's answers get nowhere",
			"Its tunnel was on <ago -3m0s>, so its keys were right. The likeliest is that the answers are lost on the way back.",
			[]string{"Leave the network it is on: turn Wi-Fi off and try mobile data.", "The same there? Remove the phone and add it again, with a new QR code."}},
		"no name asked": {func(f *Facts) { f.Asked = time.Time{} }, Names, "Not asked yet",
			"It has not asked the gate for a name yet",
			"Only the gate says where its own pages and web places are. A phone or browser that asks another service for names does not find them.",
			[]string{"On the phone, open `https://gate.example.org`. If the stop above lights up, all is well.",
				"If it stays dark, turn these off: “Private DNS” in Android's settings, “Use secure DNS” in the browser, “Private Relay” on an iPhone."}},
		"no name asked, and no phone": {func(f *Facts) { f.Noun, f.Asked = "device", time.Time{} }, Names, "Not asked yet",
			"It has not asked the gate for a name yet",
			"Only the gate says where its own pages and web places are. A device or browser that asks another service for names does not find them.",
			[]string{"On the device, open `https://gate.example.org`. If the stop above lights up, all is well.",
				"If it stays dark, turn off “Use secure DNS” in the browser, which Firefox calls “DNS over HTTPS”."}},
		"locked": {func(f *Facts) { f.Until = time.Time{} }, Unlocked, "Locked",
			"It connects. Aysel's code is what is missing", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"On the phone, open `https://gate.example.org` and unlock it, with the code Aysel's app shows or a passkey.",
				"Codes that are always wrong mean the clock of the phone with that app is off. Have it set the time by itself."}},
		"its window has just ended": {func(f *Facts) { f.Until, f.Coded, f.Open = t0, []string{"Wiki"}, nil }, Unlocked, "Locked",
			"It connects. Aysel's code is what is missing", "Wiki needs the code.",
			[]string{"On the phone, open `https://gate.example.org` and unlock it, with the code Aysel's app shows or a passkey.",
				"Codes that are always wrong mean the clock of the phone with that app is off. Have it set the time by itself."}},
		"closed after wrong codes": {func(f *Facts) { f.Until, f.Closed = time.Time{}, t0.Add(15*time.Minute) }, Unlocked, "Closed until <soon 15m0s>",
			"It connects. Wrong codes closed Aysel's unlocking", "Unlocking is closed until <soon 15m0s>. Accounting and Wiki need the code; Printer opens without it.",
			[]string{"Wait until then, or end the wait on the People page once you know that it was Aysel.",
				"On the phone, open `https://gate.example.org` and unlock it, with the code Aysel's app shows or a passkey.",
				"Codes that are always wrong mean the clock of the phone with that app is off. Have it set the time by itself."}},
		"closed after wrong setup codes": {func(f *Facts) {
			f.Until, f.Code, f.Closed, f.SetupEnd = time.Time{}, false, t0.Add(15*time.Minute), t0.Add(time.Hour)
		}, Unlocked, "Closed until <soon 15m0s>",
			"It connects. Wrong codes closed Aysel's unlocking", "Unlocking is closed until <soon 15m0s>. Accounting and Wiki need the code; Printer opens without it.",
			[]string{"Wait until then, or end the wait on the People page once you know that it was Aysel."}},
		"no code yet": {func(f *Facts) { f.Until, f.Code = time.Time{}, false }, Unlocked, "No code yet",
			"It connects. Aysel has no code yet", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"Set up Aysel's code on the People page."}},
		"a setup code waits": {func(f *Facts) { f.Until, f.Code, f.SetupEnd = time.Time{}, false, t0.Add(time.Hour) }, Unlocked, "Setup code waits",
			"It connects. Aysel's setup code waits to be used", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"On the phone, open `https://gate.example.org` and type the setup code you gave Aysel. It is good until <soon 1h0m0s>."}},
		"the key a setup code showed waits here": {func(f *Facts) {
			f.Until, f.Code, f.KeyEnd, f.KeyHere = time.Time{}, false, t0.Add(10*time.Minute), true
		}, Unlocked, "Setup has begun",
			"It connects. Aysel began to set up the code", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"On the phone, type the code Aysel's app shows. The page there waits for it until <soon 10m0s>."}},
		"the key a setup code showed waits elsewhere": {func(f *Facts) { f.Until, f.Code, f.KeyEnd = time.Time{}, false, t0.Add(10*time.Minute) },
			Unlocked, "Setup has begun",
			"It connects. Aysel began to set up the code", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"Finish on the device where Aysel typed the setup code. The page there waits for the first code until <soon 10m0s>."}},
		"the key a setup code showed is gone": {func(f *Facts) { f.Until, f.Code, f.KeyEnd = time.Time{}, false, t0 }, Unlocked, "No code yet",
			"It connects. Aysel has no code yet", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"Set up Aysel's code on the People page."}},
		"its setup code is too old": {func(f *Facts) { f.Until, f.Code, f.SetupEnd = time.Time{}, false, t0 }, Unlocked, "No code yet",
			"It connects. Aysel has no code yet", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"Set up Aysel's code on the People page."}},
		"a code is set up, whatever waits": {func(f *Facts) { f.Until, f.SetupEnd = time.Time{}, t0.Add(time.Hour) }, Unlocked, "Locked",
			"It connects. Aysel's code is what is missing", "Accounting and Wiki need the code; Printer opens without it.",
			[]string{"On the phone, open `https://gate.example.org` and unlock it, with the code Aysel's app shows or a passkey.",
				"Codes that are always wrong mean the clock of the phone with that app is off. Have it set the time by itself."}},
		"nothing needs a code": {func(f *Facts) { f.Coded, f.Until, f.Code = nil, time.Time{}, false }, Everywhere, "No code needed",
			"It does connect. Which place does not open?", "", nil},
		"an admin's device with no person": {func(f *Facts) {
			f.Person, f.Admin, f.Opens, f.Inside, f.Coded, f.Open, f.Until = "", true, 0, 0, nil, nil, time.Time{}
		}, Everywhere, "No code needed", "It does connect", "It opens these pages, and no place: it has no person.", nil},
		"an admin's device whose person reaches nothing": {func(f *Facts) {
			f.Admin, f.Opens, f.Inside, f.Coded, f.Open, f.Until = true, 0, 0, nil, nil, time.Time{}
		}, Everywhere, "No code needed", "It does connect", "It opens these pages, and no place: Aysel's groups open none yet.", nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := well()
			tc.change(&f)
			a := Of(f)
			if a.At != tc.at || a.Head != tc.head || plain(a.Body) != tc.body {
				t.Errorf("at %v: %q, %q", a.At, a.Head, plain(a.Body))
			}
			if a.Watch == "" && a.At != LetIn {
				t.Error("it does not say what it watches for")
			}
			last := a.Marks[min(int(a.At), Stops-1)]
			if plain(last.Say) != tc.say {
				t.Errorf("the stop says %q", plain(last.Say))
			}
			var tries []string
			for _, x := range a.Tries {
				s := plain(x.Do)
				if x.Hint != nil {
					s += "|" + plain(x.Hint)
				}
				tries = append(tries, s)
			}
			if strings.Join(tries, "\n") != strings.Join(tc.tries, "\n") {
				t.Errorf("to try:\n%s", strings.Join(tries, "\n"))
			}
			if a.Blind != strings.HasPrefix(name, "borte-netd") {
				t.Errorf("blind: %v", a.Blind)
			}
		})
	}
}

func TestTheStopsBeforeTheBreakSayWhatIsWell(t *testing.T) {
	f := well()
	a := Of(f)
	want := []string{"No end date", "Just now", "On now", "Asked <lately -10m0s>", "Until <soon 5h0m0s>"}
	for i, m := range a.Marks {
		if m.Stop != Stop(i) || !m.Lit || plain(m.Say) != want[i] {
			t.Errorf("%v: lit %v, %q", m.Stop, m.Lit, plain(m.Say))
		}
	}
	f.End, f.NeedsNames, f.Asked = t0.Add(72*time.Hour), false, time.Time{}
	a = Of(f)
	if plain(a.Marks[LetIn].Say) != "Until <short 72h0m0s>" || plain(a.Marks[Names].Say) != "Not needed" || !a.Marks[Names].Lit {
		t.Errorf("%q, %q", plain(a.Marks[LetIn].Say), plain(a.Marks[Names].Say))
	}
	f.Person, f.Admin, f.End = "", true, time.Time{}
	if a = Of(f); plain(a.Marks[LetIn].Say) != "An admin's device" {
		t.Errorf("%q", plain(a.Marks[LetIn].Say))
	}
	// A device whose bytes borted has not seen grow, but whose handshake is
	// seconds old, was heard: borted started a moment ago.
	f = well()
	f.Since, f.Heard, f.Handshake = before(time.Second), time.Time{}, before(5*time.Second)
	if a = Of(f); a.At != Everywhere {
		t.Errorf("it ends at %v", a.At)
	}
	names := []string{"Let in", "Heard", "Tunnel", "Names", "Unlocked", "Everywhere"}
	for i, n := range names {
		if Stop(i).String() != n {
			t.Errorf("stop %d is called %q", i, Stop(i))
		}
	}
}

// said is a line as the tests read it: its time by how far from t0 it is, and
// whether the device calls and is on.
func said(l Line) string {
	s := l.Say
	if !l.At.IsZero() {
		s += " <" + l.At.Sub(t0).String() + ">"
	}
	if l.More != "" {
		s += "; " + l.More
	}
	switch {
	case l.On && l.Calls:
		return s + " [on]"
	case l.On:
		return s + " [on, and does not call]"
	case l.Calls:
		return s + " [calls]"
	}
	return s
}

// TestALineSaysHowTheTunnelIsAndWhatElseStopsIt: root's terminal says how far
// a device's packets get even when it reaches nothing, for that is what root
// asks while the first device is set up.
func TestALineSaysHowTheTunnelIsAndWhatElseStopsIt(t *testing.T) {
	never := func(f *Facts) { f.Heard, f.Called, f.Handshake = time.Time{}, false, time.Time{} }
	nobody := func(f *Facts) { f.Person, f.Opens, f.Inside, f.Coded, f.Open = "", 0, 0, nil, nil }
	locked := func(f *Facts) { f.Until = time.Time{} }
	for name, tc := range map[string]struct {
		change func(*Facts)
		want   string
	}{
		"all is well":     {func(*Facts) {}, "its tunnel is on [on]"},
		"never heard":     {never, "nothing heard, ever"},
		"it calls":        {func(f *Facts) { f.Handshake = time.Time{} }, "it calls, and does not take the gate's answers [calls]"},
		"it called today": {func(f *Facts) { f.Heard, f.Handshake = before(time.Hour), time.Time{} }, "its tunnel never came on; last heard <-1h0m0s>"},
		"it called before borted started": {func(f *Facts) { f.Heard, f.Handshake = time.Time{}, time.Time{} },
			"it called before, and its tunnel never came on"},
		"silent since this morning":  {func(f *Facts) { f.Heard, f.Handshake = before(3*time.Hour), before(4*time.Hour) }, "last heard <-3h0m0s>"},
		"silent since a handshake":   {func(f *Facts) { f.Heard, f.Handshake = time.Time{}, before(50*time.Hour) }, "last heard <-50h0m0s>"},
		"borte-netd does not answer": {func(f *Facts) { f.Read = before(ReadWithin) }, "cannot be seen: borte-netd does not answer"},
		"borted has just begun": {func(f *Facts) { f.Since, f.Heard, f.Handshake = before(time.Second), time.Time{}, time.Time{} },
			"the gate has only begun to listen"},
		"nobody's, never heard": {func(f *Facts) { nobody(f); never(f) }, "nothing heard, ever; it has no person yet"},
		"nobody's, and it calls": {func(f *Facts) { nobody(f); f.Handshake = time.Time{} },
			"it calls, and does not take the gate's answers; it has no person yet [calls]"},
		"nobody's, and on": {nobody, "its tunnel is on; it has no person yet [on]"},
		"ended, and silent": {func(f *Facts) {
			f.End, f.Heard, f.Handshake = before(time.Hour), before(time.Hour), before(2*time.Hour)
		}, "last heard <-1h0m0s>; its access has ended"},
		"no place":           {func(f *Facts) { f.Opens, f.Inside = 0, 0 }, "its tunnel is on; Aysel's groups open no place yet [on]"},
		"no place it may":    {func(f *Facts) { f.Inside = 0 }, "its tunnel is on; the gate may open none of Aysel's places [on]"},
		"no name asked":      {func(f *Facts) { f.Asked = time.Time{} }, "its tunnel is on; it has not asked the gate for a name yet [on]"},
		"locked":             {locked, "its tunnel is on; Aysel's code is what is missing [on]"},
		"unlocking is ended": {func(f *Facts) { locked(f); f.Closed = t0.Add(time.Hour) }, "its tunnel is on; wrong codes closed Aysel's unlocking [on]"},
		"no code yet":        {func(f *Facts) { locked(f); f.Code = false }, "its tunnel is on; Aysel has no code yet [on]"},
		"a setup code waits": {func(f *Facts) { locked(f); f.Code, f.SetupEnd = false, t0.Add(time.Hour) }, "its tunnel is on; Aysel's setup code waits to be used [on]"},
		"setup has begun":    {func(f *Facts) { locked(f); f.Code, f.KeyEnd = false, t0.Add(time.Hour) }, "its tunnel is on; Aysel began to set up the code [on]"},
		"an admin's device":  {func(f *Facts) { nobody(f); f.Admin = true }, "its tunnel is on [on]"},
	} {
		f := well()
		tc.change(&f)
		if got := said(LineOf(f)); got != tc.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestPlacesAreNamedAndTheRestCounted(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{nil, ""},
		{[]string{"A"}, "A"},
		{[]string{"A", "B"}, "A and B"},
		{[]string{"A", "B", "C", "D"}, "A, B, C and D"},
		{[]string{"A", "B", "C", "D", "E"}, "A, B, C and 2 more"},
	} {
		given := append([]string(nil), tc.names...)
		if got := list(tc.names); got != tc.want {
			t.Errorf("%v: %q", tc.names, got)
		}
		if strings.Join(given, " ") != strings.Join(tc.names, " ") {
			t.Errorf("the names given were changed: %v", tc.names)
		}
	}
}

// FuzzEveryDeviceGetsOneAnswer holds for any facts, sensible or not: the
// stops are lit up to the one it ends at and unlit from there, the stops
// past it say nothing, and no sentence is empty, names nobody as somebody,
// or says a time the gate does not have.
func FuzzEveryDeviceGetsOneAnswer(f *testing.F) {
	f.Add(uint32(0), int64(0), int64(0), int64(0), int64(0), int64(0), int64(0), int64(0), int64(0), int64(0))
	f.Add(uint32(0xffffffff), int64(4), int64(100), int64(4), int64(600), int64(-600), int64(-600), int64(0), int64(-60), int64(90000))
	f.Add(uint32(0b1011), int64(4), int64(0), int64(4), int64(0), int64(0), int64(0), int64(0), int64(0), int64(90000))
	f.Fuzz(func(t *testing.T, bits uint32, heardAgo, shook, read, asked, end, until, closed, setup, since int64) {
		bit := func(i int) bool { return bits>>i&1 == 1 }
		ago := func(s int64) time.Time {
			if s == 0 {
				return time.Time{}
			}
			return t0.Add(-time.Duration(s%1e9) * time.Second)
		}
		x := Facts{
			Now: t0, Noun: "device", Name: "gate.example.org", Peer: "gate.example.org:51820",
			Admin: bit(0), OwnEnd: bit(1), Called: bit(2), NeedsNames: bit(3), Code: bit(4),
			Opens: int(bits >> 8 & 3), Inside: int(bits >> 10 & 3),
			End: ago(end), Signs: Signs{Since: ago(since), Read: ago(read), Heard: ago(heardAgo), Asked: ago(asked)}, Handshake: ago(shook),
			Until: ago(until), Closed: ago(closed),
		}
		// A setup code waits, or the key it showed, never both.
		if bit(12) {
			x.KeyEnd, x.KeyHere = ago(setup), bit(13)
		} else {
			x.SetupEnd = ago(setup)
		}
		if bit(5) {
			x.Noun = "phone"
		}
		if bit(6) {
			x.Person = "Aysel"
			if bit(7) {
				x.Coded = []string{"Wiki"}
			}
		}
		a := Of(x)
		for i, m := range a.Marks {
			if m.Stop != Stop(i) || m.Lit != (Stop(i) < a.At) || (len(m.Say) == 0) != (Stop(i) > a.At) {
				t.Fatalf("it ends at %v, and %v is %+v", a.At, Stop(i), m)
			}
		}
		if a.Head == "" || a.At != Everywhere && (len(a.Body) == 0 || a.Blind && a.At != Heard) {
			t.Fatalf("%+v", a)
		}
		// The line for root's terminal says the same.
		l := LineOf(x)
		if l.Say == "" || l.On && !l.Calls || !l.On && l.More != "" && a.At != LetIn || (l.On && l.More == "") != (a.At == Everywhere) ||
			a.At > LetIn && (l.Calls != (a.At > Heard) || l.On != (a.At > Tunnel)) {
			t.Fatalf("it ends at %v, and the line is %+v", a.At, l)
		}
		every := []Text{{{Text: a.Head}}, a.Body}
		for _, m := range a.Marks {
			every = append(every, m.Say)
		}
		for _, y := range a.Tries {
			if len(y.Do) == 0 {
				t.Fatal("nothing to try")
			}
			every = append(every, y.Do, y.Hint)
		}
		for _, s := range every {
			for _, p := range s {
				if (p.Text == "") == p.At.IsZero() || (p.As == "") != p.At.IsZero() {
					t.Fatalf("a piece that says nothing, or two things: %+v", p)
				}
			}
			if said := plain(s); x.Person == "" && (strings.HasPrefix(said, "'s") || strings.Contains(said, " 's") || strings.Contains(said, "  ")) {
				t.Fatalf("nobody is named: %q", said)
			}
		}
	})
}
