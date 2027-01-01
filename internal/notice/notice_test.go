package notice

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const gate = "gate.example.org"

var noon = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func texts(t Text) []string {
	var out []string
	for _, l := range t.Lines {
		out = append(out, l.Text)
	}
	return out
}

func TestWhatANoticeSays(t *testing.T) {
	for _, x := range []struct {
		events  []Event
		subject string
		lines   []string
	}{
		{[]Event{{Admin, 1}}, "Was it you? New admin", []string{"A new admin was added.", askYou}},
		{[]Event{{Device, 3}}, "Was it you? New device", []string{"Three new devices joined.", askYou}},
		{[]Event{{Device, 40}}, "Was it you? New device", []string{"40 new devices joined.", askYou}},
		{[]Event{{Device, 99}}, "Was it you? New device", []string{"99 or more new devices joined.", askYou}},
		{[]Event{{PersonClosed, 1}}, "Was it you? Wrong codes closed a way in", []string{"Wrong codes closed someone's unlocking.", askYou}},
		{[]Event{{PersonClosed, 2}}, "Was it you? Wrong codes closed a way in", []string{"Wrong codes closed someone's unlocking, twice.", askYou}},
		{[]Event{{AdminClosed, 12}}, "Was it you? Wrong codes closed a way in", []string{"Wrong codes closed an admin's sign-in, twelve times.", askYou}},
		{[]Event{{Outside, 99}}, "Was it you? Asked for a place outside the ceiling",
			[]string{"Somebody asked for a place outside the networks root allows, 99 times or more.", askYou}},
		{[]Event{{PagesCert, 7}}, "The gate needs you: the pages' certificate ends in 7 days",
			[]string{"The certificate of the gate's pages ends in 7 days, and Borte could not renew it.", askGate}},
		{[]Event{{PlacesCert, 0}}, "The gate needs you: the web places' certificate has ended",
			[]string{"The certificate of the web places has ended, and Borte could not renew it.", askGate}},
		{[]Event{{PagesOwnCert, 1}}, "The gate needs you: the pages' certificate ends in 1 day",
			[]string{"The certificate of the gate's pages ends in 1 day. It is root's own, so root puts a new one in place.", askGate}},
		{[]Event{{NoBackup, 3}}, "The gate needs you: no backup for 3 days", []string{"The gate made no backup for 3 days.", askGate}},
		{[]Event{{PlaceStopped, 2}}, "The gate needs you: web place stopped",
			[]string{"Two web places were stopped, because their apps show other certificates.", askGate}},
		{[]Event{{RecoveryUsed, 1}, {Device, 1}, {AuditBroken, 1}}, "Was it you? Recovery code used, and 2 more",
			[]string{"An admin signed in with a recovery code.", "A new device joined.", "The audit log does not hold together.", askYou, askLog}},
		{[]Event{{NoCopy, 1}}, "The gate needs you: no copy of the audit log for 1 day", []string{"The audit log's copy has not arrived for 1 day.", askLog}},
		{[]Event{{AuditBroken, 1}, {NoCopy, 8}}, "The gate needs you: the audit log does not hold together, and 1 more",
			[]string{"The audit log does not hold together.", "The audit log's copy has not arrived for 8 days.", askLog}},
		{[]Event{{Device, 1}, {NoBackup, 3}, {NoCopy, 99}}, "Was it you? New device, and 2 more",
			[]string{"A new device joined.", "The gate made no backup for 3 days.", "The audit log's copy has not arrived for 99 days.", askYou, askBoth}},
		{[]Event{{Newer, 1}}, "The gate needs you: a newer Borte is out", []string{"A newer Borte is out.", askNew}},
		{[]Event{{PagesHand, 14}}, "The gate needs you: the pages' certificate ends in 14 days",
			[]string{"The certificate of the gate's pages ends in 14 days. Its DNS record is written by hand.", askHand}},
		{[]Event{{PagesHand, 0}, {PlacesHand, 3}}, "The gate needs you: the pages' certificate has ended, and 1 more",
			[]string{"The certificate of the gate's pages has ended. Its DNS record is written by hand.",
				"The certificate of the web places ends in 3 days. Its DNS record is written by hand.", askHere}},
		{[]Event{{PagesEarly, 1}, {PlacesEarly, 1}}, "The gate needs you: the pages' certificate has to be renewed early, and 1 more",
			[]string{"The certificate of the gate's pages has to be renewed now, weeks before it ends. Its DNS record is written by hand.",
				"The certificate of the web places has to be renewed now, weeks before it ends. Its DNS record is written by hand.", askHand}},
		{[]Event{{NoBackup, 3}, {PagesHand, 1}, {PlacesHand, 0}}, "The gate needs you: no backup for 3 days, and 2 more",
			[]string{"The gate made no backup for 3 days.", "The certificate of the gate's pages ends in 1 day. Its DNS record is written by hand.",
				"The certificate of the web places has ended. Its DNS record is written by hand.", askGate, askHand}},
		{[]Event{{Device, 1}, {NoBackup, 3}, {AuditBroken, 1}, {Newer, 1}}, "Was it you? New device, and 3 more",
			[]string{"A new device joined.", "The gate made no backup for 3 days.", "The audit log does not hold together.", "A newer Borte is out.", askYou, askBoth, askNew}},
		{[]Event{{Device, 1}, {NoBackup, 3}}, "Was it you? New device, and 1 more", []string{"A new device joined.", "The gate made no backup for 3 days.", askYou, askGate}},
	} {
		m := Message{Events: x.events, Since: noon}
		if !m.Valid() {
			t.Errorf("%v is not a message", x.events)
		}
		got := Say(m, gate, noon)
		if got.Subject != x.subject || got.Gate != gate || !slices.Equal(texts(got), x.lines) {
			t.Errorf("%v says %q: %q", x.events, got.Subject, texts(got))
		}
	}
	more := Say(Message{Events: []Event{{Admin, 1}}, Since: noon, More: true}, gate, noon)
	if lines := texts(more); lines[len(lines)-1] != sayMore {
		t.Errorf("a message with more says %q", lines)
	}
}

// A notice that waited says from when it is; one that went at once does not.
func TestALateNoticeSaysWhen(t *testing.T) {
	m := Message{Events: []Event{{Device, 1}}, Since: time.Date(2026, 12, 27, 2, 41, 0, 0, time.FixedZone("", 4*3600))}
	for after, want := range map[time.Duration]bool{0: false, 9 * time.Minute: false, 10 * time.Minute: true, 5 * time.Hour: true, -time.Hour: false} {
		got := strings.Contains(strings.Join(texts(Say(m, gate, m.Since.Add(after))), "\n"), "This is from 22:41 UTC on 26 December.")
		if got != want {
			t.Errorf("%v later: says when = %v", after, got)
		}
	}
}

// Every kind has a whole sentence for every number it takes, and none holds a
// link, an address, or a word that asks for a code.
func TestEveryNoticeIsAWholeSentence(t *testing.T) {
	if len(kinds) != MaxEvents {
		t.Errorf("there are %d kinds, and a message takes %d", len(kinds), MaxEvents)
	}
	ascii := regexp.MustCompile(`^[ -~]{1,120}$`)
	whole := regexp.MustCompile(`^[A-Z0-9][ -~]*[.]$`)
	odd := regexp.MustCompile(`(?i)https?:|www\.|@|\benter\b|\btype\b|%!|  |\b[01] days\b`)
	for k, v := range kinds {
		if (k < PagesCert) != k.yours() || v.asks > askedHand {
			t.Errorf("kind %d is told in the wrong half", k)
		}
		for n := range 256 {
			e := Event{k, uint8(n)}
			if want := n >= int(v.least) && n <= int(v.most); e.Valid() != want {
				t.Fatalf("%v is valid: %v", e, e.Valid())
			}
			if !e.Valid() {
				continue
			}
			got := Say(Message{Events: []Event{e}, Since: noon, More: true}, gate, noon.Add(time.Hour))
			if !ascii.MatchString(got.Subject) || odd.MatchString(got.Subject) {
				t.Errorf("%v has the subject %q", e, got.Subject)
			}
			for _, l := range texts(got) {
				if !whole.MatchString(l) || odd.MatchString(l) {
					t.Errorf("%v says %q", e, l)
				}
			}
		}
	}
	for _, x := range []Text{Hello(gate), Test(gate)} {
		if !ascii.MatchString(x.Subject) || len(x.Lines) != 2 || !x.Lines[0].Strong || x.Lines[1].Text != Never {
			t.Errorf("%+v", x)
		}
	}
}

// What borted hands over has no room for a text: numbers, a flag and a time.
func TestAMessageHasNoRoomForWords(t *testing.T) {
	want := map[string]string{"Message.Events": "[]notice.Event", "Message.Since": "time.Time", "Message.More": "bool",
		"Event.Kind": "notice.Kind", "Event.N": "uint8"}
	got := map[string]string{}
	for _, v := range []any{Message{}, Event{}} {
		for _, f := range reflect.VisibleFields(reflect.TypeOf(v)) {
			got[reflect.TypeOf(v).Name()+"."+f.Name] = f.Type.String()
		}
	}
	if !reflect.DeepEqual(got, want) || reflect.TypeOf(Kind(0)).Kind() != reflect.Uint8 {
		t.Errorf("a message holds %v", got)
	}
}

func TestAMessageIsHeldToItsShape(t *testing.T) {
	good := Message{Events: []Event{{Admin, 1}, {Device, 2}}, Since: noon}
	if !good.Valid() {
		t.Fatal("a good message is refused")
	}
	for name, change := range map[string]func(*Message){
		"nothing happened":        func(m *Message) { m.Events = nil },
		"one kind twice":          func(m *Message) { m.Events = []Event{{Device, 1}, {Device, 1}} },
		"out of order":            func(m *Message) { m.Events = []Event{{Device, 1}, {Admin, 1}} },
		"no such kind":            func(m *Message) { m.Events = []Event{{10, 1}} },
		"kind 0":                  func(m *Message) { m.Events = []Event{{0, 1}} },
		"no times":                func(m *Message) { m.Events = []Event{{Admin, 0}} },
		"too many times":          func(m *Message) { m.Events = []Event{{Admin, 100}} },
		"a certificate too early": func(m *Message) { m.Events = []Event{{PagesCert, 15}} },
		"a record too early":      func(m *Message) { m.Events = []Event{{PagesHand, 15}} },
		"no time":                 func(m *Message) { m.Since = time.Time{} },
		"half a second":           func(m *Message) { m.Since = noon.Add(time.Second / 2) },
		"after 2100":              func(m *Message) { m.Since = time.Unix(maxTime+1, 0) },
	} {
		m := Message{Events: slices.Clone(good.Events), Since: good.Since}
		change(&m)
		if m.Valid() {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestEveryResultHasItsWords(t *testing.T) {
	seen := map[string]Result{}
	for r := range Result(255) {
		if r.Valid() != (r >= Sent && r <= TooMany) {
			t.Errorf("result %d is valid: %v", r, r.Valid())
		}
		for _, c := range []Channel{Telegram, Mail} {
			s := r.Say(c)
			if !r.Valid() {
				if s != "" {
					t.Errorf("result %d says %q", r, s)
				}
				continue
			}
			if !strings.HasSuffix(s, ".") || s[0] < 'A' || s[0] > 'Z' {
				t.Errorf("result %d by %v says %q", r, c, s)
			}
			if other, ok := seen[s]; ok && other != r {
				t.Errorf("results %d and %d both say %q", r, other, s)
			}
			seen[s] = r
		}
		if r.Arrived() != (r == Sent || r == SentToSome) {
			t.Errorf("result %d arrived: %v", r, r.Arrived())
		}
	}
	if Channel(0).Valid() || Channel(3).Valid() || Channel(3).String() != "no channel" || Telegram.String() != "Telegram" || Mail.String() != "mail" {
		t.Error("the channels are not the two there are")
	}
}

// Two new devices are two; a certificate that has seven days left and then
// three has three.
func TestWhichNoticesAddUp(t *testing.T) {
	for _, k := range []Kind{Admin, AdminCodes, RecoveryUsed, AdminClosed, PersonClosed, Device, Outside, EveryoneOut, Ceiling, PlaceStopped} {
		if !k.Adds() {
			t.Errorf("kind %d does not add up", k)
		}
	}
	for _, k := range []Kind{0, PagesCert, PagesOwnCert, PlacesCert, PlacesOwnCert, NoBackup, AuditBroken, NoCopy, Newer, PagesHand, PlacesHand, PagesEarly, PlacesEarly, 99} {
		if k.Adds() {
			t.Errorf("kind %d adds up", k)
		}
	}
}
