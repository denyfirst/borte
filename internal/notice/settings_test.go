package notice

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// The shape of a token, with a number too short to be one of Telegram's.
const madeUp = "12345:AAaaBBbbCCccDDddEEeeFFffGGggHHhh_-0"

func bot() Bot {
	return Bot{Token: madeUp, Name: "example_gate_bot", Chat: -1001234567890, Title: "IT on call"}
}

func account() Account {
	return Account{Host: "mail.example.org", Port: 465, User: "gate@example.org", Password: "pässword 1",
		From: "gate@example.org", To: []string{"it@example.org", "leyla@example.org"}}
}

func TestSettingsAreKeptAndReadBack(t *testing.T) {
	for _, chat := range []int64{1, 987654321, -5, -1001234567890, 1<<63 - 1, -1 << 63} {
		b := bot()
		b.Chat = chat
		kept, err := b.Keep()
		if err != nil || len(kept) > MaxSettings {
			t.Fatal(err, len(kept))
		}
		if got, err := KeptBot(kept); err != nil || got != b {
			t.Errorf("%+v came back as %+v (%v)", b, got, err)
		}
		if _, err := KeptAccount(kept); err == nil {
			t.Error("a bot was read as a mail account")
		}
	}
	big := account()
	big.Port, big.User, big.Password, big.To = 587, strings.Repeat("u", MaxSecret), strings.Repeat("p", MaxSecret), nil
	for i := range MaxRecipients {
		big.To = append(big.To, strings.Repeat("a", 60)+string(rune('0'+i))+"@"+strings.Repeat(strings.Repeat("d", 60)+".", 3)+"org")
	}
	for _, a := range []Account{account(), big} {
		kept, err := a.Keep()
		if err != nil || len(kept) > MaxSettings {
			t.Fatal(err, len(kept))
		}
		if got, err := KeptAccount(kept); err != nil || !reflect.DeepEqual(got, a) {
			t.Errorf("%+v came back as %+v (%v)", a, got, err)
		}
		if _, err := KeptBot(kept); err == nil {
			t.Error("a mail account was read as a bot")
		}
		for n := range kept {
			if _, err := KeptAccount(kept[:n]); err == nil && n < len(kept) {
				// The addresses run to the end, so a cut between two of them
				// reads as fewer.
				if got, _ := KeptAccount(kept[:n]); len(got.To) == len(a.To) {
					t.Errorf("the first %d bytes were read as all of it", n)
				}
			}
		}
	}
}

// The settings stay on the server from one release to the next, so their form
// is written out here.
func TestTheKeptFormStaysAsItIs(t *testing.T) {
	b, err := Bot{Token: madeUp, Name: "a_bot", Chat: -2, Title: "IT"}.Keep()
	if want := "\x01\x01\xff\xff\xff\xff\xff\xff\xff\xfe\x00\x29" + madeUp + "\x00\x05a_bot\x00\x02IT"; err != nil || string(b) != want {
		t.Errorf("a bot is kept as %q", b)
	}
	a, err := Account{Host: "m.example.org", Port: 465, User: "u", Password: "p", From: "f@example.org", To: []string{"a@example.org", "b@example.org"}}.Keep()
	if want := "\x02\x01\x01\xd1\x00\x0dm.example.org\x00\x01u\x00\x01p\x00\x0df@example.org\x00\x0da@example.org\x00\x0db@example.org"; err != nil || string(a) != want {
		t.Errorf("an account is kept as %q", a)
	}
}

// Settings of a later form are not guessed at.
func TestSettingsOfAnotherFormAreNotRead(t *testing.T) {
	b, _ := bot().Keep()
	a, _ := account().Keep()
	b[1]++
	a[1]++
	if _, err := KeptBot(b); err != ErrSettings {
		t.Errorf("a bot of form 2: %v", err)
	}
	if _, err := KeptAccount(a); err != ErrSettings {
		t.Errorf("an account of form 2: %v", err)
	}
	for _, none := range [][]byte{nil, {1}, {1, 1}, {2, 1}} {
		if _, err := KeptBot(none); err != ErrSettings {
			t.Errorf("a bot of %x: %v", none, err)
		}
		if _, err := KeptAccount(none); err != ErrSettings {
			t.Errorf("an account of %x: %v", none, err)
		}
	}
}

func TestSettingsBorteDoesNotTake(t *testing.T) {
	for name, change := range map[string]func(*Bot){
		"no token":           func(b *Bot) { b.Token = "" },
		"a path in it":       func(b *Bot) { b.Token = "12345:../../AAaaBBbbCCccDDddEEeeFFffGG" },
		"a line end in it":   func(b *Bot) { b.Token = madeUp + "\n" },
		"a question mark":    func(b *Bot) { b.Token = madeUp + "?" },
		"no colon":           func(b *Bot) { b.Token = strings.Replace(madeUp, ":", "", 1) },
		"a token too long":   func(b *Bot) { b.Token = "12345:" + strings.Repeat("A", 65) },
		"no name":            func(b *Bot) { b.Name = "" },
		"a name with an @":   func(b *Bot) { b.Name = "@example_gate_bot" },
		"no chat":            func(b *Bot) { b.Chat = 0 },
		"no title":           func(b *Bot) { b.Title = "" },
		"a title in 2 lines": func(b *Bot) { b.Title = "IT\non call" },
		"a title turned":     func(b *Bot) { b.Title = "IT \u202eon call" },
	} {
		b := bot()
		change(&b)
		if _, err := b.Keep(); err != ErrSettings || b.Valid() {
			t.Errorf("a bot with %s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*Account){
		"an address for a server": func(a *Account) { a.Host = "203.0.113.25" },
		"a server in one word":    func(a *Account) { a.Host = "localhost" },
		"port 25":                 func(a *Account) { a.Port = 25 },
		"port 0":                  func(a *Account) { a.Port = 0 },
		"no user name":            func(a *Account) { a.User = "" },
		"a user name in 2 lines":  func(a *Account) { a.User = "gate\r\nRCPT" },
		"no password":             func(a *Account) { a.Password = "" },
		"a password with a zero":  func(a *Account) { a.Password = "a\x00b" },
		"a password too long":     func(a *Account) { a.Password = strings.Repeat("p", MaxSecret+1) },
		"no sender":               func(a *Account) { a.From = "" },
		"a sender with a name":    func(a *Account) { a.From = "Gate <gate@example.org>" },
		"nobody to write to":      func(a *Account) { a.To = nil },
		"somebody twice":          func(a *Account) { a.To = []string{"it@example.org", "it@example.org"} },
		"eleven": func(a *Account) {
			a.To = strings.Fields("a@example.org b@example.org c@example.org d@example.org e@example.org f@example.org g@example.org h@example.org i@example.org j@example.org k@example.org")
		},
		"a header in an address": func(a *Account) { a.To = []string{"it@example.org\r\nBcc: x@example.org"} },
	} {
		a := account()
		change(&a)
		if _, err := a.Keep(); err != ErrSettings || a.Valid() {
			t.Errorf("an account with %s: %v", name, err)
		}
	}
}

func TestAMailAddressIsBare(t *testing.T) {
	for s, want := range map[string]bool{
		"it@example.org": true, "first.last+gate@mail.example.org": true, "o'hara@example.org": true, "a@b.co": true,
		"": false, "it": false, "@example.org": false, "it@": false, "it@example": false, "it@Example.org": false,
		"it@example.org.": false, "it@[203.0.113.5]": false, "a@b@example.org": false, `"it"@example.org`: false,
		"it @example.org": false, " it@example.org": false, "it@example.org ": false, ".it@example.org": false,
		"i..t@example.org": false, "it@example.org,x@example.org": false, "it@example.org>": false, "ı@example.org": false,
		strings.Repeat("a", 64) + "@example.org": true, strings.Repeat("a", 65) + "@example.org": false,
	} {
		if ValidMail(s) != want {
			t.Errorf("%q is a mail address: %v", s, !want)
		}
	}
}

// A chat's name is a stranger's text. What is kept of it is one line that can
// be read.
func TestAChatsNameIsMadeFitToShow(t *testing.T) {
	const none = "a chat with no name"
	for in, want := range map[string]string{
		"IT on call": "IT on call", "  IT \t on\r\ncall ": "IT on call", "Növbətçi": "Növbətçi", "☎ IT": "☎ IT",
		"": none, " ": none, "\u202e\u200b": none, "a\u202eb\x1b[31mc": "ab[31mc", "a\xffb": "ab", "\ufeffIT": "IT",
	} {
		if got := Title(in); got != want {
			t.Errorf("%q is shown as %q", in, got)
		}
	}
	long := Title(strings.Repeat("ə ", 200))
	if len(long) > MaxTitle || len(long) < MaxTitle-4 || Title(long) != long {
		t.Errorf("a long name is kept as %d bytes: %q", len(long), long)
	}
}

func TestWhatAChannelIsCalled(t *testing.T) {
	one := account()
	one.To = one.To[:1]
	for got, want := range map[string]string{bot().Called(): "IT on call", account().Called(): "it@example.org and 1 more", one.Called(): "it@example.org"} {
		if got != want {
			t.Errorf("called %q, not %q", got, want)
		}
	}
}

// FuzzKeptSettings holds, for any bytes: reading never panics, and what is
// taken is valid and is written back byte for byte.
func FuzzKeptSettings(f *testing.F) {
	b, _ := bot().Keep()
	a, _ := account().Keep()
	f.Add(b)
	f.Add(a)
	f.Fuzz(func(t *testing.T, in []byte) {
		if b, err := KeptBot(in); err == nil {
			if again, err := b.Keep(); err != nil || !bytes.Equal(again, in) {
				t.Fatalf("a bot from %x went back as %x (%v)", in, again, err)
			}
		}
		if a, err := KeptAccount(in); err == nil {
			if again, err := a.Keep(); err != nil || !bytes.Equal(again, in) {
				t.Fatalf("an account from %x went back as %x (%v)", in, again, err)
			}
		}
	})
}
