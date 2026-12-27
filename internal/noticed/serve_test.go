package noticed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
)

const theGate = "gate.example.org"

var (
	theBot     = notice.Bot{Token: "123456789:AAexampleexampleexampleexampleexamp", Name: "gate_example_bot", Chat: -1001, Title: "The admins"}
	theAccount = notice.Account{Host: "mail.example.org", Port: 465, User: "borte", Password: "a long password", From: "borte@example.org",
		To: []string{"nigar@example.org", "rauf@example.org"}}
	oneCode = noticewire.Code(strings.Repeat("a", 22))
)

func keptBot(t *testing.T) []byte {
	t.Helper()
	b, err := theBot.Keep()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func keptAccount(t *testing.T) []byte {
	t.Helper()
	b, err := theAccount.Keep()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeReach is both services: it writes down what goes out, and answers as the
// test says.
type fakeReach struct {
	mu     sync.Mutex
	out    []string
	result func() notice.Result // nil for Sent
	hold   bool                 // ends only with its context
}

func (f *fakeReach) goes(ctx context.Context, what string) notice.Result {
	f.mu.Lock()
	f.out = append(f.out, what)
	answer, hold := f.result, f.hold
	f.mu.Unlock()
	if hold {
		<-ctx.Done()
		return notice.Unreachable
	}
	if answer != nil {
		return answer()
	}
	return notice.Sent
}

func (f *fakeReach) went() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.out...)
}

func (f *fakeReach) Telegram(ctx context.Context, b notice.Bot, t notice.Text) notice.Result {
	return f.goes(ctx, fmt.Sprintf("to %s with %s: %v", b.Title, b.Token, t))
}

func (f *fakeReach) Mail(ctx context.Context, a notice.Account, t notice.Text) notice.Result {
	return f.goes(ctx, fmt.Sprintf("to %v with %s: %v", a.To, a.Password, t))
}

func (f *fakeReach) Bot(ctx context.Context, token string) (string, notice.Result) {
	if r := f.goes(ctx, "bot of "+token); r != notice.Sent {
		return "", r
	}
	return theBot.Name, notice.Sent
}

func (f *fakeReach) Join(ctx context.Context, token string, code noticewire.Code) (int64, string, notice.Result) {
	if r := f.goes(ctx, "join "+token+" "+string(code)); r != notice.Sent {
		return 0, "", r
	}
	return theBot.Chat, theBot.Title, notice.Sent
}

// server for a test, with both channels on, a clock the test moves and what
// was logged.
type bench struct {
	*server
	reach *fakeReach
	clock time.Time
	said  *bytes.Buffer
}

func newBench(t *testing.T, change func(*Config)) *bench {
	t.Helper()
	b := &bench{reach: &fakeReach{}, clock: time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC), said: &bytes.Buffer{}}
	cfg := Config{BortedUID: 981, Name: theGate, Telegram: keptBot(t), Mail: keptAccount(t), Reach: b.reach, Log: slog.New(slog.NewTextHandler(b.said, nil))}
	if change != nil {
		change(&cfg)
	}
	s, err := newServer(cfg, func() time.Time { return b.clock })
	if err != nil {
		t.Fatal(err)
	}
	b.server = s
	return b
}

func (b *bench) happened(kind notice.Kind) notice.Message {
	return notice.Message{Events: []notice.Event{{Kind: kind, N: 1}}, Since: b.clock}
}

func (b *bench) tellOne(c notice.Channel) notice.Result {
	return b.answer(context.Background(), noticewire.Request{Verb: noticewire.Tell, Channel: c, Message: b.happened(notice.Device)}).Result
}

// Each channel gets borte-notice's own words with its own secret, and the one
// that is off gets nothing.
func TestWhatHappenedGoesToTheChannelInBortesWords(t *testing.T) {
	b := newBench(t, nil)
	m := b.happened(notice.Device)
	words := notice.Say(m, theGate, b.clock)
	for c, want := range map[notice.Channel]string{
		notice.Telegram: fmt.Sprintf("to The admins with %s: %v", theBot.Token, words),
		notice.Mail:     fmt.Sprintf("to %v with %s: %v", theAccount.To, theAccount.Password, words),
	} {
		b.reach.out = nil
		if r := b.tellOne(c); r != notice.Sent || !reflect.DeepEqual(b.reach.out, []string{want}) {
			t.Errorf("%s: %v, %q; want %q", c, r, b.reach.out, want)
		}
	}
	off := newBench(t, func(c *Config) { c.Mail = nil })
	if r := off.tellOne(notice.Mail); r != notice.Off || len(off.reach.out) != 0 {
		t.Errorf("a channel that is off: %v, %q", r, off.reach.out)
	}
	if r := off.tellOne(notice.Telegram); r != notice.Sent {
		t.Errorf("the other one: %v", r)
	}
}

// A borted that was taken over cannot flood a channel: twelve messages an hour
// go out and no more, the last says that there is more, and one channel's
// count is not the other's.
func TestAChannelTakesTwelveAnHourWhateverBortedAsks(t *testing.T) {
	b := newBench(t, nil)
	const more = "There is more."
	for i := range mostSent {
		if r := b.tellOne(notice.Telegram); r != notice.Sent {
			t.Fatalf("message %d: %v", i+1, r)
		}
		if last := i == mostSent-1; strings.Contains(b.reach.out[i], more) != last {
			t.Errorf("message %d: %q", i+1, b.reach.out[i])
		}
		b.clock = b.clock.Add(time.Minute)
	}
	for range 40 {
		if r := b.tellOne(notice.Telegram); r != notice.TooMany {
			t.Fatalf("over the limit: %v", r)
		}
	}
	if len(b.reach.out) != 12 {
		t.Fatalf("%d messages went out", len(b.reach.out))
	}
	if r := b.tellOne(notice.Mail); r != notice.Sent {
		t.Errorf("the other channel: %v", r)
	}
	// Root's own test is no notice.
	if r := b.answer(context.Background(), noticewire.Request{Verb: noticewire.Test, Channel: notice.Telegram}); r.Result != notice.Sent {
		t.Errorf("root's test: %v", r.Result)
	}
	// The first left 48 minutes from now, the second a minute later.
	b.clock = b.clock.Add(47*time.Minute + 59*time.Second)
	if r := b.tellOne(notice.Telegram); r != notice.TooMany {
		t.Errorf("a second early: %v", r)
	}
	b.clock = b.clock.Add(time.Second)
	if r := b.tellOne(notice.Telegram); r != notice.Sent {
		t.Errorf("an hour after the first: %v", r)
	}
	if r := b.tellOne(notice.Telegram); r != notice.TooMany {
		t.Errorf("a second one in its place: %v", r)
	}
}

// A message whose fate is not known may have arrived, so the tries have a
// limit too.
func TestAChannelThatFailsIsNotTriedWithoutEnd(t *testing.T) {
	b := newBench(t, nil)
	b.reach.result = func() notice.Result { return notice.Unreachable }
	for i := range mostTried {
		if r := b.tellOne(notice.Mail); r != notice.Unreachable {
			t.Fatalf("try %d: %v", i+1, r)
		}
	}
	if r := b.tellOne(notice.Mail); r != notice.TooMany || len(b.reach.out) != 30 {
		t.Errorf("one more: %v, after %d tries", r, len(b.reach.out))
	}
	// What did not arrive takes no message's place.
	b = newBench(t, nil)
	b.reach.result = func() notice.Result { return notice.Busy }
	for range 5 {
		b.tellOne(notice.Mail)
	}
	b.reach.result = func() notice.Result { return notice.SentToSome }
	for i := range mostSent {
		if r := b.tellOne(notice.Mail); r != notice.SentToSome {
			t.Fatalf("message %d after failures: %v", i+1, r)
		}
	}
	if r := b.tellOne(notice.Mail); r != notice.TooMany {
		t.Errorf("a thirteenth: %v", r)
	}
}

// Many at once are held to the same limit: one that is on its way counts.
func TestMessagesOnTheirWayCount(t *testing.T) {
	b := newBench(t, nil)
	var all sync.WaitGroup
	results := make(chan notice.Result, 50)
	for range cap(results) {
		all.Go(func() { results <- b.tellOne(notice.Telegram) })
	}
	all.Wait()
	close(results)
	sent := 0
	for r := range results {
		if r == notice.Sent {
			sent++
		} else if r != notice.TooMany {
			t.Errorf("%v", r)
		}
	}
	if sent != 12 || len(b.reach.went()) != 12 {
		t.Errorf("%d said sent, %d went out", sent, len(b.reach.went()))
	}
}

func TestWhichChannelsAreOn(t *testing.T) {
	state := noticewire.Request{Verb: noticewire.State}
	if r, want := newBench(t, nil).answer(context.Background(), state), (noticewire.Reply{Result: notice.Sent, Telegram: "The admins", Mail: "nigar@example.org and 1 more"}); r != want {
		t.Errorf("both on: %+v", r)
	}
	if r, want := newBench(t, func(c *Config) { c.Telegram, c.Mail = nil, nil }).answer(context.Background(), state), (noticewire.Reply{Result: notice.Sent}); r != want {
		t.Errorf("both off: %+v", r)
	}
	// Settings that cannot be used leave their channel off, and only the
	// journal says why, without a word of them.
	b := newBench(t, func(c *Config) {
		c.Telegram = append(c.Telegram, 0)
		c.Mail = keptBot(t) // the other channel's
	})
	if r := b.answer(context.Background(), state); r != (noticewire.Reply{Result: notice.Sent}) {
		t.Errorf("damaged settings: %+v", r)
	}
	if said := b.said.String(); strings.Count(said, "cannot be used") != 2 || strings.Contains(said, theBot.Token) || strings.Contains(said, theBot.Title) {
		t.Errorf("logged: %s", said)
	}
}

// What root asks before a channel is on goes to the service with what root
// gave, and only the first message's settings are the ones to be kept.
func TestRootTriesAChannelBeforeItIsOn(t *testing.T) {
	b := newBench(t, func(c *Config) { c.Telegram, c.Mail = nil, nil })
	hello := fmt.Sprint(notice.Hello(theGate))
	for _, c := range []struct {
		ask  noticewire.Request
		want noticewire.Reply
		out  string
	}{
		{noticewire.Request{Verb: noticewire.Find, Token: theBot.Token}, noticewire.Reply{Result: notice.Sent, Bot: theBot.Name}, "bot of " + theBot.Token},
		{noticewire.Request{Verb: noticewire.Join, Token: theBot.Token, Code: oneCode}, noticewire.Reply{Result: notice.Sent, Chat: -1001, Title: "The admins"},
			"join " + theBot.Token + " " + string(oneCode)},
		{noticewire.Request{Verb: noticewire.Try, Channel: notice.Telegram, Settings: keptBot(t)}, noticewire.Reply{Result: notice.Sent},
			"to The admins with " + theBot.Token + ": " + hello},
		{noticewire.Request{Verb: noticewire.Try, Channel: notice.Mail, Settings: keptAccount(t)}, noticewire.Reply{Result: notice.Sent},
			fmt.Sprintf("to %v with %s: %s", theAccount.To, theAccount.Password, hello)},
	} {
		b.reach.out = nil
		if r := b.answer(context.Background(), c.ask); r != c.want || !reflect.DeepEqual(b.reach.out, []string{c.out}) {
			t.Errorf("%d: %+v, %q", c.ask.Verb, r, b.reach.out)
		}
	}
	// A try keeps nothing: the channel is on once root's command kept it.
	b.reach.out = nil
	for _, v := range []noticewire.Verb{noticewire.Test, noticewire.Tell} {
		for _, c := range []notice.Channel{notice.Telegram, notice.Mail} {
			if r := b.answer(context.Background(), noticewire.Request{Verb: v, Channel: c, Message: b.happened(notice.Device)}); r != (noticewire.Reply{Result: notice.Off}) {
				t.Errorf("%d by %s: %+v", v, c, r)
			}
		}
	}
	if len(b.reach.out) != 0 {
		t.Errorf("went out: %q", b.reach.out)
	}
}

// However a service answers, what is answered is one the protocol takes, and
// no log holds a secret or a name.
func TestEveryEndIsAnAnswer(t *testing.T) {
	asks := []noticewire.Request{{Verb: noticewire.State}, {Verb: noticewire.Find, Token: theBot.Token}, {Verb: noticewire.Join, Token: theBot.Token, Code: oneCode}}
	for r := notice.Sent; r.Valid(); r++ {
		b := newBench(t, nil)
		b.reach.result = func() notice.Result { return r }
		all := append([]noticewire.Request(nil), asks...)
		for c, kept := range map[notice.Channel][]byte{notice.Telegram: keptBot(t), notice.Mail: keptAccount(t)} {
			all = append(all, noticewire.Request{Verb: noticewire.Tell, Channel: c, Message: b.happened(notice.EveryoneOut)},
				noticewire.Request{Verb: noticewire.Try, Channel: c, Settings: kept}, noticewire.Request{Verb: noticewire.Test, Channel: c})
		}
		for _, ask := range all {
			got := b.answer(context.Background(), ask)
			if _, err := noticewire.EncodeReply(ask.Verb, got); err != nil {
				t.Errorf("verb %d, result %d: %+v is no answer", ask.Verb, r, got)
			}
			if ask.Verb != noticewire.State && got.Result != r {
				t.Errorf("verb %d: %v, not %v", ask.Verb, got.Result, r)
			}
		}
		for _, secret := range []string{theBot.Token, theBot.Title, theAccount.Password, theAccount.User + "@", "nigar", "Everyone"} {
			if strings.Contains(b.said.String(), secret) {
				t.Errorf("result %d: the log holds %q: %s", r, secret, b.said)
			}
		}
	}
}

func TestBorteNoticeRefusesAConfigurationItCannotServe(t *testing.T) {
	good := Config{BortedUID: 981, Name: theGate, Reach: &fakeReach{}, Log: slog.New(slog.DiscardHandler)}
	if _, err := newServer(good, time.Now); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*Config){
		"root as borted": func(c *Config) { c.BortedUID = 0 },
		"no name":        func(c *Config) { c.Name = "" },
		"a wildcard":     func(c *Config) { c.Name = "*.example.org" },
		"no reach":       func(c *Config) { c.Reach = nil },
		"no log":         func(c *Config) { c.Log = nil },
	} {
		c := good
		change(&c)
		if _, err := newServer(c, time.Now); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
