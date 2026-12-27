package noticed

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
)

const (
	// The shape of a token, with a number too short to be one of Telegram's.
	token = "12345:AAaaBBbbCCccDDddEEeeFFffGGggHHhh_-0"
	once  = noticewire.Code("Zm9yLXRoZS10ZXN0cy1vbg")
	gate  = "gate.example.org"
	bots  = "POST api.telegram.org/bot" + token + "/"
)

var (
	bot     = notice.Bot{Token: token, Name: "example_gate_bot", Chat: -1001234567890, Title: "IT on call"}
	account = notice.Account{Host: "mail.example.org", Port: 465, User: "gate@example.org", Password: "pässword 1",
		From: "gate@example.org", To: []string{"it@example.org", "leyla@example.org"}}
	joined = notice.Say(notice.Message{Events: []notice.Event{{Kind: notice.Device, N: 3}}, Since: time.Now().Truncate(time.Second)}, gate, time.Now())
)

// telegram is a Sender whose Telegram answers as a test says.
func telegram(t *testing.T, answer http.HandlerFunc) (*Sender, *fakeTelegram) {
	t.Helper()
	a := newAuthority(t)
	f, at := newFakeTelegram(t, a.server(t, telegramHost), tls.VersionTLS13, answer)
	w := &way{to: map[string]string{"api.telegram.org:443": at}}
	return w.sender(a.roots), f
}

func TestANoticeByTelegram(t *testing.T) {
	s, f := telegram(t, says(200, `{"ok":true,"result":{"message_id":7,"chat":{"id":-1001234567890}}}`))
	if r := s.Telegram(t.Context(), bot, joined); r != notice.Sent {
		t.Fatalf("ended with %d", r)
	}
	calls := f.got()
	if len(calls) != 1 || calls[0].path != bots+"sendMessage" {
		t.Fatalf("asked %+v", calls)
	}
	text := "borte · gate.example.org\n\nThree new devices joined.\n\nWas it one of you? The audit log says who, and from which device."
	want := map[string]any{
		"chat_id": -1001234567890.0, "text": text, "link_preview_options": map[string]any{"is_disabled": true},
		"entities": []any{
			map[string]any{"type": "bold", "offset": 0.0, "length": 5.0},
			map[string]any{"type": "code", "offset": 8.0, "length": 16.0},
			map[string]any{"type": "bold", "offset": 26.0, "length": 25.0},
		},
	}
	if !reflect.DeepEqual(calls[0].body, want) {
		t.Errorf("sent %v", calls[0].body)
	}
}

// Each mark covers what it should, counted as Telegram counts, and the
// longest message there can be is one Telegram takes.
func TestTheLongestNoticeFitsTelegram(t *testing.T) {
	m := notice.Message{Since: time.Unix(1, 0), More: true}
	for k := range 256 {
		for n := 255; n > 0; n-- {
			if e := (notice.Event{Kind: notice.Kind(k), N: uint8(n)}); e.Valid() {
				m.Events = append(m.Events, e)
				break
			}
		}
	}
	if !m.Valid() || len(m.Events) != notice.MaxEvents {
		t.Fatalf("not the longest message: %+v", m)
	}
	name := strings.Repeat(strings.Repeat("g", 62)+".", 3) + strings.Repeat("e", 60) + ".org"
	said := notice.Say(m, name, time.Now())
	text, marks := telegramText(said)
	if n := units(text); n > maxTelegram {
		t.Errorf("%d units, and Telegram takes %d", n, maxTelegram)
	}
	all := utf16.Encode([]rune(text))
	var got []string
	for _, e := range marks {
		got = append(got, e.Type+" "+string(utf16.Decode(all[e.Offset:e.Offset+e.Length])))
	}
	want := []string{"bold borte", "code " + name}
	for _, l := range said.Lines {
		if l.Strong {
			want = append(want, "bold "+l.Text)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("marked %q", got)
	}
}

func TestHowTelegramRefuses(t *testing.T) {
	const words = `{"ok":false,"description":"the bot's owner is Leyla"}`
	for name, x := range map[string]struct {
		answer http.HandlerFunc
		want   notice.Result
	}{
		"a token it does not know": {says(401, words), notice.SignInRefused},
		"no such bot":              {says(404, words), notice.SignInRefused},
		"no such chat":             {says(400, words), notice.RecipientRefused},
		"taken out of the group":   {says(403, words), notice.RecipientRefused},
		"read by another program":  {says(409, words), notice.InUse},
		"too many":                 {says(429, words), notice.Busy},
		"broken":                   {says(502, words), notice.Busy},
		"something else":           {says(418, words), notice.Refused},
		"ok, and not ok":           {says(200, words), notice.Unreachable},
		"not JSON":                 {says(200, "<html>sign in to this network</html>"), notice.Unreachable},
		"far too much":             {says(200, `{"ok":true,"result":{"x":"`+strings.Repeat("x", maxAnswer)+`"}}`), notice.Unreachable},
		"far too much, packed": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = io.WriteString(z, `{"ok":true,"result":{"x":"`+strings.Repeat("x", 4<<20)+`"}}`)
			_ = z.Close()
		}, notice.Unreachable},
		"somewhere else": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.org/", http.StatusTemporaryRedirect)
		}, notice.Refused},
	} {
		t.Run(name, func(t *testing.T) {
			s, f := telegram(t, x.answer)
			if r := s.Telegram(t.Context(), bot, joined); r != x.want {
				t.Errorf("ended with %d, not %d", r, x.want)
			}
			if n := len(f.got()); n != 1 {
				t.Errorf("asked %d times", n)
			}
		})
	}
}

// The token goes to Telegram and to nobody who only says so.
func TestTheTokenGoesToTelegramAlone(t *testing.T) {
	a, stranger := newAuthority(t), newAuthority(t)
	for name, x := range map[string]struct {
		cert tls.Certificate
		most uint16
		want notice.Result
	}{
		"another authority's certificate": {stranger.server(t, telegramHost), tls.VersionTLS13, notice.Untrusted},
		"a certificate for another name":  {a.server(t, "telegram.example.org"), tls.VersionTLS13, notice.Untrusted},
		"an old TLS":                      {a.server(t, telegramHost), tls.VersionTLS12, notice.Unreachable},
	} {
		f, at := newFakeTelegram(t, x.cert, x.most, says(200, `{"ok":true,"result":{}}`))
		w := &way{to: map[string]string{"api.telegram.org:443": at}}
		if r := w.sender(a.roots).Telegram(t.Context(), bot, joined); r != x.want {
			t.Errorf("%s: ended with %d", name, r)
		}
		if len(f.got()) != 0 {
			t.Errorf("%s: it was sent something", name)
		}
	}
	w := &way{}
	if r := w.sender(a.roots).Telegram(t.Context(), bot, joined); r != notice.NoName || !slices.Equal(w.asks(), []string{"api.telegram.org:443"}) {
		t.Errorf("with no way to Telegram: %d, asked %q", r, w.asks())
	}
	odd := bot
	odd.Token = token + "/../x"
	if r := w.sender(a.roots).Telegram(t.Context(), odd, joined); r != notice.Refused || len(w.asks()) != 1 {
		t.Errorf("a token that changes the address: %d, asked %q", r, w.asks())
	}
	if _, r := w.sender(a.roots).Bot(t.Context(), odd.Token); r != notice.SignInRefused || len(w.asks()) != 1 {
		t.Errorf("a token that changes the address: %d, asked %q", r, w.asks())
	}
}

func TestWhichBotATokenIsFor(t *testing.T) {
	for body, want := range map[string]struct {
		name string
		r    notice.Result
	}{
		`{"ok":true,"result":{"id":1,"is_bot":true,"first_name":"Gate","username":"example_gate_bot"}}`: {"example_gate_bot", notice.Sent},
		`{"ok":true,"result":{"id":1,"is_bot":false,"username":"leyla"}}`:                               {"", notice.Unreachable},
		`{"ok":true,"result":{"id":1,"is_bot":true,"username":"x\u001b[31m"}}`:                          {"", notice.Unreachable},
		`{"ok":true,"result":{"id":1,"is_bot":true}}`:                                                   {"", notice.Unreachable},
	} {
		s, f := telegram(t, says(200, body))
		if name, r := s.Bot(t.Context(), token); name != want.name || r != want.r {
			t.Errorf("%s: %q, %d", body, name, r)
		}
		if c := f.got(); len(c) != 1 || c[0].path != bots+"getMe" {
			t.Errorf("asked %+v", c)
		}
	}
}

// Only the chat that sends root's one-time code is taken, whoever else writes
// to the bot, and what was read is passed over the next time.
func TestOnlyTheChatWithTheCodeIsTaken(t *testing.T) {
	chat := func(id int, text, chat string) string {
		return fmt.Sprintf(`{"update_id":%d,"message":{"message_id":1,"text":%q,"chat":%s}}`, id, text, chat)
	}
	const stranger = `{"id":666,"type":"private","first_name":"Mallory"}`
	wrong := []string{
		chat(10, "hello", stranger), chat(11, "/start", stranger), chat(12, "/start "+string(once)[1:], stranger),
		chat(13, string(once), stranger), chat(14, "/stop "+string(once), stranger), chat(15, "/start  "+string(once), stranger),
		chat(16, "/start "+string(once)+" ", stranger), `{"update_id":17}`, chat(18, "/start "+strings.ToLower(string(once)), stranger),
	}
	for _, x := range []struct {
		message, title string
		id             int64
	}{
		{chat(20, "/start "+string(once), `{"id":987654321,"type":"private","first_name":"Leyla","last_name":"Aliyeva"}`), "Leyla Aliyeva", 987654321},
		{chat(20, "/start "+string(once), `{"id":987654321,"type":"private","first_name":"Leyla\u202e"}`), "Leyla", 987654321},
		{chat(20, "/start@example_gate_bot "+string(once), `{"id":-1001234567890,"type":"supergroup","title":"IT on call"}`), "IT on call", -1001234567890},
	} {
		var turn atomic.Int32
		s, f := telegram(t, func(w http.ResponseWriter, r *http.Request) {
			if turn.Add(1) == 1 {
				says(200, `{"ok":true,"result":[`+strings.Join(wrong, ",")+`]}`)(w, r)
				return
			}
			says(200, `{"ok":true,"result":[`+x.message+`]}`)(w, r)
		})
		id, title, r := s.Join(t.Context(), token, once)
		if id != x.id || title != x.title || r != notice.Sent {
			t.Errorf("took %d, %q (%d)", id, title, r)
		}
		calls := f.got()
		if len(calls) != 2 || calls[0].path != bots+"getUpdates" || calls[0].body["offset"] != nil || calls[1].body["offset"] != 19.0 ||
			!reflect.DeepEqual(calls[0].body["allowed_updates"], []any{"message"}) {
			t.Errorf("asked %+v", calls)
		}
	}
	// A stranger's longest messages, each in reply to another, do not hide it.
	long := `"text":"` + strings.Repeat(`\u0259`, 4096) + `","entities":[` + strings.TrimSuffix(strings.Repeat(`{"offset":1234,"length":1234,"type":"text_mention","user":{"id":1234567890}},`, 100), ",") + `]`
	flood := strings.TrimSuffix(strings.Repeat(`{"update_id":30,"message":{"chat":`+stranger+`,`+long+`,"reply_to_message":{"chat":`+stranger+`,`+long+`}}},`, joinBatch), ",")
	if 2*len(flood) > maxAnswer {
		t.Errorf("%d bytes of messages, and %d are read", len(flood), maxAnswer)
	}
	var turn atomic.Int32
	s, _ := telegram(t, func(w http.ResponseWriter, r *http.Request) {
		if turn.Add(1) == 1 {
			says(200, `{"ok":true,"result":[`+flood+`]}`)(w, r)
			return
		}
		says(200, `{"ok":true,"result":[`+chat(31, "/start "+string(once), `{"id":5,"type":"private","first_name":"Leyla"}`)+`]}`)(w, r)
	})
	if id, title, r := s.Join(t.Context(), token, once); id != 5 || title != "Leyla" || r != notice.Sent {
		t.Errorf("after a flood it took %d, %q (%d)", id, title, r)
	}
	// Nobody yet: it says so after a few questions, however fast the answers.
	for _, body := range []string{`{"ok":true,"result":[]}`, `{"ok":true,"result":[` + strings.Join(wrong, ",") + `]}`} {
		s, f := telegram(t, says(200, body))
		if id, title, r := s.Join(t.Context(), token, once); id != 0 || title != "" || r != notice.Sent || len(f.got()) != joinReads {
			t.Errorf("took %d, %q (%d) after %d questions", id, title, r, len(f.got()))
		}
	}
	s, f := telegram(t, says(409, `{"ok":false}`))
	if id, _, r := s.Join(t.Context(), token, once); id != 0 || r != notice.InUse {
		t.Errorf("a bot another program reads: %d, %d", id, r)
	}
	if _, _, r := s.Join(t.Context(), token, "short"); r != notice.Refused || len(f.got()) != 1 {
		t.Errorf("a code that is none: %d", r)
	}
}

func send(t *testing.T, f *fakeMail, port uint16, a notice.Account) (notice.Result, []string, string) {
	t.Helper()
	ca := newAuthority(t)
	if f.cert.Certificate == nil {
		f.cert = ca.server(t, "mail.example.org")
	}
	f.first = port == 465
	a.Port = port
	w := &way{to: map[string]string{fmt.Sprintf("mail.example.org:%d", port): f.start(t)}}
	r := w.sender(ca.roots).Mail(t.Context(), a, joined)
	said, data := f.heard()
	return r, said, data
}

func TestANoticeByMail(t *testing.T) {
	for port, want := range map[uint16][]string{
		465: {"tls EHLO", "tls AUTH", "tls MAIL", "tls RCPT", "tls RCPT", "tls DATA", "tls QUIT"},
		587: {"EHLO localhost", "STARTTLS", "tls EHLO", "tls AUTH", "tls MAIL", "tls RCPT", "tls RCPT", "tls DATA", "tls QUIT"},
	} {
		r, said, data := send(t, &fakeMail{}, port, account)
		if r != notice.Sent || !slices.Equal(said, want) {
			t.Fatalf("on %d it ended with %d after %q", port, r, said)
		}
		m, err := mail.ReadMessage(strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Header) != 9 {
			t.Errorf("%d headers: %v", len(m.Header), m.Header)
		}
		for h, want := range map[string]string{"From": "gate@example.org", "To": "it@example.org, leyla@example.org", "Subject": "Was it you? New device",
			"Content-Type": "text/plain; charset=utf-8", "Auto-Submitted": "auto-generated"} {
			if got := m.Header.Get(h); got != want {
				t.Errorf("%s: %q", h, got)
			}
		}
		if at, err := m.Header.Date(); err != nil || time.Since(at) > time.Minute {
			t.Errorf("dated %v (%v)", at, err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
		text := "borte · gate.example.org\n\nThree new devices joined.\n\nWas it one of you? The audit log says who, and from which device.\n\n" + foot
		if got := strings.TrimSpace(strings.ReplaceAll(string(body), "\r\n", "\n")); err != nil || got != text {
			t.Errorf("the mail says %q (%v)", got, err)
		}
		for l := range strings.SplitSeq(data, "\n") {
			if len(l) > 78 {
				t.Errorf("a line of %d: %q", len(l), l)
			}
		}
	}
}

// Ten addresses take ten lines, each of them short, and every one is there.
func TestALongListOfAddressesIsFolded(t *testing.T) {
	a := account
	a.To = nil
	for i := range notice.MaxRecipients {
		a.To = append(a.To, fmt.Sprintf("somebody.with.a.longer.name.%d@mail.example.org", i))
	}
	if !a.Valid() {
		t.Fatal("not an account")
	}
	raw := string(letter(a, joined, time.Now()))
	for l := range strings.SplitSeq(raw, "\r\n") {
		if len(l) > 78 {
			t.Errorf("a line of %d: %q", len(l), l)
		}
	}
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	to, err := m.Header.AddressList("To")
	for _, one := range to {
		got = append(got, one.Address)
	}
	if err != nil || !slices.Equal(got, a.To) || len(m.Header) != 9 {
		t.Errorf("to %q (%v)", got, err)
	}
}

// Without TLS the server hears a greeting and no more: no name, no password,
// no address.
func TestNothingIsSaidToAMailServerWithoutTLS(t *testing.T) {
	stranger := newAuthority(t)
	for name, x := range map[string]struct {
		f    *fakeMail
		port uint16
		want notice.Result
		said []string
	}{
		"no STARTTLS offered":         {&fakeMail{noTLS: true}, 587, notice.NoTLS, []string{"EHLO localhost"}},
		"STARTTLS refused":            {&fakeMail{replies: map[string]string{"STARTTLS": "502 no"}}, 587, notice.NoTLS, []string{"EHLO localhost", "STARTTLS"}},
		"STARTTLS for later":          {&fakeMail{replies: map[string]string{"STARTTLS": "454 later"}}, 587, notice.Busy, []string{"EHLO localhost", "STARTTLS"}},
		"a stranger's certificate":    {&fakeMail{cert: stranger.server(t, "mail.example.org")}, 587, notice.Untrusted, []string{"EHLO localhost", "STARTTLS"}},
		"a stranger's from the start": {&fakeMail{cert: stranger.server(t, "mail.example.org")}, 465, notice.Untrusted, nil},
	} {
		r, said, data := send(t, x.f, x.port, account)
		if r != x.want || !slices.Equal(said, x.said) || data != "" {
			t.Errorf("%s: ended with %d after %q", name, r, said)
		}
	}
}

func TestHowAMailServerRefuses(t *testing.T) {
	wrong := account
	wrong.Password = "another"
	for name, x := range map[string]struct {
		f    *fakeMail
		a    notice.Account
		want notice.Result
		last string
	}{
		"no passwords":              {&fakeMail{ways: "XOAUTH2 EXPLAIN"}, account, notice.NoPassword, "tls EHLO"},
		"a wrong password":          {&fakeMail{}, wrong, notice.SignInRefused, "tls QUIT"},
		"signing in later":          {&fakeMail{replies: map[string]string{"AUTH": "454 later"}}, account, notice.Busy, "tls QUIT"},
		"the sender":                {&fakeMail{replies: map[string]string{"MAIL": "553 not you"}}, account, notice.SenderRefused, "tls MAIL"},
		"one address of two":        {&fakeMail{replies: map[string]string{"it@example.org": "550 nobody"}}, account, notice.SentToSome, "tls QUIT"},
		"both":                      {&fakeMail{replies: map[string]string{"it@example.org": "550 nobody", "leyla@example.org": "550 nobody"}}, account, notice.RecipientRefused, "tls RCPT"},
		"both, one of them for now": {&fakeMail{replies: map[string]string{"it@example.org": "450 later", "leyla@example.org": "550 nobody"}}, account, notice.Busy, "tls RCPT"},
		"the message":               {&fakeMail{replies: map[string]string{".": "554 no"}}, account, notice.Refused, "tls DATA"},
		"the message for now":       {&fakeMail{replies: map[string]string{".": "451 later"}}, account, notice.Busy, "tls DATA"},
		"everybody":                 {&fakeMail{greeting: "554 go away"}, account, notice.Refused, ""},
		"the line goes dead":        {&fakeMail{replies: map[string]string{"it@example.org": ""}}, account, notice.Unreachable, "tls RCPT"},
		"a greeting without end":    {&fakeMail{endless: true}, account, notice.Unreachable, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r, said, _ := send(t, x.f, 465, x.a)
			last := ""
			if len(said) > 0 {
				last = said[len(said)-1]
			}
			if r != x.want || last != x.last {
				t.Errorf("ended with %d, not %d, after %q", r, x.want, said)
			}
			x.f.mu.Lock()
			defer x.f.mu.Unlock()
			// What is read, and what the connection's buffers hold.
			if x.f.wrote > maxHeard+(8<<20) {
				t.Errorf("%d bytes of a greeting were taken", x.f.wrote)
			}
		})
	}
	w := &way{}
	plain := account
	plain.Port = 25
	if r := w.sender(nil).Mail(t.Context(), plain, joined); r != notice.Refused || len(w.asks()) != 0 {
		t.Errorf("port 25: %d, asked %q", r, w.asks())
	}
	if r := w.sender(nil).Mail(t.Context(), account, joined); r != notice.NoName {
		t.Errorf("a server that is not there: %d", r)
	}
}

// A try ends when borte-notice does, also in the middle of a conversation.
func TestATryEndsWithItsContext(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	w := &way{to: map[string]string{"mail.example.org:587": l.Addr().String(), "api.telegram.org:443": l.Addr().String()}}
	silent := account
	silent.Port = 587
	for name, try := range map[string]func(context.Context) notice.Result{
		"mail":     func(ctx context.Context) notice.Result { return w.sender(nil).Mail(ctx, silent, joined) },
		"Telegram": func(ctx context.Context) notice.Result { return w.sender(nil).Telegram(ctx, bot, joined) },
	} {
		// Ended by hand: a deadline would reach the connection by itself.
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(200*time.Millisecond, cancel)
		began := time.Now()
		if r := try(ctx); r != notice.Unreachable || time.Since(began) > 5*time.Second {
			t.Errorf("%s ended with %d after %v", name, r, time.Since(began))
		}
		cancel()
	}
}

// The real dial goes to the internet alone, on three ports, whatever the name
// leads to.
func TestNoticesGoToTheInternetAlone(t *testing.T) {
	for address, want := range map[string]error{
		"203.0.113.5:465": nil, "[2001:db8::5]:465": nil,
		"203.0.113.5:25": errPort, "203.0.113.5": errPort, "mail.example.org:465": errPort,
		"127.0.0.1:465": errInside, "10.20.0.5:465": errInside, "172.16.4.4:465": errInside, "100.64.0.1:465": errInside,
		"169.254.169.254:465": errInside, "0.0.0.0:465": errInside, "[::1]:465": errInside, "[fd00::5]:465": errInside,
		"[fe80::1%eth0]:465": errInside, "[::ffff:10.20.0.5]:465": errInside, "[::ffff:203.0.113.5]:465": errInside,
		"[64:ff9b::a14:5]:465": errInside,
	} {
		if err := outside(address, 465); err != want {
			t.Errorf("%s: %v, not %v", address, err, want)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := NewSender(nil)
	if _, err := s.dial(t.Context(), "localhost", 465); !errors.Is(err, errInside) || failed(err) != notice.Inside {
		t.Errorf("a name that leads inside: %v", err)
	}
	if _, err := s.dial(t.Context(), "203.0.113.5", uint16(l.Addr().(*net.TCPAddr).Port)); !errors.Is(err, errPort) {
		t.Errorf("another port: %v", err)
	}
}
