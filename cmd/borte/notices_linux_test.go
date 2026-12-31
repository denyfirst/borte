//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
	"github.com/denyfirst/borte/internal/qrcode"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

const (
	botsToken = "12345:AAexample-token-of-the-tests-0123456"
	mailsWord = "a password of the tests"
)

// noticeStand is a gate's notices below a temporary directory. systemd,
// borted and borte-notice are played: borte-notice has what was in its files
// when it last started, and answers only while its sockets are there.
type noticeStand struct {
	*notices
	ran     []string
	asked   []noticewire.Request
	told    []rootwire.Request // to borted
	toldAt  []int              // how much of ran was before
	sockets bool               // there now
	boot    bool               // and at every boot
	runs    bool               // borte-notice does
	has     map[notice.Channel]string
	fails   map[string]error // systemd's, by the command's start
	noNote  error            // borted's answer
	replies map[noticewire.Verb][]noticewire.Reply
}

func newNotices(t *testing.T) *noticeStand {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("what notices go with is written as root writes it")
	}
	top := t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil { // #nosec G302 -- as / is.
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(top, "etc"), 0o755); err != nil { // #nosec G301 -- as /etc is.
		t.Fatal(err)
	}
	s := &noticeStand{fails: map[string]error{}, replies: map[noticewire.Verb][]noticewire.Reply{}}
	s.notices = &notices{gate: "gate.example.org", top: top, joinFor: time.Minute, systemctl: s.systemd,
		seal: func(name string, settings []byte) (string, error) {
			return name + " " + hex.EncodeToString(settings) + "\n", s.fails["seal"]
		},
		borted: func(r rootwire.Request) (rootwire.Reply, error) {
			if _, err := rootwire.EncodeRequest(r); err != nil {
				t.Errorf("borted would refuse %+v", r)
			}
			if r.Verb == rootwire.AdminList {
				return rootwire.Reply{OK: true}, s.fails["borted"]
			}
			s.told, s.toldAt = append(s.told, r), append(s.toldAt, len(s.ran))
			return rootwire.Reply{OK: true}, s.noNote
		},
		secret: func(in *console, w io.Writer, prompt string, d time.Duration) (string, waited, error) {
			fmt.Fprint(w, prompt)
			line, got := in.line(d)
			return line, got, nil
		},
		ask: func(r noticewire.Request, _ <-chan os.Signal) (noticewire.Reply, error) { return s.answers(t, r) }}
	s.replies[noticewire.Find] = []noticewire.Reply{{Result: notice.Sent, Bot: "example_gate_bot"}}
	s.replies[noticewire.Join] = []noticewire.Reply{{Result: notice.Sent}, {Result: notice.Sent, Chat: 77, Title: "Leyla Aliyeva"}}
	s.replies[noticewire.Try] = []noticewire.Reply{{Result: notice.Sent}}
	s.replies[noticewire.Test] = []noticewire.Reply{{Result: notice.Sent}}
	return s
}

func (s *noticeStand) systemd(args ...string) error {
	command := strings.Join(args, " ")
	s.ran = append(s.ran, command)
	for start, err := range s.fails {
		if strings.HasPrefix(command, start) && err != nil {
			return err
		}
	}
	sockets := strings.Contains(command, install.NoticeSocketUnit)
	switch {
	case args[0] == "is-enabled" && !s.boot:
		return errors.New("disabled")
	case args[0] == "enable":
		s.boot = true
	case args[0] == "start" && sockets:
		s.sockets = true
	case args[0] == "disable":
		s.boot, s.sockets, s.runs = false, false, false
	case args[0] == "stop" && sockets:
		s.sockets, s.runs = false, false
	case args[0] == "stop":
		s.runs = false
	case args[0] == "try-restart" && s.runs:
		s.runs = false
		return s.begin()
	}
	return nil
}

// begin starts borte-notice, which reads its files.
func (s *noticeStand) begin() error {
	s.runs, s.has = true, map[notice.Channel]string{}
	for _, c := range []notice.Channel{notice.Telegram, notice.Mail} {
		if kept := s.kept(c); kept != nil {
			if b, err := notice.KeptBot(kept); err == nil {
				s.has[c] = b.Called()
			} else if a, err := notice.KeptAccount(kept); err == nil {
				s.has[c] = a.Called()
			} else {
				return errors.New("the file is broken")
			}
		}
	}
	return nil
}

// kept is what the file of a channel holds, or nil when there is none.
func (s *noticeStand) kept(c notice.Channel) []byte {
	name, path := noticeCredential(c)
	text, err := os.ReadFile(filepath.Join(s.top, path))
	if err != nil {
		return nil
	}
	sealed, _ := strings.CutPrefix(strings.TrimSpace(string(text)), name+" ")
	settings, err := hex.DecodeString(sealed)
	if err != nil {
		return []byte("broken")
	}
	return settings
}

func (s *noticeStand) answers(t *testing.T, r noticewire.Request) (noticewire.Reply, error) {
	if _, err := noticewire.Encode(r); err != nil || !r.Verb.For(true) {
		t.Errorf("borte-notice would refuse verb %d", r.Verb)
	}
	if !s.sockets && !s.boot {
		return noticewire.Reply{}, errors.New("borte-notice is not running")
	}
	if !s.runs {
		if err := s.begin(); err != nil {
			return noticewire.Reply{}, err
		}
	}
	r.Settings = bytes.Clone(r.Settings) // borte clears its own
	s.asked = append(s.asked, r)
	if r.Verb == noticewire.State {
		if s.fails["others"] != nil {
			return noticewire.Reply{Result: notice.Sent, Telegram: "Nigar"}, nil
		}
		return noticewire.Reply{Result: notice.Sent, Telegram: s.has[notice.Telegram], Mail: s.has[notice.Mail]}, s.fails["state"]
	}
	answers := s.replies[r.Verb]
	if len(answers) > 1 {
		s.replies[r.Verb] = answers[1:]
	}
	return answers[0], nil
}

// turnedOn has root turn a channel on with these answers.
func (s *noticeStand) turnedOn(t *testing.T, c notice.Channel, answers ...string) (string, error) {
	t.Helper()
	var said []func(string) string
	for _, a := range answers {
		said = append(said, types(a))
	}
	in, out := person(t, said...)
	out.colon = true
	err := s.turnOn(out, in, c)
	return out.String(), err
}

var mailAnswers = []string{"Mail.Example.org", "", "gate@Example.org", mailsWord, "", "it@example.org, oncall@Example.org"}

func theBot() notice.Bot {
	return notice.Bot{Token: botsToken, Name: "example_gate_bot", Chat: 77, Title: "Leyla Aliyeva"}
}

func theAccount() notice.Account {
	return notice.Account{Host: "mail.example.org", Port: 465, User: "gate@Example.org", Password: mailsWord, From: "gate@example.org", To: []string{"it@example.org", "oncall@example.org"}}
}

func TestKernelNoticesByTelegramGoToTheChatRootSaidYesTo(t *testing.T) {
	s := newNotices(t)
	shown, err := s.turnedOn(t, notice.Telegram, " "+botsToken+" ", "yes")
	if err != nil {
		t.Fatalf("%v\n%s", err, shown)
	}
	if got, want := s.kept(notice.Telegram), must[[]byte](t)(theBot().Keep()); !bytes.Equal(got, want) {
		t.Errorf("kept %q, not %q", got, want)
	}
	if info, err := os.Stat(filepath.Join(s.top, install.TelegramPath)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v, %v", info, err)
	}
	if !s.boot || !s.sockets || s.has[notice.Telegram] != "Leyla Aliyeva" {
		t.Errorf("borte-notice: at a boot %v, now %v, with %q", s.boot, s.sockets, s.has)
	}
	want := []string{"is-enabled --quiet borte-notice.socket", "start borte-notice.socket borte-notice-root.socket",
		"try-restart borte-notice.service", "enable borte-notice.socket borte-notice-root.socket"}
	if !slices.Equal(s.ran, want) {
		t.Errorf("systemd was asked %q", s.ran)
	}
	if len(s.told) != 1 || s.told[0].Note != rootwire.NoteNoticesOn || s.told[0].Channel != notice.Telegram || s.told[0].Name != "Leyla Aliyeva" {
		t.Errorf("borted was told %+v", s.told)
	}

	// The phone reads the code that borte-notice waits for, twice as long as
	// one wait of it. The first message goes out before anything is kept.
	var verbs []noticewire.Verb
	for _, r := range s.asked {
		verbs = append(verbs, r.Verb)
	}
	if !slices.Equal(verbs, []noticewire.Verb{noticewire.Find, noticewire.Join, noticewire.Join, noticewire.Try, noticewire.State}) {
		t.Fatalf("borte-notice was asked %v", verbs)
	}
	code := s.asked[1].Code
	if s.asked[2].Code != code || !code.Valid() {
		t.Errorf("the codes %q and %q", code, s.asked[2].Code)
	}
	link, err := qrcode.ReadTerminal(shown)
	if err != nil || string(link) != "https://t.me/example_gate_bot?start="+string(code) {
		t.Errorf("the phone reads %q, %v", link, err)
	}
	at := 0
	for _, want := range []string{"They hold no name, no address and no place. Telegram can read them, and sees\nthat this gate is gate.example.org.", "/newbot to @BotFather",
		"Bot token (not shown as you type): ", "Telegram knows it: @example_gate_bot", "Scan this code with the phone's CAMERA, and press Start in Telegram. It is good\nonce, for ten minutes.", "\n    " + string(link) + "\n",
		"\n    https://t.me/example_gate_bot?startgroup=" + string(code) + "\n", "waiting for Start", "Leyla Aliyeva pressed it. Send the notices there? Type yes: ",
		`The first one is there: "Notices from this gate come here."`, "Notices are on.", "never ask for a code", "sudo borte notices --test", "sudo borte notices --off"} {
		i := strings.Index(shown[at:], want)
		if i < 0 {
			t.Fatalf("%q is not shown, or not in its place:\n%s", want, shown)
		}
		at += i
	}
	if strings.Contains(shown, botsToken) {
		t.Error("the token is on the screen")
	}

	// The next code is another one.
	s.replies[noticewire.Join] = []noticewire.Reply{{Result: notice.Sent, Chat: -100, Title: "IT on call"}}
	s.asked, s.ran = nil, nil
	if shown, err = s.turnedOn(t, notice.Telegram, botsToken, "yes"); err != nil {
		t.Fatal(err)
	}
	if s.asked[1].Code == code {
		t.Error("the one-time code came twice")
	}
	if b, err := notice.KeptBot(s.kept(notice.Telegram)); err != nil || b.Chat != -100 || !strings.Contains(shown, "The group IT on call has it. ") {
		t.Errorf("a group in place of the chat: %d, %v\n%s", b.Chat, err, shown)
	}
}

func TestKernelNoticesByMailGoToTheAddressesRootTyped(t *testing.T) {
	s := newNotices(t)
	shown, err := s.turnedOn(t, notice.Mail, mailAnswers...)
	if err != nil {
		t.Fatalf("%v\n%s", err, shown)
	}
	if got, want := s.kept(notice.Mail), must[[]byte](t)(theAccount().Keep()); !bytes.Equal(got, want) {
		t.Errorf("kept %q, not %q", got, want)
	}
	if len(s.told) != 1 || s.told[0].Name != "it@example.org and 1 more" || s.told[0].Channel != notice.Mail || !s.boot {
		t.Errorf("borted was told %+v, at a boot %v", s.told, s.boot)
	}
	for _, want := range []string{"Every mail server on the way can read them", "this server keeps the password", "Port, 465 or 587 (Enter: 465): ", "Password (not shown as you type): ",
		"come from the address (Enter: gate@example.org): ", "See that it came"} {
		if !strings.Contains(shown, want) {
			t.Errorf("%q is not shown", want)
		}
	}
	if strings.Contains(shown, mailsWord) {
		t.Error("the password is on the screen")
	}

	// What the mail server does not take is said, and root changes one answer
	// of the six. A message only some of them got is not enough: the others
	// would never hear of anything.
	s = newNotices(t)
	s.replies[noticewire.Try] = []noticewire.Reply{{Result: notice.SignInRefused}, {Result: notice.SentToSome}, {Result: notice.Sent}}
	answers := slices.Concat(mailAnswers[:3], []string{"wrong"}, mailAnswers[4:], []string{"", "587", "", mailsWord, "", ""}, []string{"", "", "", "", "", "it@example.org"})
	shown, err = s.turnedOn(t, notice.Mail, answers...)
	if err != nil {
		t.Fatalf("%v\n%s", err, shown)
	}
	want := theAccount()
	want.Port, want.To = 587, want.To[:1]
	if got := s.kept(notice.Mail); !bytes.Equal(got, must[[]byte](t)(want.Keep())) {
		t.Errorf("kept %q", got)
	}
	for _, want := range []string{"The mail server refuses the user name or the password.\nLook over the answers.", "refused the others.\nLook over",
		"mail.example.org (Enter: mail.example.org): ", "Password (not shown as you type; Enter: the one before): ", "(Enter: it@example.org oncall@example.org): "} {
		if !strings.Contains(shown, want) {
			t.Errorf("%q is not shown:\n%s", want, shown)
		}
	}
}

func TestKernelAMailAnswerThatDoesNotFitIsAskedAgain(t *testing.T) {
	s := newNotices(t)
	eleven := "a@example.org b@example.org c@example.org d@example.org e@example.org f@example.org g@example.org h@example.org i@example.org j@example.org k@example.org"
	shown, err := s.turnedOn(t, notice.Mail, "", "192.0.2.25", "mail.example.org", "25", "", "", "gate", "\x07", mailsWord,
		"", "Gate <gate@example.org>", "gate@example.org", "", eleven, "it@example.org")
	if err != nil {
		t.Fatalf("%v\n%s", err, shown)
	}
	for want, times := range map[string]int{"not a server's name": 2, "by 465 or 587 alone": 1, "no user name": 1, "no password a mail server takes": 1, "not one mail address": 2, "not one to ten mail addresses": 2} {
		if got := strings.Count(shown, want); got != times {
			t.Errorf("%q is said %d times, not %d", want, got, times)
		}
	}
	if shown, err := newNotices(t).turnedOn(t, notice.Mail, "a", "b", "c"); err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Errorf("no name at all: %v\n%s", err, shown)
	}
}

// Whatever stops root on the way, the gate is as it was: the files, the
// sockets and the audit log. On a gate without notices borte-notice is off
// again, and on one with them it runs with the settings it had.
func TestKernelNoticesThatWereNotTurnedOnChangeNothing(t *testing.T) {
	broken := errors.New("broken")
	join := func(r ...noticewire.Reply) map[noticewire.Verb][]noticewire.Reply {
		return map[noticewire.Verb][]noticewire.Reply{noticewire.Join: r}
	}
	for name, tt := range map[string]struct {
		answers []string
		replies map[noticewire.Verb][]noticewire.Reply
		fails   map[string]error
		joinFor time.Duration
		say     string
		joins   int // how often the chat was asked for; 0 is not looked at
	}{
		"borted does not answer":      {nil, nil, map[string]error{"borted": broken}, 0, "broken", 0},
		"no socket comes":             {nil, nil, map[string]error{"start ": broken}, 0, "broken", 0},
		"root leaves":                 {nil, nil, nil, 0, "cancelled: nothing changed", 0},
		"no token is typed":           {[]string{"", "12345", botsToken + " or so"}, nil, nil, 0, "no token was taken: nothing changed", 0},
		"a token nobody knows":        {[]string{botsToken, botsToken, botsToken}, map[noticewire.Verb][]noticewire.Reply{noticewire.Find: {{Result: notice.SignInRefused}}}, nil, 0, "no token was taken: nothing changed", 0},
		"Telegram is not there":       {[]string{botsToken}, map[noticewire.Verb][]noticewire.Reply{noticewire.Find: {{Result: notice.Unreachable}}}, nil, 0, "Telegram does not answer. Nothing changed", 0},
		"another reads the bot":       {[]string{botsToken}, join(noticewire.Reply{Result: notice.InUse}), nil, 0, "Give Borte a bot of its own. Nothing changed", 1},
		"nobody presses Start":        {[]string{botsToken}, join(noticewire.Reply{Result: notice.Sent}), nil, 20 * time.Millisecond, "nobody pressed Start in time: nothing changed", 0},
		"Telegram goes for good":      {[]string{botsToken}, join(noticewire.Reply{Result: notice.Unreachable}), nil, 0, "Telegram does not answer. Nothing changed", 1 + joinSlips},
		"a stranger pressed Start":    {[]string{botsToken, "no"}, nil, nil, 0, "you did not type yes: nothing changed", 0},
		"a yes that is not whole":     {[]string{botsToken, "y"}, nil, nil, 0, "you did not type yes: nothing changed", 0},
		"root leaves at the yes":      {[]string{botsToken}, nil, nil, 0, "cancelled: nothing changed", 0},
		"the first one is refused":    {[]string{botsToken, "yes"}, map[noticewire.Verb][]noticewire.Reply{noticewire.Try: {{Result: notice.RecipientRefused}}}, nil, 0, "Telegram refuses the chat", 0},
		"nothing seals it":            {[]string{botsToken, "yes"}, nil, map[string]error{"seal": broken}, 0, "the settings were not kept: nothing changed", 0},
		"borte-notice does not start": {[]string{botsToken, "yes"}, nil, map[string]error{"try-restart": broken}, 0, "the settings were not kept: nothing changed", 0},
		"borte-notice says nothing":   {[]string{botsToken, "yes"}, nil, map[string]error{"state": broken}, 0, "the settings were not kept: nothing changed", 0},
		"borte-notice has another's":  {[]string{botsToken, "yes"}, nil, map[string]error{"others": broken}, 0, "borte-notice does not have the new settings", 0},
		"the sockets do not stay":     {[]string{botsToken, "yes"}, nil, map[string]error{"enable ": broken}, 0, "the settings were not kept: nothing changed", 0},
	} {
		for _, before := range []bool{false, true} {
			s := newNotices(t)
			was := theBot()
			was.Chat, was.Title = 5, "Nigar"
			if before {
				kept := must[[]byte](t)(was.Keep())
				path := filepath.Join(s.top, install.TelegramPath)
				if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				put(t, path, []byte(install.TelegramCredential+" "+hex.EncodeToString(kept)+"\n"), 0o600)
				s.boot, s.sockets = true, true
			}
			for v, r := range tt.replies {
				s.replies[v] = r
			}
			s.fails = tt.fails
			if tt.joinFor != 0 {
				s.joinFor = tt.joinFor
			}
			shown, err := s.turnedOn(t, notice.Telegram, tt.answers...)
			if err == nil || !strings.Contains(err.Error(), tt.say) {
				t.Errorf("%s: %v\n%s", name, err, shown)
				continue
			}
			if strings.Contains(shown+err.Error(), botsToken) {
				t.Errorf("%s: the token is on the screen", name)
			}
			joins := 0
			for _, r := range s.asked {
				if r.Verb == noticewire.Join {
					joins++
				}
			}
			if tt.joins != 0 && joins != tt.joins {
				t.Errorf("%s: the chat was asked for %d times, not %d", name, joins, tt.joins)
			}
			if len(s.told) != 0 {
				t.Errorf("%s: the audit log says %+v", name, s.told)
			}
			if s.boot != before || s.sockets != before {
				t.Errorf("%s: borte-notice's sockets were %v, and are %v at a boot, %v now", name, before, s.boot, s.sockets)
			}
			if !before && (s.runs || s.kept(notice.Telegram) != nil) {
				t.Errorf("%s: borte-notice runs %v, with %q", name, s.runs, s.kept(notice.Telegram))
			}
			if before {
				if b, err := notice.KeptBot(s.kept(notice.Telegram)); err != nil || b != was {
					t.Errorf("%s: the file has %+v, %v", name, b, err)
				}
				s.fails = nil
				if on, err := s.state(); err != nil || s.runs && tt.fails["try-restart"] == nil && on[notice.Telegram] != "Nigar" {
					t.Errorf("%s: borte-notice writes to %q, %v", name, on, err)
				}
			}
		}
	}
}

// Root typed a yes while borte waited for the chat. It is not one to whoever
// comes then.
func TestKernelAYesFromBeforeTheChatCameDoesNotSendNoticesThere(t *testing.T) {
	s := newNotices(t)
	lines := make(chan string, 3)
	lines <- botsToken
	lines <- "yes"
	lines <- "yes"
	in := &console{lines: lines, stop: make(chan os.Signal, 1)}
	time.AfterFunc(300*time.Millisecond, func() { in.stop <- syscall.SIGINT })
	var out bytes.Buffer
	err := s.turnOn(&out, in, notice.Telegram)
	if err == nil || !strings.Contains(err.Error(), "cancelled: nothing changed") || !strings.Contains(out.String(), "Type yes: ") || s.kept(notice.Telegram) != nil {
		t.Errorf("%v\n%s", err, out.String())
	}
}

// Telegram may be away for a moment while root waits for the chat.
func TestKernelAMomentWithoutTelegramDoesNotEndTheWait(t *testing.T) {
	s := newNotices(t)
	away := []noticewire.Reply{{Result: notice.Unreachable}, {Result: notice.Busy}, {Result: notice.Unreachable}, {Result: notice.Sent}}
	s.replies[noticewire.Join] = slices.Concat(away, away, []noticewire.Reply{{Result: notice.Sent, Chat: 77, Title: "Leyla Aliyeva"}})
	if shown, err := s.turnedOn(t, notice.Telegram, botsToken, "yes"); err != nil {
		t.Fatalf("%v\n%s", err, shown)
	}

	// Ctrl+C is heard in such a moment too.
	s = newNotices(t)
	s.replies[noticewire.Join] = away[:1]
	s.again = time.Minute
	in, out := person(t, types(botsToken))
	out.colon = true
	began := time.Now()
	time.AfterFunc(100*time.Millisecond, func() { in.stop <- syscall.SIGINT })
	if err := s.turnOn(out, in, notice.Telegram); err == nil || !strings.Contains(err.Error(), "cancelled: nothing changed") || time.Since(began) > 10*time.Second {
		t.Errorf("after %v: %v", time.Since(began), err)
	}
}

// Notices that are on and not in the audit log are said to be just that.
func TestKernelNoticesOnWithoutTheirRecordAreSaidToBe(t *testing.T) {
	s := newNotices(t)
	s.noNote = errors.New("the audit log did not take the record")
	_, err := s.turnedOn(t, notice.Telegram, botsToken, "yes")
	if err == nil || !strings.Contains(err.Error(), "notices by Telegram are on, but the audit log does not say so: the audit log did not") || !s.boot || s.kept(notice.Telegram) == nil {
		t.Errorf("%v, at a boot %v", err, s.boot)
	}
	var out bytes.Buffer
	if err := s.turnOff(&out, 0); err == nil || !strings.Contains(err.Error(), "borted did not hear that notices by Telegram are off, so neither the audit log nor the gate's page says so. Run it again: the audit log did not") || s.boot || s.kept(notice.Telegram) != nil {
		t.Errorf("%v, at a boot %v", err, s.boot)
	}
}

// both is a gate that sends notices both ways.
func both(t *testing.T) *noticeStand {
	t.Helper()
	s := newNotices(t)
	if shown, err := s.turnedOn(t, notice.Telegram, botsToken, "yes"); err != nil {
		t.Fatalf("%v\n%s", err, shown)
	}
	if shown, err := s.turnedOn(t, notice.Mail, mailAnswers...); err != nil {
		t.Fatalf("%v\n%s", err, shown)
	}
	if s.has[notice.Telegram] == "" || s.has[notice.Mail] == "" {
		t.Fatalf("borte-notice has %q", s.has)
	}
	s.ran, s.asked, s.told, s.toldAt = nil, nil, nil, nil
	return s
}

func TestKernelNoticesTurnedOffForgetWhatTheyWentWith(t *testing.T) {
	const gone = "disable --now borte-notice.socket borte-notice-root.socket"
	for name, tt := range map[string]struct {
		only    notice.Channel
		ran     []string
		say     []string
		left    notice.Channel
		channel []notice.Channel
	}{
		"both":     {0, []string{gone, "stop borte-notice.service"}, []string{"Notices are off, and Borte forgot", botStays, accountStays}, 0, []notice.Channel{notice.Telegram, notice.Mail}},
		"Telegram": {notice.Telegram, []string{"try-restart borte-notice.service"}, []string{"Notices by Telegram are off", botStays}, notice.Mail, []notice.Channel{notice.Telegram}},
		"mail":     {notice.Mail, []string{"try-restart borte-notice.service"}, []string{"Notices by mail are off", accountStays}, notice.Telegram, []notice.Channel{notice.Mail}},
	} {
		s := both(t)
		var out bytes.Buffer
		if err := s.turnOff(&out, tt.only); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(s.ran, tt.ran) || s.boot != (tt.left != 0) || s.sockets != (tt.left != 0) || s.runs != (tt.left != 0) {
			t.Errorf("%s: systemd was asked %q; at a boot %v, now %v, runs %v", name, s.ran, s.boot, s.sockets, s.runs)
		}
		for _, c := range []notice.Channel{notice.Telegram, notice.Mail} {
			if there := s.kept(c) != nil; there != (c == tt.left) || s.runs && (s.has[c] != "") != there {
				t.Errorf("%s: the settings for %s are there: %v, and borte-notice has %q", name, c, there, s.has[c])
			}
		}
		lines := 0
		for _, say := range tt.say {
			lines++
			if !strings.Contains(out.String(), say) {
				t.Errorf("%s: %q is not said:\n%s", name, say, out.String())
			}
		}
		if strings.Count(out.String(), "\n") != lines {
			t.Errorf("%s: %s", name, out.String())
		}
		var told []notice.Channel
		for _, r := range s.told {
			if r.Note == rootwire.NoteNoticesOff {
				told = append(told, r.Channel)
			}
		}
		if !slices.Equal(told, tt.channel) || len(s.told) != len(told) {
			t.Errorf("%s: borted was told %+v", name, s.told)
		}
		// borted may ask borte-notice what is on, so it hears of it last.
		if slices.ContainsFunc(s.toldAt, func(n int) bool { return n != len(tt.ran) }) {
			t.Errorf("%s: borted was told after %v of the %d systemd was asked", name, s.toldAt, len(tt.ran))
		}

		// Once more there is nothing to turn off. borted hears it again, in
		// case it missed it, and records only what was on there.
		s.told = nil
		out.Reset()
		if err := s.turnOff(&out, tt.only); err != nil || !strings.HasSuffix(out.String(), " are off already.\n") || len(s.told) != len(tt.channel) || s.kept(tt.left) == nil && tt.left != 0 {
			t.Errorf("%s, once more: %v, %s, %+v", name, err, out.String(), s.told)
		}
		s.noNote = errors.New("no answer")
		if err := s.turnOff(io.Discard, tt.only); err == nil || !strings.Contains(err.Error(), "borted did not hear") {
			t.Errorf("%s, while borted is away: %v", name, err)
		}
	}
}

// When systemd does not do its part, the settings go all the same.
func TestKernelNoticesTurnedOffForgetEvenWhenSystemdFails(t *testing.T) {
	for _, fails := range []string{"disable", "stop"} {
		s := both(t)
		s.fails = map[string]error{fails: errors.New("broken")}
		var out bytes.Buffer
		if err := s.turnOff(&out, 0); err == nil || !strings.Contains(err.Error(), "Run it again") || out.Len() != 0 {
			t.Errorf("%s: %v, %s", fails, err, out.String())
		}
		if s.kept(notice.Telegram) != nil || s.kept(notice.Mail) != nil {
			t.Errorf("%s: the settings stay", fails)
		}
		if len(s.told) != 2 {
			t.Errorf("%s: borted was told %+v", fails, s.told)
		}
	}
}

func TestKernelNoticesAreShownAndTried(t *testing.T) {
	s := newNotices(t)
	var out bytes.Buffer
	if err := s.show(&out); err != nil || !strings.HasPrefix(out.String(), "Notices are off: ") || !strings.Contains(out.String(), "--telegram") || !strings.Contains(out.String(), "--mail") {
		t.Errorf("off: %v, %s", err, out.String())
	}
	out.Reset()
	if err := s.test(&out); err == nil || !strings.Contains(err.Error(), "notices are off") || out.Len() != 0 {
		t.Errorf("a test while off: %v, %s", err, out.String())
	}
	if len(s.asked) != 0 {
		t.Errorf("borte-notice was asked %+v while notices are off", s.asked)
	}

	s = both(t)
	if err := s.show(&out); err != nil || !strings.Contains(out.String(), "\n  By Telegram to Leyla Aliyeva\n  By mail to it@example.org and 1 more\n") {
		t.Errorf("on: %v, %s", err, out.String())
	}
	out.Reset()
	if err := s.test(&out); err != nil || out.String() != "By Telegram to Leyla Aliyeva: It arrived.\nBy mail to it@example.org and 1 more: It arrived.\n" {
		t.Errorf("a test: %v, %s", err, out.String())
	}
	s.replies[noticewire.Test] = []noticewire.Reply{{Result: notice.SignInRefused}, {Result: notice.Sent}}
	out.Reset()
	if err := s.test(&out); err == nil || out.String() != "By Telegram to Leyla Aliyeva: Telegram refuses the bot's token.\nBy mail to it@example.org and 1 more: It arrived.\n" {
		t.Errorf("a test that one refuses: %v, %s", err, out.String())
	}
	if len(s.told) != 0 {
		t.Errorf("borted was told %+v", s.told)
	}
}

// A yes typed while borte waits, before the chat's name is on the screen,
// does not say yes to it.
func TestAYesFromBeforeTheNameIsNone(t *testing.T) {
	term, person := pty(t)
	was := os.Stdin
	os.Stdin = term
	t.Cleanup(func() { os.Stdin = was })
	in := newConsole()
	defer in.close()
	if _, err := person.WriteString("yes\nyes\nyes\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // for the lines to be there
	in.forget()
	if line, got := in.line(300 * time.Millisecond); got != waitTimedOut {
		t.Fatalf("typed before: %q, %v", line, got)
	}
	if _, err := person.WriteString("no\n"); err != nil {
		t.Fatal(err)
	}
	if line, got := in.line(5 * time.Second); got != waitScanned || line != "no" {
		t.Errorf("typed after: %q, %v", line, got)
	}
	// On a terminal that is gone there is nothing to forget.
	lines := make(chan string)
	close(lines)
	(&console{lines: lines}).forget()
}

// onRootsSocket plays borte-notice on root's socket: it answers one request
// with answer, or never when that is nil, and says when borte left.
func onRootsSocket(t *testing.T, answer func(noticewire.Request) []byte) (path string, left <-chan struct{}) {
	t.Helper()
	was := rootSocketUID
	rootSocketUID = me()
	t.Cleanup(func() { rootSocketUID = was })
	path = filepath.Join(t.TempDir(), "root.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		c, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer c.Close()
		data, err := seqpacket.Read(c, noticewire.MaxMessage, time.Now().Add(5*time.Second))
		if err != nil {
			return
		}
		req, err := noticewire.Decode(data)
		if err != nil {
			t.Errorf("borte sent %q", data)
			return
		}
		if answer != nil {
			_ = seqpacket.Write(c, answer(req), time.Now().Add(5*time.Second))
		}
		_, _ = seqpacket.Read(c, 1, time.Now().Add(10*time.Second))
	}()
	return path, gone
}

func TestRootAsksBorteNotice(t *testing.T) {
	find := noticewire.Request{Verb: noticewire.Find, Token: botsToken}
	path, _ := onRootsSocket(t, func(r noticewire.Request) []byte {
		if r.Token != botsToken {
			t.Errorf("asked %d", r.Verb)
		}
		return must[[]byte](t)(noticewire.EncodeReply(r.Verb, noticewire.Reply{Result: notice.Sent, Bot: "example_gate_bot"}))
	})
	if r, err := askNotice(path, find, 5*time.Second, nil); err != nil || r.Bot != "example_gate_bot" {
		t.Errorf("%+v, %v", r, err)
	}

	for name, tt := range map[string]struct {
		answer func(noticewire.Request) []byte
		wait   time.Duration
		say    string
	}{
		"an answer to something else": {func(noticewire.Request) []byte { return []byte{1, 2, 1} }, 5 * time.Second, "is not one borte understands"},
		"no answer":                   {nil, 200 * time.Millisecond, "borte-notice did not answer. See: journalctl -u borte-notice"},
	} {
		path, _ := onRootsSocket(t, tt.answer)
		if _, err := askNotice(path, find, tt.wait, nil); err == nil || !strings.Contains(err.Error(), tt.say) || strings.Contains(err.Error(), botsToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := askNotice(filepath.Join(t.TempDir(), "none"), find, time.Second, nil); err == nil || !strings.Contains(err.Error(), "borte-notice is not running. See: systemctl status borte-notice") {
		t.Errorf("with no socket: %v", err)
	}

	// Another user's program in borte-notice's place hears nothing.
	path, left := onRootsSocket(t, nil)
	rootSocketUID = me() + 1
	if _, err := askNotice(path, find, time.Second, nil); err == nil || !strings.Contains(err.Error(), "was not made by root, so it is not borte-notice's socket") {
		t.Errorf("a socket of another user: %v", err)
	}
	<-left
}

// Ctrl+C leaves borte-notice, which then stops waiting for the chat.
func TestCtrlCLeavesBorteNotice(t *testing.T) {
	path, left := onRootsSocket(t, nil)
	stop := make(chan os.Signal, 1)
	time.AfterFunc(100*time.Millisecond, func() { stop <- syscall.SIGINT })
	join := noticewire.Request{Verb: noticewire.Join, Token: botsToken, Code: noticewire.Code(strings.Repeat("a", 22))}
	began := time.Now()
	if _, err := askNotice(path, join, time.Minute, stop); err == nil || err.Error() != "cancelled: nothing changed" || time.Since(began) > 10*time.Second {
		t.Fatalf("after %v: %v", time.Since(began), err)
	}
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Fatal("borte-notice did not hear root leave")
	}
}

func TestNoticesAreTurnedOnOnATerminalAlone(t *testing.T) {
	term, _ := os.Open(os.DevNull)
	was := os.Stdin
	os.Stdin = term
	t.Cleanup(func() { os.Stdin = was; _ = term.Close() })
	var out bytes.Buffer
	if err := runNotices(command{channel: notice.Telegram}, &out); err == nil || !strings.Contains(err.Error(), "on a terminal") || out.Len() != 0 {
		t.Errorf("%v, %s", err, out.String())
	}
}
