// Package noticewire is the protocol `borte-notice` answers ([ADR 0016]):
// borted's on one socket, root's on another.
//
// The asker connects to its socket and sends one request; the connection
// carries that request and its one answer, then ends. Each message is one
// Unix seqpacket message with a fixed shape for its kind: a version byte, the
// kind, then exactly the fields that kind takes, each in one binary form.
// Anything else is refused. What Decode takes, Encode writes back byte for
// byte.
//
// borted may ask two things, and neither has room for words of its own:
//
//   - Tell carries which things happened, how often, and when.
//   - State asks which channels are on. Root's command may ask it too.
//
// Root's command alone may ask four more, before a channel is on and after:
//
//   - Find carries a bot's token and gets the bot's name.
//   - Join waits a while for the chat that sends the bot root's one-time
//     code, and gets that chat, or nothing yet.
//   - Try sends the first message with settings that are not kept yet.
//   - Test sends a message to a channel that is on.
//
// Nothing Telegram or a mail server said travels here but a bot's name and a
// chat's, each checked first: how a try ended is a small number with plain
// words.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
package noticewire

import (
	"encoding/binary"
	"errors"
	"regexp"
	"time"

	"github.com/denyfirst/borte/internal/notice"
)

// Version is the protocol version every message starts with.
const Version = 1

// MaxMessage bounds every message.
const MaxMessage = 8 << 10

// ErrMalformed is any message this protocol refuses. It says no more, since
// a message may hold a secret.
var ErrMalformed = errors.New("noticewire: malformed message")

// Verb names what is asked.
type Verb uint8

const (
	Tell  Verb = 1 // tell a channel what happened
	State Verb = 2 // which channels are on
	Find  Verb = 3 // which bot a token is for
	Join  Verb = 4 // which chat sent the bot the one-time code
	Try   Verb = 5 // send the first message with these settings
	Test  Verb = 6 // send a test to a channel that is on
)

// For reports whether v may be asked on root's socket, or on borted's when
// root is false. Both may ask State, and neither the other's.
func (v Verb) For(root bool) bool {
	switch v {
	case State:
		return true
	case Tell:
		return !root
	case Find, Join, Try, Test:
		return root
	}
	return false
}

// Code is the one-time code a chat proves itself with.
type Code string

var code = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// Valid reports whether c can be root's one-time code: 128 random bits in
// base64url, which Telegram's links take.
func (c Code) Valid() bool { return code.MatchString(string(c)) }

// Request is one request. Only the fields its verb takes are set.
type Request struct {
	Verb Verb
	// Channel is where the message goes (Tell, Try, Test).
	Channel notice.Channel
	// Message is what happened (Tell).
	Message notice.Message
	// Token is a bot's (Find, Join), and Code what the chat sends (Join).
	Token string
	Code  Code
	// Settings are the channel's, as they will be kept (Try).
	Settings []byte
}

// Reply is one answer. Result says how it went; the rest is set only when it
// went well, and only for the verb that takes it.
type Reply struct {
	Result notice.Result
	// On is what a channel that is on is called (State): the chat's name,
	// or the first address and how many more. "" is a channel that is off.
	Telegram, Mail string
	// Bot is the bot's name (Find).
	Bot string
	// Chat and Title are the chat that sent the code (Join); Chat is 0 while
	// none did.
	Chat  int64
	Title string
}

// Encode writes a request in its one form. It refuses a request that sets a
// field its verb does not take, or a field out of its range.
func Encode(r Request) ([]byte, error) {
	b := []byte{Version, byte(r.Verb)}
	want := Request{Verb: r.Verb}
	ok := false
	switch r.Verb {
	case Tell:
		want.Channel, want.Message = r.Channel, r.Message
		ok = r.Channel.Valid() && r.Message.Valid()
		b = append(b, byte(r.Channel), flag(r.Message.More))
		b = binary.BigEndian.AppendUint64(b, uint64(r.Message.Since.Unix())) // #nosec G115 -- Valid holds it positive.
		for _, e := range r.Message.Events {
			b = append(b, byte(e.Kind), e.N)
		}
	case State:
		ok = true
	case Find:
		want.Token = r.Token
		ok = notice.ValidToken(r.Token)
		b = put(b, r.Token)
	case Join:
		want.Token, want.Code = r.Token, r.Code
		ok = notice.ValidToken(r.Token) && r.Code.Valid()
		b = put(put(b, r.Token), string(r.Code))
	case Try:
		want.Channel, want.Settings = r.Channel, r.Settings
		ok = validSettings(r.Channel, r.Settings)
		b = append(append(b, byte(r.Channel)), r.Settings...)
	case Test:
		want.Channel = r.Channel
		ok = r.Channel.Valid()
		b = append(b, byte(r.Channel))
	}
	if !ok || len(b) > MaxMessage || !same(r, want) {
		return nil, ErrMalformed
	}
	return b, nil
}

// Decode reads one request. It takes only what Encode writes.
func Decode(data []byte) (Request, error) {
	if len(data) < 2 || len(data) > MaxMessage || data[0] != Version {
		return Request{}, ErrMalformed
	}
	r := Request{Verb: Verb(data[1])}
	in := reader{b: data[2:]}
	switch r.Verb {
	case Tell:
		r.Channel = notice.Channel(in.u8())
		r.Message.More = in.flag()
		r.Message.Since = in.time()
		for !in.bad && len(in.b) > 0 && len(r.Message.Events) <= notice.MaxEvents {
			r.Message.Events = append(r.Message.Events, notice.Event{Kind: notice.Kind(in.u8()), N: in.u8()})
		}
		in.check(r.Channel.Valid() && r.Message.Valid())
	case State:
	case Find:
		r.Token = in.text()
		in.check(notice.ValidToken(r.Token))
	case Join:
		r.Token, r.Code = in.text(), Code(in.text())
		in.check(notice.ValidToken(r.Token) && r.Code.Valid())
	case Try:
		r.Channel = notice.Channel(in.u8())
		r.Settings = in.take(len(in.b))
		in.check(validSettings(r.Channel, r.Settings))
	case Test:
		r.Channel = notice.Channel(in.u8())
		in.check(r.Channel.Valid())
	default:
		return Request{}, ErrMalformed
	}
	if !in.done() {
		return Request{}, ErrMalformed
	}
	return r, nil
}

// EncodeReply writes the answer to verb in its one form.
func EncodeReply(verb Verb, r Reply) ([]byte, error) {
	b := []byte{Version, byte(verb), byte(r.Result)}
	want := Reply{Result: r.Result}
	ok := r.Result.Valid()
	switch verb {
	case Tell, Try, Test:
	case State:
		want.Telegram, want.Mail = r.Telegram, r.Mail
		ok = ok && r.Result == notice.Sent && label(r.Telegram) && label(r.Mail)
		b = put(put(b, r.Telegram), r.Mail)
	case Find:
		if r.Result == notice.Sent {
			want.Bot = r.Bot
			ok = notice.ValidBotName(r.Bot)
			b = put(b, r.Bot)
		}
	case Join:
		if r.Result == notice.Sent {
			want.Chat, want.Title = r.Chat, r.Title
			ok = chat(r.Chat, r.Title)
			b = put(binary.BigEndian.AppendUint64(b, uint64(r.Chat)), r.Title) // #nosec G115 -- the same 64 bits, read back as they are.
		}
	default:
		ok = false
	}
	if !ok || r != want || len(b) > MaxMessage {
		return nil, ErrMalformed
	}
	return b, nil
}

// DecodeReply reads the answer to verb. It takes only what EncodeReply
// writes.
func DecodeReply(verb Verb, data []byte) (Reply, error) {
	if len(data) < 3 || len(data) > MaxMessage || data[0] != Version || Verb(data[1]) != verb {
		return Reply{}, ErrMalformed
	}
	r := Reply{Result: notice.Result(data[2])}
	in := reader{b: data[3:]}
	in.check(r.Result.Valid())
	switch verb {
	case Tell, Try, Test:
	case State:
		r.Telegram, r.Mail = in.text(), in.text()
		in.check(r.Result == notice.Sent && label(r.Telegram) && label(r.Mail))
	case Find:
		if r.Result == notice.Sent {
			r.Bot = in.text()
			in.check(notice.ValidBotName(r.Bot))
		}
	case Join:
		if r.Result == notice.Sent {
			r.Chat = int64(in.u64()) // #nosec G115 -- the same 64 bits EncodeReply wrote.
			r.Title = in.text()
			in.check(chat(r.Chat, r.Title))
		}
	default:
		return Reply{}, ErrMalformed
	}
	if !in.done() {
		return Reply{}, ErrMalformed
	}
	return r, nil
}

// label reports whether s can be what a channel is called.
func label(s string) bool { return s == "" || s == notice.Title(s) }

// chat reports whether a chat was found, or none yet.
func chat(n int64, title string) bool {
	if n == 0 {
		return title == ""
	}
	return title == notice.Title(title)
}

func validSettings(c notice.Channel, b []byte) bool {
	if len(b) > notice.MaxSettings {
		return false
	}
	var err error
	switch c {
	case notice.Telegram:
		_, err = notice.KeptBot(b)
	case notice.Mail:
		_, err = notice.KeptAccount(b)
	default:
		return false
	}
	return err == nil
}

// same reports whether every field r's verb does not take is zero.
func same(r, want Request) bool {
	return r.Channel == want.Channel && r.Token == want.Token && r.Code == want.Code &&
		(r.Settings == nil) == (want.Settings == nil) && r.Message.More == want.Message.More &&
		r.Message.Since.Equal(want.Message.Since) && len(r.Message.Events) == len(want.Message.Events)
}

func put(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s))) // #nosec G115 -- every caller bounds s far below 64 KiB before it is used.
	return append(b, s...)
}

func flag(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// reader takes fields from the front of a message; any short or out-of-range
// field marks it bad.
type reader struct {
	b   []byte
	bad bool
}

func (in *reader) check(ok bool) { in.bad = in.bad || !ok }

func (in *reader) done() bool { return !in.bad && len(in.b) == 0 }

func (in *reader) take(n int) []byte {
	if in.bad || len(in.b) < n {
		in.bad = true
		return nil
	}
	out := in.b[:n:n]
	in.b = in.b[n:]
	return out
}

func (in *reader) u8() uint8 {
	if v := in.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (in *reader) flag() bool {
	v := in.u8()
	in.check(v <= 1)
	return v == 1
}

func (in *reader) u64() uint64 {
	if v := in.take(8); v != nil {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

func (in *reader) time() time.Time {
	return time.Unix(int64(in.u64()), 0) // #nosec G115 -- a number too large turns negative, and Message.Valid takes neither.
}

func (in *reader) text() string {
	v := in.take(2)
	if v == nil {
		return ""
	}
	return string(in.take(int(binary.BigEndian.Uint16(v))))
}
