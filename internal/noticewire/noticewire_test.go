package noticewire

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/notice"
)

const (
	token = "12345:AAaaBBbbCCccDDddEEeeFFffGGggHHhh_-0"
	once  = Code("Zm9yLXRoZS10ZXN0cy1vbg")
)

func settings(c notice.Channel) []byte {
	var b []byte
	var err error
	if c == notice.Telegram {
		b, err = notice.Bot{Token: token, Name: "example_gate_bot", Chat: -100, Title: "IT on call"}.Keep()
	} else {
		b, err = notice.Account{Host: "mail.example.org", Port: 587, User: "gate", Password: "pässword", From: "gate@example.org", To: []string{"it@example.org"}}.Keep()
	}
	if err != nil {
		panic(err)
	}
	return b
}

func told() notice.Message {
	return notice.Message{Events: []notice.Event{{Kind: notice.Admin, N: 1}, {Kind: notice.PagesCert, N: 0}}, Since: time.Unix(1798372860, 0), More: true}
}

func requests() []Request {
	all := notice.Message{Since: time.Unix(1, 0)}
	for k := range 256 {
		if e := (notice.Event{Kind: notice.Kind(k), N: 1}); e.Valid() {
			all.Events = append(all.Events, e)
		}
	}
	return []Request{
		{Verb: Tell, Channel: notice.Telegram, Message: told()},
		{Verb: Tell, Channel: notice.Mail, Message: all},
		{Verb: State},
		{Verb: Find, Token: token},
		{Verb: Join, Token: token, Code: once},
		{Verb: Try, Channel: notice.Telegram, Settings: settings(notice.Telegram)},
		{Verb: Try, Channel: notice.Mail, Settings: settings(notice.Mail)},
		{Verb: Test, Channel: notice.Mail},
	}
}

type answer struct {
	verb Verb
	r    Reply
}

func replies() []answer {
	out := []answer{
		{State, Reply{Result: notice.Sent}},
		{State, Reply{Result: notice.Sent, Telegram: "IT on call", Mail: "it@example.org and 1 more"}},
		{Find, Reply{Result: notice.Sent, Bot: "example_gate_bot"}},
		{Find, Reply{Result: notice.SignInRefused}},
		{Join, Reply{Result: notice.Sent}},
		{Join, Reply{Result: notice.Sent, Chat: -1001234567890, Title: "IT on call"}},
		{Join, Reply{Result: notice.InUse}},
	}
	for r := range notice.Result(255) {
		if r.Valid() {
			out = append(out, answer{Tell, Reply{Result: r}}, answer{Try, Reply{Result: r}}, answer{Test, Reply{Result: r}})
		}
	}
	return out
}

func TestEveryNoticeRequestComesBackAsItWent(t *testing.T) {
	for _, r := range requests() {
		b, err := Encode(r)
		if err != nil || len(b) > MaxMessage {
			t.Fatalf("%+v: %v", r, err)
		}
		if got, err := Decode(b); err != nil || !reflect.DeepEqual(got, r) {
			t.Errorf("%+v came back as %+v (%v)", r, got, err)
		}
		if _, err := Decode(append(slices.Clone(b), 0)); err == nil {
			t.Errorf("verb %d: a byte too many was taken", r.Verb)
		}
		if _, err := Decode(b[:len(b)-1]); err == nil {
			t.Errorf("verb %d: a byte too few was taken", r.Verb)
		}
	}
	for _, x := range replies() {
		b, err := EncodeReply(x.verb, x.r)
		if err != nil {
			t.Fatalf("%+v: %v", x, err)
		}
		if got, err := DecodeReply(x.verb, b); err != nil || got != x.r {
			t.Errorf("%+v came back as %+v (%v)", x, got, err)
		}
		if _, err := DecodeReply(x.verb, append(slices.Clone(b), 0)); err == nil {
			t.Errorf("verb %d: a byte too many was taken", x.verb)
		}
		for other := range Verb(8) {
			if _, err := DecodeReply(other, b); other != x.verb && err == nil {
				t.Errorf("an answer to %d was taken as one to %d", x.verb, other)
			}
		}
	}
}

// Nothing goes out that the other side would refuse, or that says more than
// its verb takes.
func TestANoticeMessageOutOfShapeIsNotWritten(t *testing.T) {
	for name, r := range map[string]Request{
		"no verb":                     {},
		"an unknown verb":             {Verb: 7},
		"no channel":                  {Verb: Tell, Message: told()},
		"nothing happened":            {Verb: Tell, Channel: notice.Mail},
		"a token beside a notice":     {Verb: Tell, Channel: notice.Mail, Message: told(), Token: token},
		"settings beside a notice":    {Verb: Tell, Channel: notice.Mail, Message: told(), Settings: []byte("x")},
		"a channel in a question":     {Verb: State, Channel: notice.Mail},
		"a notice in a question":      {Verb: State, Message: told()},
		"a bad token":                 {Verb: Find, Token: "x"},
		"a code nobody asked for":     {Verb: Find, Token: token, Code: once},
		"no code":                     {Verb: Join, Token: token},
		"a short code":                {Verb: Join, Token: token, Code: once[1:]},
		"a code with a space":         {Verb: Join, Token: token, Code: "Zm9yLXRoZS10ZXN0cy1v g"},
		"a mail account for Telegram": {Verb: Try, Channel: notice.Telegram, Settings: settings(notice.Mail)},
		"no settings":                 {Verb: Try, Channel: notice.Mail},
		"settings for no channel":     {Verb: Try, Settings: settings(notice.Mail)},
		"a test for no channel":       {Verb: Test},
	} {
		if b, err := Encode(r); err != ErrMalformed || b != nil {
			t.Errorf("%s was written: %x", name, b)
		}
	}
	for name, x := range map[string]answer{
		"no result":                 {Tell, Reply{}},
		"an unknown result":         {Tell, Reply{Result: 200}},
		"a chat for a notice":       {Tell, Reply{Result: notice.Sent, Chat: 5, Title: "IT"}},
		"a failed question":         {State, Reply{Result: notice.Busy}},
		"a name in two lines":       {State, Reply{Result: notice.Sent, Mail: "it\nx"}},
		"a bot with no name":        {Find, Reply{Result: notice.Sent}},
		"a bot that was refused":    {Find, Reply{Result: notice.Busy, Bot: "example_gate_bot"}},
		"a name with no chat":       {Join, Reply{Result: notice.Sent, Title: "IT"}},
		"a chat with no name":       {Join, Reply{Result: notice.Sent, Chat: 5}},
		"a chat that was not found": {Join, Reply{Result: notice.Busy, Chat: 5, Title: "IT"}},
		"an answer to nothing":      {0, Reply{Result: notice.Sent}},
	} {
		if b, err := EncodeReply(x.verb, x.r); err != ErrMalformed || b != nil {
			t.Errorf("%s was written: %x", name, b)
		}
	}
}

func TestANoticeMessageOutOfShapeIsNotRead(t *testing.T) {
	good, err := Encode(Request{Verb: Tell, Channel: notice.Telegram, Message: told()})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func([]byte) []byte{
		"nothing":               func([]byte) []byte { return nil },
		"another version":       func(b []byte) []byte { b[0]++; return b },
		"another verb":          func(b []byte) []byte { b[1] = byte(Find); return b },
		"no verb":               func(b []byte) []byte { b[1] = 0; return b },
		"no channel":            func(b []byte) []byte { b[2] = 3; return b },
		"a flag that is 2":      func(b []byte) []byte { b[3] = 2; return b },
		"a time before 1970":    func(b []byte) []byte { b[4] = 0xff; return b },
		"half an event":         func(b []byte) []byte { return b[:len(b)-1] },
		"no events":             func(b []byte) []byte { return b[:12] },
		"words after the last":  func(b []byte) []byte { return append(b, "the server's key"...) },
		"a notice of 300 lines": func(b []byte) []byte { return append(b, bytes.Repeat([]byte{26, 1}, 300)...) },
		"far too long":          func(b []byte) []byte { return append(b, make([]byte, MaxMessage)...) },
	} {
		if r, err := Decode(change(slices.Clone(good))); err != ErrMalformed {
			t.Errorf("%s was read as %+v (%v)", name, r, err)
		}
	}
	for _, b := range [][]byte{nil, {Version}, {Version, byte(Tell)}, {Version + 1, byte(Tell), 1}, {Version, byte(Tell), 0}, {Version, byte(Tell), 99}} {
		if r, err := DecodeReply(Tell, b); err != ErrMalformed {
			t.Errorf("%x was read as %+v (%v)", b, r, err)
		}
	}
}

// borted may ask nothing that carries a secret, and nothing it may ask has
// room for more than 64 bytes: what happened goes out, and no words of its.
func TestBortedsRequestsHaveNoRoomForWords(t *testing.T) {
	for _, r := range requests() {
		b, err := Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		if secret := r.Token != "" || r.Code != "" || r.Settings != nil; secret && r.Verb.For(false) {
			t.Errorf("borted may ask verb %d, which carries a secret", r.Verb)
		}
		if r.Verb.For(false) && len(b) > 64 {
			t.Errorf("verb %d takes %d bytes from borted", r.Verb, len(b))
		}
	}
	for v := range Verb(255) {
		roots := v == State || v == Find || v == Join || v == Try || v == Test
		if borteds := v == State || v == Tell; v.For(true) != roots || v.For(false) != borteds {
			t.Errorf("verb %d is root's: %v, borted's: %v", v, v.For(true), v.For(false))
		}
	}
	if strings.Contains(ErrMalformed.Error(), token) {
		t.Error("the error holds a token")
	}
}

// FuzzDecodeNoticeRequest holds, for any bytes: Decode never panics, and what
// it takes Encode writes back byte for byte.
func FuzzDecodeNoticeRequest(f *testing.F) {
	for _, r := range requests() {
		b, err := Encode(r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Decode(b)
		if err != nil {
			return
		}
		if again, err := Encode(r); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("took %x as %+v, written back as %x (%v)", b, r, again, err)
		}
	})
}

// FuzzDecodeNoticeReply holds the same for every verb's answer.
func FuzzDecodeNoticeReply(f *testing.F) {
	for _, x := range replies() {
		b, err := EncodeReply(x.verb, x.r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(x.verb), b)
	}
	f.Fuzz(func(t *testing.T, v uint8, b []byte) {
		r, err := DecodeReply(Verb(v), b)
		if err != nil {
			return
		}
		if again, err := EncodeReply(Verb(v), r); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("took %x as %+v, written back as %x (%v)", b, r, again, err)
		}
	})
}
