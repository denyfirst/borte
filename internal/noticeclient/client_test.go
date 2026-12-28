package noticeclient

import (
	"context"
	"errors"
	"io"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
)

var message = notice.Message{Events: []notice.Event{{Kind: notice.Device, N: 2}}, Since: time.Unix(1797742800, 0)}

// fake is a connection to a borte-notice of the test's: it gives one answer,
// or waits until it is closed.
type fake struct {
	answer  []byte
	err     error
	written []byte
	once    sync.Once
	closed  chan struct{}
}

func (f *fake) write(b []byte, _ time.Time) error { f.written = b; return nil }
func (f *fake) Close() error                      { f.once.Do(func() { close(f.closed) }); return nil }
func (f *fake) read(limit int, _ time.Time) ([]byte, error) {
	switch {
	case f.err != nil:
		return nil, f.err
	case f.answer == nil:
		<-f.closed
		return nil, io.EOF
	case len(f.answer) > limit:
		return nil, errors.New("too long")
	}
	return f.answer, nil
}

func client(verb noticewire.Verb, r noticewire.Reply) (*Client, *fake) {
	f := &fake{closed: make(chan struct{})}
	f.answer, _ = noticewire.EncodeReply(verb, r)
	return &Client{dial: func(context.Context, time.Time) (conn, error) { return f, nil }}, f
}

func isClosed(f *fake) bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

func TestTellHandsOverTheMessageAndNothingElse(t *testing.T) {
	c, f := client(noticewire.Tell, noticewire.Reply{Result: notice.SentToSome})
	if r, err := c.Tell(t.Context(), notice.Mail, message); r != notice.SentToSome || err != nil {
		t.Fatalf("%v, %v", r, err)
	}
	req, err := noticewire.Decode(f.written)
	if err != nil || req.Verb != noticewire.Tell || req.Channel != notice.Mail || len(req.Message.Events) != 1 || req.Message.Events[0] != message.Events[0] || !isClosed(f) {
		t.Errorf("asked %+v, %v; closed %v", req, err, isClosed(f))
	}
	if _, err := c.Tell(t.Context(), notice.Mail, notice.Message{}); !errors.Is(err, noticewire.ErrMalformed) {
		t.Errorf("a message of nothing: %v", err)
	}
}

func TestOnSaysWhichChannelsAreOn(t *testing.T) {
	for _, tt := range []struct {
		said noticewire.Reply
		want map[notice.Channel]string
	}{
		{noticewire.Reply{}, map[notice.Channel]string{}},
		{noticewire.Reply{Mail: "it@example.org"}, map[notice.Channel]string{notice.Mail: "it@example.org"}},
		{noticewire.Reply{Telegram: "IT on call", Mail: "it@example.org"}, map[notice.Channel]string{notice.Telegram: "IT on call", notice.Mail: "it@example.org"}},
	} {
		tt.said.Result = notice.Sent
		c, _ := client(noticewire.State, tt.said)
		if on, err := c.On(t.Context()); err != nil || !maps.Equal(on, tt.want) {
			t.Errorf("%+v: %v, %v", tt.said, on, err)
		}
	}
}

// Only an answer to what was asked is taken.
func TestAnAnswerThatIsNoneIsRefused(t *testing.T) {
	other, _ := noticewire.EncodeReply(noticewire.Test, noticewire.Reply{Result: notice.Sent})
	for name, answer := range map[string][]byte{"another verb's": other, "one byte": {1}, "no result there is": {noticewire.Version, byte(noticewire.Tell), 200}} {
		c, f := client(noticewire.Tell, noticewire.Reply{Result: notice.Sent})
		f.answer = answer
		if r, err := c.Tell(t.Context(), notice.Mail, message); r != 0 || !errors.Is(err, noticewire.ErrMalformed) {
			t.Errorf("%s: %v, %v", name, r, err)
		}
		if on, err := c.On(t.Context()); on != nil || err == nil {
			t.Errorf("%s: %v, %v", name, on, err)
		}
	}
	c, f := client(noticewire.Tell, noticewire.Reply{Result: notice.Sent})
	f.err = io.EOF
	if r, err := c.Tell(t.Context(), notice.Mail, message); r != 0 || !errors.Is(err, io.EOF) || !isClosed(f) {
		t.Errorf("no answer: %v, %v", r, err)
	}
}

func TestLeavingEndsAnAsk(t *testing.T) {
	c, f := client(noticewire.Tell, noticewire.Reply{})
	f.answer = nil // it never comes
	ctx, stop := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, stop)
	if _, err := c.Tell(ctx, notice.Mail, message); !errors.Is(err, context.Canceled) || !isClosed(f) {
		t.Errorf("%v; closed %v", err, isClosed(f))
	}
}
