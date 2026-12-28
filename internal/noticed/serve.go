package noticed

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
)

// What borted has one channel send in an hour, whatever it asks. A message
// whose fate is not known counts as a try alone, so the tries are bounded too.
const (
	mostSent  = 12
	mostTried = 30
)

// ErrConfig is a configuration Serve refuses.
var ErrConfig = errors.New("noticed: invalid configuration")

// Reach is what the messages go out with, a *Sender.
type Reach interface {
	Telegram(context.Context, notice.Bot, notice.Text) notice.Result
	Mail(context.Context, notice.Account, notice.Text) notice.Result
	Bot(ctx context.Context, token string) (string, notice.Result)
	Join(ctx context.Context, token string, code noticewire.Code) (int64, string, notice.Result)
}

// Config is what borte-notice runs with.
type Config struct {
	BortedUID uint32 // the one user on borted's socket; root's takes root alone
	Name      string // the gate's name, which every message begins with
	// Telegram and Mail are the channels' settings as root's command kept
	// them, nil for one that is off.
	Telegram, Mail []byte
	Reach          Reach
	Log            *slog.Logger
}

// server answers what borted and root ask.
type server struct {
	name  string
	reach Reach
	log   *slog.Logger
	now   func() time.Time
	on    map[notice.Channel]*channel
}

// channel is one that is on.
type channel struct {
	called string
	send   func(context.Context, notice.Text) notice.Result
	hour   hour
}

func newServer(cfg Config, now func() time.Time) (*server, error) {
	if cfg.BortedUID == 0 || !hostname.Valid(cfg.Name) || cfg.Reach == nil || cfg.Log == nil {
		return nil, ErrConfig
	}
	s := &server{name: cfg.Name, reach: cfg.Reach, log: cfg.Log, now: now, on: map[notice.Channel]*channel{}}
	for c, kept := range map[notice.Channel][]byte{notice.Telegram: cfg.Telegram, notice.Mail: cfg.Mail} {
		if kept == nil {
			continue
		}
		ch, err := s.open(c, kept)
		if err != nil { // the settings hold a secret: nothing of them is said
			s.log.Error("noticed: a channel's settings cannot be used, so it is off; turn it on again with sudo borte notices", "channel", c.String())
			continue
		}
		s.on[c] = ch
	}
	return s, nil
}

// open is c with settings as they are kept.
func (s *server) open(c notice.Channel, kept []byte) (*channel, error) {
	if c == notice.Telegram {
		b, err := notice.KeptBot(kept)
		if err != nil {
			return nil, err
		}
		return &channel{called: b.Called(), send: func(ctx context.Context, t notice.Text) notice.Result { return s.reach.Telegram(ctx, b, t) }}, nil
	}
	a, err := notice.KeptAccount(kept)
	if err != nil {
		return nil, err
	}
	return &channel{called: a.Called(), send: func(ctx context.Context, t notice.Text) notice.Result { return s.reach.Mail(ctx, a, t) }}, nil
}

// answer does what req asks, which Decode took.
func (s *server) answer(ctx context.Context, req noticewire.Request) noticewire.Reply {
	switch req.Verb {
	case noticewire.Tell:
		return noticewire.Reply{Result: s.tell(ctx, req.Channel, req.Message)}
	case noticewire.State:
		r := noticewire.Reply{Result: notice.Sent}
		if c := s.on[notice.Telegram]; c != nil {
			r.Telegram = c.called
		}
		if c := s.on[notice.Mail]; c != nil {
			r.Mail = c.called
		}
		return r
	case noticewire.Find:
		name, result := s.reach.Bot(ctx, req.Token)
		return noticewire.Reply{Result: result, Bot: name}
	case noticewire.Join:
		chat, title, result := s.reach.Join(ctx, req.Token, req.Code)
		return noticewire.Reply{Result: result, Chat: chat, Title: title}
	case noticewire.Try:
		c, err := s.open(req.Channel, req.Settings)
		if err != nil {
			break
		}
		return noticewire.Reply{Result: c.send(ctx, notice.Hello(s.name))}
	case noticewire.Test:
		c := s.on[req.Channel]
		if c == nil {
			return noticewire.Reply{Result: notice.Off}
		}
		return noticewire.Reply{Result: c.send(ctx, notice.Test(s.name))}
	}
	return noticewire.Reply{} // no answer the protocol takes
}

// tell has a channel say what happened, unless it is off or said enough this
// hour. The last message of an hour says that there is more in the audit log.
func (s *server) tell(ctx context.Context, to notice.Channel, m notice.Message) notice.Result {
	c := s.on[to]
	if c == nil {
		return notice.Off
	}
	try, last := c.hour.begin(s.now())
	if try == nil {
		s.log.Warn("noticed: refused a notice over the hour's limit", "channel", to.String())
		return notice.TooMany
	}
	m.More = m.More || last
	r := c.send(ctx, notice.Say(m, s.name, s.now()))
	c.hour.ended(try, r.Arrived())
	if r.Arrived() {
		s.log.Info("noticed: a notice was sent", "channel", to.String())
	} else {
		s.log.Warn("noticed: a notice did not arrive", "channel", to.String(), "why", r.Say(to))
	}
	return r
}

// hour counts what borted had one channel send in the last hour.
type hour struct {
	mu    sync.Mutex
	tries []*try
}

type try struct {
	at     time.Time
	failed bool // until it ended, a try counts as sent
}

// begin takes one more message, or nil when the hour has had enough, and says
// whether it is the last one.
func (h *hour) begin(now time.Time) (t *try, last bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.tries = slices.DeleteFunc(h.tries, func(t *try) bool { return now.Sub(t.at) >= time.Hour })
	sent := 0
	for _, t := range h.tries {
		if !t.failed {
			sent++
		}
	}
	if sent >= mostSent || len(h.tries) >= mostTried {
		return nil, false
	}
	t = &try{at: now}
	h.tries = append(h.tries, t)
	return t, sent+1 == mostSent || len(h.tries) == mostTried
}

func (h *hour) ended(t *try, arrived bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t.failed = !arrived
}
