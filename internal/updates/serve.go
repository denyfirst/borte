package updates

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// borte-updates answers on a Unix seqpacket socket that systemd makes. borted
// asks for the gate's page, and root's command for root. One connection
// carries one request, "look", and its one answer: how the look ended, and
// with Found the release's name. Neither can say whom to ask or what for, and
// no word of GitHub's comes back.
const (
	wire = 1 // the first byte of both messages
	look = 1 // the request's second
	// maxMessage bounds both.
	maxMessage = 64
)

// every is how often GitHub is asked at most, whoever asks and however often.
const every = time.Minute

var (
	// ErrConfig is a configuration that cannot be served.
	ErrConfig = errors.New("updates: invalid configuration")
	// ErrMalformed is a message the protocol refuses.
	ErrMalformed = errors.New("updates: malformed message")
	// ErrServer is a socket that systemd did not make: not borte-updates'.
	ErrServer = errors.New("updates: the socket is not borte-updates'")
)

// Config is what borte-updates runs with.
type Config struct {
	BortedUID uint32                       // the one user beside root that may ask
	Ask       func(context.Context) Answer // asks GitHub, as github.Asker does
	Log       *slog.Logger
}

func isRequest(b []byte) bool { return len(b) == 2 && b[0] == wire && b[1] == look }

func (a Answer) encode() []byte { return append([]byte{wire, byte(a.Result)}, a.Release...) }

func decode(b []byte) (Answer, error) {
	if len(b) < 2 || b[0] != wire {
		return Answer{}, ErrMalformed
	}
	a := Answer{Result: Result(b[1]), Release: string(b[2:])}
	if !a.Valid() {
		return Answer{}, ErrMalformed
	}
	return a, nil
}

// server asks GitHub for whoever asks it.
type server struct {
	ask func(context.Context) Answer
	log *slog.Logger
	now func() time.Time

	mu   sync.Mutex // held while GitHub is asked: who comes meanwhile hears the same
	at   time.Time  // when the last look began
	last Answer
}

// newest looks, or gives the last answer when that look began less than a
// minute ago. A look that ctx ended tells nothing of GitHub and is not kept.
func (s *server) newest(ctx context.Context) (Answer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := s.now(); s.last == (Answer{}) || now.Sub(s.at) >= every {
		a := s.ask(ctx)
		if ctx.Err() != nil {
			return Answer{}, false
		}
		s.at, s.last = now, a
		switch a.Result {
		case Found:
			s.log.Info("updates: asked GitHub", "says", a.Result.String(), "release", a.Release)
		case NoRelease:
			s.log.Info("updates: asked GitHub", "says", a.Result.String())
		default:
			s.log.Warn("updates: GitHub named no release", "why", a.Result.String())
		}
	}
	return s.last, true
}
