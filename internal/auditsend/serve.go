package auditsend

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/logserver"
)

// Config is what borte-log runs with.
type Config struct {
	BortedUID uint32            // the only peer admitted
	Sender    *logserver.Sender // the gate, and the log server root named
	Log       *slog.Logger
}

func (c Config) valid() bool {
	return c.BortedUID != 0 && c.Log != nil && c.Sender != nil && c.Sender.Dial != nil && hostname.Valid(c.Sender.Gate) && c.Sender.Server.Valid()
}

// sender is what a server sends with, a *logserver.Sender.
type sender interface {
	Send(context.Context, []audit.Record) logserver.Result
	SendLast(ctx context.Context, now time.Time, seq uint64, hash [32]byte) logserver.Result
}

// server answers what borted asks.
type server struct {
	where logserver.Server
	send  sender
	log   *slog.Logger

	mu   sync.Mutex
	came logserver.Result // how the last call ended
}

// answer does what r asks, which decode took.
func (s *server) answer(ctx context.Context, r request) []byte {
	var result logserver.Result
	switch r.verb {
	case where:
		return encodeServer(s.where)
	case records:
		result = s.send.Send(ctx, r.records)
	case last:
		result = s.send.SendLast(ctx, time.Now(), r.seq, r.hash)
	}
	s.tell(result)
	return encodeResult(r.verb, result)
}

// tell has the journal say when the log server begins to take the copy or
// stops, and not with each record.
func (s *server) tell(r logserver.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.came
	s.came = r
	if r == was || r.Took() && was.Took() {
		return
	}
	if r.Took() {
		s.log.Info("auditsend: the log server takes the audit log's copy", "server", s.where.At.String())
	} else {
		s.log.Warn("auditsend: the audit log's copy does not reach the log server", "server", s.where.At.String(), "why", r.String())
	}
}
