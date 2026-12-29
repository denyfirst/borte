package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/rootwire"
)

// aLog is a borte-log that sends to to, and ends each call with ends.
type aLog struct {
	to   logserver.Server
	err  error
	ends logserver.Result
	sent chan int
}

func (l *aLog) Where(context.Context) (logserver.Server, error) { return l.to, l.err }

func (l *aLog) Send(_ context.Context, rs []audit.Record) (logserver.Result, error) {
	l.sent <- len(rs)
	return l.ends, nil
}

func (l *aLog) SendLast(context.Context, uint64, [32]byte) (logserver.Result, error) {
	return l.ends, nil
}

func TestRootTurnsTheAuditLogsCopyOnAndOff(t *testing.T) {
	r, _ := newRoot(t)
	log := &aLog{err: errors.New("it hangs"), ends: logserver.Closed, sent: make(chan int, 9),
		to: logserver.Server{At: netip.MustParseAddrPort("10.20.1.50:6514"), Name: "logs.example.org", Cert: appcert.Cert{Name: "logs.example.org"}}}
	r.copier = &auditcopy.Copier{Store: r.db, Sender: log, Now: r.now, Log: slog.New(slog.DiscardHandler)}
	ask := func(n rootwire.Note) rootwire.Reply {
		t.Helper()
		req := rootwire.Request{Verb: rootwire.AuditCopy, Note: n}
		if _, err := rootwire.EncodeRequest(req); err != nil {
			t.Fatalf("not a request root sends: %+v", req)
		}
		reply := r.handle(t.Context(), req)
		if _, err := rootwire.EncodeReply(req, reply); err != nil {
			t.Errorf("%q: not a reply root reads: %s %+v", n, reply.Why, reply.Copy)
		}
		return reply
	}
	stands := func(want *rootwire.Copy) {
		t.Helper()
		if want != nil {
			want.Server, want.Since = log.to.String(), rootNow.Unix()
		}
		if got := ask("").Copy; !reflect.DeepEqual(got, want) {
			t.Errorf("the copy stands so: %+v, not %+v", got, want)
		}
	}
	stands(nil)
	if reply := ask(rootwire.NoteCopyTo); reply.OK || !strings.Contains(reply.Why, "borte-log") {
		t.Errorf("a copy to nowhere: %+v", reply.Why)
	}
	stands(nil)
	if ask(rootwire.NoteCopyOff); len(r.audit(t)) != 0 {
		t.Errorf("off already: %+v", r.audit(t))
	}

	// It is on once all of it arrived.
	log.err = nil
	if reply := ask(rootwire.NoteCopyTo); reply.OK || !strings.Contains(reply.Why, "Add the first admin") {
		t.Errorf("a copy of an empty log: %+v", reply.Why)
	}
	stands(nil)
	r.record(rootNow, "lock", audit.Done, "Root did something.")
	ask(rootwire.NoteCopyTo)
	stands(&rootwire.Copy{Trial: true, Last: 1})
	arrives := func(upto uint64) { // while borted runs
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() { r.copier.Run(ctx); close(ended) }()
		defer func() { cancel(); <-ended }()
		for i := 0; ask("").Copy.Sent != upto; i++ {
			if time.Sleep(10 * time.Millisecond); i == 2000 {
				t.Fatalf("record %d did not arrive", upto)
			}
		}
	}
	arrives(2) // with the one that says that the copy is on
	if len(log.sent) != 2 {
		t.Errorf("%d calls", len(log.sent))
	}
	stands(&rootwire.Copy{Sent: 2, Last: 2, Arrived: rootNow.Unix(), Unsure: true})

	// Taken back, the one before stays.
	ask(rootwire.NoteCopyTo)
	ask(rootwire.NoteCopyBack)
	if got := r.audit(t)[0]; got.Outcome != audit.Failed || got.Action != auditcopy.Action {
		t.Errorf("%+v", got)
	}
	stands(&rootwire.Copy{Sent: 2, Last: 3, Arrived: rootNow.Unix(), Unsure: true})
	if !ask(rootwire.NoteCopyOff).OK {
		t.Error("it stays on")
	}
	stands(nil)
	log.ends = logserver.Arrived // the log server says that it read everything
	ask(rootwire.NoteCopyTo)
	arrives(5)
	stands(&rootwire.Copy{Sent: 5, Last: 5, Arrived: rootNow.Unix()})
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []rootwire.Note{"", rootwire.NoteCopyTo, rootwire.NoteCopyBack, rootwire.NoteCopyOff} {
		if ask(n).OK {
			t.Errorf("%q: nothing was kept, and borted said it was", n)
		}
	}
}

// What is said of a copy fits in a reply with the longest name a log server
// can have, for every way a call fails.
func TestEveryTroubleOfACopyFitsInAReply(t *testing.T) {
	r, _ := newRoot(t)
	to := logserver.Server{At: netip.MustParseAddrPort("[2001:db8:1234:5678:9abc:def0:1234:5678]:65535"), Name: strings.Repeat(strings.Repeat("a", 61)+".", 4) + "abcde",
		Cert: appcert.Cert{SHA256: [32]byte{1}, Until: 1}}
	log := &aLog{to: to, sent: make(chan int, 99)}
	r.copier = &auditcopy.Copier{Store: r.db, Sender: log, Now: r.now, Log: slog.New(slog.DiscardHandler)}
	r.record(rootNow, "lock", audit.Done, "Root did something.")
	for log.ends = 3; log.ends.Valid(); log.ends++ {
		if err := r.db.Update(func(tx *bolt.Tx) error { return auditcopy.Begin(tx, to, rootNow) }); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() { r.copier.Run(ctx); close(ended) }()
		req := rootwire.Request{Verb: rootwire.AuditCopy}
		var reply rootwire.Reply
		for i := 0; reply.Copy == nil || reply.Copy.Tries == 0; i++ {
			if reply = r.handle(ctx, req); i == 1000 {
				t.Fatal("no call was made")
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		<-ended
		if _, err := rootwire.EncodeReply(req, reply); err != nil {
			t.Errorf("result %d: %+v", log.ends, reply.Copy)
		}
	}
}
