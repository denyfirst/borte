package certd

import (
	"context"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
)

// PlacesSpacing is the least time between the starts of two orders for the
// web places' certificate. borted has one begin no sooner; borte-certd
// holds borte-proxy to it all the same, since borte-proxy reads what
// devices and apps send it. Each order changes one record set at deSEC
// twice, and deSEC takes 300 changes a day for one domain: so a borte-proxy
// someone else runs leaves the pages' order its share of them, and of
// Let's Encrypt's 300 orders in three hours.
const PlacesSpacing = 15 * time.Minute

// turns gives each order its turn: one runs at a time, and the pages' goes
// first. It stops the web places' order that is running and lets none begin
// until it has ended, so nothing borte-proxy does can keep the pages from
// their certificate.
type turns struct {
	mu     sync.Mutex
	pages  int       // the pages' orders waiting or running
	places *turn     // the web places' order running, or nil
	last   time.Time // when the web places' last order began
}

// turn is one order of the web places'.
type turn struct {
	stop  context.CancelFunc
	ended chan struct{}
}

// forPages waits until no order of the web places' runs, after stopping
// the one that does, or until ctx ends. end must be called once the pages'
// order has ended.
func (t *turns) forPages(ctx context.Context) (end func()) {
	t.mu.Lock()
	t.pages++
	running := t.places
	t.mu.Unlock()
	if running != nil {
		running.stop()
		select {
		case <-running.ended:
		case <-ctx.Done():
		}
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.pages--
	}
}

// forPlaces begins an order for the web places at now, which stop stops,
// or says why none begins: another order waits or runs, or the last one
// began less than PlacesSpacing ago. end must be called once the order has
// ended.
func (t *turns) forPlaces(stop context.CancelFunc, now time.Time) (end func(), refused *issuer.Failure) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pages > 0 || t.places != nil {
		return nil, &issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonBusy}
	}
	if wait := t.last.Add(PlacesSpacing).Sub(now); !t.last.IsZero() && wait > 0 {
		return nil, &issuer.Failure{Stage: issuer.StageRequest, Reason: issuer.ReasonTooSoon, Wait: min(wait, PlacesSpacing)}
	}
	mine := &turn{stop: stop, ended: make(chan struct{})}
	t.places, t.last = mine, now
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.places = nil
		close(mine.ended)
	}, nil
}
