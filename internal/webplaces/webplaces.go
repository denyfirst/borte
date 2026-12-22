// Package webplaces is borted's side of the web places ([ADR 0012]). It
// keeps borte-proxy's table as the store says: borted sends it at every
// change, and again whenever borte-proxy serves another one, as after a
// restart. And it keeps each stop borte-proxy tells: a place whose app
// showed another certificate than the one an admin trusted.
//
// borte-proxy opens nothing on the table's word alone: it asks borte-netd
// about every request, and it checks an app's certificate on every
// connection. So a table that comes late shows a place's old name or a page
// too many, and opens nothing borted has closed.
//
// [ADR 0012]: https://github.com/denyfirst/borte/blob/main/docs/adr/0012-borte-proxy.md
package webplaces

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/internal/store"
)

const (
	// pace is the least time between two of borted's tables, and between
	// two of its waits, so a borte-proxy that always answers at once cannot
	// keep borted busy.
	pace = time.Second
	// A borte-proxy that did not answer is asked again after retryFirst,
	// then after twice as long each time, up to retryMost.
	retryFirst = time.Second
	retryMost  = 30 * time.Second
)

// Proxy is borte-proxy as Keeper asks it. *proxyclient.Client is it.
type Proxy interface {
	// Table sends the web places as table version table, never 0, and
	// returns the version borte-proxy serves after it.
	Table(ctx context.Context, table uint64, places []proxywire.Place) (uint64, error)
	// Wait returns the version borte-proxy serves and the places it
	// stopped, once either is news to one that last heard of have, or
	// after a while with none.
	Wait(ctx context.Context, have uint64) (uint64, []proxywire.Stop, error)
}

// Keeper keeps borte-proxy's table and the stops it tells. Its fields are
// set before Run and not changed after.
type Keeper struct {
	Store *store.Store
	Proxy Proxy
	// Stop keeps that Borte stopped opening the place with that ID, whose
	// app showed shown: pages.StopPlace.
	Stop func(id string, shown appcert.Cert) error
	// Wake, when not nil, is called when the web places' certificate needs
	// another look: the first web place came, or borte-proxy stopped
	// answering or answers again.
	Wake func()
	// Answered, when not nil, runs after each wait borte-proxy answered,
	// news or none, so at least every half a minute while it runs.
	Answered func(ctx context.Context)
	Log      *slog.Logger // nil discards

	mu     sync.Mutex
	served uint64        // the table borte-proxy last said it serves
	moved  chan struct{} // closed when served changes, then made anew
}

// Run keeps both until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { k.listen(ctx) })
	k.send(ctx)
	wg.Wait()
}

// Table is the web places the store keeps, as borte-proxy takes them: in
// their numbers' order.
func Table(tx *bolt.Tx) ([]proxywire.Place, error) {
	all, err := places.List(tx)
	if err != nil {
		return nil, err
	}
	var out []proxywire.Place
	for _, p := range all {
		if p.Web != nil {
			out = append(out, proxywire.Place{Number: places.Number(p.ID), Label: p.Web.Label, Name: p.Name, Icon: p.Icon,
				App: p.Web.App.At, TLS: p.Web.App.TLS, Cert: p.Web.Cert, Stopped: p.Web.Stopped != 0})
		}
	}
	slices.SortFunc(out, func(a, b proxywire.Place) int { return cmp.Compare(a.Number, b.Number) })
	return out, nil
}

// send sends the table whenever it is not the one borte-proxy serves: one
// the store changed, or one borte-proxy lost.
func (k *Keeper) send(ctx context.Context) {
	var taken []proxywire.Place // the table borte-proxy last took
	var at uint64               // its version, 0 before the first
	some, failing := false, false
	for wait := retryFirst; ; {
		// Both are taken before the store is read, so nothing that changes
		// meanwhile is missed.
		changed := k.Store.Changed()
		served, moved := k.serves()
		var table []proxywire.Place
		err := k.Store.View(func(tx *bolt.Tx) (err error) { table, err = Table(tx); return err })
		if err == nil {
			if !some && len(table) > 0 {
				k.wake()
			}
			some = len(table) > 0
			if at != 0 && served == at && slices.Equal(table, taken) {
				select {
				case <-changed:
				case <-moved:
				case <-ctx.Done():
					return
				}
				continue
			}
			var version uint64
			if version, err = k.give(ctx, max(at, served), table); err == nil {
				if version != 0 {
					at, taken = version, table
					k.log().Info("borte-proxy has the web places", "places", len(table), "table", version)
				}
				failing, wait = false, retryFirst
				if !sleep(ctx, pace) {
					return
				}
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		if !failing {
			k.log().Warn("borte-proxy did not take the web places as they are now; borted tries again", "error", err.Error())
		}
		failing = true
		if !sleep(ctx, wait) {
			return
		}
		wait = min(2*wait, retryMost)
	}
}

// give sends table with the version after last, and returns that version
// once borte-proxy serves it. It returns 0 when borte-proxy serves another,
// newer one, as one borted sent before it restarted: the next goes above it.
// After the last version there is comes 0, which Table refuses.
func (k *Keeper) give(ctx context.Context, last uint64, table []proxywire.Place) (uint64, error) {
	version := last + 1
	served, err := k.Proxy.Table(ctx, version, table)
	if err != nil {
		return 0, err
	}
	k.hear(served)
	if served != version {
		return 0, nil
	}
	return version, nil
}

// listen keeps one wait open at borte-proxy, and keeps the stops it tells
// before it says which table is served: the store's change then sends the
// table with those places stopped.
func (k *Keeper) listen(ctx context.Context) {
	owed := make(map[uint32]appcert.Cert) // stops the store did not take yet, by place
	silent := false
	for wait := retryFirst; ; {
		asked := time.Now()
		have, _ := k.serves()
		served, stops, err := k.Proxy.Wait(ctx, have)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if !silent {
				silent = true
				k.log().Warn("borte-proxy does not answer; borted asks again until it does", "error", err.Error())
				k.wake()
			}
			if !sleep(ctx, wait) {
				return
			}
			wait = min(2*wait, retryMost)
			continue
		}
		if silent {
			silent = false
			k.log().Info("borte-proxy answers again")
			k.wake()
		}
		wait = retryFirst
		for _, s := range stops {
			if _, ok := owed[s.Number]; ok || len(owed) < proxywire.MaxPlaces {
				owed[s.Number] = s.Shown
			}
		}
		for number, shown := range owed {
			if k.stop(number, shown) {
				delete(owed, number)
			}
		}
		k.hear(served)
		if k.Answered != nil {
			k.Answered(ctx)
		}
		if !sleep(ctx, pace-time.Since(asked)) {
			return
		}
	}
}

// stop keeps that borte-proxy stopped the place with that number, whose app
// showed shown. It reports whether that is done with: false when the store
// did not take it, which the next round tries again. A place no longer kept
// stops nothing.
func (k *Keeper) stop(number uint32, shown appcert.Cert) bool {
	var id string
	err := k.Store.View(func(tx *bolt.Tx) error {
		all, err := places.List(tx)
		for _, p := range all {
			if p.Web != nil && places.Number(p.ID) == number {
				id = p.ID
			}
		}
		return err
	})
	if err == nil && id == "" {
		return true
	}
	if err == nil {
		err = k.Stop(id, shown)
	}
	switch {
	case err == nil:
		return true
	case errors.Is(err, places.ErrCert):
		k.log().Warn("borte-proxy said a place stopped for a certificate it cannot have; nothing was kept", "place", id)
		return true
	}
	k.log().Error("a stopped place was not kept; borted tries again. borte-proxy does not open it", "place", id, "error", err.Error())
	return false
}

// serves returns the table borte-proxy last said it serves, and a channel
// that closes when it says another.
func (k *Keeper) serves() (uint64, <-chan struct{}) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.moved == nil {
		k.moved = make(chan struct{})
	}
	return k.served, k.moved
}

// hear notes the table borte-proxy says it serves.
func (k *Keeper) hear(served uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if served == k.served {
		return
	}
	k.served = served
	if k.moved != nil {
		close(k.moved)
	}
	k.moved = make(chan struct{})
}

func (k *Keeper) wake() {
	if k.Wake != nil {
		k.Wake()
	}
}

func (k *Keeper) log() *slog.Logger {
	if k.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return k.Log
}

// sleep waits d, and reports false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(max(d, 0))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
