package main

import (
	"context"
	"sync"
	"time"
)

const (
	// watchEvery is how often at most borted reads the devices for the
	// pages that watch one, however many are open (ADR 0017).
	watchEvery = 3 * time.Second
	// watchShare is how many times as long as the last such read took the
	// next one waits at least, from when that one began: on a gate with
	// thousands of devices the pages take a fifth of borte-netd's time at
	// most.
	watchShare = 5
	// watchWithin is how long a page waits for such a read. After that it
	// says what the last whole read showed.
	watchWithin = 2 * time.Second
)

// watch reads borte-netd's devices between borted's own reads while a page
// watches one of them.
type watch struct {
	read func() // one read, which ends by itself
	now  func() time.Time

	mu      sync.Mutex
	running chan struct{} // closed once the read running now ended; nil while none runs
	next    time.Time     // none begins before then
}

// fresh has the devices read anew, unless that was done a moment ago, and
// waits for a read that runs. The read goes on when the page that asked for
// it has gone: another may wait for it.
func (w *watch) fresh(ctx context.Context) {
	w.mu.Lock()
	if began := w.now(); w.running == nil && !began.Before(w.next) {
		w.running = make(chan struct{})
		go func() {
			w.read()
			w.mu.Lock()
			defer w.mu.Unlock()
			w.next = began.Add(max(watchEvery, watchShare*w.now().Sub(began)))
			close(w.running)
			w.running = nil
		}()
	}
	running := w.running
	w.mu.Unlock()
	if running == nil {
		return
	}
	enough := time.NewTimer(watchWithin)
	defer enough.Stop()
	select {
	case <-running:
	case <-enough.C:
	case <-ctx.Done():
	}
}
