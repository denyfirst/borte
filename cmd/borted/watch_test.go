package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// watched is a watch whose reads each take takes, with how many began.
func watched(takes time.Duration) (*watch, *atomic.Int32) {
	n := &atomic.Int32{}
	return &watch{read: func() { n.Add(1); time.Sleep(takes) }, now: time.Now}, n
}

// waits is how long a page waits for a fresh read.
func waits(t *testing.T, w *watch) time.Duration {
	t.Helper()
	began := time.Now()
	w.fresh(t.Context())
	return time.Since(began)
}

// However often pages ask, the devices are read once in three seconds at
// most, and at least that often while one asks all the time.
func TestAWatchedDeviceIsReadOnceInThreeSecondsAtMost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, n := watched(10 * time.Millisecond)
		began := time.Now()
		if got := waits(t, w); got != 10*time.Millisecond || n.Load() != 1 {
			t.Fatalf("the first page waited %v for %d reads", got, n.Load())
		}
		for time.Sleep(90 * time.Millisecond); n.Load() < 21; time.Sleep(100 * time.Millisecond) {
			before := n.Load()
			if got := waits(t, w); n.Load() == before && got != 0 {
				t.Fatalf("a page waited %v for no read", got)
			}
		}
		// Pages asked every tenth of a second: twenty more reads began, 3 s apart.
		if took := time.Since(began); took < 60*time.Second || took > 63*time.Second {
			t.Fatalf("twenty reads more took %v", took)
		}
	})
}

// A read that takes long has the next one wait five times as long, so
// borte-netd spends a fifth of its time on the pages at most.
func TestALongReadHasTheNextOneWaitLonger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, n := watched(1500 * time.Millisecond)
		waits(t, w)
		time.Sleep(5900 * time.Millisecond) // 7.4 s after it began
		if waits(t, w); n.Load() != 1 {
			t.Fatalf("a read of 1.5 s was followed by another within 7.5 s")
		}
		time.Sleep(100 * time.Millisecond)
		if waits(t, w); n.Load() != 2 {
			t.Fatal("no read began 7.5 s after one of 1.5 s")
		}
	})
}

// Pages that ask while a read runs wait for that one, and none for longer
// than two seconds. A page that is gone waits no more, and its read goes on
// for the others.
func TestPagesShareOneRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, n := watched(1500 * time.Millisecond)
		gone, leave := context.WithCancel(t.Context())
		var pages sync.WaitGroup
		pages.Go(func() {
			began := time.Now()
			if w.fresh(gone); time.Since(began) != 500*time.Millisecond {
				t.Errorf("a page that left waited %v", time.Since(began))
			}
		})
		synctest.Wait()
		for range 40 {
			pages.Go(func() {
				if got := waits(t, w); got != 1500*time.Millisecond {
					t.Errorf("a page waited %v", got)
				}
			})
		}
		time.Sleep(500 * time.Millisecond)
		leave()
		pages.Wait()
		if n.Load() != 1 {
			t.Fatalf("41 pages had the devices read %d times", n.Load())
		}
	})
	synctest.Test(t, func(t *testing.T) {
		w, n := watched(30 * time.Second)
		for range 3 {
			if got := waits(t, w); got != watchWithin {
				t.Fatalf("a page waited %v for a read that takes 30 s", got)
			}
		}
		if n.Load() != 1 {
			t.Fatalf("%d reads ran at a time", n.Load())
		}
		time.Sleep(time.Minute) // the read ends by itself
	})
}
