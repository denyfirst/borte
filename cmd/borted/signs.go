package main

import (
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/why"
)

// signs is what borted remembers of each device to say why it does not
// connect (ADR 0017): when bytes from it last arrived, and when it last
// asked for one of the gate's own names, never which one. It is in memory
// alone: no log, store or backup has it, and it is gone when borted stops.
// The zero signs is empty and ready.
type signs struct {
	mu    sync.Mutex
	since time.Time // when the first whole read ended; zero for none yet
	read  time.Time // when the last one did
	of    map[adminDevice]sign
}

// sign is what signs keeps of one device.
type sign struct {
	bytes uint64    // what borte-netd counted from it at the last whole read
	heard time.Time // when that count was last seen to move; zero for not since the first read
	asked time.Time // when it last asked for a name of the gate's since its tunnel came on; zero for not yet
}

// saw takes a whole read of borte-netd's devices, which began at began and
// ended at now, as every device there is. A device whose bytes moved since
// the read before was heard; at the first read nobody can say when they
// came. A device whose tunnel is off keeps no answer of the resolver's: once
// it is on again, its names are to be asked anew.
func (s *signs) saw(peers []netwire.PeerInfo, began, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := s.since.IsZero()
	if first {
		s.since = now
	}
	s.read = now
	of := make(map[adminDevice]sign, len(peers))
	for _, p := range peers {
		d := adminDevice{addr: p.Addr, key: p.Key}
		x := s.of[d]
		// borte-netd counts anew once it starts again, so any other number
		// than the last one is bytes that came, unless it is none.
		if !first && p.Received != x.bytes && p.Received != 0 {
			x.heard = now
		}
		x.bytes = p.Received
		// A name asked after the read began may be the first of a tunnel
		// that came on meanwhile.
		if !why.On(time.Unix(p.Handshake, 0), began) && x.asked.Before(began) {
			x.asked = time.Time{}
		}
		of[d] = x
	}
	s.of = of
}

// ask notes at now that d, a device borte-netd holds, asked for one of the
// gate's own names. The next whole read forgets it if it is gone by then.
func (s *signs) ask(d adminDevice, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.of == nil {
		s.of = make(map[adminDevice]sign)
	}
	x := s.of[d]
	x.asked = now
	s.of[d] = x
}

// seen is what the pages may know of signs: when borted first read every
// device whole and when it last did, and of one device when it was last
// heard and when it asked. Each is zero for never.
type seen struct{ Since, Read, Heard, Asked time.Time }

// get returns what is remembered of d.
func (s *signs) get(d adminDevice) seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.of[d]
	return seen{Since: s.since, Read: s.read, Heard: x.heard, Asked: x.asked}
}
