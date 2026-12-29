// Package auditcheck checks a copy of the audit log ([ADR 0018]): the files
// of the log server it went to, or what "Download" gave.
//
// Every record holds the hash of the one before, so a copy needs nothing else
// to be checked by. A record that was changed no longer has its own hash, one
// that is missing leaves a number out, and a log that was written anew on the
// gate does not continue what had arrived before.
//
// A log server keeps the lines of many machines, in several files, and may
// have some of Borte's twice, since the gate sends again what it does not know
// to have arrived. None of that matters here, nor in which order the files
// come. Whoever may write to the log server can add a line that looks like
// Borte's; it does not fit the chain, and is said.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
package auditcheck

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"io"
	"maps"
	"slices"

	"github.com/denyfirst/borte/internal/audit"
)

// longest is the most of a line that is looked at. A log server writes little
// before a record, and no record has more than audit.MaxLine bytes.
const longest = 64 << 10

// Place is a line of one of the files.
type Place struct {
	File string
	Line int
}

// entry is one record that is as Borte wrote it. Of one that is there twice
// only the first is kept.
type entry struct {
	seq        uint64
	prev, hash [32]byte
	time       int64
	restore    bool // root brought the gate back from a backup
	aside      bool // it stands in a log that ended there
	at         Place
}

// said is a line that says which record was the last.
type said struct {
	seq  uint64
	hash [32]byte
}

// Copy is a copy of the audit log, read file by file.
type Copy struct {
	entries map[uint64][]*entry
	changed map[uint64]Place // the first line of each number that was changed
	garbled Place            // the first one that does not even say its number
	said    map[said]bool
}

// Read reads one file, which may be packed with gzip, as log servers keep
// their older ones.
func (c *Copy) Read(name string, r io.Reader) error {
	if c.entries == nil {
		c.entries, c.changed, c.said = map[uint64][]*entry{}, map[uint64]Place{}, map[said]bool{}
	}
	in := bufio.NewReaderSize(r, longest)
	if magic, _ := in.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(in)
		if err != nil {
			return err
		}
		in = bufio.NewReaderSize(z, longest)
	}
	for n := 1; ; n++ {
		b, err := in.ReadSlice('\n')
		if len(b) > 0 {
			c.take(b, Place{name, n}, err == io.EOF)
		}
		for errors.Is(err, bufio.ErrBufferFull) { // the rest of a line too long to be Borte's
			_, err = in.ReadSlice('\n')
		}
		switch {
		case err == io.EOF:
			return nil
		case err != nil:
			return err
		}
	}
}

// take reads one line. The last one of a file may be half written yet, when
// the file has no newline at its end.
func (c *Copy) take(b []byte, at Place, half bool) {
	r, err := audit.ReadLine(b)
	switch {
	case errors.Is(err, audit.ErrNoLine):
		if seq, hash, ok := audit.ReadLast(b); ok {
			c.said[said{seq, hash}] = true
		}
	case err != nil && half:
	case err != nil && r.Seq == 0:
		if c.garbled == (Place{}) {
			c.garbled = at
		}
	case err != nil:
		if _, ok := c.changed[r.Seq]; !ok {
			c.changed[r.Seq] = at
		}
	case !slices.ContainsFunc(c.entries[r.Seq], func(e *entry) bool { return e.hash == r.Hash }):
		c.entries[r.Seq] = append(c.entries[r.Seq], &entry{seq: r.Seq, prev: r.Prev, hash: r.Hash, time: r.Time,
			restore: r.Action == audit.Restore, at: at})
	}
}

// Problem is the first thing wrong with a copy, going by the numbers.
type Problem uint8

const (
	None    Problem = iota
	Missing         // records At to To are not there
	Changed         // record At was changed after it was written
	Anew            // record At does not continue the one before: that one was changed here and given a new hash, or the gate's log was written anew
	Two             // two records At both continue the one before, and no backup says why
	Cut             // the copy ends before At, though the gate said it had written up to To
	Other           // the gate once said another record At was its last: its log was written anew
)

// Mark is one record.
type Mark struct {
	Seq  uint64
	Time int64
	Hash [32]byte
}

// Restored is a gate that was brought back from a backup. Its log goes on
// from where the backup was made, and what the old gate wrote after that
// stands in the copy too.
type Restored struct {
	At   uint64 // the first record of the gate that came back
	Time int64
	Old  uint64 // the last of the gate before it
}

// Report is what a copy holds.
type Report struct {
	// First to Last are there and whole, one after another. They are zero
	// when no record is.
	First, Last Mark
	Restored    []Restored
	Problem     Problem
	At, To      uint64 // which records Problem is about
	Place       Place  // the line it was seen in, for Changed, Anew and Two
	// Strays are records that do not fit the log beside those that do: what
	// somebody else sent, or a line that was changed and is there again as it
	// was. Stray is the first, numbered StrayAt, 0 if it says no number.
	Strays  int
	Stray   Place
	StrayAt uint64
}

// Whole reports whether the copy holds one log, and nothing else that says it
// is Borte's.
func (r Report) Whole() bool {
	return r.Last.Seq != 0 && r.Problem == None && len(r.Restored) == 0 && r.Strays == 0
}

// Report says what the files read so far hold.
func (c *Copy) Report() Report {
	var r Report
	if c.garbled != (Place{}) {
		r.stray(0, c.garbled)
	}
	numbers := slices.Collect(maps.Keys(c.entries))
	for n := range c.changed {
		if c.entries[n] == nil {
			numbers = append(numbers, n)
		}
	}
	slices.Sort(numbers)
	for _, es := range c.entries {
		for _, e := range es {
			e.aside = false
		}
	}
	var last *entry
	for _, n := range numbers {
		here := slices.DeleteFunc(slices.Clone(c.entries[n]), func(e *entry) bool { return e.aside })
		at, changed := c.changed[n]
		if len(here) == 0 && !changed {
			continue // only a log that ended has a record of this number
		}
		if last != nil && n != last.seq+1 {
			r.Problem, r.At, r.To = Missing, last.seq+1, n-1
			return r
		}
		next, other := here, []*entry(nil)
		if last != nil {
			next, other = nil, nil
			for _, e := range here {
				if e.prev == last.hash {
					next = append(next, e)
				} else {
					other = append(other, e)
				}
			}
		}
		switch {
		case len(next) == 0 && len(other) > 0:
			r.Problem, r.At, r.Place = Anew, n, other[0].at
			return r
		case len(next) == 0:
			r.Problem, r.At, r.Place = Changed, n, at
			return r
		}
		on := next[0]
		if len(next) > 1 {
			// The gate that came back last is the one that goes on.
			back := slices.DeleteFunc(slices.Clone(next), func(e *entry) bool { return !e.restore })
			if len(back) == 0 || len(next)-len(back) > 1 {
				r.Problem, r.At, r.Place = Two, n, next[1].at
				return r
			}
			on = slices.MaxFunc(back, func(a, b *entry) int { return cmp.Compare(a.time, b.time) })
			old := uint64(0)
			for _, e := range next {
				if e != on {
					old = max(old, c.aside(e))
				}
			}
			r.Restored = append(r.Restored, Restored{At: n, Time: on.time, Old: old})
		}
		for _, e := range other {
			r.stray(n, e.at)
		}
		if changed {
			r.stray(n, at)
		}
		last = on
		r.Last = Mark{on.seq, on.time, on.hash}
		if r.First.Seq == 0 {
			r.First = r.Last
		}
	}
	c.hold(&r)
	return r
}

// hold holds what r found to what the gate said of its last record, so a copy
// whose end was cut off shows, and one whose end is another.
func (c *Copy) hold(r *Report) {
	for s := range c.said {
		switch {
		case s.seq < r.First.Seq || slices.ContainsFunc(c.entries[s.seq], func(e *entry) bool { return e.hash == s.hash }):
		case s.seq <= r.Last.Seq:
			if r.Problem != Other || s.seq < r.At {
				r.Problem, r.At, r.To = Other, s.seq, s.seq
			}
		case r.Problem != Other:
			r.Problem, r.At, r.To = Cut, r.Last.Seq+1, max(r.To, s.seq)
		}
	}
}

func (r *Report) stray(n uint64, at Place) {
	if r.Strays == 0 {
		r.Stray, r.StrayAt = at, n
	}
	r.Strays++
}

// aside sets e and all that continues it aside, and returns the last number
// among them.
func (c *Copy) aside(e *entry) uint64 {
	end := e.seq
	for left := []*entry{e}; len(left) > 0; {
		e, left = left[0], left[1:]
		e.aside, end = true, max(end, e.seq)
		for _, n := range c.entries[e.seq+1] {
			if n.prev == e.hash {
				left = append(left, n)
			}
		}
	}
	return end
}
