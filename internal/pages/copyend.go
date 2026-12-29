package pages

import (
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
)

// copyEnd is the log's other end on the audit log's page: the log server that
// has a copy, or none ([ADR 0018]). The page says how it stands and changes
// nothing: root turns the copy on and off, on the server.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
type copyEnd struct {
	// Draw is "none" for a gate without a copy, or whose whole log is still on
	// its way there, "on", and "stopped" while nothing arrives.
	Draw string
	Name string // the log server; "" without a copy
	// Say is what it has. It ends before At, when there is one, which Ago says
	// in words, or the page's script while Ago is "".
	Say string
	At  time.Time
	Ago string
	// Wrong is why nothing arrives, and what helps; Waiting is what becomes of
	// the records meanwhile.
	Wrong   auditcopy.Text
	Waiting string
	// Shows says that the record where the chain breaks had arrived there.
	Shows bool
}

// copyOf reads how the log's copy stands. lost says that nothing arrives, which
// the menu marks. One that cannot be read is as good as lost, and borted, which
// sends the log anew then, says so in the journal.
func (a *adminPages) copyOf(tx *bolt.Tx) (s auditcopy.State, lost bool) {
	s, err := auditcopy.Read(tx)
	if err != nil {
		a.Log.Error("reading how the audit log's copy stands", "why", err.Error())
		return s, true
	}
	c := s.Now()
	return s, c != nil && c.Failing != 0
}

// endOf draws the other end of a log that goes up to last, as a check of its
// chain found it.
func endOf(s auditcopy.State, lost bool, last uint64, found chainFound, now time.Time) copyEnd {
	c := s.Now()
	switch {
	case c == nil && lost:
		return copyEnd{Draw: "stopped", Name: "The copy elsewhere", Say: "Borte could not read how it stands. The server's journal says why."}
	case c == nil:
		return copyEnd{Draw: "none", Say: "Whoever takes this server over could write the log anew, and nobody could tell."}
	}
	v := copyEnd{Draw: "on", Name: c.At().Host(), Wrong: c.Wrong(), Waiting: c.Waiting(last)}
	// With a chain that cannot be checked nobody knows how far the log went.
	upTo, every := audit.Thousands(c.Sent), c.Sent >= last && (found.Whole || found.At != 0)
	// A server that ends TLS says that it read everything. One that closes
	// instead, as rsyslog does, says nothing, so the page does not say it has it.
	has, went := "Has every record", ". The last one arrived"
	if !c.Ends {
		has, went = "Every record went there", ", the last one"
	}
	switch {
	case s.Trial != nil:
		v.Draw = "none"
		has, every = "The whole log is on its way there: "+upTo+" of "+audit.Thousands(last)+" records arrived", false
	case every:
	case c.Ends:
		has = "Has the records up to " + upTo
	default:
		has = "The records up to " + upTo + " went there"
	}
	v.Shows = s.Trial == nil && found.At != 0 && c.Sent >= found.At
	switch {
	case lost:
		v.Draw = "stopped"
		v.Say, v.At = has+". Nothing arrived since", time.Unix(c.Failing, 0)
	case v.Shows && every:
		v.Say = has + " as it was when it was written."
	case s.Trial != nil:
		v.Say = has + "."
	default:
		v.At = time.Unix(c.Arrived, 0)
		v.Say, v.Ago = has+went, ago(v.At, now)
	}
	return v
}

// Short reports whether a command stays on one line.
func (copyEnd) Short(command string) bool { return len(command) <= 45 }
