package certd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"sync"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
)

// Files keeps `borte-certd`'s own small files in its directory, which
// belongs to it alone.
type Files interface {
	// Read returns name's content, at most max bytes; a missing file is
	// fs.ErrNotExist.
	Read(name string, max int64) ([]byte, error)
	// Write replaces name with data in one step.
	Write(name string, data []byte) error
}

// The files, and their bounds.
const (
	// JournalFile holds the challenge records written and not yet removed.
	JournalFile = "journal.json"
	// BookFile holds the account's address and how each certificate's last
	// order ended.
	BookFile = "book.json"
	// WaitingFile holds the orders whose record a person writes by hand.
	WaitingFile = "waiting.json"
	// KeyFile holds the ACME account key.
	KeyFile = "account.key"

	maxFile = 64 << 10
	// maxRecords bounds the records the journal holds. Each order adds at
	// most one, and removes it; records stay only while deSEC cannot be
	// reached, and past this bound no order writes another.
	maxRecords = 32
)

// ErrDamaged is a file `borte-certd` did not write as it is.
var ErrDamaged = errors.New("certd: a file of borte-certd's own is damaged")

// strict decodes data into v, refusing unknown fields and anything after
// the value but white space.
func strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.InputOffset() != int64(len(bytes.TrimRight(data, " \t\r\n"))) {
		return ErrDamaged
	}
	return nil
}

// Journal keeps the issuer's journal in JournalFile.
type Journal struct{ Files Files }

// Load returns the records noted; none when the file is missing.
func (j Journal) Load() ([]issuer.Record, error) {
	data, err := j.Files.Read(JournalFile, maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var recs []issuer.Record
	if err := strict(data, &recs); err != nil || len(recs) > maxRecords {
		return nil, ErrDamaged
	}
	return recs, nil
}

// Save replaces the records noted. It refuses more than maxRecords.
func (j Journal) Save(recs []issuer.Record) error {
	if len(recs) > maxRecords {
		return ErrDamaged
	}
	if recs == nil {
		recs = []issuer.Record{}
	}
	data, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	return j.Files.Write(JournalFile, data)
}

// Waiting keeps the issuer's orders that wait for a person's record, in
// WaitingFile.
type Waiting struct{ Files Files }

// Load returns the orders that wait; none when the file is missing.
func (w Waiting) Load() ([]issuer.Asked, error) {
	data, err := w.Files.Read(WaitingFile, maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var all []issuer.Asked
	if err := strict(data, &all); err != nil || len(all) > issuer.MaxAsked || slices.ContainsFunc(all, func(a issuer.Asked) bool { return !a.Valid() }) {
		return nil, ErrDamaged
	}
	return all, nil
}

// Save replaces the orders that wait.
func (w Waiting) Save(all []issuer.Asked) error {
	if len(all) > issuer.MaxAsked {
		return ErrDamaged
	}
	if all == nil {
		all = []issuer.Asked{}
	}
	data, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return w.Files.Write(WaitingFile, data)
}

// Book is what `borte-certd` says about itself: the account's address and
// how each certificate's last order ended, kept in BookFile, and the stage
// of the order running.
type Book struct {
	files Files
	mu    sync.Mutex
	which issuer.Which // the certificate of the order running
	stage issuer.Stage // of the order running; 0 when none runs
	kept  kept
}

// kept is BookFile's content: the account, how the pages' last order
// ended, and how the web places' did. A book from before the web places
// has none of theirs.
type kept struct {
	Account string `json:"account,omitempty"`
	end
	Places end `json:"places,omitzero"`
}

// end is how an order ended, as the book keeps it.
type end struct {
	At     time.Time `json:"at,omitzero"`
	Stage  uint8     `json:"stage,omitempty"`
	Reason uint8     `json:"reason,omitempty"`
}

func (e end) valid() bool {
	return certwire.ValidOutcome(e.outcome()) && e.At.Location() == time.UTC
}

func (e end) outcome() certwire.Outcome {
	return certwire.Outcome{At: e.At, Stage: issuer.Stage(e.Stage), Reason: issuer.Reason(e.Reason)}
}

func (k kept) valid() bool {
	return (k.Account == "" || issuer.ValidAddress(k.Account)) && k.end.valid() && k.Places.valid()
}

// OpenBook reads the book. A missing file is an empty book; a damaged one
// is an empty book and ErrDamaged, so `borte-certd` still starts and says
// so: nothing in the book widens what it may do.
func OpenBook(files Files) (*Book, error) {
	b := &Book{files: files}
	data, err := files.Read(BookFile, maxFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return b, nil
	case err != nil:
		return b, err
	}
	var k kept
	if err := strict(data, &k); err != nil || !k.valid() {
		return b, ErrDamaged
	}
	b.kept = k
	return b, nil
}

// running notes the stage of which's order, the one running.
func (b *Book) running(which issuer.Which, s issuer.Stage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.which, b.stage = which, s
}

// ended notes how which's order, the one running, ended, and the account's
// address when the issuer knows it, and keeps both.
func (b *Book) ended(which issuer.Which, o certwire.Outcome, account string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stage = 0
	k, e := b.kept, end{At: o.At, Stage: uint8(o.Stage), Reason: uint8(o.Reason)}
	switch which {
	case issuer.Pages:
		k.end = e
	case issuer.Places:
		k.Places = e
	default:
		return ErrDamaged
	}
	if account != "" {
		k.Account = account
	}
	if !k.valid() {
		return ErrDamaged
	}
	b.kept = k
	data, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return b.files.Write(BookFile, data)
}

// status is the book as State's answer about which.
func (b *Book) status(directory string, which issuer.Which) certwire.Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := certwire.Status{Directory: directory, Account: b.kept.Account, Last: b.kept.outcome()}
	if which == issuer.Places {
		st.Last = b.kept.Places.outcome()
	}
	if b.which == which {
		st.Running = b.stage
	}
	return st
}
