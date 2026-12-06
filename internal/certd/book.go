package certd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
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
	// BookFile holds the account's address and how the last order ended.
	BookFile = "book.json"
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

// Book is what `borte-certd` says about itself: the account's address and
// how the last order ended, kept in BookFile, and the stage of the order
// running.
type Book struct {
	files Files
	mu    sync.Mutex
	stage issuer.Stage // of the order running; 0 when none runs
	kept  kept
}

// kept is BookFile's content.
type kept struct {
	Account string    `json:"account,omitempty"`
	At      time.Time `json:"at,omitzero"`
	Stage   uint8     `json:"stage,omitempty"`
	Reason  uint8     `json:"reason,omitempty"`
}

func (k kept) valid() bool {
	return (k.Account == "" || issuer.ValidAddress(k.Account)) && certwire.ValidOutcome(k.outcome())
}

func (k kept) outcome() certwire.Outcome {
	return certwire.Outcome{At: k.At, Stage: issuer.Stage(k.Stage), Reason: issuer.Reason(k.Reason)}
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
	if err := strict(data, &k); err != nil || !k.valid() || k.At.Location() != time.UTC {
		return b, ErrDamaged
	}
	b.kept = k
	return b, nil
}

// running notes the stage of the order running.
func (b *Book) running(s issuer.Stage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stage = s
}

// ended notes how the order running ended, and the account's address when
// the issuer knows it, and keeps both.
func (b *Book) ended(o certwire.Outcome, account string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stage = 0
	k := kept{Account: b.kept.Account, At: o.At, Stage: uint8(o.Stage), Reason: uint8(o.Reason)}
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

// status is the book as State's answer.
func (b *Book) status(directory string) certwire.Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	return certwire.Status{Directory: directory, Account: b.kept.Account, Running: b.stage, Last: b.kept.outcome()}
}
