package backup

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	family = "borte backup "
	magic  = family + "1\n"

	encSize  = 1120 // ML-KEM-768's ciphertext and an X25519 public key
	headSize = len(magic) + idSize + encSize

	chunk    = 64 << 10 // what one sealing holds
	overhead = 16       // what sealing adds: AES-GCM's tag

	// The smallest file holds one sealed byte.
	minSize = headSize + overhead + 1 + markSize
)

// Bounds on what a backup says of itself.
const (
	MaxParts = 32
	maxAbout = 16 << 10
	maxText  = 253     // a gate's name is a host name
	maxPart  = 1 << 40 // so that MaxParts of them never overflow
)

var (
	// ErrNotBackup is returned for a file that is not a backup of Borte's.
	ErrNotBackup = errors.New("the file is not a backup made by Borte")
	// ErrVersion is returned for a backup of a form this release cannot read.
	ErrVersion = errors.New("the backup is of a form this release of Borte does not know: use a later release")
	// ErrOtherCode is returned when the backup was made with another code.
	ErrOtherCode = errors.New("this recovery code is not the one the backup was made with")
	// ErrChanged is returned for a backup that is not whole, or that somebody
	// without this gate's keys changed or made.
	ErrChanged = errors.New("the backup is damaged or was changed: it cannot be used")
	// ErrPart is returned for a part that is not what the caller said.
	ErrPart = errors.New("backup: a part is not of the size or name it was given with")
	// ErrAbout is returned for an About no backup may hold.
	ErrAbout = errors.New("backup: not something a backup says of itself")
)

// About is what a backup says of itself.
type About struct {
	Made    time.Time // in UTC, to the second
	Release string    // the release that made it
	Gate    string    // the gate's name
}

// Part is one thing a backup holds: exactly Size bytes from Data.
type Part struct {
	Name string
	Size int64
	Data io.Reader
}

// contents is About and the parts' names and sizes, as the file has them.
type contents struct {
	Made    string  `json:"made"`
	Release string  `json:"release"`
	Gate    string  `json:"gate"`
	Parts   []entry `json:"parts"`
}

type entry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func (c contents) valid() bool {
	made, err := time.Parse(time.RFC3339, c.Made)
	if err != nil || made.UTC().Format(time.RFC3339) != c.Made || made.Nanosecond() != 0 ||
		!plain(c.Release) || !plain(c.Gate) || len(c.Parts) == 0 || len(c.Parts) > MaxParts {
		return false
	}
	for i, p := range c.Parts {
		if !partName(p.Name) || p.Size < 0 || p.Size > maxPart ||
			slices.ContainsFunc(c.Parts[:i], func(q entry) bool { return q.Name == p.Name }) {
			return false
		}
	}
	return true
}

// plain is short printable ASCII: it is shown on root's terminal.
func plain(s string) bool {
	return s != "" && len(s) <= maxText && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

// partName is a word of small letters and dashes, never a path.
func partName(s string) bool {
	return s != "" && len(s) <= 32 && !strings.ContainsFunc(s, func(r rune) bool { return r != '-' && (r < 'a' || r > 'z') })
}

// Write makes a backup. After an error, what was written is no backup, and
// the caller throws it away.
func Write(w io.Writer, k *Keys, about About, parts []Part) error {
	c := contents{Made: about.Made.UTC().Format(time.RFC3339), Release: about.Release, Gate: about.Gate}
	for _, p := range parts {
		c.Parts = append(c.Parts, entry{Name: p.Name, Size: p.Size})
	}
	if !c.valid() {
		return ErrAbout
	}
	said, err := json.Marshal(c) // valid keeps it far below maxAbout
	if err != nil {
		return err
	}
	enc, to, err := hpke.NewSender(k.public, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(magic))
	if err != nil {
		return err
	}
	mark := hmac.New(sha256.New, k.mark[:])
	all := io.MultiWriter(w, mark)
	id := k.id()
	if _, err := all.Write(slices.Concat([]byte(magic), id[:], enc)); err != nil {
		return err
	}
	s := &sealer{to: to, w: all, held: make([]byte, 0, chunk)}
	if _, err := s.Write(binary.BigEndian.AppendUint32(nil, uint32(len(said)))); err != nil { // #nosec G115 -- at most maxAbout.
		return err
	}
	if _, err := s.Write(said); err != nil {
		return err
	}
	for _, p := range parts {
		n, err := io.Copy(s, io.LimitReader(p.Data, p.Size+1))
		if err != nil {
			return fmt.Errorf("backup: %s: %w", p.Name, err)
		}
		if n != p.Size {
			return fmt.Errorf("%w: %s", ErrPart, p.Name)
		}
	}
	if err := s.seal(true); err != nil {
		return err
	}
	_, err = w.Write(mark.Sum(nil))
	return err
}

// sealer seals what it is given in chunks. It holds a full chunk back until
// more comes, so the last chunk is never empty.
type sealer struct {
	to   *hpke.Sender
	w    io.Writer
	held []byte
}

func (s *sealer) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(s.held) == chunk {
			if err := s.seal(false); err != nil {
				return 0, err
			}
		}
		take := min(chunk-len(s.held), len(p))
		s.held = append(s.held, p[:take]...)
		p = p[take:]
	}
	return n, nil
}

func (s *sealer) seal(last bool) error {
	sealed, err := s.to.Seal(place(last), s.held)
	if err != nil {
		return err
	}
	clear(s.held)
	s.held = s.held[:0]
	_, err = s.w.Write(sealed)
	return err
}

// place is a chunk's additional data. HPKE counts the chunks itself.
func place(last bool) []byte {
	if last {
		return []byte{1}
	}
	return []byte{0}
}

// File is a backup whose mark was checked.
type File struct {
	About About
	Parts []string // the names of what it holds, in order

	f       io.ReaderAt
	size    int64
	private hpke.PrivateKey
	keys    *Keys
}

// Whole checks that a file is a backup made with k, and whole. It is all the
// server can tell of its own backups: k opens none.
func Whole(f io.ReaderAt, size int64, k *Keys) error {
	head := make([]byte, headSize)
	if n, err := f.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) {
		return err
	} else if !bytes.HasPrefix(head[:n], []byte(magic)) {
		if bytes.HasPrefix(head[:n], []byte(family)) {
			return ErrVersion
		}
		return ErrNotBackup
	}
	if size < int64(minSize) {
		return ErrChanged
	}
	if id := k.id(); !bytes.Equal(head[len(magic):len(magic)+idSize], id[:]) {
		return ErrOtherCode
	}
	b := &File{f: f, size: size, keys: k}
	mark := b.mark()
	if _, err := io.Copy(mark, io.NewSectionReader(f, 0, size-markSize)); err != nil {
		return err
	}
	return b.marked(mark)
}

// Open checks that the file is whole and reads what the backup says of
// itself.
func Open(f io.ReaderAt, size int64, code Code) (*File, error) {
	private, keys, err := code.derive()
	if err != nil {
		return nil, err
	}
	if err := Whole(f, size, keys); err != nil {
		return nil, err
	}
	b := &File{f: f, size: size, private: private, keys: keys}
	o, err := b.open(io.Discard)
	if err != nil {
		return nil, err
	}
	c, err := readContents(o)
	if err != nil {
		return nil, err
	}
	b.About.Release, b.About.Gate = c.Release, c.Gate
	if b.About.Made, err = time.Parse(time.RFC3339, c.Made); err != nil {
		return nil, ErrChanged
	}
	for _, p := range c.Parts {
		b.Parts = append(b.Parts, p.Name)
	}
	return b, nil
}

// Each gives take every part in turn. The file could be changed between Open
// and here, so its mark is checked once more on the very bytes that were
// opened: what take was given is good only when Each returns nil.
func (b *File) Each(take func(name string, size int64, r io.Reader) error) error {
	mark := b.mark()
	o, err := b.open(mark)
	if err != nil {
		return err
	}
	c, err := readContents(o)
	if err != nil {
		return err
	}
	for _, p := range c.Parts {
		part := &io.LimitedReader{R: o, N: p.Size}
		if err := take(p.Name, p.Size, part); err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, part); err != nil {
			return err
		}
		if part.N != 0 {
			return ErrChanged
		}
	}
	// Nothing may follow the last part.
	if n, err := io.Copy(io.Discard, o); err != nil {
		return err
	} else if n != 0 {
		return ErrChanged
	}
	return b.marked(mark)
}

func (b *File) mark() hash.Hash { return hmac.New(sha256.New, b.keys.mark[:]) }

// marked compares the mark at the file's end with the one made from what
// stands before it.
func (b *File) marked(got hash.Hash) error {
	want := make([]byte, markSize)
	if _, err := io.ReadFull(io.NewSectionReader(b.f, b.size-markSize, markSize), want); err != nil {
		return err
	}
	if !hmac.Equal(got.Sum(nil), want) {
		return ErrChanged
	}
	return nil
}

// open begins to open the file, and gives seen every byte it reads.
func (b *File) open(seen io.Writer) (*opener, error) {
	all := io.TeeReader(io.NewSectionReader(b.f, 0, b.size-markSize), seen)
	head := make([]byte, headSize)
	if _, err := io.ReadFull(all, head); err != nil {
		return nil, err
	}
	from, err := hpke.NewRecipient(head[headSize-encSize:], b.private, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(magic))
	if err != nil {
		return nil, ErrChanged
	}
	return &opener{from: from, r: all, left: b.size - markSize - int64(headSize)}, nil
}

// opener reads what the sealer sealed.
type opener struct {
	from *hpke.Recipient
	r    io.Reader
	left int64 // sealed bytes still to read
	held []byte
}

func (o *opener) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(o.held) == 0 {
		if o.left == 0 {
			return 0, io.EOF
		}
		sealed := make([]byte, min(chunk+overhead, o.left))
		if _, err := io.ReadFull(o.r, sealed); err != nil {
			return 0, err
		}
		o.left -= int64(len(sealed))
		held, err := o.from.Open(place(o.left == 0), sealed)
		if err != nil || len(held) == 0 {
			return 0, ErrChanged
		}
		o.held = held
	}
	n := copy(p, o.held)
	clear(o.held[:n])
	o.held = o.held[n:]
	return n, nil
}

// readContents reads what a backup says of itself, in the one form Write
// gives it.
func readContents(r io.Reader) (contents, error) {
	var c contents
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return c, short(err)
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxAbout { // before any memory is taken for it
		return c, ErrChanged
	}
	said := make([]byte, n)
	if _, err := io.ReadFull(r, said); err != nil {
		return c, short(err)
	}
	if json.Unmarshal(said, &c) != nil || !c.valid() {
		return contents{}, ErrChanged
	}
	if again, err := json.Marshal(c); err != nil || !bytes.Equal(again, said) {
		return contents{}, ErrChanged
	}
	return c, nil
}

// short is what a stream that ended too early means.
func short(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrChanged
	}
	return err
}
