package backup

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var (
	made  = time.Date(2026, 12, 27, 3, 15, 0, 0, time.UTC)
	about = About{Made: made, Release: "v0.1.0", Gate: "gate.example.org"}
)

func part(name string, data []byte) Part {
	return Part{Name: name, Size: int64(len(data)), Data: bytes.NewReader(data)}
}

// pattern is n bytes that repeat at no chunk's length.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func written(t testing.TB, k *Keys, parts ...Part) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, k, about, parts); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// read opens a file and returns what each part held.
func read(file []byte, c Code) (*File, map[string][]byte, error) {
	b, err := Open(bytes.NewReader(file), int64(len(file)), c)
	if err != nil {
		return nil, nil, err
	}
	got := map[string][]byte{}
	err = b.Each(func(name string, size int64, r io.Reader) error {
		data, err := io.ReadAll(r)
		if err == nil && int64(len(data)) != size {
			err = fmt.Errorf("%s: %d bytes of %d", name, len(data), size)
		}
		got[name] = data
		return err
	})
	return b, got, err
}

// marked gives a changed file the mark it needs, as only the server or the
// code can.
func marked(file []byte, k *Keys) []byte {
	body := file[:len(file)-markSize]
	m := hmac.New(sha256.New, k.mark[:])
	m.Write(body)
	return m.Sum(slices.Clone(body))
}

func TestABackupGivesBackExactlyWhatWentIn(t *testing.T) {
	c := fixed(0x5c)
	// The server makes it with the keys it read from its own file.
	k, err := ParseKeys(keysOf(t, c).Encode())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 1000, chunk - 1, chunk, chunk + 1, 3*chunk + 7} {
		big, small := pattern(n), []byte("a server key")
		file := written(t, k, part("store", big), part("server-key", small), part("empty", nil))
		b, got, err := read(file, c)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if b.About != about || !slices.Equal(b.Parts, []string{"store", "server-key", "empty"}) {
			t.Fatalf("it says %+v and %v", b.About, b.Parts)
		}
		if len(got) != 3 || !bytes.Equal(got["store"], big) || !bytes.Equal(got["server-key"], small) || len(got["empty"]) != 0 {
			t.Fatalf("%d bytes came back otherwise", n)
		}
	}
}

// What is sealed may end exactly where a chunk does.
func TestABackupMayEndWithAFullChunk(t *testing.T) {
	c := fixed(0x5c)
	k := keysOf(t, c)
	for _, chunks := range []int{1, 2, 5} {
		sealed := chunks * (chunk + overhead)
		n := chunks*chunk - 200
		file := written(t, k, part("store", pattern(n)))
		n += sealed - (len(file) - headSize - markSize)
		file = written(t, k, part("store", pattern(n)))
		if len(file)-headSize-markSize != sealed {
			t.Fatalf("%d bytes do not end with a full chunk", n)
		}
		if _, got, err := read(file, c); err != nil || !bytes.Equal(got["store"], pattern(n)) {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
}

func TestABackupShowsNothingOfWhatItHolds(t *testing.T) {
	k := keysOf(t, fixed(0x5c))
	secret := []byte("the server key of this gate")
	file := written(t, k, part("server-key", secret))
	for _, s := range []string{string(secret), "server-key", about.Gate, about.Release, "2026", "parts"} {
		if bytes.Contains(file, []byte(s)) {
			t.Errorf("the file shows %q", s)
		}
	}
	again := written(t, k, part("server-key", secret))
	if bytes.Equal(again[headSize-encSize:], file[headSize-encSize:]) {
		t.Error("two backups of the same are the same: the key is not fresh")
	}
}

func TestABackupChangedAnywhereIsRefused(t *testing.T) {
	c := fixed(0x5c)
	file := written(t, keysOf(t, c), part("server-key", []byte("a server key")))
	k := keysOf(t, c)
	if err := Whole(bytes.NewReader(file), int64(len(file)), k); err != nil {
		t.Fatalf("the server finds its own backup bad: %v", err)
	}
	for i := range file {
		bad := slices.Clone(file)
		bad[i] ^= 1
		want := ErrChanged
		switch {
		case i < len(family):
			want = ErrNotBackup
		case i < len(magic):
			want = ErrVersion
		case i < len(magic)+idSize:
			want = ErrOtherCode
		}
		if _, _, err := read(bad, c); !errors.Is(err, want) {
			t.Fatalf("byte %d changed: %v, not %v", i, err, want)
		}
		if err := Whole(bytes.NewReader(bad), int64(len(bad)), k); !errors.Is(err, want) {
			t.Fatalf("byte %d changed, to the server: %v, not %v", i, err, want)
		}
	}
	for n := range file {
		if _, _, err := read(file[:n], c); err == nil {
			t.Fatalf("the first %d bytes of %d were taken", n, len(file))
		}
	}
	if _, _, err := read(append(slices.Clone(file), 0), c); !errors.Is(err, ErrChanged) {
		t.Fatalf("a byte more: %v", err)
	}
}

func TestOnlyItsOwnCodeOpensABackup(t *testing.T) {
	c := fixed(0x5c)
	file := written(t, keysOf(t, c), part("server-key", []byte("a server key")))
	if _, _, err := read(file, fixed(0x5d)); !errors.Is(err, ErrOtherCode) {
		t.Errorf("another code: %v", err)
	}
	// Naming that other code's keys in the file does not help it.
	id := keysOf(t, fixed(0x5d)).id()
	copy(file[len(magic):], id[:])
	if _, _, err := read(file, fixed(0x5d)); !errors.Is(err, ErrChanged) {
		t.Errorf("another code, named in the file: %v", err)
	}
}

// Whoever has the public half alone cannot make a backup this gate takes.
func TestABackupWithoutThisGatesMarkIsRefused(t *testing.T) {
	c := fixed(0x5c)
	forger := &Keys{public: keysOf(t, c).public, mark: [markSize]byte{1}}
	file := written(t, forger, part("store", []byte("an admin of my own")))
	// Refused before anything in it is opened, not only at its end.
	if b, err := Open(bytes.NewReader(file), int64(len(file)), c); b != nil || !errors.Is(err, ErrChanged) {
		t.Fatalf("a forged backup: %v", err)
	}
}

// Even with a good mark, chunks open only in their order and to the last.
func TestChunksCannotBeMovedOrLeftOut(t *testing.T) {
	c := fixed(0x5c)
	k := keysOf(t, c)
	file := written(t, k, part("store", pattern(3*chunk)))
	at := func(i int) []byte { return file[headSize+i*(chunk+overhead) : headSize+(i+1)*(chunk+overhead)] }
	tail, end := file[headSize+3*(chunk+overhead):len(file)-markSize], make([]byte, markSize)
	for name, body := range map[string][][]byte{
		"two swapped":    {at(1), at(0), at(2), tail},
		"one left out":   {at(0), at(2), tail},
		"one twice":      {at(0), at(0), at(1), at(2), tail},
		"no last one":    {at(0), at(1), at(2)},
		"one after last": {at(0), at(1), at(2), tail, tail},
		"none":           {bytes.Repeat([]byte{0}, overhead+1)},
	} {
		bad := slices.Concat(append(append([][]byte{file[:headSize]}, body...), end)...)
		if _, _, err := read(marked(bad, k), c); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := read(marked(file, k), c); err != nil {
		t.Fatalf("the test's own mark is not good: %v", err)
	}
}

func TestWhatIsNotABackupIsSaidToBeOtherwise(t *testing.T) {
	c := fixed(0x5c)
	for name, tt := range map[string]struct {
		file string
		want error
	}{
		"nothing":              {"", ErrNotBackup},
		"a few letters":        {"borte", ErrNotBackup},
		"another file":         {strings.Repeat("x", 4096), ErrNotBackup},
		"a later form":         {"borte backup 2\n" + strings.Repeat("x", 4096), ErrVersion},
		"a tenth form":         {"borte backup 10\n" + strings.Repeat("x", 4096), ErrVersion},
		"the first words only": {magic, ErrChanged},
	} {
		if _, _, err := read([]byte(tt.file), c); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, not %v", name, err, tt.want)
		}
	}
}

func TestAPartMustBeOfItsSize(t *testing.T) {
	k := keysOf(t, fixed(0x5c))
	broken := errors.New("the disk said no")
	for name, tt := range map[string]struct {
		p    Part
		want error
	}{
		"shorter": {Part{"store", 5, strings.NewReader("four")}, ErrPart},
		"longer":  {Part{"store", 3, strings.NewReader("four")}, ErrPart},
		"broken":  {Part{"store", 5, iotest.ErrReader(broken)}, broken},
	} {
		if err := Write(io.Discard, k, about, []Part{tt.p}); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// fullDisk takes n bytes and no more.
type fullDisk struct{ n int }

var errFull = errors.New("no space left")

func (d *fullDisk) Write(p []byte) (int, error) {
	if len(p) > d.n {
		return d.n, errFull
	}
	d.n -= len(p)
	return len(p), nil
}

func TestADiskThatFillsEndsTheBackup(t *testing.T) {
	k := keysOf(t, fixed(0x5c))
	parts := func() []Part { return []Part{part("store", pattern(2*chunk))} }
	whole := len(written(t, k, parts()...))
	for _, n := range []int{0, headSize - 1, headSize, headSize + chunk + overhead, whole - markSize, whole - 1} {
		if err := Write(&fullDisk{n}, k, about, parts()); !errors.Is(err, errFull) {
			t.Errorf("a disk with room for %d of %d bytes: %v", n, whole, err)
		}
	}
	if err := Write(&fullDisk{whole}, k, about, parts()); err != nil {
		t.Errorf("a disk with just enough room: %v", err)
	}
}

func TestABackupSaysOnlyWhatItMay(t *testing.T) {
	k := keysOf(t, fixed(0x5c))
	one := []Part{part("store", []byte("x"))}
	many := make([]Part, MaxParts+1)
	for i := range many {
		many[i] = part("p"+strings.Repeat("a", i%30)+strings.Repeat("b", i/30), nil)
	}
	for name, tt := range map[string]struct {
		about About
		parts []Part
	}{
		"no parts":            {about, nil},
		"too many parts":      {about, many},
		"a path":              {about, []Part{part("../store", nil)}},
		"no name":             {about, []Part{part("", nil)}},
		"a long name":         {about, []Part{part(strings.Repeat("a", 33), nil)}},
		"one name twice":      {about, []Part{part("store", nil), part("store", nil)}},
		"a size below zero":   {about, []Part{{"store", -1, strings.NewReader("")}}},
		"a size beyond all":   {about, []Part{{"store", maxPart + 1, strings.NewReader("")}}},
		"no gate":             {About{Made: made, Release: "v0.1.0"}, one},
		"no release":          {About{Made: made, Gate: "gate.example.org"}, one},
		"a terminal's escape": {About{Made: made, Release: "v0.1.0", Gate: "\x1b[2J"}, one},
		"a long gate":         {About{Made: made, Release: "v0.1.0", Gate: strings.Repeat("a", maxText+1)}, one},
		"a year of five":      {About{Made: made.AddDate(9000, 0, 0), Release: "v0.1.0", Gate: "gate.example.org"}, one},
	} {
		if err := Write(io.Discard, k, tt.about, tt.parts); !errors.Is(err, ErrAbout) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Write(io.Discard, k, about, many[:MaxParts]); err != nil {
		t.Errorf("as many parts as may be: %v", err)
	}
}

// said is a stream that begins with text as what a backup says of itself.
func said(text string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(text))), text...)
}

const goodSaid = `{"made":"2026-12-27T03:15:00Z","release":"v0.1.0","gate":"gate.example.org","parts":[{"name":"store","size":1}]}`

func TestWhatABackupSaysHasOneForm(t *testing.T) {
	if _, err := readContents(bytes.NewReader(said(goodSaid))); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"nothing":          {},
		"half a length":    {0, 0},
		"a length alone":   {0, 0, 0, 9},
		"too long":         append([]byte{0xff, 0xff, 0xff, 0xff}, goodSaid...),
		"not JSON":         said("borte"),
		"an unknown field": said(strings.Replace(goodSaid, `{"made"`, `{"more":1,"made"`, 1)),
		"a field twice":    said(strings.Replace(goodSaid, `"gate":`, `"gate":"other","gate":`, 1)),
		"another case":     said(strings.Replace(goodSaid, `"gate"`, `"Gate"`, 1)),
		"a space":          said(strings.Replace(goodSaid, `,`, `, `, 1)),
		"something after":  said(goodSaid + " "),
		"another zone":     said(strings.Replace(goodSaid, "00Z", "00+04:00", 1)),
		"part of a second": said(strings.Replace(goodSaid, "00Z", "00.5Z", 1)),
		"no parts":         said(strings.Replace(goodSaid, `{"name":"store","size":1}`, ``, 1)),
		"a size of 1.0":    said(strings.Replace(goodSaid, `"size":1`, `"size":1.0`, 1)),
	} {
		if _, err := readContents(bytes.NewReader(b)); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	broken := errors.New("the disk said no")
	if _, err := readContents(iotest.ErrReader(broken)); !errors.Is(err, broken) {
		t.Errorf("a broken disk: %v", err)
	}
}

// asked notes the most a reader is asked for at once.
type asked struct {
	r    io.Reader
	most int
}

func (a *asked) Read(p []byte) (int, error) {
	a.most = max(a.most, len(p))
	return a.r.Read(p)
}

// A length is believed only up to maxAbout, and the largest contents valid
// takes are below it.
func TestALengthTakesNoMoreMemoryThanItMay(t *testing.T) {
	a := &asked{r: io.MultiReader(bytes.NewReader([]byte{0, 0x40, 0, 0}), bytes.NewReader(pattern(1<<20)))}
	if _, err := readContents(a); !errors.Is(err, ErrChanged) || a.most > maxAbout {
		t.Errorf("a length of 4 MiB: asked for %d bytes, %v", a.most, err)
	}
	// JSON writes < as six bytes.
	c := contents{Made: made.Format(time.RFC3339), Release: strings.Repeat("<", maxText), Gate: strings.Repeat("<", maxText)}
	for i := range MaxParts {
		c.Parts = append(c.Parts, entry{Name: string(rune('a'+i%26)) + string(rune('a'+i/26)) + strings.Repeat("-", 30), Size: maxPart})
	}
	b, err := json.Marshal(c)
	if err != nil || !c.valid() || len(b) > maxAbout {
		t.Errorf("the largest contents take %d bytes of %d, %v", len(b), maxAbout, err)
	}
}

// A backup may be this gate's and still say other sizes than it holds.
func TestABackupMustHoldWhatItSays(t *testing.T) {
	c := fixed(0x5c)
	k := keysOf(t, c)
	for name, held := range map[string]string{"as it says": "x", "less": "", "more": "xy"} {
		enc, to, err := hpke.NewSender(k.public, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(magic))
		if err != nil {
			t.Fatal(err)
		}
		id := k.id()
		var b bytes.Buffer
		b.Write(slices.Concat([]byte(magic), id[:], enc))
		s := &sealer{to: to, w: &b}
		if _, err := s.Write(append(said(goodSaid), held...)); err != nil {
			t.Fatal(err)
		}
		if err := s.seal(true); err != nil {
			t.Fatal(err)
		}
		_, _, err = read(marked(append(b.Bytes(), make([]byte, markSize)...), k), c)
		if held == "x" && err != nil || held != "x" && err == nil {
			t.Errorf("%s: %v", name, err)
		}
		// Nor when the caller reads none of it.
		file := marked(append(b.Bytes(), make([]byte, markSize)...), k)
		f, err := Open(bytes.NewReader(file), int64(len(file)), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Each(func(string, int64, io.Reader) error { return nil }); held == "x" && err != nil || held != "x" && !errors.Is(err, ErrChanged) {
			t.Errorf("%s, unread: %v", name, err)
		}
	}
}

// swapped is a file somebody replaces once Open has read it.
type swapped struct{ now []byte }

func (s *swapped) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(s.now).ReadAt(p, off)
}

func TestABackupReplacedAfterItWasCheckedIsRefused(t *testing.T) {
	c := fixed(0x5c)
	k := keysOf(t, c)
	good := written(t, k, part("store", []byte("the admins")))
	forger := &Keys{public: k.public, mark: [markSize]byte{1}}
	forged := written(t, forger, part("store", []byte("an adversy")))
	if len(forged) != len(good) {
		t.Fatal("the forged file is of another size")
	}
	// The forger may keep the good file's mark, or have their own.
	kept := append(slices.Clone(forged[:len(forged)-markSize]), good[len(good)-markSize:]...)
	for name, later := range map[string][]byte{"their own mark": forged, "the good file's mark": kept, "cut short": good[:headSize+3]} {
		s := &swapped{good}
		b, err := Open(s, int64(len(good)), c)
		if err != nil {
			t.Fatal(err)
		}
		s.now = later
		if err := b.Each(func(string, int64, io.Reader) error { return nil }); err == nil {
			t.Errorf("%s: it was taken", name)
		}
	}
}

func TestEachStopsAtTheCallersErrorAndPassesOverWhatIsNotRead(t *testing.T) {
	c := fixed(0x5c)
	file := written(t, keysOf(t, c), part("store", pattern(2*chunk)), part("server-key", []byte("a server key")))
	b, err := Open(bytes.NewReader(file), int64(len(file)), c)
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("no room")
	if err := b.Each(func(string, int64, io.Reader) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("the caller's error: %v", err)
	}
	// Each may run again, and a part left unread does not move the next.
	var last []byte
	if err := b.Each(func(name string, _ int64, r io.Reader) (err error) {
		if name == "server-key" {
			last, err = io.ReadAll(r)
		}
		return err
	}); err != nil || string(last) != "a server key" {
		t.Errorf("after a part nobody read: %q, %v", last, err)
	}
}

var makeGolden = flag.Bool("make-golden", false, "write testdata/v1.backup anew: only for a form no release has written yet")

// A backup made by an earlier release must open for ever: this one was made
// once and is kept.
func TestABackupOfTheFirstFormStillOpens(t *testing.T) {
	c, err := ParseCode("DKG7-SR4W-DKG7-SR4W-DKG7-SR4W-DKG7-SR4W-GEVL") // this test's, and nobody's
	if err != nil || c != fixed(0x5c) {
		t.Fatalf("the code is read otherwise: %v", err)
	}
	name := filepath.Join("testdata", "v1.backup")
	if *makeGolden {
		if err := os.WriteFile(name, written(t, keysOf(t, c), part("server-key", []byte("a server key")), part("store", nil)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	b, got, err := read(file, c)
	if err != nil || b.About != about || string(got["server-key"]) != "a server key" || !slices.Equal(b.Parts, []string{"server-key", "store"}) {
		t.Fatalf("it does not open as it did: %v", err)
	}
}

func FuzzReadBackupContents(f *testing.F) {
	f.Add(said(goodSaid))
	f.Add([]byte{0, 0, 0, 2, '{', '}'})
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := readContents(bytes.NewReader(b))
		if err != nil {
			return
		}
		again, err := json.Marshal(c)
		if err != nil || !c.valid() || !bytes.HasPrefix(b, said(string(again))) {
			t.Fatal("contents were taken from a form Write does not write")
		}
	})
}

// Whatever the bytes are, only a file that carries this gate's mark opens.
func FuzzOpenBackup(f *testing.F) {
	c := fixed(0x5c)
	k := keysOf(f, c)
	// The kept file, not a new one: each of the fuzzer's processes would make
	// another, since no two backups are alike.
	good, err := os.ReadFile(filepath.Join("testdata", "v1.backup"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good, false)
	f.Add(good[:minSize], true)
	f.Add([]byte(magic), true)
	f.Fuzz(func(t *testing.T, b []byte, mark bool) {
		if mark && len(b) >= markSize {
			b = marked(b, k) // as whoever has the server's keys can
		}
		file, got, err := read(b, c)
		if err != nil {
			return
		}
		if len(got) != len(file.Parts) {
			t.Fatal("a part is missing")
		}
		if !mark && !bytes.Equal(b, good) {
			t.Fatal("another file than the gate's opened")
		}
	})
}
