package auditcheck

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// gate is one gate's audit log. Two with the same records have the same log.
type gate struct {
	t    *testing.T
	s    *store.Store
	all  []audit.Record
	late int64 // how many seconds later than its number each record comes
}

func newGate(t *testing.T, n int) *gate {
	t.Helper()
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return (&gate{t: t, s: s}).add(n, "Leyla Aliyeva signed in.")
}

// add writes n records that say say.
func (g *gate) add(n int, say string) *gate { return g.write(n, "sign-in", say) }

func (g *gate) write(n int, action, say string) *gate {
	g.t.Helper()
	if err := g.s.Update(func(tx *bolt.Tx) error {
		for range n {
			r, err := audit.Append(tx, audit.Record{Time: 1764666000 + int64(len(g.all)) + g.late, Actor: "root", Action: action, Outcome: audit.Done, Say: say})
			if err != nil {
				return err
			}
			g.all = append(g.all, r)
		}
		return nil
	}); err != nil {
		g.t.Fatal(err)
	}
	return g
}

// back is a gate brought back from a backup of the first n records, late
// seconds after the old one's next record.
func back(t *testing.T, n int, late int64) *gate {
	t.Helper()
	g := newGate(t, n)
	g.late = late
	return g.write(1, audit.Restore, "Root restored this gate.")
}

// lines are records from to to, as a log server's file has them.
func (g *gate) lines(from, to int) []string {
	var out []string
	for _, r := range g.all[from-1 : to] {
		out = append(out, "Dec 29 04:00:00 gate.example.org borte: "+string(r.Line())+"\n")
	}
	return out
}

func (g *gate) mark(n int) Mark {
	r := g.all[n-1]
	return Mark{Seq: r.Seq, Time: r.Time, Hash: r.Hash}
}

// last is the line of a quiet hour after record n.
func (g *gate) last(n int) string {
	return "Dec 29 05:00:00 gate.example.org borte: " + string(audit.LastLine(uint64(n), g.all[n-1].Hash)) + "\n"
}

func report(t *testing.T, files ...[]string) Report {
	t.Helper()
	var c Copy
	for i, f := range files {
		if err := c.Read(fmt.Sprintf("log.%d", i+1), strings.NewReader(strings.Join(f, ""))); err != nil {
			t.Fatal(err)
		}
	}
	r := c.Report()
	if again := c.Report(); fmt.Sprint(again) != fmt.Sprint(r) {
		t.Fatalf("the same copy is reported as %+v and then as %+v", r, again)
	}
	return r
}

func join(parts ...[]string) []string { return slices.Concat(parts...) }

// A whole copy is one, whatever else the log server keeps with it, in
// whichever order, and however often the gate sent it.
func TestAWholeCopyIsSaidToBe(t *testing.T) {
	g := newGate(t, 40)
	whole := Report{First: g.mark(1), Last: g.mark(40)}
	mixed := join(g.lines(1, 40), g.lines(7, 12), []string{"Dec 29 04:00:00 gate sshd[1]: hello\n", "\n", g.last(40), g.last(12)})
	rand.Shuffle(len(mixed), func(i, j int) { mixed[i], mixed[j] = mixed[j], mixed[i] })
	var plain []string
	for _, r := range g.all {
		plain = append(plain, string(r.Line())+"\n")
	}
	for name, c := range map[string]struct {
		files [][]string
		want  Report
	}{
		"as it was sent":                {[][]string{g.lines(1, 40)}, whole},
		"as Download gives it":          {[][]string{plain}, whole},
		"among others, shuffled":        {[][]string{mixed}, whole},
		"in files, the newest first":    {[][]string{g.lines(30, 40), g.lines(1, 14), g.lines(15, 29)}, whole},
		"with quiet hours":              {[][]string{join(g.lines(1, 20), []string{g.last(20), g.last(20)}, g.lines(21, 40), []string{g.last(40)})}, whole},
		"with a line half written":      {[][]string{join(g.lines(1, 40), []string{g.lines(9, 9)[0][:200]})}, whole},
		"its last line without newline": {[][]string{join(g.lines(1, 39), []string{strings.TrimSpace(g.lines(40, 40)[0])})}, whole},
		"its older files gone":          {[][]string{join([]string{g.last(20)}, g.lines(21, 40))}, Report{First: g.mark(21), Last: g.mark(40)}},
		"one record":                    {[][]string{g.lines(1, 1)}, Report{First: g.mark(1), Last: g.mark(1)}},
		"beside a very long line":       {[][]string{join(g.lines(1, 20), []string{strings.Repeat("x", 3*longest) + "\n"}, g.lines(21, 40))}, whole},
	} {
		got := report(t, c.files...)
		if fmt.Sprint(got) != fmt.Sprint(c.want) || !got.Whole() {
			t.Errorf("%s: %+v (whole: %v)\nwant %+v", name, got, got.Whole(), c.want)
		}
	}
}

// What is wrong is said by the first number it is wrong at, and what stands
// before that is still said to be whole.
func TestWhatIsWrongWithACopyIsSaid(t *testing.T) {
	g := newGate(t, 40)
	anew := newGate(t, 20).add(30, "Nobody signed in.")
	swap := func(n int, from, to string) string { return strings.Replace(g.lines(n, n)[0], from, to, 1) }
	upTo := func(n int) Report { return Report{First: g.mark(1), Last: g.mark(n)} }
	with := func(r Report, change func(*Report)) Report { change(&r); return r }
	for name, c := range map[string]struct {
		files [][]string
		want  Report
	}{
		"a record is missing": {[][]string{join(g.lines(1, 11), g.lines(13, 40))},
			with(upTo(11), func(r *Report) { r.Problem, r.At, r.To = Missing, 12, 12 })},
		"records are missing": {[][]string{join(g.lines(1, 11), g.lines(20, 30), g.lines(32, 40))},
			with(upTo(11), func(r *Report) { r.Problem, r.At, r.To = Missing, 12, 19 })},
		"a record was changed": {[][]string{join(g.lines(1, 11), []string{swap(12, "signed in", "signed out")}, g.lines(13, 40))},
			with(upTo(11), func(r *Report) { r.Problem, r.At, r.Place = Changed, 12, Place{"log.1", 12} })},
		"the first was changed": {[][]string{join([]string{swap(1, "signed in", "signed out")}, g.lines(2, 40))},
			Report{Problem: Changed, At: 1, Place: Place{"log.1", 1}}},
		"the last was changed": {[][]string{g.lines(1, 39), {swap(40, "signed in", "signed out")}},
			with(upTo(39), func(r *Report) { r.Problem, r.At, r.Place = Changed, 40, Place{"log.2", 1} })},
		"one was changed behind a gap": {[][]string{join(g.lines(1, 11), []string{swap(14, "signed in", "signed out")})},
			with(upTo(11), func(r *Report) { r.Problem, r.At, r.To = Missing, 12, 13 })},
		"the gate's log was written anew after 30 arrived": {[][]string{join(g.lines(1, 30), anew.lines(31, 50))},
			with(upTo(30), func(r *Report) { r.Problem, r.At, r.Place = Anew, 31, Place{"log.1", 31} })},
		"it was sent again from the start": {[][]string{g.lines(1, 30), anew.lines(1, 50)},
			with(upTo(20), func(r *Report) { r.Problem, r.At, r.Place = Two, 21, Place{"log.2", 21} })},
		"another gate's log from the start": {[][]string{g.lines(1, 30), newGate(t, 0).add(5, "Hello.").lines(1, 5)},
			Report{Problem: Two, At: 1, Place: Place{"log.2", 1}}},
		"its end was cut off": {[][]string{join(g.lines(1, 30), []string{g.last(20), g.last(40), g.last(35)})},
			with(upTo(30), func(r *Report) { r.Problem, r.At, r.To = Cut, 31, 40 })},
		"only quiet hours": {[][]string{{g.last(40)}}, Report{Problem: Cut, At: 1, To: 40}},
		"the gate once ended with another": {[][]string{join(anew.lines(1, 50), []string{g.last(35), g.last(25), g.last(20)})},
			Report{First: anew.mark(1), Last: anew.mark(50), Problem: Other, At: 25, To: 25}},
		"the gate once ended with another, and its end was cut off": {[][]string{join(anew.lines(1, 48), []string{g.last(35), anew.last(50)})},
			Report{First: anew.mark(1), Last: anew.mark(48), Problem: Other, At: 35, To: 35}},
		"one was changed in two files": {[][]string{join(g.lines(1, 11), []string{swap(12, "signed in", "signed out")}), join(g.lines(13, 40), []string{swap(12, "root", "Rauf")})},
			with(upTo(11), func(r *Report) { r.Problem, r.At, r.Place = Changed, 12, Place{"log.1", 12} })},
		"nothing of Borte's": {[][]string{{"Dec 29 04:00:00 gate sshd[1]: hello\n"}, {}}, Report{}},
		"a line somebody else sent": {[][]string{join(g.lines(1, 40), anew.lines(33, 34))},
			with(upTo(40), func(r *Report) { r.Strays, r.Stray, r.StrayAt = 2, Place{"log.1", 41}, 33 })},
		"a changed line beside the one it was": {[][]string{join(g.lines(1, 40), []string{swap(12, "signed in", "signed out")})},
			with(upTo(40), func(r *Report) { r.Strays, r.Stray, r.StrayAt = 1, Place{"log.1", 41}, 12 })},
		"a line without its number": {[][]string{join(g.lines(1, 40), []string{"borte: {\"record\":\"\n", "borte: {\"record\":x\n"})},
			with(upTo(40), func(r *Report) { r.Strays, r.Stray = 1, Place{"log.1", 41} })},
	} {
		got := report(t, c.files...)
		if fmt.Sprint(got) != fmt.Sprint(c.want) || got.Whole() {
			t.Errorf("%s: %+v (whole: %v)\nwant %+v", name, got, got.Whole(), c.want)
		}
	}
}

// A gate that was brought back says so in the first record it writes, and its
// log goes on from the backup. The copy holds what the old gate wrote after
// that as well, and that is said, not taken for a log written anew.
func TestAGateBroughtBackIsSaidToBe(t *testing.T) {
	old := newGate(t, 40)
	first := back(t, 30, 60).add(4, "Nigar signed in.")
	second := back(t, 30, 90).add(1, "Nigar signed in.") // from the same backup
	again := newGate(t, 30)                              // the one that came back, from a backup of its own
	again.late = 60
	again.write(1, audit.Restore, "Root restored this gate.").add(2, "Nigar signed in.")
	again.late = 120
	again.write(1, audit.Restore, "Root restored this gate.").add(2, "Aysel signed in.")
	for name, c := range map[string]struct {
		files [][]string
		want  Report
	}{
		"once": {[][]string{old.lines(1, 40), first.lines(1, 35)},
			Report{First: old.mark(1), Last: first.mark(35), Restored: []Restored{{At: 31, Time: first.all[30].Time, Old: 40}}}},
		"with a quiet hour of the old gate": {[][]string{old.lines(1, 40), {old.last(40), first.last(33)}, first.lines(1, 35)},
			Report{First: old.mark(1), Last: first.mark(35), Restored: []Restored{{At: 31, Time: first.all[30].Time, Old: 40}}}},
		"twice from one backup": {[][]string{old.lines(1, 32), second.lines(1, 32), first.lines(1, 35)},
			Report{First: old.mark(1), Last: second.mark(32), Restored: []Restored{{At: 31, Time: second.all[30].Time, Old: 35}}}},
		"and the one that came back once more": {[][]string{old.lines(1, 40), first.lines(1, 35), again.lines(1, 36)},
			Report{First: old.mark(1), Last: again.mark(36), Restored: []Restored{{At: 31, Time: first.all[30].Time, Old: 40}, {At: 34, Time: again.all[33].Time, Old: 35}}}},
		"before the old gate wrote more": {[][]string{old.lines(1, 30), first.lines(1, 35)}, Report{First: old.mark(1), Last: first.mark(35)}},
		"and then a record was lost": {[][]string{old.lines(1, 40), first.lines(1, 32), first.lines(34, 35)},
			Report{First: old.mark(1), Last: first.mark(32), Problem: Missing, At: 33, To: 33, Restored: []Restored{{At: 31, Time: first.all[30].Time, Old: 40}}}},
	} {
		got := report(t, c.files...)
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: %+v\nwant %+v", name, got, c.want)
		}
		if whole := name == "before the old gate wrote more"; got.Whole() != whole {
			t.Errorf("%s: whole: %v", name, got.Whole())
		}
	}

	// From an older backup than the first time: the first gate that came back
	// is set aside with the old one.
	third := newGate(t, 20)
	third.write(1, "lock", "Everyone locked.") // so that its log parts from both at 21
	fourth := back(t, 20, 200).add(2, "Rauf signed in.")
	got := report(t, old.lines(1, 40), first.lines(1, 35), fourth.lines(1, 23))
	want := Report{First: old.mark(1), Last: fourth.mark(23), Restored: []Restored{{At: 21, Time: fourth.all[20].Time, Old: 40}}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("from an older backup: %+v\nwant %+v", got, want)
	}
	// Two logs beside the one that came back: a backup explains one of them.
	got = report(t, old.lines(1, 40), third.lines(21, 21), fourth.lines(1, 23))
	if got.Problem != Two || got.At != 21 || got.Last != old.mark(20) || got.Whole() {
		t.Errorf("two logs beside a restored one: %+v", got)
	}
}

// Log servers pack their older files.
func TestAPackedFileIsRead(t *testing.T) {
	g := newGate(t, 40)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = io.WriteString(z, strings.Join(g.lines(1, 25), ""))
	_ = z.Close()
	var c Copy
	if err := errors.Join(c.Read("borte.log.1.gz", bytes.NewReader(b.Bytes())), c.Read("borte.log", strings.NewReader(strings.Join(g.lines(26, 40), "")))); err != nil {
		t.Fatal(err)
	}
	if got := c.Report(); !got.Whole() || got.First != g.mark(1) || got.Last != g.mark(40) {
		t.Errorf("a packed file and one that is not: %+v", got)
	}
	for name, damaged := range map[string][]byte{"cut": b.Bytes()[:b.Len()/2], "only its first bytes": {0x1f, 0x8b, 0, 0}} {
		if err := new(Copy).Read("borte.log.1.gz", bytes.NewReader(damaged)); err == nil {
			t.Errorf("a packed file that is %s was read as if it were whole", name)
		}
	}
	broke := errors.New("the disk broke")
	if err := new(Copy).Read("borte.log", io.MultiReader(strings.NewReader(g.lines(1, 1)[0]), iotest.ErrReader(broke))); !errors.Is(err, broke) {
		t.Errorf("a file that could not be read to its end: %v", err)
	}
}

// FuzzReport holds, for any files: reading and reporting never panics or goes
// on for ever, and a copy called whole has a first and a last record.
func FuzzReport(f *testing.F) {
	g := newGateF(f)
	f.Add([]byte(strings.Join(g, "")), []byte{})
	f.Add([]byte(g[0]), []byte(strings.Join(g[2:], "")))
	f.Add(append([]byte(g[1]), audit.LastLine(7, [32]byte{1})...), []byte{0x1f, 0x8b})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var c Copy
		_, _ = c.Read("a", bytes.NewReader(a)), c.Read("b", bytes.NewReader(b))
		r := c.Report()
		if r.Whole() && (r.First.Seq == 0 || r.Last.Seq < r.First.Seq) || (r.First.Seq == 0) != (r.Last.Seq == 0) {
			t.Fatalf("%+v", r)
		}
	})
}

// newGateF are the lines of a small log.
func newGateF(f *testing.F) (out []string) {
	f.Helper()
	s, err := store.Open(storetest.Dir(f))
	if err != nil {
		f.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for i := range 4 {
		if err := s.Update(func(tx *bolt.Tx) error {
			r, err := audit.Append(tx, audit.Record{Time: 1764666000 + int64(i), Actor: "root", Action: "lock", Outcome: audit.Done, Say: "Everyone locked."})
			out = append(out, string(r.Line())+"\n")
			return err
		}); err != nil {
			f.Fatal(err)
		}
	}
	return out
}
