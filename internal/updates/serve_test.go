package updates

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// theAnswers is one of each that borte-updates gives.
func theAnswers() []Answer {
	out := []Answer{{Result: Found, Release: "v0.2.0"}, {Result: Found, Release: "v999999999.999999999.999999999"}}
	for r := NoRelease; r <= lastResult; r++ {
		out = append(out, Answer{Result: r})
	}
	return out
}

// journal is what a server under test logs.
type journal struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (j *journal) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.Write(b)
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.String()
}

// gitHub is what a server under test asks. It gives the answers one after the
// other, the last one again and again.
type gitHub struct {
	mu    sync.Mutex
	says  []Answer
	asked int
	hold  chan struct{} // when set, an answer waits for it, or for the context
}

func (g *gitHub) ask(ctx context.Context) Answer {
	g.mu.Lock()
	a, hold := g.says[min(g.asked, len(g.says)-1)], g.hold
	g.asked++
	g.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return Answer{Result: Unreachable}
		}
	}
	return a
}

func (g *gitHub) times() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.asked
}

func testServer(says ...Answer) (*server, *gitHub, *journal) {
	g, j := &gitHub{says: says}, &journal{}
	return &server{ask: g.ask, now: time.Now, log: slog.New(slog.NewTextHandler(j, nil))}, g, j
}

// A borted that was taken over asks as often as it likes. GitHub hears of the
// gate once a minute, whatever it said the last time.
func TestGitHubIsAskedOnceAMinuteAtMost(t *testing.T) {
	says := theAnswers()
	s, g, j := testServer(says...)
	began := time.Date(2026, 12, 29, 9, 12, 0, 0, time.UTC)
	for i, want := range says {
		for _, after := range []time.Duration{0, time.Second, 59*time.Second + 999*time.Millisecond} {
			s.now = func() time.Time { return began.Add(time.Duration(i)*time.Minute + after) }
			if got, ok := s.newest(t.Context()); !ok || got != want {
				t.Errorf("after %d minutes and %v: %+v, %t, not %+v", i, after, got, ok, want)
			}
		}
		if g.times() != i+1 {
			t.Fatalf("GitHub was asked %d times in %d minutes", g.times(), i+1)
		}
	}
	// The journal has one line for each look, and says what came of it.
	lines := strings.Split(strings.TrimSpace(j.String()), "\n")
	if len(lines) != len(says) {
		t.Fatalf("the journal:\n%s", j)
	}
	for i, a := range says {
		level := "level=WARN"
		if a.Result == Found || a.Result == NoRelease {
			level = "level=INFO"
		}
		if !strings.Contains(lines[i], level) || !strings.Contains(lines[i], a.Result.String()) || !strings.Contains(lines[i], a.Release) {
			t.Errorf("%+v: %s", a, lines[i])
		}
	}
}

// Who asks while GitHub is being asked hears the same answer.
func TestTwoWhoAskAtOnceAreOneLook(t *testing.T) {
	s, g, _ := testServer(Answer{Result: Found, Release: "v0.2.0"}, Answer{Result: Odd})
	g.hold = make(chan struct{})
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			if a, ok := s.newest(t.Context()); !ok || a != (Answer{Result: Found, Release: "v0.2.0"}) {
				t.Errorf("%+v, %t", a, ok)
			}
		})
	}
	for g.times() == 0 {
		time.Sleep(time.Millisecond)
	}
	close(g.hold)
	all.Wait()
	if g.times() != 1 {
		t.Errorf("GitHub was asked %d times", g.times())
	}
}

// borte-updates being stopped is no answer of GitHub's.
func TestALookThatIsStoppedSaysNothing(t *testing.T) {
	s, g, j := testServer(Answer{Result: Found, Release: "v0.2.0"})
	g.hold = make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, cancel)
	if a, ok := s.newest(ctx); ok || a != (Answer{}) {
		t.Errorf("%+v, %t", a, ok)
	}
	if j.String() != "" {
		t.Errorf("the journal: %s", j)
	}
	close(g.hold)
	if a, ok := s.newest(t.Context()); !ok || a.Release != "v0.2.0" || g.times() != 2 {
		t.Errorf("then %+v, %t, after %d looks", a, ok, g.times())
	}
}

// Neither side of the socket takes a byte more or less than the other writes:
// a request cannot say whom to ask, and an answer cannot say more than a
// release's name.
func TestOnlyALookIsAskedForAndAReleaseNamed(t *testing.T) {
	if !isRequest([]byte{1, 1}) {
		t.Error("a look is not taken")
	}
	for _, b := range []string{"", "\x01", "\x01\x02", "\x01\x00", "\x02\x01", "\x00\x01", "\x01\x01\x00", "\x01\x01https://evil.example/"} {
		if isRequest([]byte(b)) {
			t.Errorf("%q is taken for a look", b)
		}
	}
	for _, a := range theAnswers() {
		if got, err := decode(a.encode()); err != nil || got != a || len(a.encode()) > maxMessage {
			t.Errorf("%+v comes back as %+v (%v)", a, got, err)
		}
	}
	for _, b := range []string{"", "\x01", "\x01\x00", "\x01\x01", "\x02\x02", "\x00\x02", "\x01\x09", "\x01\xff", "\x01\x02v0.2.0", "\x01\x08x",
		"\x01\x01v0.2.0-rc1", "\x01\x01v0.2.0\n", "\x01\x01v0.2.0; reboot", "\x01\x01development", "\x01\x01v" + strings.Repeat("1", 100) + ".0.0"} {
		if a, err := decode([]byte(b)); !errors.Is(err, ErrMalformed) || a != (Answer{}) {
			t.Errorf("%q is read as %+v (%v)", b, a, err)
		}
	}
}

func FuzzDecodeUpdatesAnswer(f *testing.F) {
	for _, a := range theAnswers() {
		f.Add(a.encode())
	}
	f.Add([]byte("\x01\x01v0.2.0-rc1"))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := decode(b)
		if err != nil {
			if a != (Answer{}) {
				t.Errorf("refused, and yet %+v", a)
			}
			return
		}
		if !a.Valid() || !bytes.Equal(a.encode(), b) {
			t.Errorf("%q is read as %+v", b, a)
		}
	})
}

func TestEveryEndHasWordsOfItsOwn(t *testing.T) {
	seen := map[string]bool{Result(0).String(): true}
	for r := Found; r <= lastResult; r++ {
		if s := r.String(); s == "" || seen[s] {
			t.Errorf("result %d says %q", r, s)
		} else {
			seen[s] = true
		}
	}
	if (lastResult + 1).String() != Result(0).String() {
		t.Error("a result that is none has words")
	}
}
