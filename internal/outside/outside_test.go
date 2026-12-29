package outside

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

func TestOnlyTheInternetIsDialled(t *testing.T) {
	for address, want := range map[string]error{
		"203.0.113.5:443": nil, "[2001:db8::5]:443": nil,
		"203.0.113.5:80": ErrPort, "203.0.113.5": ErrPort, "github.com:443": ErrPort, "": ErrPort,
		"127.0.0.1:443": ErrInside, "10.20.0.5:443": ErrInside, "172.16.4.4:443": ErrInside, "100.64.0.1:443": ErrInside,
		"169.254.169.254:443": ErrInside, "0.0.0.0:443": ErrInside, "255.255.255.255:443": ErrInside,
		"[::]:443": ErrInside, "[::1]:443": ErrInside, "[fd00::5]:443": ErrInside, "[fe80::1%eth0]:443": ErrInside,
		"[::ffff:10.20.0.5]:443": ErrInside, "[::ffff:203.0.113.5]:443": ErrInside, "[64:ff9b::a14:5]:443": ErrInside,
	} {
		if err := judge(address, 443); err != want {
			t.Errorf("%s: %v, want %v", address, err, want)
		}
	}
}

// The judgement stands in the way of a real connection: a server listens
// here, and nobody reaches it.
func TestANameThatLeadsInsideIsNotReached(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	came := make(chan struct{})
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
			close(came)
		}
	}()
	port := uint16(l.Addr().(*net.TCPAddr).Port) // #nosec G115 -- a port
	for _, host := range []string{"localhost", "127.0.0.1"} {
		if _, err := Dial(t.Context(), host, port, 1<<10); !errors.Is(err, ErrInside) {
			t.Errorf("%s: %v", host, err)
		}
	}
	select {
	case <-came:
		t.Error("the server here was reached")
	default:
	}
}

func TestAServerIsHeardToABound(t *testing.T) {
	for _, c := range []struct {
		say, most, heard int
		err              error
	}{{10, 20, 10, nil}, {20, 20, 20, ErrTooMuch}, {50, 20, 20, ErrTooMuch}, {5, 0, 0, ErrTooMuch}} {
		here, there := net.Pipe()
		go func() {
			_, _ = io.WriteString(there, strings.Repeat("x", c.say))
			there.Close()
		}()
		got, err := io.ReadAll(Bound(here, c.most))
		if len(got) != c.heard || err != c.err {
			t.Errorf("%d bytes of %d with at most %d, and %v", len(got), c.say, c.most, err)
		}
		here.Close()
	}
}

func TestWhatIsDialledIsHeardToABound(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			_, _ = io.WriteString(c, strings.Repeat("x", 50))
			c.Close()
		}
	}()
	port := uint16(l.Addr().(*net.TCPAddr).Port) // #nosec G115 -- a port
	judged := ""
	c, err := dial(t.Context(), "127.0.0.1", port, 20, func(address string, _ uint16) error { judged = address; return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := io.ReadAll(c); len(got) != 20 || err != ErrTooMuch {
		t.Errorf("%d bytes, and %v", len(got), err)
	}
	if judged != l.Addr().String() {
		t.Errorf("it judged %q, not %s", judged, l.Addr())
	}
}
