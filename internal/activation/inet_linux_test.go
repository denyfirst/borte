//go:build linux

package activation

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIsInetTellsTheKindsApart(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	connected, err := net.Dial("udp4", udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	unbound, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(unbound)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])

	fd := func(c interface{ File() (*os.File, error) }) int {
		f, err := c.File()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return int(f.Fd()) // #nosec G115 -- a descriptor fits in int.
	}
	tcpFD := fd(tcp.(*net.TCPListener))
	udpFD := fd(udp.(*net.UDPConn))
	connFD := fd(connected.(*net.UDPConn))
	for _, c := range []struct {
		name string
		fd   int
		kind Kind
		ok   bool
	}{
		{"a TCP listener as TCP", tcpFD, TCP, true},
		{"a TCP listener as UDP", tcpFD, UDP, false},
		{"a UDP socket as UDP", udpFD, UDP, true},
		{"a UDP socket as TCP", udpFD, TCP, false},
		{"a connected UDP socket", connFD, UDP, false},
		{"a TCP socket that does not listen", unbound, TCP, false},
		{"a Unix socket", pair[0], TCP, false},
		{"a Unix socket as UDP", pair[0], UDP, false},
		{"a closed descriptor", -1, TCP, false},
	} {
		if got := isInet(c.fd, c.kind); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// The service is run as a child holding the sockets as descriptors 3, 4,
// ..., as systemd passes them, and reports what Take took.
const childEnv = "BORTE_ACTIVATION_CHILD"

func TestTakeTakesOnlyTheSocketsAskedFor(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	every, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer every.Close()
	tcpAt := tcp.Addr().(*net.TCPAddr).AddrPort()
	udpAt := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	everyPort := every.Addr().(*net.TCPAddr).AddrPort().Port()
	file := func(c interface{ File() (*os.File, error) }) *os.File {
		f, err := c.File()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	tcpF, udpF, everyF := file(tcp.(*net.TCPListener)), file(udp.(*net.UDPConn)), file(every.(*net.TCPListener))
	spPath := filepath.Join(t.TempDir(), "root.sock")
	sp, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: spPath, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	stream, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "stream.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	spF, streamF := file(sp), file(stream)
	root := Want{Name: "root", Kind: Seqpacket, Path: spPath}
	loop := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port) }

	for _, c := range []struct {
		name   string
		passed []*os.File
		names  string
		want   []Want
		took   bool
	}{
		{"exactly what was asked", []*os.File{tcpF, udpF}, "admin:dns",
			[]Want{{Name: "admin", Kind: TCP, At: tcpAt}, {Name: "dns", Kind: UDP, At: udpAt}}, true},
		{"the same, passed in the other order", []*os.File{udpF, tcpF}, "dns:admin",
			[]Want{{Name: "admin", Kind: TCP, At: tcpAt}, {Name: "dns", Kind: UDP, At: udpAt}}, true},
		{"another port", []*os.File{tcpF}, "admin",
			[]Want{{Name: "admin", Kind: TCP, At: loop(tcpAt.Port() + 1)}}, false},
		{"another address", []*os.File{tcpF}, "admin",
			[]Want{{Name: "admin", Kind: TCP, At: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), tcpAt.Port())}}, false},
		{"a socket bound to every address", []*os.File{everyF}, "admin",
			[]Want{{Name: "admin", Kind: TCP, At: loop(everyPort)}}, false},
		{"two sockets swapped", []*os.File{udpF, tcpF}, "admin:dns",
			[]Want{{Name: "admin", Kind: TCP, At: tcpAt}, {Name: "dns", Kind: UDP, At: udpAt}}, false},
		{"one socket missing", []*os.File{tcpF}, "admin",
			[]Want{{Name: "admin", Kind: TCP, At: tcpAt}, {Name: "dns", Kind: UDP, At: udpAt}}, false},
		{"one socket too many", []*os.File{tcpF, udpF}, "admin:dns",
			[]Want{{Name: "admin", Kind: TCP, At: tcpAt}}, false},
		{"a seqpacket listener at its path", []*os.File{spF}, "root", []Want{root}, true},
		{"internet sockets and a seqpacket listener", []*os.File{tcpF, spF, udpF}, "admin:root:dns",
			[]Want{{Name: "admin", Kind: TCP, At: tcpAt}, root, {Name: "dns", Kind: UDP, At: udpAt}}, true},
		{"a seqpacket listener at another path", []*os.File{spF}, "root",
			[]Want{{Name: "root", Kind: Seqpacket, Path: spPath + "x"}}, false},
		{"a stream listener asked as seqpacket", []*os.File{streamF}, "root",
			[]Want{{Name: "root", Kind: Seqpacket, Path: stream.Addr().String()}}, false},
		{"a TCP listener asked as seqpacket", []*os.File{tcpF}, "root", []Want{root}, false},
		{"a seqpacket listener asked as TCP", []*os.File{spF}, "admin",
			[]Want{{Name: "admin", Kind: TCP, At: tcpAt}}, false},
	} {
		var wants []string
		for _, w := range c.want {
			where := w.At.String()
			if w.Kind == Seqpacket {
				where = w.Path
			}
			wants = append(wants, fmt.Sprintf("%s,%d,%s", w.Name, w.Kind, where))
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestTakeChild$", "-test.count=1") // #nosec G204 -- this test binary.
		cmd.ExtraFiles = c.passed
		cmd.Env = append(os.Environ(), childEnv+"="+strings.Join(wants, ";"),
			"LISTEN_FDS="+strconv.Itoa(len(c.passed)), "LISTEN_FDNAMES="+c.names)
		out, _ := cmd.CombinedOutput()
		took := strings.Contains(string(out), "TOOK")
		refused := strings.Contains(string(out), "REFUSED")
		if took == refused || took != c.took {
			t.Errorf("%s: %s", c.name, out)
		}
	}
}

// TestTakeChild is the child above; on its own it does nothing.
func TestTakeChild(t *testing.T) {
	spec := os.Getenv(childEnv)
	if spec == "" {
		t.Skip("run only as the child of TestTakeTakesOnlyTheSocketsAskedFor")
	}
	var want []Want
	for _, w := range strings.Split(spec, ";") {
		parts := strings.Split(w, ",")
		kind, _ := strconv.Atoi(parts[1])
		w := Want{Name: parts[0], Kind: Kind(kind)} // #nosec G115 -- 1, 2 or 3.
		if w.Kind == Seqpacket {
			w.Path = parts[2]
		} else {
			w.At = netip.MustParseAddrPort(parts[2])
		}
		want = append(want, w)
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	s, err := Take(want...)
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, set := os.LookupEnv(v); set {
			t.Fatalf("%s was left for children to inherit", v)
		}
	}
	if err != nil {
		fmt.Println("REFUSED")
		return
	}
	for _, w := range want {
		switch w.Kind {
		case TCP:
			if at := addrPort(s.TCP[w.Name].Addr()); at != w.At {
				t.Fatalf("%s is at %s", w.Name, at)
			}
		case UDP:
			if at := addrPort(s.UDP[w.Name].LocalAddr()); at != w.At {
				t.Fatalf("%s is at %s", w.Name, at)
			}
		case Seqpacket:
			if at := s.Unix[w.Name].Addr().String(); at != w.Path {
				t.Fatalf("%s is at %s", w.Name, at)
			}
		}
	}
	// Closing the listeners leaves systemd's paths in place.
	s.Close()
	for _, w := range want {
		if _, err := os.Lstat(w.Path); w.Kind == Seqpacket && err != nil {
			t.Fatalf("closing %s removed its path: %v", w.Name, err)
		}
	}
	fmt.Println("TOOK")
}
