//go:build linux

package activation

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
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
// ..., as systemd passes them, and reports what InetSockets took.
const childEnv = "BORTE_ACTIVATION_CHILD"

func TestInetSocketsTakeOnlyTheSocketsAskedFor(t *testing.T) {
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
	loop := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port) }

	for _, c := range []struct {
		name   string
		passed []*os.File
		names  string
		want   []Want
		took   bool
	}{
		{"exactly what was asked", []*os.File{tcpF, udpF}, "admin:dns",
			[]Want{{"admin", TCP, tcpAt}, {"dns", UDP, udpAt}}, true},
		{"the same, passed in the other order", []*os.File{udpF, tcpF}, "dns:admin",
			[]Want{{"admin", TCP, tcpAt}, {"dns", UDP, udpAt}}, true},
		{"another port", []*os.File{tcpF}, "admin",
			[]Want{{"admin", TCP, loop(tcpAt.Port() + 1)}}, false},
		{"another address", []*os.File{tcpF}, "admin",
			[]Want{{"admin", TCP, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), tcpAt.Port())}}, false},
		{"a socket bound to every address", []*os.File{everyF}, "admin",
			[]Want{{"admin", TCP, loop(everyPort)}}, false},
		{"two sockets swapped", []*os.File{udpF, tcpF}, "admin:dns",
			[]Want{{"admin", TCP, tcpAt}, {"dns", UDP, udpAt}}, false},
		{"one socket missing", []*os.File{tcpF}, "admin",
			[]Want{{"admin", TCP, tcpAt}, {"dns", UDP, udpAt}}, false},
		{"one socket too many", []*os.File{tcpF, udpF}, "admin:dns",
			[]Want{{"admin", TCP, tcpAt}}, false},
	} {
		var wants []string
		for _, w := range c.want {
			wants = append(wants, fmt.Sprintf("%s,%d,%s", w.Name, w.Kind, w.At))
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestInetSocketsChild$", "-test.count=1") // #nosec G204 -- this test binary.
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

// TestInetSocketsChild is the child above; on its own it does nothing.
func TestInetSocketsChild(t *testing.T) {
	spec := os.Getenv(childEnv)
	if spec == "" {
		t.Skip("run only as the child of TestInetSocketsTakeOnlyTheSocketsAskedFor")
	}
	var want []Want
	for _, w := range strings.Split(spec, ";") {
		parts := strings.Split(w, ",")
		kind, _ := strconv.Atoi(parts[1])
		want = append(want, Want{parts[0], Kind(kind), netip.MustParseAddrPort(parts[2])}) // #nosec G115 -- 1 or 2.
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	s, err := InetSockets(want...)
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, set := os.LookupEnv(v); set {
			t.Fatalf("%s was left for children to inherit", v)
		}
	}
	if err != nil {
		fmt.Println("REFUSED")
		return
	}
	defer s.Close()
	for _, w := range want {
		var at netip.AddrPort
		if w.Kind == TCP {
			at = addrPort(s.TCP[w.Name].Addr())
		} else {
			at = addrPort(s.UDP[w.Name].LocalAddr())
		}
		if at != w.At {
			t.Fatalf("%s is at %s", w.Name, at)
		}
	}
	fmt.Println("TOOK")
}
