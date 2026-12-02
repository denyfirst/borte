//go:build linux

package activation

import (
	"errors"
	"net"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// Sockets are the internet sockets a service took over, by name.
type Sockets struct {
	TCP map[string]*net.TCPListener
	UDP map[string]*net.UDPConn
}

// Close closes every socket.
func (s Sockets) Close() {
	for _, ln := range s.TCP {
		_ = ln.Close()
	}
	for _, c := range s.UDP {
		_ = c.Close()
	}
}

// InetSockets takes over the TCP listeners and UDP sockets systemd passed
// under the wanted names. Each must be of the kind asked for and bound to
// exactly the address and port asked for, so a unit that binds a page to
// every address of the host, or passes two sockets swapped, is refused
// before anything is served. systemd's variables are cleared first, so a
// child process can never inherit the claim.
func InetSockets(want ...Want) (Sockets, error) {
	names, err := checkWants(want)
	var fds map[string]int
	if err == nil {
		fds, err = fdsByName(os.Getpid(), os.Getenv, names)
	}
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(v)
	}
	if err != nil {
		return Sockets{}, err
	}
	s := Sockets{TCP: map[string]*net.TCPListener{}, UDP: map[string]*net.UDPConn{}}
	for _, w := range want {
		fd := fds[w.Name]
		if !isInet(fd, w.Kind) {
			s.Close()
			return Sockets{}, ErrActivation
		}
		unix.CloseOnExec(fd)
		f := os.NewFile(uintptr(fd), w.Name) // #nosec G115 -- a descriptor number is small and positive.
		ok := false
		switch w.Kind {
		case TCP:
			ln, err := net.FileListener(f)
			tl, isTCP := ln.(*net.TCPListener)
			if err == nil && isTCP && boundTo(addrPort(tl.Addr()), w.At) {
				s.TCP[w.Name], ok = tl, true
			} else if ln != nil {
				_ = ln.Close()
			}
		case UDP:
			pc, err := net.FilePacketConn(f)
			uc, isUDP := pc.(*net.UDPConn)
			if err == nil && isUDP && boundTo(addrPort(uc.LocalAddr()), w.At) {
				s.UDP[w.Name], ok = uc, true
			} else if pc != nil {
				_ = pc.Close()
			}
		}
		_ = f.Close() // the listener or connection holds its own duplicate
		if !ok {
			s.Close()
			return Sockets{}, ErrActivation
		}
	}
	return s, nil
}

// isInet reports whether fd is an IPv4 or IPv6 socket of the kind wanted: a
// listening TCP socket, or a UDP socket that is neither listening nor
// connected to one peer.
func isInet(fd int, kind Kind) bool {
	domain, err1 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	typ, err2 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	proto, err3 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	listening, err4 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || (domain != unix.AF_INET && domain != unix.AF_INET6) {
		return false
	}
	switch kind {
	case TCP:
		// Multipath TCP is TCP to the peer and the service alike; Go's own
		// listeners use it by default since Go 1.24, systemd's only when a
		// unit asks.
		return typ == unix.SOCK_STREAM && (proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_MPTCP) && listening == 1
	case UDP:
		_, err := unix.Getpeername(fd)
		return typ == unix.SOCK_DGRAM && proto == unix.IPPROTO_UDP && listening == 0 && errors.Is(err, unix.ENOTCONN)
	}
	return false
}

// addrPort is a TCP or UDP socket's address; anything else has none.
func addrPort(a net.Addr) netip.AddrPort {
	switch a := a.(type) {
	case *net.TCPAddr:
		return a.AddrPort()
	case *net.UDPAddr:
		return a.AddrPort()
	}
	return netip.AddrPort{}
}
