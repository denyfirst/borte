//go:build linux

package lab

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// scanPort is the scanner's own source port, TCP and UDP.
const scanPort = 40000

const (
	synFlag = 0x02
	ackFlag = 0x10
)

// answer is a packet that came back to a scan.
type answer struct {
	from  netip.AddrPort
	flags byte // TCP flags; 0 for a datagram
}

// synScan sends one SYN from src to every TCP port of each target, from
// inside n, and returns what came back: every SYN-ACK, and every packet at
// all from the tunnel's addresses. A filter in the kernel leaves out the
// host's resets for its closed ports, tens of thousands of them.
func synScan(n *ns, src netip.Addr, targets []netip.Addr) ([]answer, error) {
	var fd int
	if err := n.in(func() (err error) {
		fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		return err
	}); err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, tunnelOrSYN()); err != nil {
		return nil, err
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000}); err != nil {
		return nil, err
	}

	var stop atomic.Bool
	got := make(chan []answer, 1)
	go func() {
		var out []answer
		buf := make([]byte, 2048)
		for !stop.Load() {
			m, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				continue // the receive timeout, so stop is read again
			}
			if a, ok := parseTCP(buf[:m]); ok {
				out = append(out, a)
			}
		}
		got <- out
	}()

	err := func() error {
		s := src.As4()
		for _, dst := range targets {
			d := dst.As4()
			to := &unix.SockaddrInet4{Addr: d}
			for port := 1; port <= 65535; port++ {
				pkt := syn(s, d, scanPort, uint16(port))
				for {
					err := unix.Sendto(fd, pkt, 0, to)
					if errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EAGAIN) {
						time.Sleep(time.Millisecond)
						continue
					}
					if err != nil {
						return err
					}
					break
				}
			}
		}
		return nil
	}()
	if err == nil {
		time.Sleep(500 * time.Millisecond) // late answers
	}
	stop.Store(true)
	return <-got, err
}

// syn is a bare TCP SYN; the kernel writes the IP header around it.
func syn(src, dst [4]byte, sport, dport uint16) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint32(h[4:], 0x626f7274) // any sequence number
	h[12] = 5 << 4                                // twenty bytes of header, no options
	h[13] = synFlag
	binary.BigEndian.PutUint16(h[14:], 64240)
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
	}
	add(src[:])
	add(dst[:])
	sum += unix.IPPROTO_TCP + uint32(len(h))
	add(h)
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(h[16:], ^uint16(sum))
	return h
}

// parseTCP reads an IPv4 packet carrying TCP to the scanner's port.
func parseTCP(b []byte) (answer, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return answer{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+14 {
		return answer{}, false
	}
	tcp := b[ihl:]
	if binary.BigEndian.Uint16(tcp[2:]) != scanPort {
		return answer{}, false
	}
	from := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(tcp[0:]))
	return answer{from: from, flags: tcp[13]}, true
}

// tunnelOrSYN keeps a packet only if it comes from the tunnel's block or
// carries SYN. A raw IPv4 socket's filter sees the IP header first.
func tunnelOrSYN() *unix.SockFprog {
	network := binary.BigEndian.Uint32(block.Addr().AsSlice())
	mask := ^uint32(0) << (32 - block.Bits())
	prog := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 12},               // the source address
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: mask},            // its network
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 3, K: network},  // the tunnel's: keep
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0},               // X: the IP header's length
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_IND, K: 13},               // the TCP flags
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jf: 1, K: synFlag}, // SYN: keep
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},                         // keep
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},                              // leave out
	}
	return &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
}

// udpScan sends one datagram from src to every UDP port of each target and
// returns every datagram that came back. A closed port's ICMP error is not
// a datagram, and an unconnected socket is not told of it.
func udpScan(n *ns, src netip.Addr, targets []netip.Addr) ([]answer, error) {
	var c *net.UDPConn
	if err := n.in(func() (err error) {
		c, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, scanPort)))
		return err
	}); err != nil {
		return nil, err
	}
	got := make(chan []answer, 1)
	go func() {
		var out []answer
		buf := make([]byte, 2048)
		for {
			_, from, err := c.ReadFromUDPAddrPort(buf)
			if errors.Is(err, net.ErrClosed) {
				break
			}
			if err == nil {
				out = append(out, answer{from: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())})
			}
		}
		got <- out
	}()
	payload := []byte("borte lab scan")
	err := func() error {
		for _, dst := range targets {
			for port := 1; port <= 65535; port++ {
				for {
					_, err := c.WriteToUDPAddrPort(payload, netip.AddrPortFrom(dst, uint16(port)))
					if errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EAGAIN) {
						time.Sleep(time.Millisecond)
						continue
					}
					if err != nil {
						return err
					}
					break
				}
			}
		}
		return nil
	}()
	if err == nil {
		time.Sleep(500 * time.Millisecond)
	}
	_ = c.Close()
	return <-got, err
}
