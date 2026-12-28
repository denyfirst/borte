package lab

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/jsimonetti/rtnetlink/v2"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/wgconf"
)

// carries says whether 2 MB come whole over l: up, from the device to the
// service, or down. A transfer the network loses the large packets of never
// ends, and is not waited for longer than one that does would take.
func (l *link) carries(s *service, up bool) bool {
	line := strings.Repeat(nonce(), 2<<20/32)
	if up {
		go func() { _, _ = io.WriteString(l.c, line+"\n") }()
		_, seen := s.saw(line, patience)
		return seen
	}
	go func() { _, _ = io.WriteString(l.server, line+"\n") }()
	got, err := l.read(patience)
	return err == nil && got == line+"\n"
}

// TestKernelLabLargeTransfersFitANarrowNetwork: over a network that carries
// 1,400 bytes, which loses every packet the desktop apps would make by
// themselves, large transfers come whole both ways, from the gate's own pages
// and through it. A device whose packets are larger than the gate's, added
// before they were made smaller, is served too, and so is a machine behind the
// gate that hears of no packet that was too large.
func TestKernelLabLargeTransfersFitANarrowNetwork(t *testing.T) {
	const old = 1420
	for _, d := range []struct {
		name string
		mtu  uint32
	}{{"a device as its configuration has it", wgconf.MTU}, {"a device with larger packets", old}} {
		t.Run(d.name, func(t *testing.T) {
			w := build(t, options{})
			device := w.devices[0]
			w.enrol(t, device)
			w.grant(t, device, ceiling.TCP, "10.20.1.0/24", 22, false)
			if err := device.ns.rt.Link.Set(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Index: device.ns.index(t, "wg0"),
				Attributes: &rtnetlink.LinkAttributes{MTU: d.mtu}}); err != nil {
				t.Fatal(err)
			}
			w.behind.deaf(t)
			for _, network := range []string{"a good network", "a narrow one"} {
				if network == "a narrow one" {
					device.narrow(t, 1400)
				}
				if d.mtu == old {
					// The network is narrow, or none of this shows anything.
					large := strings.Repeat(network[2:4], (old-28)/2)
					device.inject(t, netip.AddrPortFrom(device.addr, 5300), netip.AddrPortFrom(pages, 53), large)
					if _, seen := w.svc["pages-dns"].saw(large, quiet); seen != (network == "a good network") {
						t.Fatalf("a packet of 1,480 bytes crosses %s: %t", network, seen)
					}
				}
				for name, to := range map[string]struct {
					s  *service
					at netip.AddrPort
				}{"a place behind the gate": {w.svc["ssh"], netip.AddrPortFrom(host1, 22)}, "the gate's own page": {w.svc["pages"], netip.AddrPortFrom(pages, 443)}} {
					for way, up := range map[string]bool{"from": false, "to": true} {
						if !talk(t, device, to.s, to.at).carries(to.s, up) {
							t.Errorf("over %s, 2 MB %s %s did not come whole", network, way, name)
						}
					}
				}
			}
		})
	}
}

// TestKernelLabAsksNobodyForMore: the size a connection is held to is the
// tunnel's or less, never more than a side asked for.
func TestKernelLabAsksNobodyForMore(t *testing.T) {
	w := build(t, options{})
	d := w.devices[0]
	w.enrol(t, d)
	w.grant(t, d, ceiling.TCP, "10.20.1.0/24", 22, false)
	var c net.Conn
	if err := d.ns.in(func() (err error) {
		small := net.Dialer{Timeout: patience, Control: func(_, _ string, raw syscall.RawConn) error {
			var set error
			err := raw.Control(func(fd uintptr) { set = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 536) })
			return errors.Join(err, set)
		}}
		c, err = small.Dial("tcp4", netip.AddrPortFrom(host1, 22).String())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	own := talk(t, d, w.svc["ssh"], netip.AddrPortFrom(host1, 22))
	// What the machine behind the gate sends in one packet: at most what each
	// asked for, less TCP's own options.
	for name, tc := range map[string]struct {
		conn  net.Conn
		least int
		most  int
	}{"a device that asks for little": {w.svc["ssh"].other(t, own.server), 400, 536}, "any other": {own.server, 1200, wgconf.MTU - 40}} {
		raw, err := tc.conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var size int
		var got error
		err = raw.Control(func(fd uintptr) { size, got = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG) })
		if err := errors.Join(err, got); err != nil {
			t.Fatal(err)
		}
		if size < tc.least || size > tc.most {
			t.Errorf("%s is sent %d bytes at once, not %d to %d", name, size, tc.least, tc.most)
		}
	}
}

// other is the one connection s holds beside c.
func (s *service) other(t *testing.T, c net.Conn) net.Conn {
	t.Helper()
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		conns := slices.Clone(s.conns)
		s.mu.Unlock()
		if i := slices.IndexFunc(conns, func(x net.Conn) bool { return x != c }); i >= 0 {
			return conns[i]
		}
	}
	t.Fatalf("%s holds no other connection", s.name)
	return nil
}

// largeTimes is how often the wiki's large page repeats its text: 3 MB.
const largeTimes = 3 << 20 / len(wikiText)

// movesLarge says that large transfers come whole over a network that is
// narrow from now on: the wiki's large page, and 2 MB each way at the office's
// machine.
func (p *phone) movesLarge(t *testing.T, s *site) {
	t.Helper()
	p.narrow(t, 1400)
	if status, text := p.open(t, wikiURL+"large"); status != http.StatusOK || text != strings.Repeat(wikiText, largeTimes) {
		t.Errorf("%s: the wiki's large page came as %d, %d bytes", p.name, status, len(text))
	}
	for way, up := range map[string]bool{"from": false, "to": true} {
		if ssh := s.world.svc["ssh"]; !talk(t, p.device, ssh, netip.AddrPortFrom(host1, 22)).carries(ssh, up) {
			t.Errorf("%s: 2 MB %s the office's machine did not come whole", p.name, way)
		}
	}
}

// narrow puts d behind a network that carries packets of up to size bytes,
// and loses larger ones without a word: neither whole nor in pieces, and
// with nobody told.
func (d *device) narrow(t *testing.T, size uint32) {
	t.Helper()
	c, err := nftables.New(nftables.WithNetNSFd(d.ns.fd))
	if err != nil {
		t.Fatal(err)
	}
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "narrow"})
	policy := nftables.ChainPolicyAccept
	name := make([]byte, 16)
	copy(name, "eth0")
	for _, way := range []struct {
		name string
		hook *nftables.ChainHook
		on   expr.MetaKey
	}{{"in", nftables.ChainHookPrerouting, expr.MetaKeyIIFNAME}, {"out", nftables.ChainHookPostrouting, expr.MetaKeyOIFNAME}} {
		chain := c.AddChain(&nftables.Chain{Name: way.name, Table: table, Hooknum: way.hook, Priority: nftables.ChainPriorityRaw, Type: nftables.ChainTypeFilter, Policy: &policy})
		c.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
			&expr.Meta{Key: way.on, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name},
			&expr.Meta{Key: expr.MetaKeyLEN, Register: 1},
			&expr.Byteorder{SourceRegister: 1, DestRegister: 1, Op: expr.ByteorderHton, Len: 4, Size: 4},
			&expr.Cmp{Op: expr.CmpOpGt, Register: 1, Data: binary.BigEndian.AppendUint32(nil, size)},
			&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}}})
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}

// deaf has n hear nobody who says that a packet of its was too large, as a
// machine does whose firewall drops every ICMP message.
func (n *ns) deaf(t *testing.T) {
	t.Helper()
	c, err := nftables.New(nftables.WithNetNSFd(n.fd))
	if err != nil {
		t.Fatal(err)
	}
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "deaf"})
	policy := nftables.ChainPolicyAccept
	chain := c.AddChain(&nftables.Chain{Name: "in", Table: table, Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityRaw, Type: nftables.ChainTypeFilter, Policy: &policy})
	c.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMP}},
		&expr.Verdict{Kind: expr.VerdictDrop}}})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}
