//go:build linux

package lab

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
)

// TestKernelLabShowsTheInternetOnlyTheWireGuardPort scans the gate from
// the internet, as ADR 0001 asks: every TCP and UDP port of its public
// address and of the tunnel's three addresses routed through it. Only the
// host's own services answer, which are not Borte's: a stand-in sshd on
// TCP 22 and a stand-in mDNS on UDP 5353, there to prove that the scan
// sees an open port. Borte's pages, which listen on the tunnel's addresses
// as borted and borte-proxy will, answer nothing, not even a reset; nor
// does the WireGuard port, to garbage or to a key it does not know.
func TestKernelLabShowsTheInternetOnlyTheWireGuardPort(t *testing.T) {
	w := build(t, options{forwardOnlyTunnel: true})
	d := w.devices[0]
	w.enrol(t, d)
	w.expect(t, probe{name: "an enrolled device, through the one port", from: d.ns, to: netip.AddrPortFrom(pages, 53), udp: true,
		at: w.svc["pages-dns"], want: true})

	targets := []netip.Addr{public, pages, admin, places}
	before := w.gate.received(t)
	tcp, err := synScan(w.stranger, strangerAddr, targets)
	if err != nil {
		t.Fatalf("the TCP scan: %v", err)
	}
	udp, err := udpScan(w.stranger, strangerAddr, targets)
	if err != nil {
		t.Fatalf("the UDP scan: %v", err)
	}
	// Every probe reached the gate, so silence is the gate's answer and not
	// a lost packet.
	if got, sent := w.gate.received(t)-before, uint64(2*65535*len(targets)); got < sent {
		t.Fatalf("the gate took in %d packets of the %d sent", got, sent)
	}
	sshd, mdns := netip.AddrPortFrom(public, 22), netip.AddrPortFrom(public, 5353)
	var sawSSHD, sawMDNS bool
	for _, a := range tcp {
		if a.from == sshd && a.flags&(synFlag|ackFlag) == synFlag|ackFlag {
			sawSSHD = true
			continue
		}
		t.Errorf("TCP: %v answered, flags %#x", a.from, a.flags)
	}
	for _, a := range udp {
		if a.from == mdns {
			sawMDNS = true
			continue
		}
		t.Errorf("UDP: %v answered", a.from)
	}
	if !sawSSHD || !sawMDNS {
		t.Fatalf("the scan missed the host's own open ports (sshd %v, mDNS %v), so it proves nothing", sawSSHD, sawMDNS)
	}

	// A key the gate does not know gets no handshake from the one port.
	x := &device{name: "the stranger's tunnel", ns: w.stranger, addr: netip.MustParseAddr("10.77.0.99"), gate: public, server: w.server}
	tunnel(t, x)
	x.connect(t)
	w.expect(t, probe{name: "an unknown key", from: w.stranger, to: netip.AddrPortFrom(pages, 53), udp: true, at: w.svc["pages-dns"]})
	if hs := x.handshake(t); !hs.IsZero() {
		t.Errorf("the gate shook hands with a key it does not know, at %v", hs)
	}
}

// TestKernelLabKeepsDevicesApart: two enrolled devices, each with a
// service on its tunnel address, cannot reach each other in either
// direction, while both reach the gate. No grant can open the way: the
// ceiling never holds the tunnel's block.
func TestKernelLabKeepsDevicesApart(t *testing.T) {
	w := build(t, options{})
	d0, d1 := w.devices[0], w.devices[1]
	w.enrol(t, d0)
	w.enrol(t, d1)
	if r := w.ask(grant(d0, ceiling.TCP, d1.addr.String()+"/32", 22, false)); r.Status == netwire.OK {
		t.Error("a grant into the tunnel's block was taken")
	}
	dns := netip.AddrPortFrom(pages, 53)
	w.expect(t,
		probe{name: "device0 to the gate", from: d0.ns, to: dns, udp: true, at: w.svc["pages-dns"], want: true},
		probe{name: "device1 to the gate", from: d1.ns, to: dns, udp: true, at: w.svc["pages-dns"], want: true},
		probe{name: "device0 to device1", from: d0.ns, to: netip.AddrPortFrom(d1.addr, 22), at: w.svc["device1-ssh"]},
		probe{name: "device0 to device1, UDP", from: d0.ns, to: netip.AddrPortFrom(d1.addr, 53), udp: true, at: w.svc["device1-dns"]},
		probe{name: "device1 to device0", from: d1.ns, to: netip.AddrPortFrom(d0.addr, 22), at: w.svc["device0-ssh"]},
		probe{name: "device1 to device0, UDP", from: d1.ns, to: netip.AddrPortFrom(d0.addr, 53), udp: true, at: w.svc["device0-dns"]},
	)
}

// TestKernelLabHoldsTheCeiling: a device reaches exactly what it was
// granted, inside the ceiling, and nothing else: not another port, not
// another network the ceiling allows, not the gate itself through a
// granted network, and not a locked grant until it is unlocked. A device's
// TCP to what it may not reach is reset at once, whatever the reason, so
// the reset tells it nothing more; the rest is dropped without an answer.
// The network behind sees the gate's address, and cannot open a connection
// to a device. An open grant and a locked one share a network, and a port
// in both is open.
func TestKernelLabHoldsTheCeiling(t *testing.T) {
	w := build(t, options{})
	d0, d1 := w.devices[0], w.devices[1]
	w.enrol(t, d0)
	w.enrol(t, d1)
	w.grant(t, d0, ceiling.TCP, "10.20.1.0/24", 22, false)
	// An open grant and a locked one on the same network stay apart (ADR
	// 0010). The locked one names 22 too, which stays open while locked.
	locked := grant(d0, ceiling.TCP, "10.20.1.0/24", 443, true)
	locked.Ports = []ceiling.PortRange{{First: 22, Last: 22}, {First: 443, Last: 443}}
	if r := w.ask(locked); r.Status != netwire.OK {
		t.Fatalf("the locked grant: %v", r.Status)
	}
	if r := w.ask(grant(d0, ceiling.TCP, "10.20.1.0/24", 3389, false)); r.Status != netwire.Refused {
		t.Errorf("a grant outside the ceiling: %v", r.Status)
	}
	w.expect(t,
		probe{name: "granted, open and locked", from: d0.ns, to: netip.AddrPortFrom(host1, 22), at: w.svc["ssh"], want: true, seenAs: gateLAN},
		probe{name: "outside the ceiling", from: d0.ns, to: netip.AddrPortFrom(host1, 3389), at: w.svc["rdp"], reset: true},
		probe{name: "a port nothing listens on, not granted", from: d0.ns, to: netip.AddrPortFrom(host1, 8080), at: w.svc["https"], reset: true},
		probe{name: "in the ceiling, not granted", from: d0.ns, to: netip.AddrPortFrom(host1, 53), udp: true, at: w.svc["dns"]},
		probe{name: "granted but locked", from: d0.ns, to: netip.AddrPortFrom(host1, 443), at: w.svc["https"], reset: true},
		probe{name: "the granted port on another network in the ceiling", from: d0.ns, to: netip.AddrPortFrom(host2, 22), at: w.svc["ssh"], reset: true},
		probe{name: "another device, granted nothing", from: d1.ns, to: netip.AddrPortFrom(host1, 22), at: w.svc["ssh"], reset: true},
		probe{name: "the gate's own sshd, inside the granted network", from: d0.ns, to: netip.AddrPortFrom(gateLAN, 22), at: w.svc["host-ssh"]},
		probe{name: "the network behind to a device", from: w.behind, to: netip.AddrPortFrom(d0.addr, 22), at: w.svc["device0-ssh"]},
		probe{name: "the network behind to a device, UDP", from: w.behind, to: netip.AddrPortFrom(d0.addr, 53), udp: true, at: w.svc["device0-dns"]},
	)

	if r := w.ask(netwire.Request{Verb: netwire.Unlock, Key: d0.key.PublicKey(), Addr: d0.addr, Until: time.Now().Add(time.Minute).Unix()}); r.Status != netwire.OK {
		t.Fatalf("unlocking: %v", r.Status)
	}
	w.expect(t,
		probe{name: "unlocked", from: d0.ns, to: netip.AddrPortFrom(host1, 443), at: w.svc["https"], want: true},
		probe{name: "unlocked, but another device", from: d1.ns, to: netip.AddrPortFrom(host1, 443), at: w.svc["https"], reset: true},
	)
	if r := w.ask(netwire.Request{Verb: netwire.Lock, Addr: d0.addr}); r.Status != netwire.OK {
		t.Fatalf("locking: %v", r.Status)
	}
	w.expect(t, probe{name: "locked again", from: d0.ns, to: netip.AddrPortFrom(host1, 443), at: w.svc["https"], reset: true})
}

// TestKernelLabEndsADirectPlaceBothWays: a device's access to a Direct
// place ends under its open connections, by a lock, by a grant taken back
// and by the kernel's own timeout with borte-netd asked nothing. From then
// on nothing passes in either direction, over TCP or UDP, and whoever sends
// first on an open TCP connection is told at once with a reset. What the
// device may still reach goes on, and access given again opens new
// connections.
func TestKernelLabEndsADirectPlaceBothWays(t *testing.T) {
	w := build(t, options{})
	d := w.devices[0]
	w.enrol(t, d)
	w.grant(t, d, ceiling.TCP, "10.20.1.0/24", 22, false) // stays
	web, dns := netip.AddrPortFrom(host1, 443), netip.AddrPortFrom(host1, 53)
	const place = "10.20.1.5/32" // host1; what ends is a grant of its own
	ask := func(r netwire.Request) {
		t.Helper()
		if reply := w.ask(r); reply.Status != netwire.OK {
			t.Fatalf("verb %d: %v", r.Verb, reply.Status)
		}
	}
	unlock := func() {
		t.Helper()
		ask(netwire.Request{Verb: netwire.Unlock, Key: d.key.PublicKey(), Addr: d.addr, Until: time.Now().Add(time.Minute).Unix()})
	}
	takeBack := func(p ceiling.Proto, needsUnlock bool) {
		t.Helper()
		ask(netwire.Request{Verb: netwire.RevokeGrant, Addr: d.addr, Proto: p, Network: netip.MustParsePrefix(place), NeedsUnlock: needsUnlock})
	}
	both := func(needsUnlock bool, until int64) {
		t.Helper()
		for p, port := range map[ceiling.Proto]uint16{ceiling.TCP: 443, ceiling.UDP: 53} {
			g := grant(d, p, place, port, needsUnlock)
			g.Until = until
			ask(g)
		}
	}

	for _, end := range []struct {
		name       string
		open, shut func()
	}{
		{"a lock", func() { both(true, 0); unlock() }, func() { ask(netwire.Request{Verb: netwire.Lock, Addr: d.addr}) }},
		{"a grant taken back", func() { unlock() }, func() { takeBack(ceiling.TCP, true); takeBack(ceiling.UDP, true) }},
		{"the kernel's timeout", func() { both(false, time.Now().Add(3*time.Second).Unix()) }, func() { time.Sleep(4 * time.Second) }},
	} {
		end.open()
		stays := talk(t, d, w.svc["ssh"], netip.AddrPortFrom(host1, 22))
		speaks := talk(t, d, w.svc["https"], web) // the device sends first after the end
		hears := talk(t, d, w.svc["https"], web)  // the server does
		var u *net.UDPConn
		if err := d.ns.in(func() (err error) { u, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dns)); return err }); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = u.Close() })
		token := end.name + " " + nonce()
		if _, err := u.Write([]byte(token)); err != nil {
			t.Fatal(err)
		}
		from, seen := w.svc["dns"].saw(token, patience)
		if !seen {
			t.Fatalf("%s: the datagram before the end never arrived", end.name)
		}
		if got := datagram(t, u, patience); got != token {
			t.Fatalf("%s: the answer before the end: %q", end.name, got)
		}
		if _, err := w.svc["dns"].udp.WriteToUDPAddrPort([]byte("one more"), from); err != nil {
			t.Fatal(err)
		}
		if got := datagram(t, u, patience); got != "one more" {
			t.Fatalf("%s: the server's own datagram before the end: %q, so its silence after proves nothing", end.name, got)
		}

		end.shut()

		// The server's words reach no one, and it is told.
		if _, err := io.WriteString(hears.server, "from behind\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := w.svc["dns"].udp.WriteToUDPAddrPort([]byte("from behind"), from); err != nil {
			t.Fatal(err)
		}
		if err := w.svc["https"].ended(hears.from, quiet); !errors.Is(err, unix.ECONNRESET) {
			t.Errorf("%s: the server was not told that the connection is over: %v", end.name, err)
		}
		if got := datagram(t, u, quiet); got != "" {
			t.Errorf("%s: a datagram from behind reached the device: %q", end.name, got)
		}
		if got, err := hears.read(quiet / 10); err == nil || !timedOut(err) {
			t.Errorf("%s: the device got something the server sent: %q, %v", end.name, got, err)
		}

		// The device's words reach no one, and it is told.
		after := "after " + nonce()
		start := time.Now()
		if _, err := io.WriteString(speaks.c, after+"\n"); err != nil {
			t.Fatal(err)
		}
		if got, err := speaks.read(quiet); !errors.Is(err, unix.ECONNRESET) {
			t.Errorf("%s: the device was not told that the connection is over: %q, %v", end.name, got, err)
		}
		t.Logf("%s: the device was told in %v", end.name, time.Since(start))
		if _, err := u.Write([]byte(after)); err != nil {
			t.Fatal(err)
		}
		w.expect(t, probe{name: end.name + ", a new connection", from: d.ns, to: web, at: w.svc["https"], reset: true})
		if _, seen := w.svc["https"].saw(after, 0); seen {
			t.Errorf("%s: the server got the device's line", end.name)
		}
		if _, seen := w.svc["dns"].saw(after, quiet); seen {
			t.Errorf("%s: the server got the device's datagram", end.name)
		}

		// What was never closed goes on.
		stays.say(t, "still open after "+end.name)
	}

	both(true, 0)
	unlock()
	w.expect(t, probe{name: "access given again", from: d.ns, to: web, at: w.svc["https"], want: true})
}

// TestKernelLabGivesAnUngrantedDeviceOnlyThePages: a device routes
// everything into its tunnel, as a hostile one may, and holds no grant. On
// the gate it reaches DNS, the pages and the web places, and nothing else:
// not the admin page, which only admin devices reach, and not the host's
// own services on any of the gate's addresses. Through the gate it reaches
// neither a cloud metadata endpoint nor the internet.
func TestKernelLabGivesAnUngrantedDeviceOnlyThePages(t *testing.T) {
	w := build(t, options{})
	d := w.devices[0]
	w.enrol(t, d)
	err := d.wg.ConfigureDevice("wg0", wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: d.server, UpdateOnly: true,
		ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{ipnet(defaultRoute)}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"203.0.113.0/30", "198.51.100.4/30", "169.254.169.254/32"} {
		d.ns.route(t, netip.MustParsePrefix(p), netip.Addr{}, "wg0")
	}
	other := w.devices[1].gate // the gate's address on another device's side of the internet
	w.expect(t,
		probe{name: "DNS", from: d.ns, to: netip.AddrPortFrom(pages, 53), udp: true, at: w.svc["pages-dns"], want: true, seenAs: d.addr},
		probe{name: "DNS over TCP", from: d.ns, to: netip.AddrPortFrom(pages, 53), at: w.svc["pages-dns-tcp"], want: true},
		probe{name: "the unlock page", from: d.ns, to: netip.AddrPortFrom(pages, 443), at: w.svc["pages"], want: true},
		probe{name: "web places", from: d.ns, to: netip.AddrPortFrom(places, 443), at: w.svc["places"], want: true},
		probe{name: "web places over HTTP", from: d.ns, to: netip.AddrPortFrom(places, 80), at: w.svc["places-http"], want: true},
		probe{name: "the admin page, not an admin device", from: d.ns, to: netip.AddrPortFrom(admin, 443), at: w.svc["admin"]},
		probe{name: "the host's sshd on the pages' address", from: d.ns, to: netip.AddrPortFrom(pages, 22), at: w.svc["host-ssh"]},
		probe{name: "the host's mDNS on the pages' address", from: d.ns, to: netip.AddrPortFrom(pages, 5353), udp: true, at: w.svc["host-mdns"]},
		probe{name: "the host's sshd on its public address", from: d.ns, to: netip.AddrPortFrom(public, 22), at: w.svc["host-ssh"]},
		probe{name: "the host's sshd on another device's side", from: d.ns, to: netip.AddrPortFrom(other, 22), at: w.svc["host-ssh"]},
		probe{name: "the metadata endpoint", from: d.ns, to: netip.AddrPortFrom(metadata, 80), at: w.svc["metadata"], reset: true},
		probe{name: "the internet", from: d.ns, to: netip.AddrPortFrom(strangerAddr, 5353), udp: true, at: w.svc["stranger"]},
	)

	// No socket sends to the gate's loopback through a tunnel, so the device
	// writes the packets into its WireGuard interface itself. The same packet
	// to the pages arrives, so the way works.
	token := "loopback " + nonce()
	d.inject(t, netip.AddrPortFrom(d.addr, 40001), netip.AddrPortFrom(pages, 53), "pages "+token)
	d.inject(t, netip.AddrPortFrom(d.addr, 40001), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 5353), token)
	if _, ok := w.svc["pages-dns"].saw("pages "+token, patience); !ok {
		t.Fatal("a packet written into the tunnel did not reach the pages, so the loopback check proves nothing")
	}
	if from, ok := w.svc["host-mdns"].saw(token, quiet); ok {
		t.Errorf("the host's mDNS on loopback got a device's packet, from %v", from)
	}
}

// TestKernelLabRevokesWithinOneSecond: a device with an open session
// behind the gate is revoked. The request returns within a second, and
// from then on nothing of the device moves: not its open session in
// either direction, not a new one, not even a packet to the gate; and the
// gate no longer shakes hands with its key.
func TestKernelLabRevokesWithinOneSecond(t *testing.T) {
	w := build(t, options{})
	d := w.devices[0]
	w.enrol(t, d)
	w.grant(t, d, ceiling.TCP, "10.20.1.0/24", 22, false)
	c := d.dial(t, netip.AddrPortFrom(host1, 22))
	r := bufio.NewReader(c)
	line := "before " + nonce() + "\n"
	if err := c.SetDeadline(time.Now().Add(patience)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, line); err != nil {
		t.Fatal(err)
	}
	if got, err := r.ReadString('\n'); err != nil || got != line {
		t.Fatalf("the session before revocation: %q, %v", got, err)
	}

	start := time.Now()
	reply := w.ask(netwire.Request{Verb: netwire.RemovePeer, Key: d.key.PublicKey()})
	took := time.Since(start)
	if reply.Status != netwire.OK {
		t.Fatalf("revoking: %v", reply.Status)
	}
	if took > time.Second {
		t.Fatalf("revocation took %v", took)
	}
	t.Logf("revoked in %v", took)

	// The open session: the device's next line does not arrive, and the
	// server's line does not reach the device.
	after := "after " + nonce()
	if err := c.SetDeadline(time.Now().Add(quiet)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, after+"\n")
	w.svc["ssh"].push("from behind\n")
	if got, err := r.ReadString('\n'); err == nil || !timedOut(err) {
		t.Errorf("the open session still carried something: %q, %v", got, err)
	}
	if _, seen := w.svc["ssh"].saw(after, 0); seen {
		t.Error("the server got the device's line after revocation")
	}

	// A device starting afresh must shake hands again, and the gate no
	// longer knows its key.
	d.connect(t)
	w.expect(t,
		probe{name: "the gate itself", from: d.ns, to: netip.AddrPortFrom(pages, 53), udp: true, at: w.svc["pages-dns"]},
		probe{name: "a new session", from: d.ns, to: netip.AddrPortFrom(host1, 22), at: w.svc["ssh"]},
	)
	if hs := d.handshake(t); !hs.IsZero() {
		t.Errorf("the gate shook hands with a revoked device at %v", hs)
	}
}

// TestKernelLabKeepsSessionsAcrossARestart: a restart of borte-netd, as an
// update makes, ends no device's session. A device inside goes on at once,
// on the connection it had open, without shaking hands again, so a network
// that slows every new tunnel does not slow it. What either side sends
// while the new table still holds no grant is dropped without a word, so
// the connection only waits: a reset there would end it. The kernel then
// holds exactly the restored peers: a device whose enrolment ended while
// borte-netd was down, and a peer it never saved, are out.
func TestKernelLabKeepsSessionsAcrossARestart(t *testing.T) {
	w := build(t, options{})
	kept, ended := w.devices[0], w.devices[1]
	w.enrol(t, kept)
	w.grant(t, kept, ceiling.TCP, "10.20.1.0/24", 22, false)
	until := time.Now().Add(2 * time.Second).Unix()
	w.enrolUntil(t, ended, until)
	w.expect(t, probe{name: "the ending device, before", from: ended.ns, to: netip.AddrPortFrom(pages, 443), at: w.svc["pages"], want: true})

	open := talk(t, kept, w.svc["ssh"], netip.AddrPortFrom(host1, 22))
	before := kept.handshake(t)

	// A peer the kernel holds and borte-netd never saved.
	stray, _ := wgtypes.GeneratePrivateKey()
	if err := w.gate.in(func() error {
		wc, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer wc.Close()
		return wc.ConfigureDevice("wg0", wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: stray.PublicKey(),
			AllowedIPs: []net.IPNet{ipnet(netip.MustParsePrefix("10.77.0.99/32"))}}}})
	}); err != nil {
		t.Fatal(err)
	}

	// borte-netd stops, stays down past the second device's end, and starts.
	w.stop()
	for time.Now().Unix() <= until {
		time.Sleep(100 * time.Millisecond)
	}
	w.startWith(t, func() {
		// The new table is in and no grant is: both sides send now.
		if _, err := io.WriteString(open.c, "sent into the restart\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(open.server, "from behind, into the restart\n"); err != nil {
			t.Fatal(err)
		}
		if _, seen := w.svc["ssh"].saw("sent into the restart", quiet); seen {
			t.Error("a device's line passed a table without grants")
		}
	})
	for _, want := range []string{"from behind, into the restart\n", "sent into the restart\n"} {
		if got, err := open.read(patience); err != nil || got != want {
			t.Fatalf("what was sent into the restart: %q, %v; want %q", got, err, want)
		}
	}
	open.say(t, "after the restart")
	w.expect(t,
		probe{name: "a new connection", from: kept.ns, to: netip.AddrPortFrom(host1, 22), at: w.svc["ssh"], want: true},
		probe{name: "the ended device", from: ended.ns, to: netip.AddrPortFrom(pages, 443), at: w.svc["pages"]},
	)
	if after := kept.handshake(t); !after.Equal(before) {
		t.Errorf("the device shook hands again at %v, after %v: the restart ended its session", after, before)
	}
	var held []wgtypes.Key
	if err := w.gate.in(func() error {
		wc, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer wc.Close()
		dev, err := wc.Device("wg0")
		if err != nil {
			return err
		}
		for _, p := range dev.Peers {
			held = append(held, p.PublicKey)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held[0] != kept.key.PublicKey() {
		t.Errorf("the gate holds %d peers after the restart, want only the device still enrolled", len(held))
	}
}

// TestKernelLabDropsSpoofedTunnelAddresses runs on a host that routed
// before Borte, so Borte's rules for the tunnel are the only wall. The
// stranger's own packets reach the network behind and the host's
// services, as they did before Borte; the same packets sent from a
// device's tunnel address do not, nor do they reach the pages. Inside the
// tunnel, a device cannot use another device's address.
func TestKernelLabDropsSpoofedTunnelAddresses(t *testing.T) {
	w := build(t, options{})
	d0, d1 := w.devices[0], w.devices[1]
	w.enrol(t, d0)
	w.enrol(t, d1)
	w.stranger.addr(t, "lo", netip.PrefixFrom(d0.addr, 32))
	d0.ns.addr(t, "lo", netip.PrefixFrom(d1.addr, 32))
	behindDNS, hostMDNS, pagesDNS := netip.AddrPortFrom(host1, 53), netip.AddrPortFrom(public, 5353), netip.AddrPortFrom(pages, 53)
	w.expect(t,
		probe{name: "the stranger to the network behind", from: w.stranger, to: behindDNS, udp: true, at: w.svc["dns"], want: true},
		probe{name: "the stranger to the host", from: w.stranger, to: hostMDNS, udp: true, at: w.svc["host-mdns"], want: true},
		probe{name: "the stranger to the network behind, as a device", from: w.stranger, src: d0.addr, to: behindDNS, udp: true, at: w.svc["dns"]},
		probe{name: "the stranger to the host, as a device", from: w.stranger, src: d0.addr, to: hostMDNS, udp: true, at: w.svc["host-mdns"]},
		probe{name: "the stranger to the pages, as a device", from: w.stranger, src: d0.addr, to: pagesDNS, udp: true, at: w.svc["pages-dns"]},
		probe{name: "device0 as itself", from: d0.ns, to: pagesDNS, udp: true, at: w.svc["pages-dns"], want: true, seenAs: d0.addr},
		probe{name: "device0 as device1", from: d0.ns, src: d1.addr, to: pagesDNS, udp: true, at: w.svc["pages-dns"]},
	)
}

// TestKernelLabForwardsNothingOutsideTheTunnel runs on a host that
// forwarded nothing before Borte. Devices reach what they were granted;
// the stranger and the network behind, which reached each other through
// a routing host in TestKernelLabDropsSpoofedTunnelAddresses, do not.
func TestKernelLabForwardsNothingOutsideTheTunnel(t *testing.T) {
	w := build(t, options{forwardOnlyTunnel: true})
	d := w.devices[0]
	w.enrol(t, d)
	w.grant(t, d, ceiling.UDP, "10.20.1.0/24", 53, false)
	w.expect(t,
		probe{name: "a device, granted", from: d.ns, to: netip.AddrPortFrom(host1, 53), udp: true, at: w.svc["dns"], want: true, seenAs: gateLAN},
		probe{name: "the stranger to the network behind", from: w.stranger, to: netip.AddrPortFrom(host1, 53), udp: true, at: w.svc["dns"]},
		probe{name: "the stranger to the network behind, TCP", from: w.stranger, to: netip.AddrPortFrom(host1, 22), at: w.svc["ssh"]},
		probe{name: "the network behind to the stranger", from: w.behind, to: netip.AddrPortFrom(strangerAddr, 5353), udp: true, at: w.svc["stranger"]},
	)
}

// TestKernelLabLetsOnlyAdminDevicesReachTheAdminPage: an enrolled device
// that is not in the admin-device set never reaches the admin page. A device
// put in the set does. Taking it out ends its open connection to the page
// at once, in both directions: every packet to the admin address is checked
// against the set, not only the first. Revoking an admin device ends its
// membership with it. Peers tells who is an admin and never answers a
// preshared key.
func TestKernelLabLetsOnlyAdminDevicesReachTheAdminPage(t *testing.T) {
	w := build(t, options{})
	boss, plain := w.devices[0], w.devices[1]
	w.enrol(t, boss)
	w.enrol(t, plain)
	page := netip.AddrPortFrom(admin, 443)
	if r := w.ask(netwire.Request{Verb: netwire.AddAdmin, Addr: netip.MustParseAddr("10.77.0.200")}); r.Status != netwire.NotFound {
		t.Fatalf("AddAdmin for an address no device holds: %v", r.Status)
	}
	if r := w.ask(netwire.Request{Verb: netwire.AddAdmin, Addr: boss.addr}); r.Status != netwire.OK {
		t.Fatalf("AddAdmin: %v", r.Status)
	}
	w.expect(t,
		probe{name: "the admin page from an admin device", from: boss.ns, to: page, at: w.svc["admin"], want: true, seenAs: boss.addr},
		probe{name: "the admin page from another enrolled device", from: plain.ns, to: page, at: w.svc["admin"]},
	)

	r := w.ask(netwire.Request{Verb: netwire.Peers})
	if r.Status != netwire.OK || len(r.Peers) != 2 || r.More {
		t.Fatalf("Peers: %+v", r)
	}
	for _, p := range r.Peers {
		if p.Admin != (p.Addr == boss.addr) {
			t.Errorf("Peers says %v is an admin: %v", p.Addr, p.Admin)
		}
		if p.Handshake == 0 || p.Received == 0 || !p.Endpoint.IsValid() {
			t.Errorf("Peers has no traffic for %v, which just used the tunnel: %+v", p.Addr, p)
		}
	}

	// An open connection to the page, then the device leaves the set.
	c := boss.dial(t, page)
	rd := bufio.NewReader(c)
	line := "signed in " + nonce() + "\n"
	if err := c.SetDeadline(time.Now().Add(patience)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, line); err != nil {
		t.Fatal(err)
	}
	if got, err := rd.ReadString('\n'); err != nil || got != line {
		t.Fatalf("the admin connection before removal: %q, %v", got, err)
	}
	if r := w.ask(netwire.Request{Verb: netwire.RemoveAdmin, Addr: boss.addr}); r.Status != netwire.OK {
		t.Fatalf("RemoveAdmin: %v", r.Status)
	}
	after := "after " + nonce()
	if err := c.SetDeadline(time.Now().Add(quiet)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, after+"\n")
	w.svc["admin"].push("from the page\n")
	if got, err := rd.ReadString('\n'); err == nil || !timedOut(err) {
		t.Errorf("the open admin connection still carried something: %q, %v", got, err)
	}
	if _, seen := w.svc["admin"].saw(after, 0); seen {
		t.Error("the admin page got a line after the device left the set")
	}
	w.expect(t,
		probe{name: "the admin page after removal", from: boss.ns, to: page, at: w.svc["admin"]},
		probe{name: "the pages after removal", from: boss.ns, to: netip.AddrPortFrom(pages, 443), at: w.svc["pages"], want: true},
	)

	// Back in, then revoked: the membership goes with the device, and a
	// device enrolled afresh at another address is no admin.
	if r := w.ask(netwire.Request{Verb: netwire.AddAdmin, Addr: boss.addr}); r.Status != netwire.OK {
		t.Fatalf("AddAdmin again: %v", r.Status)
	}
	w.expect(t, probe{name: "the admin page, admitted again", from: boss.ns, to: page, at: w.svc["admin"], want: true})
	if r := w.ask(netwire.Request{Verb: netwire.RemovePeer, Key: boss.key.PublicKey()}); r.Status != netwire.OK {
		t.Fatalf("revoking the admin device: %v", r.Status)
	}
	if r := w.ask(netwire.Request{Verb: netwire.Peers}); r.Status != netwire.OK || len(r.Peers) != 1 || r.Peers[0].Admin {
		t.Fatalf("Peers after revoking the admin device: %+v", r)
	}
}
