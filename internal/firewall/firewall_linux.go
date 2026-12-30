//go:build linux

package firewall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/inside"
	"github.com/denyfirst/borte/internal/netd"
)

// Registers: reg1 holds up to 16 bytes for single matches; concatenations
// start at the first 32-bit register, as nft itself lays them out.
const (
	reg1  = 1
	reg32 = 8
)

// Firewall keeps the `inet borte` table. It implements the firewall half
// of netd.Applier; WireGuard changes are another layer's.
type Firewall struct {
	mu    sync.Mutex
	conn  *nftables.Conn
	cfg   Config
	now   func() time.Time
	table *nftables.Table
	sets  map[string]*nftables.Set
	// refused is the chain that ends a refused TCP connection. It is empty,
	// so refused packets are dropped without a word, until ends.
	refused *nftables.Chain
	ends    bool
	// handle tells the table New made from any later one of its name.
	handle uint64
}

// New replaces any `inet borte` table with a fresh one in one atomic
// transaction, so the kernel never holds half a ruleset.
func New(cfg Config, now func() time.Time) (*Firewall, error) {
	if err := cfg.check(); err != nil || now == nil {
		return nil, ErrConfig
	}
	conn, err := nftables.New(nftables.AsLasting(), nftables.WithSockOptions(room))
	if err != nil {
		return nil, err
	}
	f := &Firewall{conn: conn, cfg: cfg, now: now}
	if err := f.install(); err != nil {
		_ = conn.CloseLasting()
		return nil, err
	}
	return f, nil
}

// room gives a connection to the kernel room for the largest transaction and
// for its answers. The kernel takes a transaction whole or not at all, and
// answers every message in it before the first answer is read; what does not
// fit is lost. A new connection has room for about 270 answers, and a gate
// that starts brings back every grant of every device at once. The room is a
// limit, not memory set aside: the largest state borte-netd reads
// (netd.MaxSnapshot) stays below it.
func room(c *netlink.Conn) error {
	const most = 256 << 20
	return errors.Join(c.SetReadBuffer(most), c.SetWriteBuffer(most))
}

// Close ends the netlink connection. The table stays: grants keep their
// kernel timeouts whether or not borte-netd runs.
func (f *Firewall) Close() error { return f.conn.CloseLasting() }

func (f *Firewall) v4() bool { return f.cfg.Block.Addr().Is4() }

func (f *Firewall) install() error {
	tables, err := f.conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	f.table = &nftables.Table{Name: TableName, Family: nftables.TableFamilyINet}
	for _, t := range tables {
		if t.Name == TableName {
			f.conn.DelTable(f.table)
		}
	}
	f.conn.AddTable(f.table)

	addr := nftables.TypeIPAddr
	if !f.v4() {
		addr = nftables.TypeIP6Addr
	}
	grantType := nftables.MustConcatSetType(addr, nftables.TypeInetProto, addr, nftables.TypeInetService)
	f.sets = map[string]*nftables.Set{
		setGrants:    {Name: setGrants, KeyType: grantType, Interval: true, Concatenation: true, HasTimeout: true},
		setLocked:    {Name: setLocked, KeyType: grantType, Interval: true, Concatenation: true, HasTimeout: true},
		setUnlocked:  {Name: setUnlocked, KeyType: addr, HasTimeout: true},
		setAdmins:    {Name: setAdmins, KeyType: addr, HasTimeout: true},
		setBackends4: {Name: setBackends4, KeyType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService), Concatenation: true},
		setBackends6: {Name: setBackends6, KeyType: nftables.MustConcatSetType(nftables.TypeIP6Addr, nftables.TypeInetService), Concatenation: true},
		setLooks4:    {Name: setLooks4, KeyType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService), Concatenation: true, HasTimeout: true},
		setLooks6:    {Name: setLooks6, KeyType: nftables.MustConcatSetType(nftables.TypeIP6Addr, nftables.TypeInetService), Concatenation: true, HasTimeout: true},
	}
	for _, name := range []string{setGrants, setLocked, setUnlocked, setAdmins, setBackends4, setBackends6, setLooks4, setLooks6} {
		s := f.sets[name]
		s.Table = f.table
		if err := f.conn.AddSet(s, nil); err != nil {
			return err
		}
	}

	accept, drop := &expr.Verdict{Kind: expr.VerdictAccept}, &expr.Verdict{Kind: expr.VerdictDrop}
	policy := nftables.ChainPolicyAccept
	chain := func(name string, hook *nftables.ChainHook, prio *nftables.ChainPriority, kind nftables.ChainType) *nftables.Chain {
		return f.conn.AddChain(&nftables.Chain{Name: name, Table: f.table, Hooknum: hook, Priority: prio, Type: kind, Policy: &policy})
	}
	rule := func(c *nftables.Chain, parts ...[]expr.Any) {
		var exprs []expr.Any
		for _, p := range parts {
			exprs = append(exprs, p...)
		}
		f.conn.AddRule(&nftables.Rule{Table: f.table, Chain: c, Exprs: exprs})
	}
	v := func(e expr.Any) []expr.Any { return []expr.Any{e} }
	wg := f.cfg.Interface
	tcp, udp := byte(ceiling.TCP), byte(ceiling.UDP)

	f.refused = f.conn.AddChain(&nftables.Chain{Name: "refused", Table: f.table})
	refused := &expr.Verdict{Kind: expr.VerdictJump, Chain: f.refused.Name}

	fwd := chain(chainForward, nftables.ChainHookForward, nftables.ChainPriorityRef(-10), nftables.ChainTypeFilter)
	rule(fwd, iif(wg, false), f.family(), f.inBlock(true), v(drop)) // a tunnel address from elsewhere
	rule(fwd, iif(wg, true), oif(wg, true), v(drop))                // device to device
	rule(fwd, iif(wg, true), f.family(), l4(tcp), syn(), f.fits())
	rule(fwd, oif(wg, true), f.family(), l4(tcp), syn(), f.fits())
	rule(fwd, iif(wg, true), f.family(), f.grantKey(), f.lookup(setGrants, reg32), v(accept))
	rule(fwd, iif(wg, true), f.family(), f.loadAddr(true, reg1), f.lookup(setUnlocked, reg1), f.grantKey(), f.lookup(setLocked, reg32), v(accept))
	rule(fwd, iif(wg, true), v(refused))
	rule(fwd, iif(wg, true), v(drop))
	// A reply is held to the same grants as what it answers, so access that
	// ends, by a change or by its kernel timeout, ends in both directions.
	// Only a connection's own packets are told; anything else sent to a
	// device is dropped without a word.
	rule(fwd, oif(wg, true), ctState(expr.CtStateBitRELATED), v(accept))
	rule(fwd, oif(wg, true), ctState(expr.CtStateBitESTABLISHED), f.family(), f.replyKey(), f.lookup(setGrants, reg32), v(accept))
	rule(fwd, oif(wg, true), ctState(expr.CtStateBitESTABLISHED), f.family(), f.loadAddr(false, reg1), f.lookup(setUnlocked, reg1), f.replyKey(), f.lookup(setLocked, reg32), v(accept))
	rule(fwd, oif(wg, true), ctState(expr.CtStateBitESTABLISHED), v(refused))
	rule(fwd, oif(wg, true), v(drop))
	if f.cfg.ForwardOnlyTunnel {
		rule(fwd, f.family(), v(drop)) // neither from nor to the tunnel: the host routed none of it before Borte
	}

	in := chain(chainInput, nftables.ChainHookInput, nftables.ChainPriorityRef(-10), nftables.ChainTypeFilter)
	rule(in, iif(wg, false), f.family(), f.inBlock(false), v(drop)) // the tunnel's listeners only through wg0
	rule(in, iif(wg, false), f.family(), f.inBlock(true), v(drop))  // a tunnel address from elsewhere
	rule(in, iif(wg, true), ctState(expr.CtStateBitRELATED), v(accept))
	rule(in, iif(wg, true), f.family(), f.addrIs(false, f.cfg.Pages), l4(udp), dport(53), v(accept))
	rule(in, iif(wg, true), f.family(), f.addrIs(false, f.cfg.Pages), l4(tcp), dport(53), v(accept))
	rule(in, iif(wg, true), f.family(), f.addrIs(false, f.cfg.Pages), l4(tcp), dport(443), v(accept))
	rule(in, iif(wg, true), f.family(), f.addrIs(false, f.cfg.Places), l4(tcp), dport(443), v(accept))
	rule(in, iif(wg, true), f.family(), f.addrIs(false, f.cfg.Places), l4(tcp), dport(80), v(accept))
	rule(in, iif(wg, true), f.family(), f.addrIs(false, f.cfg.Admin), l4(tcp), dport(443), f.loadAddr(true, reg1), f.lookup(setAdmins, reg1), v(accept))
	rule(in, iif(wg, true), v(drop))

	out := chain("output", nftables.ChainHookOutput, nftables.ChainPriorityRef(-10), nftables.ChainTypeFilter)
	// The admin page answers admin devices only, in this direction too: a
	// device taken out of the set gets nothing more from an open connection.
	rule(out, oif(wg, true), f.family(), f.addrIs(true, f.cfg.Admin), l4(tcp), sport(443), f.loadAddr(false, reg1), f.lookup(setAdmins, reg1), v(accept))
	rule(out, oif(wg, true), f.family(), f.addrIs(true, f.cfg.Admin), v(drop))
	rule(out, skuid(f.cfg.ProxyUID), localDest(), v(drop)) // the gateway's own addresses, every one of them
	rule(out, skuid(f.cfg.ProxyUID), ctState(expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), v(accept))
	rule(out, skuid(f.cfg.ProxyUID), nfproto(unix.NFPROTO_IPV4), l4(tcp), backendKey4(), f.lookup(setBackends4, reg32), v(accept))
	rule(out, skuid(f.cfg.ProxyUID), nfproto(unix.NFPROTO_IPV6), l4(tcp), backendKey6(), f.lookup(setBackends6, reg32), v(accept))
	rule(out, skuid(f.cfg.ProxyUID), nfproto(unix.NFPROTO_IPV4), l4(tcp), backendKey4(), f.lookup(setLooks4, reg32), v(accept))
	rule(out, skuid(f.cfg.ProxyUID), nfproto(unix.NFPROTO_IPV6), l4(tcp), backendKey6(), f.lookup(setLooks6, reg32), v(accept))
	rule(out, skuid(f.cfg.ProxyUID), v(drop))
	// borte-certd, borte-notice and borte-updates reach the internet on a few
	// ports each, and nothing inside. borte-certd asks the name servers of the
	// zone it writes in too; the other two ask the host's resolvers alone.
	for _, u := range []struct {
		uid      uint32
		tcp, udp []uint16
	}{
		{f.cfg.CertdUID, []uint16{443, 53}, []uint16{53}},
		{f.cfg.NoticeUID, []uint16{443, 465, 587}, nil},
		{f.cfg.UpdatesUID, []uint16{443}, nil},
	} {
		// The resolvers come first: the host's own may live on the gateway
		// itself, as systemd-resolved's stub does, or inside.
		for _, r := range f.cfg.Resolvers {
			rule(out, skuid(u.uid), destIn(netip.PrefixFrom(r.Addr(), r.Addr().BitLen())), l4(udp), dport(r.Port()), v(accept))
			rule(out, skuid(u.uid), destIn(netip.PrefixFrom(r.Addr(), r.Addr().BitLen())), l4(tcp), dport(r.Port()), v(accept))
		}
		rule(out, skuid(u.uid), localDest(), v(drop)) // the gateway's own addresses, every one of them
		for _, p := range inside.Networks() {
			rule(out, skuid(u.uid), destIn(p), v(drop))
		}
		rule(out, skuid(u.uid), f.family(), f.inBlock(false), v(drop)) // devices
		if f.v4() {
			rule(out, skuid(u.uid), destIn(inside.NAT64(f.cfg.Block)), v(drop)) // devices, through a NAT64 gateway
		}
		// No rule for replies: every packet of its own connections goes to
		// one of these ports, or to a resolver's, and so leaves by these.
		for _, p := range u.tcp {
			rule(out, skuid(u.uid), l4(tcp), dport(p), v(accept))
		}
		for _, p := range u.udp {
			rule(out, skuid(u.uid), l4(udp), dport(p), v(accept))
		}
		rule(out, skuid(u.uid), v(drop))
	}

	post := chain("postrouting", nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource, nftables.ChainTypeNAT)
	rule(post, oif(wg, false), f.family(), f.inBlock(true), v(&expr.Masq{}))

	if err := f.conn.Flush(); err != nil {
		return err
	}
	f.handle, err = handleOfTable()
	return err
}

func meta(key expr.MetaKey, reg uint32) *expr.Meta { return &expr.Meta{Key: key, Register: reg} }

func cmp(op expr.CmpOp, reg uint32, data []byte) *expr.Cmp {
	return &expr.Cmp{Op: op, Register: reg, Data: data}
}

func iif(name string, is bool) []expr.Any {
	op := expr.CmpOpEq
	if !is {
		op = expr.CmpOpNeq
	}
	return []expr.Any{meta(expr.MetaKeyIIFNAME, reg1), cmp(op, reg1, ifname(name))}
}

func oif(name string, is bool) []expr.Any {
	op := expr.CmpOpEq
	if !is {
		op = expr.CmpOpNeq
	}
	return []expr.Any{meta(expr.MetaKeyOIFNAME, reg1), cmp(op, reg1, ifname(name))}
}

func nfproto(p byte) []expr.Any {
	return []expr.Any{meta(expr.MetaKeyNFPROTO, reg1), cmp(expr.CmpOpEq, reg1, []byte{p})}
}

// family matches the tunnel's address family. Every rule that reads an
// address starts with it, so an IPv6 header is never read as IPv4.
func (f *Firewall) family() []expr.Any {
	if f.v4() {
		return nfproto(unix.NFPROTO_IPV4)
	}
	return nfproto(unix.NFPROTO_IPV6)
}

func l4(p byte) []expr.Any {
	return []expr.Any{meta(expr.MetaKeyL4PROTO, reg1), cmp(expr.CmpOpEq, reg1, []byte{p})}
}

func sport(p uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
		cmp(expr.CmpOpEq, reg1, binary.BigEndian.AppendUint16(nil, p)),
	}
}

func dport(p uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		cmp(expr.CmpOpEq, reg1, binary.BigEndian.AppendUint16(nil, p)),
	}
}

// syn matches the first packet of a TCP connection, and the one answering it.
func syn() []expr.Any {
	const flags, synSet = 13, 0x02 // where TCP's flags are, and the one for SYN
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: flags, Len: 1},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 1, Mask: []byte{synSet}, Xor: []byte{0}},
		cmp(expr.CmpOpNeq, reg1, []byte{0}),
	}
}

// fits lowers the largest segment the sender of such a packet asks for to
// what one of the tunnel's packets holds. The kernel never raises it. Without
// this a device with larger packets, added before they were made smaller or
// typed in without the size, sends some no narrow network carries; and the
// machine it talks to must be told of every one the tunnel does not take.
func (f *Firewall) fits() []expr.Any {
	headers := 40 // IP and TCP
	if !f.v4() {
		headers = 60
	}
	const maxseg = 2 // TCP's option: its kind, its length, the size
	return []expr.Any{
		&expr.Immediate{Register: reg1, Data: port(uint16(f.cfg.MTU - headers))}, // #nosec G115 -- check bounds it to 1280..9000.
		&expr.Exthdr{SourceRegister: reg1, Op: expr.ExthdrOpTcpopt, Type: maxseg, Offset: 2, Len: 2},
	}
}

func (f *Firewall) addrSpan() (src, dst, size uint32) {
	if f.v4() {
		return 12, 16, 4
	}
	return 8, 24, 16
}

func (f *Firewall) loadAddr(source bool, reg uint32) []expr.Any {
	src, dst, size := f.addrSpan()
	offset := dst
	if source {
		offset = src
	}
	return []expr.Any{&expr.Payload{DestRegister: reg, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: size}}
}

func (f *Firewall) addrIs(source bool, a netip.Addr) []expr.Any {
	return append(f.loadAddr(source, reg1), cmp(expr.CmpOpEq, reg1, a.AsSlice()))
}

// inBlock matches an address inside the tunnel block.
func (f *Firewall) inBlock(source bool) []expr.Any {
	b := f.cfg.Block
	mask := prefixMask(b)
	return append(f.loadAddr(source, reg1),
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: uint32(len(mask)), Mask: mask, Xor: make([]byte, len(mask))}, // #nosec G115 -- 4 or 16.
		cmp(expr.CmpOpEq, reg1, b.Addr().AsSlice()))
}

// destIn matches a destination inside p, in p's own family only, so an
// address of the other family is never read as this one.
func destIn(p netip.Prefix) []expr.Any {
	family, offset := byte(unix.NFPROTO_IPV4), uint32(16)
	if p.Addr().Is6() {
		family, offset = unix.NFPROTO_IPV6, 24
	}
	mask := prefixMask(p)
	size := uint32(len(mask)) // #nosec G115 -- 4 or 16.
	return append(nfproto(family),
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: size},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: size, Mask: mask, Xor: make([]byte, size)},
		cmp(expr.CmpOpEq, reg1, p.Masked().Addr().AsSlice()))
}

// grantKey loads source . l4proto . destination . destination port into
// consecutive 32-bit registers, the layout grantKeys encodes.
func (f *Firewall) grantKey() []expr.Any { return f.key(true) }

// replyKey is the grantKey of what a packet to a device answers: the device
// is its destination, and the port the grant names is its source port.
func (f *Firewall) replyKey() []expr.Any { return f.key(false) }

func (f *Firewall) key(fromDevice bool) []expr.Any {
	_, _, size := f.addrSpan()
	regs := size / 4
	port := uint32(0) // the source port
	if fromDevice {
		port = 2 // the destination port
	}
	device := f.loadAddr(fromDevice, reg32)
	place := f.loadAddr(!fromDevice, reg32+regs+1)
	return append(append(device, meta(expr.MetaKeyL4PROTO, reg32+regs)), append(place,
		&expr.Payload{DestRegister: reg32 + 2*regs + 1, Base: expr.PayloadBaseTransportHeader, Offset: port, Len: 2})...)
}

func backendKey4() []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg32, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Payload{DestRegister: reg32 + 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
	}
}

func backendKey6() []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg32, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16},
		&expr.Payload{DestRegister: reg32 + 4, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
	}
}

func (f *Firewall) lookup(set string, reg uint32) []expr.Any {
	s := f.sets[set]
	return []expr.Any{&expr.Lookup{SourceRegister: reg, SetName: s.Name, SetID: s.ID}}
}

func ctState(bits uint32) []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: reg1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(bits), Xor: make([]byte, 4)},
		cmp(expr.CmpOpNeq, reg1, make([]byte, 4)),
	}
}

func skuid(uid uint32) []expr.Any {
	return []expr.Any{meta(expr.MetaKeySKUID, reg1), cmp(expr.CmpOpEq, reg1, binaryutil.NativeEndian.PutUint32(uid))}
}

// localDest matches any address of the gateway itself, whatever its
// interfaces: fib's verdict on the destination's address type.
func localDest() []expr.Any {
	return []expr.Any{
		&expr.Fib{Register: reg1, ResultADDRTYPE: true, FlagDADDR: true},
		cmp(expr.CmpOpEq, reg1, binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)),
	}
}

// Apply makes the firewall's part of the changes in one transaction.
// Elements whose kernel timeout already ended are gone, and deleting a
// missing element fails the whole transaction, so deletions are checked
// against the kernel first; if an element expires between that check and
// the commit, the transaction is built once more. After a failure answers may
// still wait on the connection, and the next transaction would take them for
// its own: a refused one would pass for done. So the connection ends there,
// and every later transaction has one to itself.
func (f *Firewall) Apply(changes []netd.Change) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.applyOnce(changes)
	if err != nil {
		_ = f.conn.CloseLasting()
		err = f.applyOnce(changes)
	}
	return err
}

type element struct {
	set     string
	el      nftables.SetElement
	removal bool
}

func (f *Firewall) applyOnce(changes []netd.Change) error {
	var batch []element
	ends := f.ends
	for _, c := range changes {
		switch c.Op {
		case netd.OpAllow, netd.OpDisallow:
			set := setGrants
			if c.NeedsUnlock {
				set = setLocked
			}
			if c.Addr.Is4() != f.v4() || c.Network.Addr().Is4() != f.v4() {
				return fmt.Errorf("firewall: a grant of the other address family")
			}
			for _, p := range c.Ports {
				key, end := grantKeys(c.Addr, c.Proto, c.Network, p)
				batch = append(batch, element{set, nftables.SetElement{Key: key, KeyEnd: end, Timeout: f.timeout(c.Until)}, c.Op == netd.OpDisallow})
			}
		case netd.OpAdmit, netd.OpUnadmit:
			batch = append(batch, element{setAdmins, nftables.SetElement{Key: c.Addr.AsSlice(), Timeout: f.timeout(c.Until)}, c.Op == netd.OpUnadmit})
		case netd.OpUnlock, netd.OpLock:
			batch = append(batch, element{setUnlocked, nftables.SetElement{Key: c.Addr.AsSlice(), Timeout: f.timeout(c.Until)}, c.Op == netd.OpLock})
		case netd.OpAllowBackend, netd.OpDisallowBackend:
			set := setBackends4
			if c.Backend.Addr().Is6() {
				set = setBackends6
			}
			batch = append(batch, element{set, nftables.SetElement{Key: backendKey(c.Backend)}, c.Op == netd.OpDisallowBackend})
		case netd.OpAllowLook:
			set := setLooks4
			if c.Backend.Addr().Is6() {
				set = setLooks6
			}
			// The kernel keeps an open element's timeout, so a look at an
			// address still open replaces its element.
			key := backendKey(c.Backend)
			batch = append(batch, element{set, nftables.SetElement{Key: key}, true},
				element{set, nftables.SetElement{Key: key, Timeout: f.timeout(c.Until)}, false})
		case netd.OpEndRefused:
			ends = true
		case netd.OpAddPeer, netd.OpRemovePeer, netd.OpDropConnections:
			// WireGuard and conntrack: not this layer.
		default:
			return fmt.Errorf("firewall: unknown change %d", c.Op)
		}
	}
	present := map[string][]nftables.SetElement{}
	for _, b := range batch {
		if _, read := present[b.set]; b.removal && !read {
			els, err := f.conn.GetSetElements(f.sets[b.set])
			if err != nil {
				return err
			}
			present[b.set] = els
		}
	}
	for _, b := range batch {
		s := f.sets[b.set]
		if !b.removal {
			if err := f.conn.SetAddElements(s, []nftables.SetElement{{Key: b.el.Key, KeyEnd: b.el.KeyEnd, Timeout: b.el.Timeout}}); err != nil {
				return err
			}
			continue
		}
		if !contains(present[b.set], b.el) {
			continue // already gone: its timeout ended, or it never reached the kernel
		}
		if err := f.conn.SetDeleteElements(s, []nftables.SetElement{{Key: b.el.Key, KeyEnd: b.el.KeyEnd}}); err != nil {
			return err
		}
	}
	if ends && !f.ends {
		// A reset answers the sender in the other side's name, so each side
		// learns that the connection is over as soon as it sends anything.
		f.conn.AddRule(&nftables.Rule{Table: f.table, Chain: f.refused,
			Exprs: append(l4(byte(ceiling.TCP)), &expr.Reject{Type: unix.NFT_REJECT_TCP_RST})})
	}
	if err := f.conn.Flush(); err != nil {
		return err
	}
	f.ends = ends
	return nil
}

func contains(els []nftables.SetElement, want nftables.SetElement) bool {
	for _, e := range els {
		if bytes.Equal(e.Key, want.Key) && (len(want.KeyEnd) == 0 || bytes.Equal(e.KeyEnd, want.KeyEnd)) {
			return true
		}
	}
	return false
}

// timeout turns an end time into a kernel timeout. No end means none; an
// end that has already come is given one second, the shortest the engine
// can have meant, so nothing is ever added without a limit by mistake.
func (f *Firewall) timeout(until int64) time.Duration {
	if until == 0 {
		return 0
	}
	return max(time.Unix(until, 0).Sub(f.now()), time.Second)
}

// RotateServerKey is WireGuard's; the firewall has no key.
func (f *Firewall) RotateServerKey() ([32]byte, error) {
	return [32]byte{}, errors.New("firewall: the server key belongs to the WireGuard layer")
}

// Remove takes the `inet borte` table out of the kernel, as a server without
// Borte has none. The server's other tables stay. With no such table it does
// nothing.
func Remove() error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	for _, t := range tables {
		if t.Name == TableName {
			conn.DelTable(t)
			return conn.Flush()
		}
	}
	return nil
}
