package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"

	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/lookup"
	"github.com/denyfirst/borte/internal/wgconf"
	"github.com/denyfirst/borte/internal/wireguard"
)

// config is borte-netd's whole configuration. It comes from the command
// line in the root-owned systemd unit that the installer writes, never from
// anything borted can change. The ceiling comes from /etc/borte/ceiling.
type config struct {
	Interface  string
	ListenPort int
	MTU        int
	Block      netip.Prefix
	Pages      netip.Addr
	Admin      netip.Addr
	Places     netip.Addr
	StateDir   string
	BortedUID  uint32
	ProxyUID   uint32
	CertdUID   uint32
	NoticeUID  uint32
	UpdatesUID uint32
	// Resolvers are the host's, which borte-certd, borte-notice and
	// borte-updates may ask wherever they live; their other traffic goes to
	// the internet alone.
	Resolvers   resolvers
	SweepPeriod int // seconds
	// ForwardOnlyTunnel: the host forwarded nothing before Borte, so the
	// firewall drops forwarding that does not involve the tunnel.
	ForwardOnlyTunnel bool
}

var errUsage = errors.New("usage")

// resolvers collects every -resolver flag.
type resolvers []netip.AddrPort

func (r *resolvers) String() string { return fmt.Sprint(*r) }

func (r *resolvers) Set(s string) error {
	a, err := netip.ParseAddrPort(s)
	if err != nil || !lookup.ValidUpstream(a) || slices.Contains(*r, a) || len(*r) == lookup.MaxUpstreams {
		return errors.New("must be a resolver's address and port, such as 127.0.0.53:53, named once")
	}
	*r = append(*r, a)
	return nil
}

// parseConfig reads the flags. Every flag is required except the
// interface, MTU and sweep period, which have Borte's defaults; anything
// unparsable or out of range is refused here, before a socket is touched.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borte-netd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c := config{}
	var block, pages, admin, places, borted, proxy, certd, notice, updates string
	fs.StringVar(&c.Interface, "interface", wireguard.Interface, "the WireGuard interface")
	fs.IntVar(&c.ListenPort, "port", 0, "the one UDP port the internet sees")
	fs.IntVar(&c.MTU, "mtu", wgconf.MTU, "the tunnel's MTU")
	fs.StringVar(&block, "block", "", "devices' addresses, such as 10.77.0.0/24")
	fs.StringVar(&pages, "pages", "", "the gateway's address for DNS and the unlock page")
	fs.StringVar(&admin, "admin", "", "the gateway's address for the admin page")
	fs.StringVar(&places, "places", "", "the gateway's address for web places")
	fs.StringVar(&c.StateDir, "state-dir", "/var/lib/borte-netd", "borte-netd's own directory: the server key and the state")
	fs.StringVar(&borted, "borted-uid", "", "borted's UID, the only peer of the main socket")
	fs.StringVar(&proxy, "proxy-uid", "", "borte-proxy's UID, the only peer of the question socket")
	fs.StringVar(&certd, "certd-uid", "", "borte-certd's UID, which may reach only HTTPS and DNS on the internet")
	fs.StringVar(&notice, "notice-uid", "", "borte-notice's UID, which may reach only HTTPS and mail servers on the internet")
	fs.StringVar(&updates, "updates-uid", "", "borte-updates' UID, which may reach only HTTPS on the internet")
	fs.Var(&c.Resolvers, "resolver", fmt.Sprintf("a resolver borte-certd, borte-notice and borte-updates may ask wherever it lives; up to %d", lookup.MaxUpstreams))
	fs.IntVar(&c.SweepPeriod, "sweep", 1, "seconds between sweeps of what has expired")
	fs.BoolVar(&c.ForwardOnlyTunnel, "forward-only-tunnel", false, "drop forwarded packets that neither come from nor go to the tunnel")
	if err := fs.Parse(args); err != nil {
		return config{}, errUsage
	}
	if fs.NArg() != 0 {
		return config{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	var err error
	if c.Block, err = netip.ParsePrefix(block); err != nil || c.Block.Masked() != c.Block {
		return config{}, fmt.Errorf("%w: -block must be a canonical network", errUsage)
	}
	for _, a := range []struct {
		name string
		text string
		to   *netip.Addr
	}{{"pages", pages, &c.Pages}, {"admin", admin, &c.Admin}, {"places", places, &c.Places}} {
		if *a.to, err = netip.ParseAddr(a.text); err != nil || a.to.Zone() != "" {
			return config{}, fmt.Errorf("%w: -%s must be an address", errUsage, a.name)
		}
	}
	for _, u := range []struct {
		name string
		text string
		to   *uint32
	}{{"borted-uid", borted, &c.BortedUID}, {"proxy-uid", proxy, &c.ProxyUID}, {"certd-uid", certd, &c.CertdUID},
		{"notice-uid", notice, &c.NoticeUID}, {"updates-uid", updates, &c.UpdatesUID}} {
		n, err := strconv.ParseUint(u.text, 10, 32)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != u.text {
			return config{}, fmt.Errorf("%w: -%s must be a UID other than root", errUsage, u.name)
		}
		*u.to = uint32(n) // #nosec G115 -- ParseUint with bit size 32 bounds n.
	}
	if !firewall.Apart(c.BortedUID, c.ProxyUID, c.CertdUID, c.NoticeUID, c.UpdatesUID) {
		return config{}, fmt.Errorf("%w: borted, borte-proxy, borte-certd, borte-notice and borte-updates must be five users", errUsage)
	}
	if c.SweepPeriod < 1 || c.SweepPeriod > 60 {
		return config{}, fmt.Errorf("%w: -sweep must be 1 to 60 seconds", errUsage)
	}
	return c, nil
}
