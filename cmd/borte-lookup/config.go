package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"

	"github.com/denyfirst/borte/internal/lookup"
)

// config is borte-lookup's whole configuration. It comes from the command
// line in the root-owned systemd unit the installer writes.
type config struct {
	BortedUID uint32           // the only user that may ask
	Upstreams []netip.AddrPort // the host's resolvers, asked in order
}

var errUsage = errors.New("usage")

// upstreams collects every -upstream flag.
type upstreams []netip.AddrPort

func (u *upstreams) String() string { return fmt.Sprint(*u) }

func (u *upstreams) Set(s string) error {
	a, err := netip.ParseAddrPort(s)
	if err != nil || !lookup.ValidUpstream(a) || slices.Contains(*u, a) || len(*u) == lookup.MaxUpstreams {
		return errors.New("must be a resolver's address and port, such as 127.0.0.53:53, named once")
	}
	*u = append(*u, a)
	return nil
}

// parseConfig reads the flags and refuses anything unusable.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borte-lookup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var uid string
	var ups upstreams
	fs.StringVar(&uid, "borted-uid", "", "borted's UID, the only user that may ask")
	fs.Var(&ups, "upstream", fmt.Sprintf("a resolver's address and port; up to %d, asked in order", lookup.MaxUpstreams))
	if err := fs.Parse(args); err != nil {
		return config{}, errUsage
	}
	if fs.NArg() != 0 {
		return config{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	n, err := strconv.ParseUint(uid, 10, 32)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != uid {
		return config{}, fmt.Errorf("%w: -borted-uid must be borted's UID, never 0", errUsage)
	}
	if len(ups) == 0 {
		return config{}, fmt.Errorf("%w: name at least one -upstream", errUsage)
	}
	return config{BortedUID: uint32(n), Upstreams: ups}, nil
}
