package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/lookup"
)

// config is borte-certd's whole configuration. It comes from the command
// line in the root-owned systemd unit the installer writes.
type config struct {
	BortedUID uint32           // the only user on borted's socket, which orders the pages' certificate
	ProxyUID  uint32           // the only user on borte-proxy's, which orders the web places'
	Name      string           // the pages' name; every order is for it or the wildcard under it
	Directory string           // the CA's directory
	Resolvers []netip.AddrPort // the host's resolvers
	DeSEC     string           // deSEC's API
	// LabRoots is a file of CA certificates that replaces the system's,
	// for a lab with Pebble and a fake deSEC; "" in every installation.
	LabRoots string
	StateDir string // borte-certd's own directory: the account key, the journal, the book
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

// parseConfig reads the flags and refuses anything unusable.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borte-certd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var borted, proxy string
	var rs resolvers
	fs.StringVar(&borted, "borted-uid", "", "borted's UID, the only user that may order the pages' certificate")
	fs.StringVar(&proxy, "proxy-uid", "", "borte-proxy's UID, the only user that may order the web places' certificate")
	fs.StringVar(&c.Name, "name", "", "the pages' name; every order is for it or the wildcard under it")
	fs.StringVar(&c.Directory, "directory", "", "the CA's ACME directory, such as Let's Encrypt's")
	fs.Var(&rs, "resolver", fmt.Sprintf("a resolver's address and port; up to %d, asked in order", lookup.MaxUpstreams))
	fs.StringVar(&c.DeSEC, "desec", desec.Endpoint, "deSEC's API")
	fs.StringVar(&c.LabRoots, "lab-roots", "", "for a lab only: a file of CA certificates that replaces the system's")
	fs.StringVar(&c.StateDir, "state-dir", "/var/lib/borte-certd", "borte-certd's own directory")
	if err := fs.Parse(args); err != nil {
		return config{}, errUsage
	}
	if fs.NArg() != 0 {
		return config{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	for _, u := range []struct {
		flag, value string
		into        *uint32
	}{{"borted-uid", borted, &c.BortedUID}, {"proxy-uid", proxy, &c.ProxyUID}} {
		n, err := strconv.ParseUint(u.value, 10, 32)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != u.value {
			return config{}, fmt.Errorf("%w: -%s must be that user's UID, never 0", errUsage, u.flag)
		}
		*u.into = uint32(n)
	}
	c.Resolvers = rs
	switch {
	case c.BortedUID == c.ProxyUID:
		return config{}, fmt.Errorf("%w: borted and borte-proxy must be two users", errUsage)
	case !hostname.Valid(c.Name):
		return config{}, fmt.Errorf("%w: -name must be the pages' name", errUsage)
	case !issuer.ValidAddress(c.Directory):
		return config{}, fmt.Errorf("%w: -directory must be an HTTPS address", errUsage)
	case len(c.Resolvers) == 0:
		return config{}, fmt.Errorf("%w: name at least one -resolver", errUsage)
	case !validAPI(c.DeSEC):
		return config{}, fmt.Errorf("%w: -desec must be an HTTPS address ending in a slash", errUsage)
	case c.LabRoots != "" && !clean(c.LabRoots), !clean(c.StateDir):
		return config{}, fmt.Errorf("%w: -lab-roots and -state-dir must be absolute, clean paths", errUsage)
	}
	return c, nil
}

// validAPI reports whether s can be deSEC's API: an HTTPS address that
// ends in a slash, with nothing after its path.
func validAPI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && issuer.ValidAddress(s) && strings.HasSuffix(u.Path, "/") && u.RawQuery == "" && !u.ForceQuery
}

// clean reports whether p is an absolute, clean Linux path.
func clean(p string) bool { return path.IsAbs(p) && path.Clean(p) == p }
