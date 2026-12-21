package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path"
	"strconv"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/install"
)

// config is borte-proxy's whole configuration. It comes from the command
// line in the root-owned systemd unit the installer writes; the web places
// come from borted.
type config struct {
	BortedUID uint32     // the only user on the socket borted asks on
	Name      string     // the pages' name; every web place is one label under it
	Places    netip.Addr // the web places' address in the tunnel
	Borted    string     // the socket borted asks on
	Netd      string     // borte-netd's socket for borte-proxy's question
	Certd     string     // borte-certd's socket for the wildcard's orders
	StateDir  string     // borte-proxy's own directory: the wildcard and its key
}

var errUsage = errors.New("usage")

// parseConfig reads the flags and refuses anything unusable.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borte-proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var borted, places string
	fs.StringVar(&borted, "borted-uid", "", "borted's UID, the only user that may send the web places, look and order")
	fs.StringVar(&c.Name, "name", "", "the pages' name; every web place is one label under it")
	fs.StringVar(&places, "places", "", "the web places' address in the tunnel")
	fs.StringVar(&c.Borted, "borted", install.ProxySocket, "the socket borted asks on")
	fs.StringVar(&c.Netd, "netd", install.QuestionSock, "borte-netd's socket for borte-proxy's question")
	fs.StringVar(&c.Certd, "certd", install.CertdPlacesSocket, "borte-certd's socket for the web places' certificate")
	fs.StringVar(&c.StateDir, "state-dir", install.ProxyDir, "borte-proxy's own directory")
	if err := fs.Parse(args); err != nil {
		return config{}, errUsage
	}
	if fs.NArg() != 0 {
		return config{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	uid, err := strconv.ParseUint(borted, 10, 32)
	if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != borted {
		return config{}, fmt.Errorf("%w: -borted-uid must be borted's UID, never 0", errUsage)
	}
	c.BortedUID = uint32(uid)
	if !hostname.Valid(c.Name) {
		return config{}, fmt.Errorf("%w: -name must be the pages' name", errUsage)
	}
	c.Places, err = netip.ParseAddr(places)
	if err != nil || c.Places.Zone() != "" || c.Places.Is4In6() || c.Places.IsUnspecified() {
		return config{}, fmt.Errorf("%w: -places must be one of the gateway's tunnel addresses", errUsage)
	}
	for _, p := range []struct{ flag, path string }{{"borted", c.Borted}, {"netd", c.Netd}, {"certd", c.Certd}, {"state-dir", c.StateDir}} {
		if !path.IsAbs(p.path) || path.Clean(p.path) != p.path {
			return config{}, fmt.Errorf("%w: -%s must be an absolute, clean path", errUsage, p.flag)
		}
	}
	if c.Borted == c.Netd || c.Borted == c.Certd || c.Netd == c.Certd {
		return config{}, fmt.Errorf("%w: -borted, -netd and -certd are three sockets", errUsage)
	}
	return c, nil
}
