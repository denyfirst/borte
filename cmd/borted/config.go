package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/pages"
)

// config is borted's whole configuration. It comes from the command line in
// the root-owned systemd unit the installer writes; nothing borted serves
// can change it.
type config struct {
	Name     string     // the pages' name, such as gate.example.org
	Admin    netip.Addr // the gateway's address for the admin page
	Pages    netip.Addr // the gateway's address for the pages
	StateDir string     // borted's own directory: the store and the certificate
	Netd     string     // borte-netd's main socket
}

var errUsage = errors.New("usage")

// parseConfig reads the flags and refuses anything unusable here, before a
// socket or a file is touched.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borted", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var admin, pagesAddr string
	fs.StringVar(&c.Name, "name", "", "the pages' name, such as gate.example.org")
	fs.StringVar(&admin, "admin", "", "the gateway's tunnel address for the admin page")
	fs.StringVar(&pagesAddr, "pages", "", "the gateway's tunnel address for the pages")
	fs.StringVar(&c.StateDir, "state-dir", install.BortedDir, "borted's own directory")
	fs.StringVar(&c.Netd, "netd", install.MainSocket, "borte-netd's main socket")
	if err := fs.Parse(args); err != nil {
		return config{}, errUsage
	}
	if fs.NArg() != 0 {
		return config{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	if !pages.ValidName(c.Name) {
		return config{}, fmt.Errorf("%w: -name must be a DNS name in small letters, such as gate.example.org", errUsage)
	}
	var err error
	for _, a := range []struct {
		flag string
		text string
		to   *netip.Addr
	}{{"admin", admin, &c.Admin}, {"pages", pagesAddr, &c.Pages}} {
		*a.to, err = netip.ParseAddr(a.text)
		if err != nil || a.to.Zone() != "" || a.to.Is4In6() || a.to.IsUnspecified() {
			return config{}, fmt.Errorf("%w: -%s must be one of the gateway's tunnel addresses", errUsage, a.flag)
		}
	}
	if c.Admin == c.Pages {
		return config{}, fmt.Errorf("%w: the admin page needs an address of its own", errUsage)
	}
	for _, p := range []struct{ flag, path string }{{"state-dir", c.StateDir}, {"netd", c.Netd}} {
		if !path.IsAbs(p.path) || path.Clean(p.path) != p.path {
			return config{}, fmt.Errorf("%w: -%s must be an absolute, clean path", errUsage, p.flag)
		}
	}
	return c, nil
}
