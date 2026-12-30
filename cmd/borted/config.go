package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/resolver"
)

// config is borted's whole configuration. It comes from the command line in
// the root-owned systemd unit the installer writes; nothing borted serves
// can change it.
type config struct {
	Name     string       // the pages' name, such as gate.example.org
	Admin    netip.Addr   // the gateway's address for the admin page
	Pages    netip.Addr   // the gateway's address for the pages and the resolver
	Places   netip.Addr   // the gateway's address for the web places
	Block    netip.Prefix // the devices' addresses
	StateDir string       // borted's own directory: the store and the certificate
	Netd     string       // borte-netd's main socket
	Lookup   string       // borte-lookup's socket
	Root     string       // root's socket, which systemd passes; it must be at this path
	Notice   string       // borte-notice's socket, there only while root has notices on
	Log      string       // borte-log's socket, there only while root has the audit log's copy on
	Updates  string       // borte-updates' socket, asked only once an admin had the gate look for a newer release
	Certd    string       // borte-certd's socket, or "" when the pages' certificate is not from Let's Encrypt
	Proxy    string       // borte-proxy's socket, or "" when Borte opens no web places
}

// names is what the resolver answers for the gate itself.
func (c config) names() resolver.Names {
	return resolver.Names{Name: c.Name, Block: c.Block, Pages: c.Pages, Admin: c.Admin, Places: c.Places}
}

var errUsage = errors.New("usage")

// parseConfig reads the flags and refuses anything unusable here, before a
// socket or a file is touched.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borted", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var admin, pagesAddr, places, block string
	fs.StringVar(&c.Name, "name", "", "the pages' name, such as gate.example.org")
	fs.StringVar(&admin, "admin", "", "the gateway's tunnel address for the admin page")
	fs.StringVar(&pagesAddr, "pages", "", "the gateway's tunnel address for the pages and the resolver")
	fs.StringVar(&places, "places", "", "the gateway's tunnel address for the web places")
	fs.StringVar(&block, "block", "", "the devices' addresses, such as 10.77.0.0/24")
	fs.StringVar(&c.StateDir, "state-dir", install.BortedDir, "borted's own directory")
	fs.StringVar(&c.Netd, "netd", install.MainSocket, "borte-netd's main socket")
	fs.StringVar(&c.Lookup, "lookup", install.LookupSocket, "borte-lookup's socket")
	fs.StringVar(&c.Root, "root", install.RootSocket, "root's socket, which systemd passes")
	fs.StringVar(&c.Notice, "notice", install.NoticeSocket, "borte-notice's socket, there only while root has notices on")
	fs.StringVar(&c.Log, "log", install.LogSocket, "borte-log's socket, there only while root has the audit log's copy on")
	fs.StringVar(&c.Updates, "updates", install.UpdatesSocket, "borte-updates' socket, asked only once an admin had the gate look for a newer release")
	fs.StringVar(&c.Certd, "certd", "", "borte-certd's socket, when the pages' certificate comes from Let's Encrypt")
	fs.StringVar(&c.Proxy, "proxy", "", "borte-proxy's socket, when Borte opens web places; it needs -certd")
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
	}{{"admin", admin, &c.Admin}, {"pages", pagesAddr, &c.Pages}, {"places", places, &c.Places}} {
		*a.to, err = netip.ParseAddr(a.text)
		if err != nil || a.to.Zone() != "" || a.to.Is4In6() || a.to.IsUnspecified() {
			return config{}, fmt.Errorf("%w: -%s must be one of the gateway's tunnel addresses", errUsage, a.flag)
		}
	}
	if c.Admin == c.Pages || c.Places == c.Pages || c.Places == c.Admin {
		return config{}, fmt.Errorf("%w: the pages, the admin page and the web places need an address each", errUsage)
	}
	if c.Block, err = netip.ParsePrefix(block); err != nil || c.names().Check() != nil {
		return config{}, fmt.Errorf("%w: -block must be the devices' network, holding the gateway's three addresses", errUsage)
	}
	for _, p := range []struct{ flag, path string }{{"state-dir", c.StateDir}, {"netd", c.Netd}, {"lookup", c.Lookup}, {"root", c.Root}, {"notice", c.Notice}, {"log", c.Log}, {"updates", c.Updates}} {
		if !path.IsAbs(p.path) || path.Clean(p.path) != p.path {
			return config{}, fmt.Errorf("%w: -%s must be an absolute, clean path", errUsage, p.flag)
		}
	}
	sockets := []string{c.Netd, c.Lookup, c.Root, c.Notice, c.Log, c.Updates}
	for i, s := range sockets {
		if slices.Contains(sockets[:i], s) {
			return config{}, fmt.Errorf("%w: -netd, -lookup, -root, -notice, -log and -updates are six sockets", errUsage)
		}
	}
	if c.Certd != "" {
		if !path.IsAbs(c.Certd) || path.Clean(c.Certd) != c.Certd {
			return config{}, fmt.Errorf("%w: -certd must be an absolute, clean path", errUsage)
		}
		if slices.Contains(sockets, c.Certd) {
			return config{}, fmt.Errorf("%w: -certd is a socket of its own", errUsage)
		}
	}
	if c.Proxy != "" {
		if !path.IsAbs(c.Proxy) || path.Clean(c.Proxy) != c.Proxy {
			return config{}, fmt.Errorf("%w: -proxy must be an absolute, clean path", errUsage)
		}
		if c.Certd == "" || slices.Contains(append(sockets, c.Certd), c.Proxy) {
			return config{}, fmt.Errorf("%w: -proxy is a socket of its own, and needs -certd for the web places' certificate", errUsage)
		}
	}
	return c, nil
}
