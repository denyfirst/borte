// Package wireguard drives the kernel's WireGuard interface for borte-netd:
// the interface and its tunnel addresses, peers and their preshared keys,
// the server's key, and the conntrack entries of a revoked device.
//
// Everything goes over netlink (rtnetlink, WireGuard's generic netlink and
// ctnetlink); no wg, wg-quick or ip command runs and no configuration file is
// written. The server's private key lives in one file in borte-netd's own
// directory, readable by borte-netd alone, and is never handed to borted.
package wireguard

import (
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strings"
)

// Config is the interface borte-netd keeps.
type Config struct {
	Interface  string       // "wg0"
	ListenPort int          // the one UDP port the internet sees
	MTU        int          // 1420 suits IPv4 and IPv6 underlay
	Block      netip.Prefix // devices' addresses
	Addresses  []netip.Addr // the gateway's own tunnel addresses; the first carries the block's route
	KeyDir     string       // borte-netd's own directory for the server key
}

// ErrConfig is returned for a configuration Open refuses.
var ErrConfig = errors.New("invalid WireGuard configuration")

func (c Config) check() error {
	b := c.Block
	if !plainName(c.Interface) || c.ListenPort < 1 || c.ListenPort > 65535 || c.MTU < 1280 || c.MTU > 9000 ||
		!b.IsValid() || b.Masked() != b || b.Addr().Is4In6() || len(c.Addresses) == 0 ||
		!path.IsAbs(c.KeyDir) || path.Clean(c.KeyDir) != c.KeyDir {
		return ErrConfig
	}
	for i, a := range c.Addresses {
		if !b.Contains(a) || a == b.Addr() || slices.Contains(c.Addresses[:i], a) {
			return ErrConfig
		}
	}
	return nil
}

// plainName is an interface name the kernel takes as it is: 1 to 15
// printable characters, no space or slash.
func plainName(name string) bool {
	if name == "" || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' || r == '/' || r == ':' })
}

var (
	errKeyDir  = errors.New("the key directory must be borte-netd's own, with mode 0700 or less")
	errKeyFile = errors.New("the server key must be a regular file owned by borte-netd, mode 0600 or less")
)

// checkKeyDir holds the key's directory to its owner alone: a real
// directory, owned by owner, with no group or other permission at all.
func checkKeyDir(mode fs.FileMode, uid, owner uint32) error {
	if !mode.IsDir() || mode&fs.ModeSymlink != 0 || uid != owner || mode.Perm()&0o077 != 0 ||
		mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return errKeyDir
	}
	return nil
}

// checkKeyFile holds the key file to its owner: a regular file, owned by
// owner, readable and writable by owner only.
func checkKeyFile(mode fs.FileMode, uid, owner uint32) error {
	if !mode.IsRegular() || uid != owner || mode.Perm()&0o177 != 0 ||
		mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return errKeyFile
	}
	return nil
}
