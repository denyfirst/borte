package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/devices"
	"github.com/denyfirst/borte/internal/install"
)

const usage = `borte sets up a Borte gate and its devices. Run it as root on the gate.

  borte install --endpoint NAME --allow "NETWORK tcp|udp PORTS" [--allow ...]
                [--port 51820] [--block NETWORK] [--netd PATH]
      Sets up the gate. NAME is the address devices reach it at; each --allow
      is a network and ports devices may ever reach (the ceiling).

  borte device add
      Enrols a device in front of you: its QR code is shown once, here.
  borte device add --public-key KEY
      Enrols a device by the public key its owner sent; no secret moves.
  borte device list
      Shows the enrolled devices.
  borte device revoke ADDRESS
      Removes a device: its tunnel, its access and its open connections.
`

// The commands.
const (
	cmdInstall = "install"
	cmdAdd     = "device add"
	cmdList    = "device list"
	cmdRevoke  = "device revoke"
)

// command is one parsed command line.
type command struct {
	name string

	// install
	endpoint string
	port     int
	allow    []ceiling.Rule
	block    netip.Prefix // zero: chosen at random
	netd     string

	// device add --public-key
	publicKey [32]byte
	remote    bool

	// device revoke
	addr netip.Addr
}

var errUsage = errors.New("usage")

// parse reads the command line. Everything is checked here, before
// anything on the host is touched.
func parse(args []string) (command, error) {
	if len(args) == 0 {
		return command{}, errUsage
	}
	switch {
	case args[0] == "install":
		return parseInstall(args[1:])
	case args[0] == "device" && len(args) > 1 && args[1] == "add":
		return parseAdd(args[2:])
	case args[0] == "device" && len(args) == 3 && args[1] == "revoke":
		a, err := netip.ParseAddr(args[2])
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return command{}, fmt.Errorf("%w: %q is not a device's address", errUsage, args[2])
		}
		return command{name: cmdRevoke, addr: a}, nil
	case len(args) == 2 && args[0] == "device" && args[1] == "list":
		return command{name: cmdList}, nil
	}
	return command{}, errUsage
}

func parseInstall(args []string) (command, error) {
	c := command{name: cmdInstall}
	fs := flag.NewFlagSet("borte install", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	var block string
	fs.StringVar(&c.endpoint, "endpoint", "", "the name or address devices reach the gate at")
	fs.IntVar(&c.port, "port", 51820, "the one UDP port the internet sees")
	fs.Func("allow", `a network and ports devices may ever reach: "10.20.0.0/16 tcp 22,443" (repeat for more)`, func(v string) error {
		r, err := install.ParseAllow(v)
		if err != nil {
			return errors.New(strings.TrimPrefix(err.Error(), install.ErrAnswers.Error()+": "))
		}
		c.allow = append(c.allow, r)
		return nil
	})
	fs.StringVar(&block, "block", "", "devices' addresses, a /24 or larger (default: a random free /24)")
	fs.StringVar(&c.netd, "netd", "/usr/local/bin/borte-netd", "where borte-netd is installed")
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	if fs.NArg() != 0 {
		return command{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	if c.endpoint == "" {
		return command{}, fmt.Errorf("%w: --endpoint is needed: the name or address devices reach this gate at", errUsage)
	}
	if len(c.allow) == 0 {
		return command{}, fmt.Errorf("%w: at least one --allow is needed: what devices may reach", errUsage)
	}
	if !install.PlainEndpoint(c.endpoint) {
		return command{}, fmt.Errorf("%w: --endpoint must be a DNS name or a public IP address, without a port", errUsage)
	}
	if c.port < 1 || c.port > 65535 {
		return command{}, fmt.Errorf("%w: --port must be 1 to 65535", errUsage)
	}
	if !install.PlainPath(c.netd) {
		return command{}, fmt.Errorf("%w: --netd must be an absolute path of letters, digits and -._/", errUsage)
	}
	if block != "" {
		p, err := netip.ParsePrefix(block)
		if err != nil || p.Masked() != p {
			return command{}, fmt.Errorf("%w: --block must be a network such as 10.77.0.0/24", errUsage)
		}
		c.block = p
	}
	// Plan checks the rest (port, endpoint, block, the ceiling) with the
	// UIDs it needs; a dry run here refuses early what it would refuse. A
	// block chosen later stands in as one chosen clear of the ceiling.
	dry := c.block
	if !dry.IsValid() {
		nets := make([]netip.Prefix, len(c.allow))
		for i, r := range c.allow {
			nets[i] = r.Network
		}
		var err error
		if dry, err = install.RandomBlock(nets); err != nil {
			return command{}, fmt.Errorf("%w: %v", errUsage, err)
		}
	}
	if _, err := install.Plan(install.Answers{Endpoint: c.endpoint, Port: c.port, Ceiling: c.allow,
		Block: dry, BortedUID: 1, ProxyUID: 2, Binary: c.netd, Sysctl: "/usr/sbin/sysctl"}); err != nil {
		return command{}, fmt.Errorf("%w: %v", errUsage, strings.TrimPrefix(err.Error(), "install: "))
	}
	return c, nil
}

func parseAdd(args []string) (command, error) {
	c := command{name: cmdAdd}
	fs := flag.NewFlagSet("borte device add", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage text above is ours
	var key string
	fs.StringVar(&key, "public-key", "", "the device's public key, from its WireGuard app")
	if err := fs.Parse(args); err != nil {
		return command{}, flagError(err)
	}
	if fs.NArg() != 0 {
		return command{}, fmt.Errorf("%w: unexpected argument", errUsage)
	}
	if key != "" {
		k, err := devices.ParseKey(key)
		if err != nil {
			return command{}, fmt.Errorf("%w: %v", errUsage, err)
		}
		c.publicKey, c.remote = k, true
	}
	return c, nil
}

// flagError turns the flag package's error into one line for the person:
// -h asks only for the usage text.
func flagError(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return errUsage
	}
	return fmt.Errorf("%w: %v", errUsage, err)
}
