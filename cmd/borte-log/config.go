package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logserver"
)

// config is borte-log's whole configuration. It comes from the root-owned
// systemd unit the installer writes, and the log server from the file root's
// command puts beside it.
type config struct {
	BortedUID uint32           // the only user that may ask
	Name      string           // the gate's name, which every line says it is from
	Server    logserver.Server // where the copy goes
}

var errUsage = errors.New("usage")

// parseConfig reads the flags, and the log server from its variable's value,
// and refuses anything unusable.
func parseConfig(args []string, server string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borte-log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var borted string
	fs.StringVar(&borted, "borted-uid", "", "borted's UID, the only user that may have records sent")
	fs.StringVar(&c.Name, "name", "", "the gate's name, which every line says it is from")
	if err := fs.Parse(args); err != nil {
		return config{}, errUsage
	}
	if fs.NArg() != 0 {
		return config{}, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	n, err := strconv.ParseUint(borted, 10, 32)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != borted {
		return config{}, fmt.Errorf("%w: -borted-uid must be that user's UID, never 0", errUsage)
	}
	c.BortedUID = uint32(n)
	if !hostname.Valid(c.Name) {
		return config{}, fmt.Errorf("%w: -name must be the pages' name", errUsage)
	}
	if server == "" {
		return config{}, fmt.Errorf("%w: no log server is named. Root names one: sudo borte audit --to HOST", errUsage)
	}
	if c.Server, err = logserver.ParseServer(server); err != nil {
		return config{}, fmt.Errorf("%w: %s names no log server", errUsage, install.LogServerVariable)
	}
	return c, nil
}
