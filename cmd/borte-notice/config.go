package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/denyfirst/borte/internal/hostname"
)

// config is borte-notice's configuration, but for the channels' settings. It
// comes from the command line in the root-owned systemd unit the installer
// writes.
type config struct {
	BortedUID uint32 // the only user on borted's socket
	Name      string // the gate's name, which every message begins with
}

var errUsage = errors.New("usage")

// parseConfig reads the flags and refuses anything unusable.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borte-notice", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var borted string
	fs.StringVar(&borted, "borted-uid", "", "borted's UID, the only user that may tell what happened")
	fs.StringVar(&c.Name, "name", "", "the gate's name, which every message begins with")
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
	return c, nil
}
