package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
)

// config is borte-updates' whole configuration. It comes from the command line
// in the root-owned systemd unit the installer writes. Whom it asks and whose
// signature it takes are compiled in.
type config struct {
	BortedUID uint32 // the one user beside root that may ask
}

var errUsage = errors.New("usage")

// parseConfig reads the flag and refuses anything unusable.
func parseConfig(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("borte-updates", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var borted string
	fs.StringVar(&borted, "borted-uid", "", "borted's UID, the one user beside root that may ask")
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
	return config{BortedUID: uint32(n)}, nil
}
