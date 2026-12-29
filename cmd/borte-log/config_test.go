package main

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/logserver"
)

const theServer = "10.20.0.9:6514,logs.example.org,name,logs.example.org"

func TestConfigTakesWhatRootsFilesSay(t *testing.T) {
	got, err := parseConfig([]string{"-borted-uid", "981", "-name", "gate.example.org"}, theServer, io.Discard)
	want := config{BortedUID: 981, Name: "gate.example.org", Server: logserver.Server{
		At: netip.MustParseAddrPort("10.20.0.9:6514"), Name: "logs.example.org", Cert: appcert.Cert{Name: "logs.example.org"}}}
	if err != nil || got != want {
		t.Errorf("read %+v, %v", got, err)
	}
}

// Without a log server, or with one nobody can hold to its certificate,
// borte-log does not start.
func TestConfigRefusesWhatCannotBeServed(t *testing.T) {
	good := []string{"-borted-uid", "981", "-name", "gate.example.org"}
	with := func(flag, value string) []string {
		args := slices.Clone(good)
		args[slices.Index(args, flag)+1] = value
		return args
	}
	for _, args := range [][]string{
		{},
		{"-name", "gate.example.org"},
		{"-borted-uid", "981"},
		with("-borted-uid", "0"),
		with("-borted-uid", "+981"),
		with("-borted-uid", "0981"),
		with("-borted-uid", "4294967296"),
		with("-borted-uid", "borted"),
		with("-name", ""),
		with("-name", "Gate.example.org"),
		with("-name", "*.example.org"),
		with("-name", "10.77.0.1"),
		append(slices.Clone(good), "extra"),
		append(slices.Clone(good), "-server", theServer),
	} {
		if _, err := parseConfig(args, theServer, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("%s: taken (%v)", strings.Join(args, " "), err)
		}
	}
	for _, server := range []string{
		"",
		"10.20.0.9:6514",
		"10.20.0.9:6514,logs.example.org",
		"10.20.0.9:6514,logs.example.org,any,",
		"0.0.0.0:6514,logs.example.org,name,logs.example.org",
		theServer + "\n",
		theServer + "," + theServer,
	} {
		_, err := parseConfig(good, server, io.Discard)
		if !errors.Is(err, errUsage) {
			t.Errorf("%q: taken (%v)", server, err)
			continue
		}
		if says := strings.Contains(err.Error(), "sudo borte audit --to HOST"); says != (server == "") {
			t.Errorf("%q: %v", server, err)
		}
	}
}
