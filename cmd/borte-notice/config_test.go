package main

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestConfigTakesWhatRootsUnitSays(t *testing.T) {
	got, err := parseConfig([]string{"-borted-uid", "981", "-name", "gate.example.org"}, io.Discard)
	if want := (config{BortedUID: 981, Name: "gate.example.org"}); err != nil || got != want {
		t.Errorf("read %+v, %v", got, err)
	}
}

func TestConfigRefusesWhatCannotBeServed(t *testing.T) {
	with := func(flag, value string) []string {
		args := []string{"-borted-uid", "981", "-name", "gate.example.org"}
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
		append(with("-name", "gate.example.org"), "extra"),
		append(with("-name", "gate.example.org"), "-token", "x"),
	} {
		if _, err := parseConfig(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("%s: taken (%v)", strings.Join(args, " "), err)
		}
	}
}
