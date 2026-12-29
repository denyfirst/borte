package main

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestConfigTakesBortedsUserAndNothingElse(t *testing.T) {
	if got, err := parseConfig([]string{"-borted-uid", "981"}, io.Discard); err != nil || got != (config{BortedUID: 981}) {
		t.Errorf("read %+v, %v", got, err)
	}
	for _, args := range [][]string{
		{},
		{"-borted-uid"},
		{"-borted-uid", ""},
		{"-borted-uid", "0"},
		{"-borted-uid", "+981"},
		{"-borted-uid", "0981"},
		{"-borted-uid", "4294967296"},
		{"-borted-uid", "borted"},
		{"-borted-uid", "981", "extra"},
		{"-borted-uid", "981", "-from", "https://evil.example/"},
		{"-borted-uid", "981", "-key", "AAAA"},
	} {
		if got, err := parseConfig(args, io.Discard); !errors.Is(err, errUsage) || got != (config{}) {
			t.Errorf("%s: taken as %+v (%v)", strings.Join(args, " "), got, err)
		}
	}
}
