package main

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestInstallTakesOnlyCheckedAnswers(t *testing.T) {
	good := []string{"install", "--endpoint", "gate.example.com", "--allow", "10.20.0.0/16 tcp 22,443", "--allow", "10.20.0.0/16 udp 53"}
	c, err := parse(good)
	if err != nil {
		t.Fatal(err)
	}
	if c.name != cmdInstall || c.endpoint != "gate.example.com" || c.port != 51820 || len(c.allow) != 2 ||
		c.block.IsValid() || c.netd != "/usr/local/bin/borte-netd" {
		t.Fatalf("parsed %+v", c)
	}
	with := func(extra ...string) []string { return append(append([]string(nil), good...), extra...) }
	if c, err := parse(with("--block", "10.99.0.0/24", "--port", "443")); err != nil ||
		c.block != netip.MustParsePrefix("10.99.0.0/24") || c.port != 443 {
		t.Fatalf("--block and --port: %+v, %v", c, err)
	}
	for name, args := range map[string][]string{
		"no endpoint":                  {"install", "--allow", "10.20.0.0/16 tcp 22"},
		"no ceiling":                   {"install", "--endpoint", "gate.example.com"},
		"an endpoint with a port":      {"install", "--endpoint", "gate.example.com:51820", "--allow", "10.20.0.0/16 tcp 22"},
		"an endpoint with a line":      {"install", "--endpoint", "gate.example.com\nPostUp = id", "--allow", "10.20.0.0/16 tcp 22"},
		"a rule with a second line":    {"install", "--endpoint", "gate.example.com", "--allow", "10.20.0.0/16 tcp 22\nallow 0.0.0.0/0 tcp 1-65535"},
		"a rule on a metadata address": {"install", "--endpoint", "gate.example.com", "--allow", "169.254.169.254/32 tcp 80"},
		"a block inside the ceiling":   with("--block", "10.20.5.0/24"),
		"a block on link-local":        with("--block", "169.254.1.0/24"),
		"a block with host bits":       with("--block", "10.99.0.1/24"),
		"a block too small":            with("--block", "10.99.0.0/30"),
		"port zero":                    with("--port", "0"),
		"a relative netd":              with("--netd", "borte-netd"),
		"a netd with a space":          with("--netd", "/usr/local/bin/borte-netd -forward-only-tunnel"),
		"a stray argument":             with("now"),
		"an unknown flag":              with("--ceiling", "/tmp/c"),
	} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDeviceCommandsTakeOnlyAnAddressOrAKey(t *testing.T) {
	if c, err := parse([]string{"device", "add"}); err != nil || c.name != cmdAdd || c.remote {
		t.Fatalf("device add: %+v, %v", c, err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	if c, err := parse([]string{"device", "add", "--public-key", key}); err != nil || !c.remote || c.publicKey[0] != 'k' {
		t.Fatalf("device add --public-key: %+v, %v", c, err)
	}
	if c, err := parse([]string{"device", "revoke", "10.77.0.4"}); err != nil || c.name != cmdRevoke || c.addr != netip.MustParseAddr("10.77.0.4") {
		t.Fatalf("device revoke: %+v, %v", c, err)
	}
	if c, err := parse([]string{"device", "list"}); err != nil || c.name != cmdList {
		t.Fatalf("device list: %+v, %v", c, err)
	}
	for name, args := range map[string][]string{
		"nothing":                    {},
		"an unknown command":         {"uninstall"},
		"device alone":               {"device"},
		"a key that is not base64":   {"device", "add", "--public-key", "not-a-key"},
		"a zero key":                 {"device", "add", "--public-key", base64.StdEncoding.EncodeToString(make([]byte, 32))},
		"a short key":                {"device", "add", "--public-key", key[:40]},
		"an address with a zone":     {"device", "revoke", "fe80::4%eth0"},
		"a network, not an address":  {"device", "revoke", "10.77.0.4/32"},
		"two addresses":              {"device", "revoke", "10.77.0.4", "10.77.0.5"},
		"no address":                 {"device", "revoke"},
		"a mapped address":           {"device", "revoke", "::ffff:10.77.0.4"},
		"list with an argument":      {"device", "list", "all"},
		"add with a stray argument":  {"device", "add", "phone"},
		"the relay as a user's word": {"device", "relay-as-borted"},
	} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A refused key is not repeated: it could be a private key pasted by mistake.
	_, err := parse([]string{"device", "add", "--public-key", key[:43] + "!"})
	if err == nil || strings.Contains(err.Error(), key[:43]) {
		t.Fatalf("the refusal repeats the key: %v", err)
	}
}

// TestInstallSaysWhichAnswerIsWrong: a refusal names the flag to fix, not
// an inner layer's wording.
func TestInstallSaysWhichAnswerIsWrong(t *testing.T) {
	base := []string{"install", "--endpoint", "gate.example.com", "--allow", "10.20.0.0/16 tcp 22"}
	for flag, args := range map[string][]string{
		"--endpoint": {"install", "--endpoint", "gate.example.com:51820", "--allow", "10.20.0.0/16 tcp 22"},
		"--port":     append(append([]string(nil), base...), "--port", "0"),
		"--netd":     append(append([]string(nil), base...), "--netd", "borte-netd"),
		"--block":    append(append([]string(nil), base...), "--block", "10.99.0.1/24"),
		"-allow":     {"install", "--endpoint", "gate.example.com", "--allow", "169.254.169.254/32 tcp 80"},
	} {
		_, err := parse(args)
		if err == nil || !strings.Contains(err.Error(), flag) || strings.Contains(err.Error(), "line 2") ||
			strings.Contains(err.Error(), "an answer cannot be used") {
			t.Errorf("%s: %v", flag, err)
		}
	}
}
