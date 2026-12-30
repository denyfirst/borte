package main

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"testing"
)

var goodArgs = []string{"-name", "gate.example.org", "-admin", "10.77.0.2", "-pages", "10.77.0.1", "-places", "10.77.0.3", "-block", "10.77.0.0/24"}

func TestBortedConfigTakesOnlyWhatRootMeant(t *testing.T) {
	c, err := parseConfig(goodArgs, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "gate.example.org" || c.Admin != netip.MustParseAddr("10.77.0.2") || c.Pages != netip.MustParseAddr("10.77.0.1") ||
		c.Places != netip.MustParseAddr("10.77.0.3") || c.Block != netip.MustParsePrefix("10.77.0.0/24") ||
		c.StateDir != "/var/lib/borted" || c.Netd != "/run/borte-netd/main.sock" || c.Lookup != "/run/borte-lookup/lookup.sock" ||
		c.Root != "/run/borted/root.sock" || c.Certd != "" || c.Proxy != "" {
		t.Fatalf("parsed %+v", c)
	}
	if c, err := parseConfig([]string{"-name", "gate.example.org", "-admin", "fd77::2", "-pages", "fd77::1", "-places", "fd77::3", "-block", "fd77::/64"}, io.Discard); err != nil ||
		c.Admin != netip.MustParseAddr("fd77::2") {
		t.Fatalf("IPv6: %+v, %v", c, err)
	}
	if c, err := parseConfig(append(slices.Clone(goodArgs), "-certd", "/run/borte-certd/certd.sock"), io.Discard); err != nil ||
		c.Certd != "/run/borte-certd/certd.sock" {
		t.Fatalf("with borte-certd: %+v, %v", c, err)
	}
	withProxy := append(slices.Clone(goodArgs), "-certd", "/run/borte-certd/certd.sock", "-proxy", "/run/borte-proxy/borted.sock")
	if c, err := parseConfig(withProxy, io.Discard); err != nil || c.Proxy != "/run/borte-proxy/borted.sock" {
		t.Fatalf("with borte-proxy: %+v, %v", c, err)
	}
	proxyAt := func(path string) []string {
		out := slices.Clone(withProxy)
		out[len(out)-1] = path
		return out
	}
	replace := func(flag, value string) []string {
		out := slices.Clone(goodArgs)
		if i := slices.Index(out, flag); i >= 0 {
			out[i+1] = value
			return out
		}
		return append(out, flag, value)
	}
	without := func(flag string) []string {
		out := slices.Clone(goodArgs)
		i := slices.Index(out, flag)
		return slices.Delete(out, i, i+2)
	}
	for name, args := range map[string][]string{
		"no name":                   without("-name"),
		"a name in capitals":        replace("-name", "Gate.example.org"),
		"an address for a name":     replace("-name", "10.77.0.1"),
		"a wildcard name":           replace("-name", "*.example.org"),
		"no admin address":          without("-admin"),
		"every address":             replace("-admin", "0.0.0.0"),
		"every IPv6 address":        replace("-admin", "::"),
		"a mapped address":          replace("-admin", "::ffff:10.77.0.2"),
		"an address with a zone":    replace("-admin", "fe80::2%wg0"),
		"a network":                 replace("-pages", "10.77.0.0/24"),
		"one address for both":      replace("-pages", "10.77.0.2"),
		"a relative directory":      replace("-state-dir", "var/lib/borted"),
		"an unclean directory":      replace("-state-dir", "/var/lib/../lib/borted"),
		"a relative socket":         replace("-netd", "main.sock"),
		"an unknown flag":           append(slices.Clone(goodArgs), "-listen", "0.0.0.0:443"),
		"a stray argument":          append(slices.Clone(goodArgs), "serve"),
		"a name with a port":        replace("-name", "gate.example.org:443"),
		"a name with a final dot":   replace("-name", "gate.example.org."),
		"a name of one label":       replace("-name", "gate"),
		"an admin address of words": replace("-admin", "gate"),
		"no places address":         without("-places"),
		"places on the pages":       replace("-places", "10.77.0.1"),
		"places on the admin page":  replace("-places", "10.77.0.2"),
		"no block":                  without("-block"),
		"a block of one address":    replace("-block", "10.77.0.1"),
		"a block with host bits":    replace("-block", "10.77.0.1/24"),
		"a block without them":      replace("-block", "10.78.0.0/24"),
		"a block too small for all": replace("-block", "10.77.0.0/31"),
		"a block of the other kind": replace("-block", "fd77::/64"),
		"a relative lookup socket":  replace("-lookup", "lookup.sock"),
		"an unclean lookup socket":  replace("-lookup", "/run/borte-lookup/../lookup.sock"),
		"one socket for both":       replace("-lookup", "/run/borte-netd/main.sock"),
		"a relative root socket":    replace("-root", "root.sock"),
		"an unclean root socket":    replace("-root", "/run/borted//root.sock"),
		"root on netd's socket":     replace("-root", "/run/borte-netd/main.sock"),
		"root on lookup's socket":   replace("-root", "/run/borte-lookup/lookup.sock"),
		"a relative notice socket":  append(slices.Clone(goodArgs), "-notice", "notice.sock"),
		"an unclean notice socket":  append(slices.Clone(goodArgs), "-notice", "/run/borte-notice/./notice.sock"),
		"notice on netd's socket":   append(slices.Clone(goodArgs), "-notice", "/run/borte-netd/main.sock"),
		"notice on lookup's socket": append(slices.Clone(goodArgs), "-notice", "/run/borte-lookup/lookup.sock"),
		"notice on root's socket":   append(slices.Clone(goodArgs), "-notice", "/run/borted/root.sock"),
		"a relative log socket":     append(slices.Clone(goodArgs), "-log", "log.sock"),
		"an unclean log socket":     append(slices.Clone(goodArgs), "-log", "/run/borte-log/./log.sock"),
		"log on netd's socket":      append(slices.Clone(goodArgs), "-log", "/run/borte-netd/main.sock"),
		"log on notice's socket":    append(slices.Clone(goodArgs), "-log", "/run/borte-notice/notice.sock"),
		"notice on log's socket":    append(slices.Clone(goodArgs), "-notice", "/run/borte-log/log.sock"),
		"certd on log's socket":     replace("-certd", "/run/borte-log/log.sock"),
		"proxy on log's socket":     proxyAt("/run/borte-log/log.sock"),
		"a relative updates socket": append(slices.Clone(goodArgs), "-updates", "updates.sock"),
		"an unclean updates socket": append(slices.Clone(goodArgs), "-updates", "/run/borte-updates/./updates.sock"),
		"updates on netd's socket":  append(slices.Clone(goodArgs), "-updates", "/run/borte-netd/main.sock"),
		"updates on log's socket":   append(slices.Clone(goodArgs), "-updates", "/run/borte-log/log.sock"),
		"certd on updates' socket":  replace("-certd", "/run/borte-updates/updates.sock"),
		"proxy on updates' socket":  proxyAt("/run/borte-updates/updates.sock"),
		"certd on notice's socket":  replace("-certd", "/run/borte-notice/notice.sock"),
		"proxy on notice's socket":  proxyAt("/run/borte-notice/notice.sock"),
		"a relative certd socket":   replace("-certd", "certd.sock"),
		"an unclean certd socket":   replace("-certd", "/run/borte-certd/./certd.sock"),
		"certd on netd's socket":    replace("-certd", "/run/borte-netd/main.sock"),
		"certd on root's socket":    replace("-certd", "/run/borted/root.sock"),
		"certd on lookup's socket":  replace("-certd", "/run/borte-lookup/lookup.sock"),
		"a proxy with no certd":     replace("-proxy", "/run/borte-proxy/borted.sock"),
		"a relative proxy socket":   proxyAt("borted.sock"),
		"an unclean proxy socket":   proxyAt("/run/borte-proxy//borted.sock"),
		"proxy on netd's socket":    proxyAt("/run/borte-netd/main.sock"),
		"proxy on lookup's socket":  proxyAt("/run/borte-lookup/lookup.sock"),
		"proxy on root's socket":    proxyAt("/run/borted/root.sock"),
		"proxy on certd's socket":   proxyAt("/run/borte-certd/certd.sock"),
	} {
		if _, err := parseConfig(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
