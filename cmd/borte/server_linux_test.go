//go:build linux

package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTheServerIsReadAsItIs: what install and borte check say of the server
// comes from the kernel's own tables, here with this test as the stranger.
func TestTheServerIsReadAsItIs(t *testing.T) {
	free := 0
	for range 5 { // another program may take one meanwhile
		udp, err := net.ListenUDP("udp", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		port := udp.LocalAddr().(*net.UDPAddr).Port
		if !portTaken(port) {
			t.Errorf("port %d is taken, and it is not seen", port)
		}
		udp.Close()
		if !portTaken(port) {
			free++
		}
	}
	if free == 0 {
		t.Error("no port is ever free")
	}

	name, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatal(err)
	}
	listens := func(at string) uint16 {
		t.Helper()
		l, err := net.Listen("tcp4", at)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return netip.MustParseAddrPort(l.Addr().String()).Port()
	}
	open, own := listens("0.0.0.0:0"), listens("127.0.0.1:0")
	all, err := hostStrangers()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(s stranger) bool { return s.called == plainName(strings.TrimSpace(string(name))) })
	if i < 0 || !slices.Contains(all[i].ports, open) || slices.Contains(all[i].ports, own) {
		t.Errorf("this test, %q, listens to all on %d and to itself on %d: %v", strings.TrimSpace(string(name)), open, own, all)
	}

	if _, err := clockSet(); err != nil {
		t.Errorf("the clock: %v", err)
	}
	l, err := newLookout()
	if err != nil {
		t.Skipf("no systemd here: %v", err)
	}
	s, err := around(l)
	if err != nil || len(s.addrs) == 0 {
		t.Fatalf("this server: %+v, %v", s, err)
	}
	if s.leaves.IsValid() && !slices.Contains(s.addrs, s.leaves) {
		t.Errorf("it leaves by %v, which is none of its own %v", s.leaves, s.addrs)
	}
}

func TestAFileThatIsNotThereIsEmpty(t *testing.T) {
	dir := t.TempDir()
	if got, err := text(filepath.Join(dir, "ufw.conf")); got != "" || err != nil {
		t.Errorf("no file: %q, %v", got, err)
	}
	if _, err := text(dir); err == nil {
		t.Error("a folder is read as a file")
	}
	path := filepath.Join(dir, "long")
	if err := os.WriteFile(path, make([]byte, maxOwnFile+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := text(path); len(got) != maxOwnFile || err != nil {
		t.Errorf("%d bytes were read, %v", len(got), err)
	}
}
