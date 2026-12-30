//go:build linux

package main

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/wgconf"
	"github.com/denyfirst/borte/internal/wireguard"
)

// TestKernelEndsTheTunnelWhenItsRulesCannotBeWatched: a borte-netd that cannot
// hear what becomes of its table, here for want of a file descriptor, leaves no
// tunnel up behind it.
func TestKernelEndsTheTunnelWhenItsRulesCannotBeWatched(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("kernel tests run only as root in a fresh network namespace (BORTE_KERNEL_TESTS=1)")
	}
	block := netip.MustParsePrefix("10.77.0.0/24")
	at := []netip.Addr{netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")}
	fw, err := firewall.New(firewall.Config{Interface: "wg0", MTU: wgconf.MTU, Block: block, Pages: at[0], Admin: at[1], Places: at[2],
		ProxyUID: 981, CertdUID: 983, NoticeUID: 984, UpdatesUID: 985}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	keys := t.TempDir()
	if err := os.Chmod(keys, 0o700); err != nil { // t.TempDir makes it 0755, which the key store refuses
		t.Fatal(err)
	}
	wg, err := wireguard.Open(wireguard.Config{Interface: "wg0", ListenPort: 51820, MTU: wgconf.MTU, Block: block, Addresses: at, KeyDir: keys})
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	up := func() bool {
		t.Helper()
		l, err := net.InterfaceByName("wg0")
		if err != nil {
			t.Fatal(err)
		}
		return l.Flags&net.FlagUp != 0
	}
	if !up() {
		t.Fatal("the tunnel is not up to begin with")
	}

	var was unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &was); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 0, Max: was.Max}); err != nil {
		t.Fatal(err)
	}
	err = keep(t.Context(), fw, wg)
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &was); err != nil {
		t.Fatal(err)
	}
	if err == nil {
		t.Fatal("borte-netd goes on as if it heard")
	}
	t.Log(err)
	if up() {
		t.Fatal("the tunnel is still up, and nobody would see its rules go")
	}
}
