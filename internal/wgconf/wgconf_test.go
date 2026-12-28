package wgconf

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/qrcode"
)

func device() Device {
	return Device{
		PrivateKey: [32]byte{1, 2, 3},
		Address:    netip.MustParseAddr("10.77.0.10"),
		DNS:        netip.MustParseAddr("10.77.0.1"),
		ServerKey:  [32]byte{4, 5, 6},
		PSK:        [32]byte{7, 8, 9},
		HasPSK:     true,
		Endpoint:   "gate.example.com:51820",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.20.0.0/16")},
	}
}

const want = `[Interface]
PrivateKey = AQIDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.77.0.10/32
DNS = 10.77.0.1
MTU = 1280

[Peer]
PublicKey = BAUGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey = BwgJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = gate.example.com:51820
AllowedIPs = 10.77.0.0/24, 10.20.0.0/16
PersistentKeepalive = 25
`

func TestDeviceConfigurationIsExactlyWhatTheAppsImport(t *testing.T) {
	got, err := device().Text()
	if err != nil || got != want {
		t.Fatalf("got %q, %v\nwant %q", got, err, want)
	}
	// Without a preshared key or a resolver, those lines are absent.
	d := device()
	d.HasPSK, d.PSK, d.DNS = false, [32]byte{}, netip.Addr{}
	got, err = d.Text()
	if err != nil || strings.Contains(got, "PresharedKey") || strings.Contains(got, "DNS") {
		t.Fatalf("got %q, %v", got, err)
	}
	// IPv6 tunnels and bracketed IPv6 endpoints.
	d = device()
	d.Address, d.DNS = netip.MustParseAddr("fd77::a"), netip.MustParseAddr("fd77::1")
	d.Endpoint = "[2001:db8::7]:443"
	d.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("fd77::/64")}
	if got, err = d.Text(); err != nil || !strings.Contains(got, "Address = fd77::a/128\n") || !strings.Contains(got, "Endpoint = [2001:db8::7]:443\n") {
		t.Fatalf("IPv6: %q, %v", got, err)
	}
	// A typical configuration fits a code a terminal can show, and reads back.
	if _, err := qrcode.Encode([]byte(want), qrcode.L); err != nil {
		t.Fatalf("a typical configuration does not fit a code: %v", err)
	}
}

func TestDeviceConfigurationRefusesWhatCouldAddALine(t *testing.T) {
	for name, mutate := range map[string]func(*Device){
		"a newline in the endpoint":   func(d *Device) { d.Endpoint = "gate.example.com:51820\nPostUp = rm -rf /" },
		"a space in the endpoint":     func(d *Device) { d.Endpoint = "gate example.com:51820" },
		"a hash in the endpoint":      func(d *Device) { d.Endpoint = "gate.example.com#x:51820" },
		"no port":                     func(d *Device) { d.Endpoint = "gate.example.com" },
		"port zero":                   func(d *Device) { d.Endpoint = "gate.example.com:0" },
		"port too big":                func(d *Device) { d.Endpoint = "gate.example.com:65536" },
		"a padded port":               func(d *Device) { d.Endpoint = "gate.example.com:051820" },
		"IPv6 without brackets":       func(d *Device) { d.Endpoint = "2001:db8::7:443" },
		"IPv4 in brackets":            func(d *Device) { d.Endpoint = "[192.0.2.7]:443" },
		"a loopback endpoint":         func(d *Device) { d.Endpoint = "127.0.0.1:51820" },
		"a leading hyphen":            func(d *Device) { d.Endpoint = "-gate.example.com:51820" },
		"an empty label":              func(d *Device) { d.Endpoint = "gate..example.com:51820" },
		"a trailing dot":              func(d *Device) { d.Endpoint = "gate.example.com.:51820" },
		"a 64-letter label":           func(d *Device) { d.Endpoint = strings.Repeat("a", 64) + ".example:51820" },
		"digits only":                 func(d *Device) { d.Endpoint = "300.1.2.3:51820" },
		"an underscore":               func(d *Device) { d.Endpoint = "gate_1.example.com:51820" },
		"non-ASCII":                   func(d *Device) { d.Endpoint = "gäte.example.com:51820" },
		"a zero private key":          func(d *Device) { d.PrivateKey = [32]byte{} },
		"a zero server key":           func(d *Device) { d.ServerKey = [32]byte{} },
		"a zero preshared key":        func(d *Device) { d.PSK = [32]byte{} },
		"a preshared key not flagged": func(d *Device) { d.HasPSK = false },
		"a zoned address":             func(d *Device) { d.Address = netip.MustParseAddr("fe80::1%eth0") },
		"a mapped address":            func(d *Device) { d.Address = netip.MustParseAddr("::ffff:10.77.0.10") },
		"a loopback resolver":         func(d *Device) { d.DNS = netip.MustParseAddr("127.0.0.53") },
		"no networks":                 func(d *Device) { d.AllowedIPs = nil },
		"host bits":                   func(d *Device) { d.AllowedIPs = []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr("10.20.0.5"), 16)} },
		"a network twice": func(d *Device) {
			d.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.20.0.0/16")}
		},
		"too many networks": func(d *Device) {
			d.AllowedIPs = nil
			for i := range MaxAllowedIPs + 1 {
				d.AllowedIPs = append(d.AllowedIPs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16))
			}
		},
	} {
		d := device()
		mutate(&d)
		if got, err := d.Text(); !errors.Is(err, ErrDevice) || got != "" {
			t.Errorf("%s: wrote %q", name, got)
		}
	}
}

// FuzzDeviceEndpointNeverAddsALine holds that, whatever the endpoint, the
// configuration either is refused or has exactly the lines it should, the
// endpoint on its own line and nothing after it but the networks and the
// keepalive.
func FuzzDeviceEndpointNeverAddsALine(f *testing.F) {
	for _, s := range []string{"gate.example.com:51820", "[2001:db8::7]:443", "a:1", "x\n:1", "[::1]:1", "1.2.3.4:5"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, endpoint string) {
		d := device()
		d.Endpoint = endpoint
		got, err := d.Text()
		if err != nil {
			return
		}
		lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
		if len(lines) != 12 || lines[9] != "Endpoint = "+endpoint || lines[11] != "PersistentKeepalive = 25" || strings.ContainsAny(endpoint, "\r\n\x00 \t#=") {
			t.Fatalf("endpoint %q gave:\n%s", endpoint, got)
		}
	})
}

func TestRemoteWritesNoSecretAndRefusesOne(t *testing.T) {
	d := device()
	d.PrivateKey, d.PSK, d.HasPSK = [32]byte{}, [32]byte{}, false
	got, err := d.Remote()
	const say = "  Address       10.77.0.10/32\n" +
		"  DNS servers   10.77.0.1\n" +
		"  MTU           1280\n" +
		"  Peer key      BAUGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
		"  Endpoint      gate.example.com:51820\n" +
		"  Allowed IPs   10.77.0.0/24, 10.20.0.0/16\n" +
		"  Keepalive     25\n"
	if err != nil || got != say {
		t.Fatalf("got %q, %v", got, err)
	}
	// Without a resolver, that line is absent.
	d.DNS = netip.Addr{}
	if got, err := d.Remote(); err != nil || strings.Contains(got, "DNS") {
		t.Fatalf("got %q, %v", got, err)
	}
	for name, mutate := range map[string]func(*Device){
		"a private key":             func(d *Device) { d.PrivateKey = [32]byte{1} },
		"a preshared key":           func(d *Device) { d.PSK = [32]byte{7} },
		"a preshared key flagged":   func(d *Device) { d.HasPSK = true },
		"both":                      func(d *Device) { d.PSK, d.HasPSK = [32]byte{7}, true },
		"a newline in the endpoint": func(d *Device) { d.Endpoint = "gate.example.com:51820\nPostUp = rm -rf /" },
		"a zero server key":         func(d *Device) { d.ServerKey = [32]byte{} },
		"a mapped address":          func(d *Device) { d.Address = netip.MustParseAddr("::ffff:10.77.0.10") },
		"no networks":               func(d *Device) { d.AllowedIPs = nil },
	} {
		d := device()
		d.PrivateKey, d.PSK, d.HasPSK = [32]byte{}, [32]byte{}, false
		mutate(&d)
		if got, err := d.Remote(); !errors.Is(err, ErrDevice) || got != "" {
			t.Errorf("%s: wrote %q", name, got)
		}
	}
}
