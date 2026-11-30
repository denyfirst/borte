package wireguard

import (
	"errors"
	"io/fs"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var good = Config{
	Interface:  "wg0",
	ListenPort: 51820,
	MTU:        1420,
	Block:      netip.MustParsePrefix("10.77.0.0/24"),
	Addresses:  []netip.Addr{netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")},
	KeyDir:     "/var/lib/borte-netd",
}

func TestWireGuardConfigRefusesWhatCouldMisdirectTheTunnel(t *testing.T) {
	if err := good.check(); err != nil {
		t.Fatalf("a sound configuration: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"no interface":              func(c *Config) { c.Interface = "" },
		"a sixteen-letter name":     func(c *Config) { c.Interface = "wg0123456789abcd" },
		"a slash":                   func(c *Config) { c.Interface = "wg/0" },
		"a colon (an alias)":        func(c *Config) { c.Interface = "eth0:1" },
		"dot dot":                   func(c *Config) { c.Interface = ".." },
		"port zero":                 func(c *Config) { c.ListenPort = 0 },
		"port too big":              func(c *Config) { c.ListenPort = 65536 },
		"MTU below IPv6's minimum":  func(c *Config) { c.MTU = 1279 },
		"MTU too big":               func(c *Config) { c.MTU = 9001 },
		"host bits in the block":    func(c *Config) { c.Block = netip.PrefixFrom(netip.MustParseAddr("10.77.0.5"), 24) },
		"no addresses":              func(c *Config) { c.Addresses = nil },
		"an address outside":        func(c *Config) { c.Addresses = []netip.Addr{netip.MustParseAddr("10.78.0.1")} },
		"the block's first address": func(c *Config) { c.Addresses = []netip.Addr{netip.MustParseAddr("10.77.0.0")} },
		"one address twice": func(c *Config) {
			c.Addresses = []netip.Addr{netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.1")}
		},
		"a relative key directory": func(c *Config) { c.KeyDir = "var/lib/borte-netd" },
		"an unclean key directory": func(c *Config) { c.KeyDir = "/var/lib/../lib/borte-netd" },
	} {
		c := good
		c.Addresses = append([]netip.Addr(nil), good.Addresses...)
		mutate(&c)
		if !errors.Is(c.check(), ErrConfig) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyFileHoldsExactlyOneKey(t *testing.T) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeKey(encodeKey(k))
	if err != nil || got != k {
		t.Fatalf("round trip: %v", err)
	}
	line := k.String()
	for name, bad := range map[string]string{
		"empty":            "",
		"no newline":       line,
		"CRLF":             line[:43] + "\r\n",
		"two newlines":     line + "\n\n",
		"a space":          " " + line[1:] + "\n",
		"a NUL":            line[:43] + "\x00\n",
		"not base64":       strings.Repeat("!", 44) + "\n",
		"the zero key":     wgtypes.Key{}.String() + "\n",
		"two keys":         line + "\n" + line + "\n",
		"padding mangled":  line[:43] + "A\n",
		"a short key line": line[:40] + "\n",
	} {
		if _, err := decodeKey([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyFileModesBorteNetdMustHold(t *testing.T) {
	const me = 991
	for mode, want := range map[fs.FileMode]error{
		fs.ModeDir | 0o700:                 nil,
		fs.ModeDir | 0o500:                 nil,
		fs.ModeDir | 0o750:                 errKeyDir, // its group could list it
		fs.ModeDir | 0o701:                 errKeyDir,
		fs.ModeDir | fs.ModeSticky | 0o700: errKeyDir,
		fs.ModeSymlink | 0o700:             errKeyDir,
		0o700:                              errKeyDir,
	} {
		if err := checkKeyDir(mode, me, me); !errors.Is(err, want) {
			t.Errorf("directory %v: %v, want %v", mode, err, want)
		}
	}
	if !errors.Is(checkKeyDir(fs.ModeDir|0o700, 0, me), errKeyDir) {
		t.Fatal("a directory someone else owns was accepted")
	}
	for mode, want := range map[fs.FileMode]error{
		0o600:                    nil,
		0o400:                    nil,
		0o640:                    errKeyFile,
		0o604:                    errKeyFile,
		0o700:                    errKeyFile,
		0o600 | fs.ModeSetuid:    errKeyFile,
		0o600 | fs.ModeSymlink:   errKeyFile,
		0o600 | fs.ModeNamedPipe: errKeyFile,
	} {
		if err := checkKeyFile(mode, me, me); !errors.Is(err, want) {
			t.Errorf("file %v: %v, want %v", mode, err, want)
		}
	}
	if !errors.Is(checkKeyFile(0o600, 0, me), errKeyFile) {
		t.Fatal("a key file someone else owns was accepted")
	}
}
