package devices

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/netd"
)

var block = netip.MustParsePrefix("10.77.0.0/24")

func settings() install.Settings {
	pages, admin, places := install.Gateway(block)
	return install.Settings{Endpoint: "gate.example.com", Port: 51820, Block: block, Pages: pages, Admin: admin, Places: places,
		AllowedIPs: []netip.Prefix{block, netip.MustParsePrefix("10.20.0.0/16")}}
}

func key(b byte) netd.Key32 {
	var k netd.Key32
	k[0], k[31] = b, 1
	return k
}

func TestAddrIsWhatTheEngineTakes(t *testing.T) {
	for a, ok := range map[string]bool{
		"10.77.0.0": false, "10.77.0.1": false, "10.77.0.2": false, "10.77.0.3": false, // the network, then the gateway
		"10.77.0.4": true, "10.77.0.254": true,
		"10.77.0.255": false, "10.77.1.4": false, "fd77::4": false,
	} {
		if Addr(block, netip.MustParseAddr(a)) != ok {
			t.Errorf("%s: %v", a, !ok)
		}
	}
	wide := netip.MustParsePrefix("10.64.0.0/14")
	if Addr(wide, netip.MustParseAddr("10.67.255.255")) || !Addr(wide, netip.MustParseAddr("10.64.255.255")) {
		t.Fatal("the last address of a wider block")
	}
	v6 := netip.MustParsePrefix("fd77:1::/64")
	if Addr(v6, netip.MustParseAddr("fd77:1::3")) || !Addr(v6, netip.MustParseAddr("fd77:1::ffff:ffff:ffff:ffff")) {
		t.Fatal("IPv6 has no broadcast address to keep free")
	}
}

func TestFreeSkipsTakenAndQuarantinedAddresses(t *testing.T) {
	now := int64(1_800_000_000)
	s := netd.Snapshot{
		Peers: []netd.SnapshotPeer{{Key: key(1), Addr: netip.MustParseAddr("10.77.0.4")}, {Key: key(2), Addr: netip.MustParseAddr("10.77.0.6")}},
		Quarantine: []netd.SnapshotUntil{
			{Addr: netip.MustParseAddr("10.77.0.5"), Until: now + 1},  // revoked less than a day ago
			{Addr: netip.MustParseAddr("10.77.0.7"), Until: now - 1},  // its day is over
			{Addr: netip.MustParseAddr("10.77.0.8"), Until: now + 60}, //
		},
	}
	a, err := Free(block, s, now)
	if err != nil || a != netip.MustParseAddr("10.77.0.7") {
		t.Fatalf("free: %v, %v", a, err)
	}
	if a, err := Free(block, s, now+1); err != nil || a != netip.MustParseAddr("10.77.0.5") {
		t.Fatalf("a day later: %v, %v", a, err)
	}
	if a, err := Free(block, netd.Snapshot{}, now); err != nil || a != netip.MustParseAddr("10.77.0.4") {
		t.Fatalf("first device: %v, %v", a, err)
	}
	full := netd.Snapshot{}
	for a := netip.MustParseAddr("10.77.0.4"); a != netip.MustParseAddr("10.77.0.255"); a = a.Next() {
		full.Quarantine = append(full.Quarantine, netd.SnapshotUntil{Addr: a, Until: now + 1})
	}
	if _, err := Free(block, full, now); !errors.Is(err, ErrFull) {
		t.Fatalf("a full block: %v", err)
	}
}

func TestFindAndListNeverShowAPresharedKey(t *testing.T) {
	psk := key(9)
	s := netd.Snapshot{Peers: []netd.SnapshotPeer{
		{Key: key(2), Addr: netip.MustParseAddr("10.77.0.9"), Until: 5, PSK: &psk},
		{Key: key(1), Addr: netip.MustParseAddr("10.77.0.4")},
	}}
	if k, ok := Find(s, netip.MustParseAddr("10.77.0.9")); !ok || k != key(2) {
		t.Fatal("Find")
	}
	if _, ok := Find(s, netip.MustParseAddr("10.77.0.5")); ok {
		t.Fatal("found a device at an empty address")
	}
	rows := List(s)
	if len(rows) != 2 || rows[0].Addr != netip.MustParseAddr("10.77.0.4") || rows[1].Until != 5 {
		t.Fatalf("rows: %+v", rows)
	}
	shown := base64.StdEncoding.EncodeToString(psk[:])
	for _, r := range rows {
		if r.Key == shown {
			t.Fatal("the list shows a preshared key")
		}
	}
}

func TestRemoteCarriesNoSecretAndConfigOnlyCheckedValues(t *testing.T) {
	server := key(7)
	text, err := Remote(settings(), netip.MustParseAddr("10.77.0.4"), server)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.77.0.4/32", "DNS servers   10.77.0.1\n", base64.StdEncoding.EncodeToString(server[:]),
		"gate.example.com:51820", "10.77.0.0/24, 10.20.0.0/16"} {
		if !strings.Contains(text, want) {
			t.Errorf("the remote text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "PrivateKey") || strings.Contains(text, "PresharedKey") {
		t.Fatal("the remote text carries a secret")
	}
	v6 := settings()
	v6.Endpoint = "2001:db8::1"
	if Endpoint(v6) != "[2001:db8::1]:51820" {
		t.Fatalf("an IPv6 endpoint: %s", Endpoint(v6))
	}
	conf, err := Config(settings(), netip.MustParseAddr("10.77.0.4"), key(3), server, key(4))
	// Its one resolver is borted's, on the pages address.
	if err != nil || !strings.Contains(conf, "PresharedKey = ") || strings.Count(conf, "DNS") != 1 ||
		!strings.Contains(conf, "\nDNS = 10.77.0.1\n") || !strings.Contains(conf, "Endpoint = gate.example.com:51820\n") {
		t.Fatalf("config: %v\n%s", err, conf)
	}
}

func TestParseKeyTakesOnlyAPublicKeysForm(t *testing.T) {
	good := key(5)
	text := base64.StdEncoding.EncodeToString(good[:])
	if k, err := ParseKey(text); err != nil || k != good {
		t.Fatal(err)
	}
	for _, bad := range []string{"", text[:43], text + "=", base64.RawStdEncoding.EncodeToString(good[:]),
		base64.URLEncoding.EncodeToString([]byte(strings.Repeat("\xff", 32))), base64.StdEncoding.EncodeToString(make([]byte, 32)),
		" " + text} {
		_, err := ParseKey(bad)
		if !errors.Is(err, ErrKey) {
			t.Errorf("%q: %v", bad, err)
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("the error repeats the text it refused")
		}
	}
}
