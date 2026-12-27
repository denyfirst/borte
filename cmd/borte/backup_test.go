package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/certd"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/wireguard"
)

var backupMade = time.Date(2026, 12, 27, 3, 15, 0, 0, time.UTC)

func about() backup.About {
	return backup.About{Made: backupMade, Release: "v0.1.0", Gate: "gate.example.org"}
}

// pairPEM is a certificate and its key.
func pairPEM(t *testing.T) (chain, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: backupMade}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// fixture is a whole gate's small parts, with one device whose window is
// closed.
func fixture(t *testing.T) *gate {
	t.Helper()
	block := netip.MustParsePrefix("10.77.0.0/24")
	pagesAddr, admin, places := install.Gateway(block)
	settings := must[[]byte](t)(json.Marshal(install.Settings{Endpoint: "vpn.example.org", Name: "gate.example.org", Port: 51820, Block: block,
		Pages: pagesAddr, Admin: admin, Places: places, AllowedIPs: []netip.Prefix{block}, Installed: backupMade}))
	network := must[[]byte](t)(netd.EncodeSnapshot(netd.Snapshot{Version: netd.SnapshotVersion,
		Peers: []netd.SnapshotPeer{{Key: netd.Key32{1}, Addr: netip.MustParseAddr("10.77.0.10")}}, Unlocked: []netd.SnapshotUntil{}}))
	server := must[wgtypes.Key](t)(wgtypes.GeneratePrivateKey())
	account := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	g := &gate{small: map[string][]byte{
		partSettings: settings, partCeiling: []byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\n"), partServerKey: []byte(server.String() + "\n"), partNetwork: network,
		partSealing: bytes.Repeat([]byte{7}, seal.KeySize), partAccount: must[[]byte](t)(x509.MarshalPKCS8PrivateKey(account)), partBook: []byte("{}"),
	}}
	g.small[partPagesCert], g.small[partPagesKey] = pairPEM(t)
	g.small[partPlacesCert], g.small[partPlacesKey] = pairPEM(t)
	return g
}

// copyOf is a store's copy as borted gives it, of the schema version and
// with that many passkeys.
func copyOf(schema uint32, passkeys int) []byte {
	b := []byte("borte store 1\n")
	bucket := func(name string) { b = append(append(b, 'B', byte(len(name))), name...) }
	record := func(k string, v []byte) {
		b = append(b, 'R', 0, byte(len(k)), 0, 0, 0, byte(len(v)))
		b = append(append(b, k...), v...)
	}
	bucket("admins")
	record("a", []byte("{}"))
	bucket("meta")
	record("schema", binary.BigEndian.AppendUint32(nil, schema))
	bucket("passkeys")
	for i := range passkeys {
		record(string(rune('a'+i)), []byte("{}"))
	}
	bucket("people")
	record("p1", []byte("{}"))
	record("p2", []byte("{}"))
	return append(b, 'E')
}

// file writes g and the store's copy as a backup, and opens it.
func (g *gate) file(t *testing.T, copied []byte, more ...backup.Part) *backup.File {
	t.Helper()
	code := must[backup.Code](t)(backup.NewCode())
	keys := must[*backup.Keys](t)(code.Keys())
	var b bytes.Buffer
	parts := append(g.parts(), more...)
	if copied != nil {
		parts = append(parts, backup.Part{Name: partStore, Size: int64(len(copied)), Data: bytes.NewReader(copied)})
	}
	if err := backup.Write(&b, keys, about(), parts); err != nil {
		t.Fatal(err)
	}
	return must[*backup.File](t)(backup.Open(bytes.NewReader(b.Bytes()), int64(b.Len()), code))
}

func TestABackupIsReadBackAndDescribed(t *testing.T) {
	g := fixture(t)
	if err := g.check(); err != nil {
		t.Fatal(err)
	}
	f := g.file(t, copyOf(store.SchemaVersion, 0))
	back, err := readGate(f)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.EqualFunc(back.small, g.small, bytes.Equal) || back.schema != store.SchemaVersion {
		t.Error("the parts came back otherwise")
	}
	var out strings.Builder
	back.describe(&out, f.About)
	for _, line := range []string{
		"  Gate                  gate.example.org, at vpn.example.org:51820\n", "  Made                  27 December 2026, 03:15 UTC, by Borte v0.1.0\n",
		"  Devices               1\n", "  People                2\n", "  Groups                0\n", "  Admins                1\n", "  Pages' certificate    in it\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("%q is not in:\n%s", line, out.String())
		}
	}
	// Until root gives one, a gate has no certificate and no account.
	for _, p := range []string{partPagesCert, partPagesKey, partPlacesCert, partPlacesKey, partAccount, partBook} {
		delete(g.small, p)
	}
	if back, err = readGate(g.file(t, copyOf(1, 0))); err != nil || back.schema != 1 {
		t.Errorf("a new gate's backup, of an earlier release: %v", err)
	}
}

// longCeiling is a good ceiling, but for its many comments.
func longCeiling() []byte {
	return []byte("borte-ceiling v1\nallow 10.20.0.0/16 tcp 22\n" + strings.Repeat("# more\n", ceiling.MaxSize/7))
}

func TestABackupThatIsNotAGatesIsRefused(t *testing.T) {
	good := copyOf(store.SchemaVersion, 0)
	otherCert, _ := pairPEM(t)
	unlocked := must[[]byte](t)(netd.EncodeSnapshot(netd.Snapshot{Version: netd.SnapshotVersion,
		Unlocked: []netd.SnapshotUntil{{Addr: netip.MustParseAddr("10.77.0.10"), Until: 1}}}))
	set := func(part string, b []byte) func(*gate) { return func(g *gate) { g.small[part] = b } }
	without := func(part string) func(*gate) { return func(g *gate) { delete(g.small, part) } }
	for name, tt := range map[string]struct {
		change func(*gate)
		store  []byte
		why    string
	}{
		"no settings":             {without(partSettings), good, "settings is missing"},
		"no ceiling":              {without(partCeiling), good, "ceiling is missing"},
		"no server key":           {without(partServerKey), good, "server key is missing"},
		"no network":              {without(partNetwork), good, "network is missing"},
		"no sealing key":          {without(partSealing), good, "sealing key is missing"},
		"no store":                {func(*gate) {}, nil, "store is missing"},
		"half a pair":             {without(partPagesKey), good, "only one of its pages certificate and pages key"},
		"the other half":          {without(partPlacesCert), good, "only one of its places certificate and places key"},
		"another's key":           {set(partPagesCert, otherCert), good, "pages key is not its certificate's"},
		"damaged settings":        {set(partSettings, []byte("{}")), good, "gate's settings"},
		"a damaged ceiling":       {set(partCeiling, []byte("everything")), good, "gate's ceiling"},
		"a short server key":      {set(partServerKey, []byte("abc\n")), good, "not one WireGuard key"},
		"a server key of nothing": {set(partServerKey, []byte(wgtypes.Key{}.String()+"\n")), good, "not one WireGuard key"},
		"a server key, no end":    {set(partServerKey, []byte(wgtypes.Key{1}.String())), good, "not one WireGuard key"},
		"a damaged network":       {set(partNetwork, []byte("{}")), good, "gate's network"},
		"an open window":          {set(partNetwork, unlocked), good, "it holds an open window"},
		"a short sealing key":     {set(partSealing, []byte("short")), good, "gate's sealing key"},
		"a long sealing key":      {set(partSealing, make([]byte, 33)), good, "sealing key is too large"},
		"a ceiling too large":     {set(partCeiling, longCeiling()), good, "ceiling is too large"},
		"a damaged account":       {set(partAccount, []byte("key")), good, "not an ECDSA key"},
		"a damaged book":          {set(partBook, []byte("{")), good, "not JSON"},
		"a damaged store":         {func(*gate) {}, good[:len(good)-1], store.ErrCopy.Error()},
		"a passkey":               {func(*gate) {}, copyOf(store.SchemaVersion, 1), "it holds a passkey"},
		"a later store":           {func(*gate) {}, copyOf(store.SchemaVersion+1, 0), backup.ErrVersion.Error()},
		"a store of no version":   {func(*gate) {}, copyOf(0, 0), backup.ErrVersion.Error()},
	} {
		g := fixture(t)
		tt.change(g)
		if _, err := readGate(g.file(t, tt.store)); err == nil || !strings.Contains(err.Error(), tt.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
	more := backup.Part{Name: "more", Size: 1, Data: strings.NewReader("x")}
	if _, err := readGate(fixture(t).file(t, good, more)); !errors.Is(err, backup.ErrVersion) {
		t.Errorf("a part this release does not know: %v", err)
	}
}

func TestABackupHoldsNoOpenWindow(t *testing.T) {
	g := fixture(t)
	s := must[netd.Snapshot](t)(netd.DecodeSnapshot(g.small[partNetwork]))
	want := slices.Clone(s.Peers)
	s.Unlocked = []netd.SnapshotUntil{{Addr: netip.MustParseAddr("10.77.0.10"), Until: 1_800_000_000}}
	g.small[partNetwork] = must[[]byte](t)(netd.EncodeSnapshot(s))
	if err := g.check(); err == nil {
		t.Fatal("an open window went unseen")
	}
	if err := g.lockAll(); err != nil {
		t.Fatal(err)
	}
	if err := g.check(); err != nil || len(g.network.Unlocked) != 0 || !slices.Equal(g.network.Peers, want) {
		t.Errorf("%v, %+v", err, g.network)
	}
}

// The names are written here a second time, since borte does not contain
// the packages that own them.
func TestABackupReadsTheFilesTheProgramsWrite(t *testing.T) {
	if serverKeyFile != wireguard.KeyFile || accountFile != certd.KeyFile || bookFile != certd.BookFile {
		t.Errorf("%s, %s and %s, not %s, %s and %s", serverKeyFile, accountFile, bookFile, wireguard.KeyFile, certd.KeyFile, certd.BookFile)
	}
}

func TestTheWordsAroundABackup(t *testing.T) {
	if got := backupName(backupMade.In(time.FixedZone("", 4*3600))); got != "borte-20261227T031500Z.backup" {
		t.Error(got)
	}
	for n, want := range map[int64]string{0: "0 bytes", 999: "999 bytes", 1000: "1 KB", 103_980: "104 KB", 1_250_000: "1.2 MB", 3_000_000_000: "3.0 GB"} {
		if got := bytesText(n); got != want {
			t.Errorf("%d: %s, not %s", n, got, want)
		}
	}
	if got := oneLine("a\n  b\tc\xff\x1b[2J\u200b", 100); got != "a b c??[2J?" {
		t.Errorf("%q", got)
	}
	if got := oneLine(strings.Repeat("ə", 200), 301); len(got) != 300 || strings.Trim(got, "ə") != "" {
		t.Errorf("%d bytes", len(got))
	}
	if got := sentence(io.ErrUnexpectedEOF); got != "Unexpected EOF." {
		t.Error(got)
	}
}
