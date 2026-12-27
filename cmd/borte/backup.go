package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
)

// The parts of a backup ([ADR 0014]). The store comes last: it alone may be
// large, and it is written as borted gives it.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
const (
	partSettings   = "settings"
	partCeiling    = "ceiling"
	partServerKey  = "server-key"
	partNetwork    = "network"
	partSealing    = "sealing-key"
	partPagesCert  = "pages-certificate"
	partPagesKey   = "pages-key"
	partPlacesCert = "places-certificate"
	partPlacesKey  = "places-key"
	partAccount    = "certificate-account"
	partBook       = "certificate-book"
	partStore      = "store"
)

// Where borte-netd and borte-certd keep what a backup holds of theirs. The
// tests hold these to the names those packages use, which this program does
// not contain.
const (
	serverKeyFile = "server.key"
	accountFile   = "account.key"
	bookFile      = "book.json"
)

// gate is what a backup holds, read and checked as each of Borte's programs
// would read it.
type gate struct {
	settings install.Settings
	limit    *ceiling.Ceiling
	network  netd.Snapshot
	small    map[string][]byte // every part but the store
	schema   uint32            // the version of the store's records
	records  map[string]int    // how many records each of the store's buckets holds
}

// smallPart is a part but the store: the most bytes it may have, whether
// every gate has it, and what makes it good.
type smallPart struct {
	name  string
	max   int64
	must  bool
	check func(*gate, []byte) error
}

var small = []smallPart{
	{partSettings, install.MaxSettings, true, func(g *gate, b []byte) (err error) {
		g.settings, err = install.DecodeSettings(b)
		return err
	}},
	{partCeiling, ceiling.MaxSize, true, func(g *gate, b []byte) (err error) {
		g.limit, err = ceiling.Parse(b)
		return err
	}},
	{partServerKey, 45, true, func(_ *gate, b []byte) error {
		k, err := wgtypes.ParseKey(strings.TrimSuffix(string(b), "\n"))
		if err != nil || k == (wgtypes.Key{}) || k.String()+"\n" != string(b) {
			return errors.New("not one WireGuard key")
		}
		return nil
	}},
	{partNetwork, netd.MaxSnapshot, true, func(g *gate, b []byte) (err error) {
		g.network, err = netd.DecodeSnapshot(b)
		if err == nil && len(g.network.Unlocked) != 0 {
			err = errors.New("it holds an open window")
		}
		return err
	}},
	{partSealing, seal.KeySize, true, func(_ *gate, b []byte) error {
		_, err := seal.New(b)
		return err
	}},
	{partPagesCert, keypair.MaxFile, false, nil}, // checked with its key
	{partPagesKey, keypair.MaxFile, false, nil},
	{partPlacesCert, keypair.MaxFile, false, nil},
	{partPlacesKey, keypair.MaxFile, false, nil},
	{partAccount, 4 << 10, false, func(_ *gate, b []byte) error {
		k, err := x509.ParsePKCS8PrivateKey(b)
		if _, ok := k.(*ecdsa.PrivateKey); err != nil || !ok {
			return errors.New("not an ECDSA key")
		}
		return nil
	}},
	{partBook, 64 << 10, false, func(_ *gate, b []byte) error {
		if !json.Valid(b) {
			return errors.New("not JSON")
		}
		return nil
	}},
}

// check holds g's small parts to what a gate has: those every gate has, each
// good, and each certificate with its own key.
func (g *gate) check() error {
	for _, p := range small {
		b, there := g.small[p.name]
		switch {
		case !there && p.must:
			return fmt.Errorf("the gate's %s is missing", said(p.name))
		case there && p.check != nil:
			if err := p.check(g, b); err != nil {
				return fmt.Errorf("the gate's %s: %w", said(p.name), err)
			}
		}
	}
	return errors.Join(g.pair(partPagesCert, partPagesKey), g.pair(partPlacesCert, partPlacesKey))
}

// pair holds a certificate and its key to being each other's, or to being
// both missing: until root gives one, a gate has none.
func (g *gate) pair(certificate, key string) error {
	chain, one := g.small[certificate]
	private, two := g.small[key]
	if one != two {
		return fmt.Errorf("the gate has only one of its %s and %s", said(certificate), said(key))
	}
	if one {
		if _, err := tls.X509KeyPair(chain, private); err != nil {
			return fmt.Errorf("the gate's %s is not its certificate's", said(key))
		}
	}
	return nil
}

// lockAll takes every open window out of the network's state: whoever comes
// back from a backup comes back locked.
func (g *gate) lockAll() error {
	b, there := g.small[partNetwork]
	if !there {
		return nil // check says it is missing
	}
	s, err := netd.DecodeSnapshot(b)
	if err != nil {
		return fmt.Errorf("the gate's %s: %w", said(partNetwork), err)
	}
	s.Unlocked = []netd.SnapshotUntil{}
	b, err = netd.EncodeSnapshot(s)
	g.small[partNetwork] = b
	return err
}

// said is a part's name as a person reads it.
func said(part string) string { return strings.ReplaceAll(part, "-", " ") }

// addStore reads the store's copy: every record's place, and how many each
// bucket holds. The records themselves are for borted to read.
func (g *gate) addStore(r io.Reader) error {
	g.records = map[string]int{}
	err := store.ReadCopy(r, func(b []byte) error {
		g.records[string(b)] = 0
		return nil
	}, func(b, k, v []byte) error {
		g.records[string(b)]++
		if string(b) == string(store.Meta) && string(k) == "schema" && len(v) == 4 {
			g.schema = binary.BigEndian.Uint32(v)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if g.schema == 0 || g.schema > store.SchemaVersion {
		return backup.ErrVersion
	}
	if g.records[string(store.Passkeys)] != 0 {
		return errors.New("the gate's store: it holds a passkey, which no backup may")
	}
	return nil
}

// readGate reads and checks everything a backup holds. It changes nothing.
func readGate(f *backup.File) (*gate, error) {
	g := &gate{small: map[string][]byte{}}
	if err := f.Each(func(name string, size int64, r io.Reader) error {
		if name == partStore {
			return g.addStore(r)
		}
		i := slices.IndexFunc(small, func(p smallPart) bool { return p.name == name })
		if i < 0 {
			return backup.ErrVersion // a later release's
		}
		if size > small[i].max {
			return fmt.Errorf("the gate's %s is too large", said(name))
		}
		b, err := io.ReadAll(r)
		g.small[name] = b
		return err
	}); err != nil {
		return nil, err
	}
	if g.records == nil {
		return nil, errors.New("the gate's store is missing")
	}
	return g, g.check()
}

// parts are the small parts in their order, for a backup.
func (g *gate) parts() []backup.Part {
	var out []backup.Part
	for _, p := range small {
		if b, there := g.small[p.name]; there {
			out = append(out, backup.Part{Name: p.name, Size: int64(len(b)), Data: bytes.NewReader(b)})
		}
	}
	return out
}

// describe tells what a backup holds, for a person to know it by.
func (g *gate) describe(w io.Writer, about backup.About) {
	count := func(b []byte) int { return g.records[string(b)] }
	has := func(part string) string {
		if _, there := g.small[part]; there {
			return "in it"
		}
		return "none"
	}
	fmt.Fprintf(w, "  Gate                  %s, at %s\n", about.Gate, g.settings.Peer())
	fmt.Fprintf(w, "  Made                  %s, by Borte %s\n", about.Made.Format("2 January 2006, 15:04 UTC"), about.Release)
	fmt.Fprintf(w, "  Devices               %d\n", len(g.network.Peers))
	fmt.Fprintf(w, "  People                %d\n", count(store.People))
	fmt.Fprintf(w, "  Groups                %d\n", count(store.Groups))
	fmt.Fprintf(w, "  Places                %d\n", count(store.Places))
	fmt.Fprintf(w, "  Admins                %d\n", count(store.Admins))
	fmt.Fprintf(w, "  Audit log             %d records\n", count(store.Audit))
	fmt.Fprintf(w, "  Pages' certificate    %s\n", has(partPagesCert))
	fmt.Fprintf(w, "  Places' certificate   %s\n", has(partPlacesCert))
}

// sentence writes an error as a sentence of its own.
func sentence(err error) string {
	text := err.Error()
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

// oneLine makes text one line of at most max bytes, with nothing in it that
// does not print.
func oneLine(text string, max int) string {
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return '?'
		}
		return r
	}, strings.Join(strings.Fields(text), " "))
	for len(text) > max {
		_, n := utf8.DecodeLastRuneInString(text)
		text = text[:len(text)-n]
	}
	return text
}

// bytesText is a size as a person reads it.
func bytesText(n int64) string {
	const kb = 1000
	switch {
	case n < kb:
		return fmt.Sprintf("%d bytes", n)
	case n < kb*kb:
		return fmt.Sprintf("%d KB", (n+kb/2)/kb)
	case n < kb*kb*kb:
		return fmt.Sprintf("%.1f MB", float64(n)/(kb*kb))
	}
	return fmt.Sprintf("%.1f GB", float64(n)/(kb*kb*kb))
}

// nameForm is how Borte names a backup, for the moment it is made.
const nameForm = "borte-20060102T150405Z.backup"

func backupName(made time.Time) string { return made.UTC().Format(nameForm) }
