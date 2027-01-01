package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/lookup"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/wgconf"
)

// Users are Borte's system users, created from the sysusers file before
// anything else is written: borte-netd, borted, borte-proxy, borte-certd,
// borte-notice and borte-updates.
var Users = []string{"borte-netd", "borted", "borte-proxy", CertdUser, "borte-notice", "borte-updates"}

// CertdUser is borte-certd's own user. The deSEC token is its secret, so what
// root's command has deSEC asked about one runs as this user too.
const CertdUser = "borte-certd"

// SysusersFile is the plan's first file, which has to be in place, and its
// users created, before the rest of the plan can name their UIDs.
func SysusersFile() File {
	return File{SysusersPath, "root", "root", 0o644, sysusers}
}

// ParseAllow reads one ceiling rule as root types it at install:
// "<network> <tcp|udp> <ports>", the ceiling file's line without "allow".
// It goes through the ceiling's own reader, so it is held to exactly what
// the file will be.
func ParseAllow(line string) (ceiling.Rule, error) {
	if strings.ContainsAny(line, "\r\n#") {
		return ceiling.Rule{}, fmt.Errorf("%w: a rule is one line", ErrAnswers)
	}
	c, err := ceiling.Parse([]byte("borte-ceiling v1\nallow " + line + "\n"))
	if err != nil {
		// The ceiling names its line; root typed one rule, not a file.
		reason := err.Error()
		if _, after, found := strings.Cut(reason, "line 2: "); found {
			reason = after
		}
		return ceiling.Rule{}, fmt.Errorf("%w: %s", ErrAnswers, reason)
	}
	if len(c.Rules()) != 1 {
		return ceiling.Rule{}, fmt.Errorf("%w: a rule is one line", ErrAnswers)
	}
	return c.Rules()[0], nil
}

// MaxSettings bounds the settings file.
const MaxSettings = 64 << 10

// ErrSettings is returned for a settings file DecodeSettings refuses.
var ErrSettings = errors.New("install: the settings file is damaged")

// DecodeSettings reads the settings the installer wrote and accepts only
// what Plan could have written: the CLI builds devices' configurations from
// them.
func DecodeSettings(data []byte) (Settings, error) {
	if len(data) > MaxSettings {
		return Settings{}, ErrSettings
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Settings
	if err := dec.Decode(&s); err != nil {
		return Settings{}, ErrSettings
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Settings{}, ErrSettings
	}
	b := s.Block
	if !plainEndpointHost(s.Endpoint) || !pages.ValidName(s.Name) || s.Port < 1 || s.Port > 65535 ||
		!b.IsValid() || b.Masked() != b || b.Addr().Is4In6() || b.Bits() > b.Addr().BitLen()-3 {
		return Settings{}, ErrSettings
	}
	// Plan writes the time in UTC to the second; JSON gives UTC only for Z.
	if s.Installed.IsZero() || s.Installed.Location() != time.UTC || s.Installed.Nanosecond() != 0 {
		return Settings{}, ErrSettings
	}
	if pagesAddr, admin, places := Gateway(b); s.Pages != pagesAddr || s.Admin != admin || s.Places != places {
		return Settings{}, ErrSettings
	}
	if len(s.AllowedIPs) == 0 || len(s.AllowedIPs) > wgconf.MaxAllowedIPs || s.AllowedIPs[0] != b {
		return Settings{}, ErrSettings
	}
	for i, p := range s.AllowedIPs {
		if !p.IsValid() || p.Masked() != p || p.Addr().Is4() != b.Addr().Is4() || p.Addr().Zone() != "" ||
			slices.Contains(s.AllowedIPs[:i], p) {
			return Settings{}, ErrSettings
		}
	}
	return s, nil
}

// ResolvConf is where the host names its resolvers, and MaxResolvConf
// bounds how much of it is read.
const (
	ResolvConf    = "/etc/resolv.conf"
	MaxResolvConf = 64 << 10
)

// ErrResolvers is returned when the host names no resolver borte-lookup
// can pass devices' queries to.
var ErrResolvers = errors.New("install: " + ResolvConf + " names no resolver Borte can pass devices' queries to")

// Resolvers reads the host's resolvers from resolv.conf as the C library
// does: the first three nameserver lines, each at port 53. One borte-lookup
// cannot use, such as an address with a zone, is left out.
func Resolvers(conf []byte) ([]netip.AddrPort, error) {
	if len(conf) > MaxResolvConf {
		return nil, ErrResolvers
	}
	var out []netip.AddrPort
	named := 0
	for line := range strings.Lines(string(conf)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if named++; named > lookup.MaxUpstreams {
			break
		}
		a, err := netip.ParseAddr(fields[1])
		u := netip.AddrPortFrom(a, 53)
		if err == nil && lookup.ValidUpstream(u) && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return nil, ErrResolvers
	}
	return out, nil
}

// PlainPath reports whether p can be written into a unit's command line as
// it is: absolute, clean, of letters, digits and -._/ only.
func PlainPath(p string) bool { return plainPath(p) }

// PlainEndpoint reports whether h is a DNS name or a public IP literal, as
// a device's configuration takes it.
func PlainEndpoint(h string) bool { return plainEndpointHost(h) }
