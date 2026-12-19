package places

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/logsafe"
)

// MaxLabel is the longest name a web place has in the browser, under the
// pages' name.
const MaxLabel = 40

var (
	// ErrLabel is a name in the browser no web place can have, and ErrApp an
	// address no app can be at. Each says what to type after its colon.
	ErrLabel = errors.New("not a name in the browser")
	ErrApp   = errors.New("not where an app can be")
	// ErrLabelTaken names, after its colon, the place that has the name.
	ErrLabelTaken = errors.New("a web place has that name in the browser already")
	// ErrCert is an HTTPS app with no certificate to hold it to, or a plain
	// one with one.
	ErrCert = errors.New("an https:// app needs its certificate looked at first")
)

// Web is how Borte opens a web place (ADR 0006): its name in the browser,
// one label under the pages' name, and where its app is. Devices never
// reach the app themselves.
type Web struct {
	Label string
	App   App
	// Cert is what an https:// app is held to, and Trusted when an admin
	// trusted it, in Unix seconds. Both are empty for a plain app: Borte
	// opens no HTTPS app without one.
	Cert    appcert.Cert
	Trusted int64
}

// App is where a web place's app is: one address and port Borte reaches over
// plain HTTP, or over HTTPS.
type App struct {
	At  netip.AddrPort
	TLS bool
}

// scheme is the app's scheme, and the port it leaves out.
func (a App) scheme() (string, uint16) {
	if a.TLS {
		return "https://", 443
	}
	return "http://", 80
}

// String is the app's address in its one form: "http://10.20.1.88",
// "https://10.20.1.88:8443", "http://[2001:db8::10]".
func (a App) String() string {
	scheme, usual := a.scheme()
	if a.At.Port() != usual {
		return scheme + a.At.String()
	}
	if a.At.Addr().Is6() {
		return scheme + "[" + a.At.Addr().String() + "]"
	}
	return scheme + a.At.Addr().String()
}

// Outside says why the ceiling does not cover the app, or "" when it does.
func (a App) Outside(c *ceiling.Ceiling) string { return Outside(c, a.where()) }

// where is the app's address as the ceiling reads one: TCP, one address, one
// port.
func (a App) where() Where {
	return Where{Proto: ceiling.TCP, Network: netip.PrefixFrom(a.At.Addr(), a.At.Addr().BitLen()),
		Ports: []ceiling.PortRange{{First: a.At.Port(), Last: a.At.Port()}}}
}

// held reports whether w has what its app is held to: an https:// app a
// certificate an admin trusted, and a plain one none.
func (w Web) held() bool {
	if !w.App.TLS {
		return w.Cert == appcert.Cert{} && w.Trusted == 0
	}
	return w.Cert.Valid() && w.Trusted > 0
}

// valid reports whether w's name and app are exactly what ParseLabel and
// ParseApp return.
func (w Web) valid() bool {
	l, err := ParseLabel(w.Label)
	if err != nil || l != w.Label {
		return false
	}
	a, err := ParseApp(w.App.String())
	return err == nil && a == w.App
}

// ParseLabel reads a web place's name in the browser as a person types it:
// 1 to 40 letters, digits and hyphens, no hyphen at either end, which it
// returns in small letters, as browsers send them. It refuses a name that
// starts with xn--, which a browser shows as another name, and one that
// looks like a key or a code, as no name in Borte may.
func ParseLabel(typed string) (string, error) {
	refuse := func(say string) (string, error) { return "", fmt.Errorf("%w: %s", ErrLabel, say) }
	l := []byte(strings.TrimSpace(typed))
	for i, c := range l {
		if c >= 'A' && c <= 'Z' {
			l[i] = c + ('a' - 'A')
		}
	}
	s := string(l)
	switch {
	case s == "":
		return refuse("Give it a name in the browser, as wiki.")
	case len(s) > MaxLabel || s[0] == '-' || s[len(s)-1] == '-' || strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	}):
		return refuse("Use 1 to " + strconv.Itoa(MaxLabel) + " letters, digits and hyphens, with no hyphen at either end.")
	case strings.HasPrefix(s, "xn--"):
		return refuse("Browsers show a name that starts with xn-- as another name. Choose one without it.")
	case logsafe.Secret(s):
		return refuse("That looks like a key or a code. Choose a name people would read.")
	}
	return s, nil
}

// ParseApp reads where a web place's app is as a person types it: http:// or
// https://, an IP address, and a port if it is not 80 or 443. One slash at the end, as
// browsers copy an address, is left out. It takes no name, which could lead
// Borte elsewhere after the admin looked, and no user, path or query. It
// refuses the addresses ParseWhere refuses.
func ParseApp(typed string) (App, error) {
	refuse := func(say string) (App, error) { return App{}, fmt.Errorf("%w: %s", ErrApp, say) }
	s := strings.TrimSpace(typed)
	if s == "" {
		return refuse("Type where the app is, as http://10.20.1.88:8080.")
	}
	if len(s) > MaxTyped {
		return refuse("That is longer than any app's address.")
	}
	scheme, rest, ok := strings.Cut(s, "://")
	app := App{TLS: strings.EqualFold(scheme, "https")}
	if !ok || !app.TLS && !strings.EqualFold(scheme, "http") {
		return refuse("Start with http:// or https://, as http://10.20.1.88:8080.")
	}
	rest = strings.TrimSuffix(rest, "/")
	switch {
	case strings.Contains(rest, "@"):
		return refuse("Leave out everything before the @: Borte never signs in to an app.")
	case strings.ContainsAny(rest, `/\?#`):
		return refuse("Leave out everything after the address and its port, as http://10.20.1.88:8080.")
	}
	host, typedPort, hasPort := rest, "", false
	if inner, ok := strings.CutPrefix(rest, "["); ok {
		var after string
		var closed bool
		host, after, closed = strings.Cut(inner, "]")
		typedPort, hasPort = strings.CutPrefix(after, ":")
		if !closed || !hasPort && after != "" {
			return refuse("After an IPv6 address in brackets comes a colon and the port, as http://[2001:db8::10]:8080.")
		}
		if !strings.Contains(host, ":") {
			return refuse("Brackets are for an IPv6 address. Write an IPv4 address without them.")
		}
	} else {
		if strings.Count(rest, ":") > 1 {
			return refuse("Write an IPv6 address in brackets, as http://[2001:db8::10]:8080.")
		}
		host, typedPort, hasPort = strings.Cut(rest, ":")
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return refuse("Use the app's IP address, as http://10.20.1.88. A name could lead Borte elsewhere later.")
	}
	if a.Is4In6() {
		return refuse("Write an IPv4 address as IPv4, as http://10.20.1.88.")
	}
	if ceiling.Refused(netip.PrefixFrom(a, a.BitLen())) {
		return refuse("Borte never opens loopback, link-local, multicast or reserved addresses, or a cloud's metadata address.")
	}
	_, p := app.scheme()
	if hasPort {
		if p, ok = port(typedPort); !ok {
			return refuse("A port is a number from 1 to 65535, as 8080.")
		}
	}
	app.At = netip.AddrPortFrom(a, p)
	return app, nil
}

// certRecord is what an https:// app is held to as the store keeps it: the
// name of a public certificate, or the SHA-256 of any other with what it
// says of itself.
type certRecord struct {
	Name    string `json:"name,omitzero"`
	SHA256  string `json:"sha256,omitzero"`
	For     string `json:"for,omitzero"`
	By      string `json:"by,omitzero"`
	Until   int64  `json:"until,omitzero"`
	Trusted int64  `json:"trusted"`
}

// record is w as the store keeps it.
func (w Web) record() *webRecord {
	r := &webRecord{Label: w.Label, App: w.App.String()}
	if w.App.TLS {
		c := w.Cert
		r.Cert = &certRecord{Name: c.Name, For: c.For, By: c.By, Until: c.Until, Trusted: w.Trusted}
		if !c.Public() {
			r.Cert.SHA256 = hex.EncodeToString(c.SHA256[:])
		}
	}
	return r
}

// web is the web place r holds, or false when it is not in the one form
// record writes.
func (r *webRecord) web() (*Web, bool) {
	app, err := ParseApp(r.App)
	if err != nil || app.String() != r.App || app.TLS != (r.Cert != nil) {
		return nil, false
	}
	w := &Web{Label: r.Label, App: app}
	if c := r.Cert; c != nil {
		w.Cert, w.Trusted = appcert.Cert{Name: c.Name, For: c.For, By: c.By, Until: c.Until}, c.Trusted
		if c.SHA256 != "" {
			sum, err := hex.DecodeString(c.SHA256)
			if err != nil || len(sum) != len(w.Cert.SHA256) || hex.EncodeToString(sum) != c.SHA256 {
				return nil, false
			}
			copy(w.Cert.SHA256[:], sum)
		}
	}
	return w, w.held()
}
