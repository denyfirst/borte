package places

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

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
)

// Web is how Borte opens a web place (ADR 0006): its name in the browser,
// one label under the pages' name, and where its app is. Devices never
// reach the app themselves.
type Web struct {
	Label string
	App   App
}

// App is where a web place's app is: one address and port Borte reaches over
// plain HTTP.
type App struct {
	At netip.AddrPort
}

// String is the app's address in its one form: "http://10.20.1.88",
// "http://10.20.1.88:8080", "http://[2001:db8::10]".
func (a App) String() string {
	if a.At.Port() != 80 {
		return "http://" + a.At.String()
	}
	if a.At.Addr().Is6() {
		return "http://[" + a.At.Addr().String() + "]"
	}
	return "http://" + a.At.Addr().String()
}

// where is the app's address as the ceiling reads one: TCP, one address, one
// port.
func (a App) where() Where {
	return Where{Proto: ceiling.TCP, Network: netip.PrefixFrom(a.At.Addr(), a.At.Addr().BitLen()),
		Ports: []ceiling.PortRange{{First: a.At.Port(), Last: a.At.Port()}}}
}

// valid reports whether w is exactly what ParseLabel and ParseApp return.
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

// ParseApp reads where a web place's app is as a person types it: http://,
// an IP address, and a port if it is not 80. One slash at the end, as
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
	switch {
	case ok && strings.EqualFold(scheme, "https"):
		return refuse("Borte cannot look at an HTTPS app's certificate yet. Use the app's http:// address, or Direct.")
	case !ok || !strings.EqualFold(scheme, "http"):
		return refuse("Start with http://, as http://10.20.1.88:8080.")
	}
	rest = strings.TrimSuffix(rest, "/")
	switch {
	case strings.Contains(rest, "@"):
		return refuse("Leave out the user name and the password: Borte never signs in to an app.")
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
	p := uint16(80)
	if hasPort {
		if p, ok = port(typedPort); !ok {
			return refuse("A port is a number from 1 to 65535, as 8080.")
		}
	}
	return App{At: netip.AddrPortFrom(a, p)}, nil
}
