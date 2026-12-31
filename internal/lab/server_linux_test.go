//go:build linux

package lab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jsimonetti/rtnetlink/v2"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/qrcode"
)

// Two servers, one after the other. The first gets Borte as INSTALL.md says,
// a person with a phone, and a backup; then it is lost. The second is empty,
// has another address, and gets the backup and its recovery code. The phone
// keeps the configuration it scanned from the first and must reach its places
// on the second: the exit of [ADR 0014].
//
// Unlike the rest of this package they run the real programs under the real
// systemd, so each needs a whole server that is thrown away afterwards. CI
// gives each its own machine and carries the file named by BORTE_HANDOVER from
// the first to the second.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
//
// A third server has the gate of the commit before this one: that commit's own
// programs, installed and used by its own first test. This commit's borte
// upgrades it ([ADR 0015]).
//
// [ADR 0015]: https://github.com/denyfirst/borte/blob/main/docs/adr/0015-upgrade-and-remove.md

const (
	program     = "/usr/local/bin/borte"
	gateName    = "gate.example.org" // the pages' name
	gateAt      = "vpn.example.org"  // where devices look for the gate
	wikiURL     = "https://wiki." + gateName + "/"
	wikiText    = "The office's wiki"
	personName  = "Leyla A."
	adminName   = "Nigar A."
	oldPhone    = "Old phone"
	serverBlock = "10.77.0.0/22"
	backupsDir  = "/var/backups/borte"
	newRelease  = "/root/borte-new" // unpacked there, as INSTALL.md says
)

// handover is what goes from the lost server to the new one: the backup, and
// what people have in their hands and pockets.
type handover struct {
	Backup []byte `json:"backup"`
	Code   string `json:"code"` // on root's paper

	Phone    string `json:"phone"`     // the configurations, as the devices hold them
	OldPhone string `json:"old_phone"` // lost after the backup was made
	Laptop   string `json:"laptop"`

	Person authenticator `json:"person"`
	Admin  authenticator `json:"admin"`

	Roots string `json:"roots"` // what the browsers trust
}

// authenticator is an authenticator app with one account. A code signs in
// once, so it waits for the next one when this one was used.
type authenticator struct {
	Seed string `json:"seed"`
	Used int64  `json:"used"` // the last 30 seconds a code was read in
}

func (a *authenticator) read(t *testing.T) string {
	t.Helper()
	seed, err := factor.ParseSeed(a.Seed)
	if err != nil {
		t.Fatal(err)
	}
	for time.Now().Unix()/30 <= a.Used {
		time.Sleep(200 * time.Millisecond)
	}
	now := time.Now()
	a.Used = now.Unix() / 30
	return factor.Code(seed, now)
}

// throwaway skips the test but on a server that may be thrown away.
func throwaway(t *testing.T) (handoverFile string) {
	t.Helper()
	if os.Getenv("BORTE_SERVER") != "throwaway" {
		t.Skip("this installs Borte: it runs only on a server that is thrown away afterwards, with BORTE_SERVER=throwaway")
	}
	if os.Geteuid() != 0 {
		t.Fatal("Borte is installed by root")
	}
	file := os.Getenv("BORTE_HANDOVER")
	if !filepath.IsAbs(file) {
		t.Fatal("BORTE_HANDOVER names no file, by its whole path")
	}
	return file
}

// emptyServer stops the test on a server that has Borte.
func emptyServer(t *testing.T) (handoverFile string) {
	t.Helper()
	file := throwaway(t)
	for _, p := range []string{"/etc/borte", "/var/lib/borted", "/var/lib/borte-netd"} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s is there: this server is not empty", p)
		}
	}
	return file
}

// handedOver reads what the first server's test wrote.
func handedOver(t *testing.T, file string) (h handover) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// site is a server's surroundings: the office behind it, with a wiki and a
// machine that takes SSH, and the internet its devices come from.
type site struct {
	gate, office *ns
	at           netip.Addr // the server's address on the internet
	world        *world     // holds the office's services
	wires        int
}

func newSite(t *testing.T, at netip.Addr) *site {
	t.Helper()
	gate := &ns{name: "server", fd: -1}
	err := onThread(func() (err error) {
		gate.fd, err = unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(gate.fd) })
	if gate.rt, err = rtnetlink.Dial(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.rt.Close() })

	s := &site{gate: gate, office: newNS(t, "office"), at: at, world: &world{svc: map[string]*service{}}}
	cable(t, gate, "lab-office", []netip.Prefix{netip.PrefixFrom(gateLAN, 24)}, s.office, "eth0", []netip.Prefix{netip.PrefixFrom(host1, 24)})
	s.office.route(t, defaultRoute, gateLAN, "eth0")
	s.world.serve(t, "ssh", s.office, false, netip.AddrPortFrom(host1, 22))

	var l net.Listener
	if err := s.office.in(func() (err error) { l, err = net.Listen("tcp4", host1.String()+":8080"); return err }); err != nil {
		t.Fatal(err)
	}
	wiki := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			_, _ = io.WriteString(w, strings.Repeat(wikiText, largeTimes))
			return
		}
		_, _ = io.WriteString(w, wikiText)
	})}
	go func() { _ = wiki.Serve(l) }()
	t.Cleanup(func() { _ = wiki.Close() })
	return s
}

// phone is a device whose WireGuard app holds one configuration, and its
// browser.
type phone struct {
	*device
	dns  netip.Addr
	web  *http.Client
	csrf string
}

// bring puts a device on the internet near the server and turns its tunnel
// on, with conf as its app holds it. The gate's name leads to s.
func (s *site) bring(t *testing.T, name, conf, roots string) *phone {
	t.Helper()
	d := &device{name: name, ns: newNS(t, name), gate: s.at}
	// Each device has its own piece of the internet, and the server's
	// address is on the first.
	near := netip.AddrFrom4([4]byte{192, 0, 2, byte(4*s.wires + 1)})
	wire := []netip.Prefix{netip.PrefixFrom(near, 30)}
	if s.wires == 0 {
		wire = append(wire, netip.PrefixFrom(s.at, 32))
	}
	cable(t, s.gate, fmt.Sprintf("lab-net%d", s.wires), wire, d.ns, "eth0", []netip.Prefix{netip.PrefixFrom(near.Next(), 30)})
	d.ns.route(t, defaultRoute, near, "eth0")
	s.wires++
	p := &phone{device: d}
	p.configure(t, conf, map[string]netip.Addr{gateAt: s.at})

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(roots)) {
		t.Fatal("no roots for the browser")
	}
	names := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (c net.Conn, err error) {
		err = d.ns.in(func() error {
			c, err = (&net.Dialer{Timeout: patience}).DialContext(ctx, network, netip.AddrPortFrom(p.dns, 53).String())
			return err
		})
		return c, err
	}}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	p.web = &http.Client{Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
			DialContext: func(ctx context.Context, _, addr string) (c net.Conn, err error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				at, err := names.LookupNetIP(ctx, "ip4", host)
				if err != nil {
					return nil, err
				}
				err = d.ns.in(func() error {
					c, err = (&net.Dialer{Timeout: patience}).DialContext(ctx, "tcp4", net.JoinHostPort(at[0].Unmap().String(), port))
					return err
				})
				return c, err
			}}}
	return p
}

// configure does what the WireGuard app does with a configuration, and takes
// nothing it does not know.
func (p *phone) configure(t *testing.T, conf string, internet map[string]netip.Addr) {
	t.Helper()
	bad := func(line string, err error) {
		t.Helper()
		t.Fatalf("%s's app does not take the line %q: %v", p.name, line, err)
	}
	peer := wgtypes.PeerConfig{ReplaceAllowedIPs: true}
	size := uint64(1420) // what the desktop apps take when they are told none
	var routes []netip.Prefix
	for line := range strings.Lines(conf) {
		line = strings.TrimSpace(line)
		if line == "" || line == "[Interface]" || line == "[Peer]" {
			continue
		}
		name, value, _ := strings.Cut(line, " = ")
		var err error
		switch name {
		case "PrivateKey":
			p.key, err = wgtypes.ParseKey(value)
		case "Address":
			var a netip.Prefix
			a, err = netip.ParsePrefix(value)
			p.addr = a.Addr()
		case "DNS":
			p.dns, err = netip.ParseAddr(value)
		case "MTU":
			size, err = strconv.ParseUint(value, 10, 32)
		case "PublicKey":
			peer.PublicKey, err = wgtypes.ParseKey(value)
		case "PresharedKey":
			var k wgtypes.Key
			k, err = wgtypes.ParseKey(value)
			peer.PresharedKey = &k
		case "Endpoint":
			host, port, cut := strings.Cut(value, ":")
			at, known := internet[host]
			n, wrong := strconv.ParseUint(port, 10, 16)
			if !cut || !known || wrong != nil {
				bad(line, errors.New("that name leads nowhere"))
			}
			peer.Endpoint = &net.UDPAddr{IP: at.AsSlice(), Port: int(n)}
		case "AllowedIPs":
			for text := range strings.SplitSeq(value, ", ") {
				a, wrong := netip.ParsePrefix(text)
				if err = wrong; err != nil {
					break
				}
				routes = append(routes, a)
				peer.AllowedIPs = append(peer.AllowedIPs, ipnet(a))
			}
		case "PersistentKeepalive":
			// Left out: only what the test sends may start a handshake.
		default:
			err = errors.New("no such setting")
		}
		if err != nil {
			bad(line, err)
		}
	}
	if err := p.ns.in(func() (err error) { p.wg, err = wgctrl.New(); return err }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.wg.Close() })
	err := p.ns.rt.Link.New(&rtnetlink.LinkMessage{Family: unix.AF_UNSPEC, Attributes: &rtnetlink.LinkAttributes{
		Name: "wg0", MTU: uint32(size), Info: &rtnetlink.LinkInfo{Kind: "wireguard"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.wg.ConfigureDevice("wg0", wgtypes.Config{PrivateKey: &p.key, ReplacePeers: true, Peers: []wgtypes.PeerConfig{peer}}); err != nil {
		t.Fatal(err)
	}
	p.ns.addr(t, "wg0", netip.PrefixFrom(p.addr, 32))
	p.ns.up(t, "wg0")
	for _, r := range routes {
		p.ns.route(t, r, netip.Addr{}, "wg0")
	}
}

// open opens an address in the browser: the answer's status and its text.
func (p *phone) open(t *testing.T, url string) (int, string) {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	return p.send(t, r)
}

// post sends what a page's own script sends, and answers with what came back.
func (p *phone) post(t *testing.T, path string, body any) (int, string) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest(http.MethodPost, "https://"+gateName+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://"+gateName)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if p.csrf != "" {
		r.Header.Set("Borte-CSRF", p.csrf)
	}
	return p.send(t, r)
}

func (p *phone) send(t *testing.T, r *http.Request) (int, string) {
	t.Helper()
	res, err := p.web.Do(r)
	if err != nil {
		t.Fatalf("%s: %v", p.name, err)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		t.Fatalf("%s: %s: %v", p.name, r.URL, err)
	}
	return res.StatusCode, string(text)
}

// must is post for what has to work; into gets the answer unless it is nil.
func (p *phone) must(t *testing.T, path string, body, into any) {
	t.Helper()
	status, text := p.post(t, path, body)
	if status != http.StatusOK {
		t.Fatalf("%s: %s answered %d: %s", p.name, path, status, text)
	}
	if into != nil {
		if err := json.Unmarshal([]byte(text), into); err != nil {
			t.Fatal(err)
		}
	}
}

// find opens one of the admin's pages and gives what pattern's group holds.
func (p *phone) find(t *testing.T, path, pattern string) string {
	t.Helper()
	status, text := p.open(t, "https://"+gateName+path)
	m := regexp.MustCompile(pattern).FindStringSubmatch(text)
	if status != http.StatusOK || m == nil {
		t.Fatalf("%s: the page %s, %d, has no %s", p.name, path, status, pattern)
	}
	return m[1]
}

// signIn signs the admin in, on their own device.
func (p *phone) signIn(t *testing.T, app *authenticator) {
	t.Helper()
	p.must(t, "/api/sign-in", map[string]string{"code": app.read(t)}, nil)
	p.csrf = p.find(t, "/people", `name="borte-csrf" content="([^"]+)"`)
}

// wiki opens the wiki. borted hands borte-proxy its web places at most once a
// second, so a new one may not be there at first.
func (p *phone) wiki(t *testing.T) (int, string) {
	t.Helper()
	for deadline := time.Now().Add(patience); ; time.Sleep(50 * time.Millisecond) {
		status, text := p.open(t, wikiURL)
		if !strings.Contains(text, "No place here") || time.Now().After(deadline) {
			return status, text
		}
	}
}

// reachesPlaces says that the phone opens the wiki by its name, and the
// office's machine straight through the tunnel.
func (p *phone) reachesPlaces(t *testing.T, s *site) {
	t.Helper()
	if status, text := p.wiki(t); status != http.StatusOK || text != wikiText {
		t.Errorf("%s: the wiki answered %d: %.300s", p.name, status, text)
	}
	talk(t, p.device, s.world.svc["ssh"], netip.AddrPortFrom(host1, 22)).say(t, p.name+" at the office's machine")
}

// reachesNoPlace says that neither opens, while the gate itself answers that
// the wiki is locked.
func (p *phone) reachesNoPlace(t *testing.T, when string) {
	t.Helper()
	if status, text := p.wiki(t); status != http.StatusForbidden || !strings.Contains(text, "Locked") || strings.Contains(text, wikiText) {
		t.Errorf("%s: the wiki answered %d %s, and is not locked: %.300s", p.name, status, when, text)
	}
	if err := p.ns.in(func() error {
		c, err := net.DialTimeout("tcp4", netip.AddrPortFrom(host1, 22).String(), quiet)
		if err == nil {
			_ = c.Close()
		}
		return err
	}); err == nil {
		t.Errorf("%s: the office's machine answered %s", p.name, when)
	}
}

// terminal is root's terminal with one command of borte's running on it.
type terminal struct {
	t    *testing.T
	what string
	cmd  *exec.Cmd
	root *os.File
	mu   sync.Mutex
	seen strings.Builder
	at   int // how much of seen root has read
	over chan struct{}
}

// types starts the gate's own borte on a terminal of its own.
func types(t *testing.T, args ...string) *terminal {
	t.Helper()
	return typesAt(t, program, args...)
}

func typesAt(t *testing.T, borte string, args ...string) *terminal {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := &terminal{t: t, what: "borte " + strings.Join(args, " "), root: os.NewFile(uintptr(fd), "ptmx"), over: make(chan struct{})}
	t.Cleanup(func() { _ = c.root.Close() })
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	screen, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.cmd = exec.Command(borte, args...) // #nosec G204 -- this gate's, or the new release's.
	c.cmd.Stdin, c.cmd.Stdout, c.cmd.Stderr = screen, screen, screen
	c.cmd.Env = append(os.Environ(), "TERM=xterm", "NO_COLOR=") // as root's own, with colours
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	err = c.cmd.Start()
	_ = screen.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.cmd.Process.Kill() })
	go func() {
		defer close(c.over)
		buf := make([]byte, 64<<10)
		for {
			n, err := c.root.Read(buf)
			c.mu.Lock()
			c.seen.Write(buf[:n])
			c.mu.Unlock()
			if err != nil {
				return // the command ended, and its terminal with it
			}
		}
	}()
	return c
}

// window makes the terminal's window so large. Without it, its size is not
// known.
func (c *terminal) window(lines, columns uint16) {
	c.t.Helper()
	if err := unix.IoctlSetWinsize(int(c.root.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: lines, Col: columns}); err != nil {
		c.t.Fatal(err)
	}
}

// words is what was written on the screen without borte's inks. A QR code's
// black and white stay, by which it is read.
func (c *terminal) words() string {
	return inks.ReplaceAllString(strings.ReplaceAll(c.seen.String(), "\r\n", "\n"), "")
}

var inks = regexp.MustCompile("\x1b\\[(?:[0-9]{1,2}|1;33)m")

// until waits for text on the screen and gives what was shown before it.
func (c *terminal) until(text string) string {
	c.t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(20 * time.Millisecond) {
		ended := false
		select {
		case <-c.over:
			ended = true
		default:
		}
		c.mu.Lock()
		screen := c.words()
		c.mu.Unlock()
		if before, _, shown := strings.Cut(screen[c.at:], text); shown {
			c.at += len(before) + len(text)
			return before
		}
		if ended || time.Now().After(deadline) {
			c.t.Fatalf("%s: never came to %q (ended: %v). It showed: %s", c.what, text, ended, tail(screen[c.at:]))
		}
	}
}

// answer types a line.
func (c *terminal) answer(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.root, line+"\n"); err != nil {
		c.t.Fatalf("%s: %v", c.what, err)
	}
}

// done waits for the command to end well, and gives what else it showed.
func (c *terminal) done() string {
	c.t.Helper()
	select {
	case <-c.over:
	case <-time.After(3 * time.Minute):
		c.t.Fatalf("%s: did not end", c.what)
	}
	screen := c.words()[c.at:]
	if err := c.cmd.Wait(); err != nil {
		c.t.Fatalf("%s: %v. It showed: %s", c.what, err, tail(screen))
	}
	return screen
}

// hangsUp takes the terminal away, and waits for the command to end well
// without it.
func (c *terminal) hangsUp() {
	c.t.Helper()
	_ = c.root.Close()
	late := time.AfterFunc(3*time.Minute, func() { _ = c.cmd.Process.Kill() })
	defer late.Stop()
	if err := c.cmd.Wait(); err != nil {
		c.t.Fatalf("%s: %v, after its terminal was gone", c.what, err)
	}
}

func tail(s string) string { return s[max(0, len(s)-1500):] }

// borte runs one of root's commands that asks nothing.
func borte(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("borte %s: %v\n%s", strings.Join(args, " "), err, tail(string(out)))
	}
	return string(out)
}

// match gives what pattern's group holds in text.
func match(t *testing.T, text, pattern string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no %s in %s", pattern, tail(text))
	}
	return m[1]
}

// certificates makes a CA and one certificate for each name, as an
// organisation with a CA of its own would, and gives the CA's.
func certificates(t *testing.T, names ...string) (roots string, files [][2]string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "The lab's CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	must(err)
	ca, err = x509.ParseCertificate(raw)
	must(err)
	roots = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	dir := t.TempDir()
	for i, name := range names {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 60), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, key.Public(), caKey)
		must(err)
		private, err := x509.MarshalPKCS8PrivateKey(key)
		must(err)
		pair := [2]string{filepath.Join(dir, fmt.Sprintf("%d.pem", i)), filepath.Join(dir, fmt.Sprintf("%d.key", i))}
		must(os.WriteFile(pair[0], pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), 0o600))
		must(os.WriteFile(pair[1], pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600))
		files = append(files, pair)
	}
	return roots, files
}

// installs sets the gate up as somebody does who knows no flag: root answers on
// a terminal, sees that the gate stands, and adds the first admin there. Their
// device does not call yet.
func installs(t *testing.T) {
	t.Helper()
	c := types(t, "install", "--block", serverBlock)
	c.window(24, 80)
	if _, err := os.Stat("/run/docker.sock"); err == nil { // as on CI's machines
		c.until("Enter: go on all the same.   Ctrl+C: stop; nothing changed. ")
		c.answer("")
	}
	for _, step := range [][2]string{
		{"1. Where do devices find this server?", gateAt},
		{"2. What name do the pages get?", gateAt}, // the way to the gate never leads through the gate
		{"The name: ", gateName},
		{"3. What may devices ever reach?", "10.20.0.0/16"},
		{"And which services there?", "22 8080"},
	} {
		c.until(step[0])
		c.answer(step[1])
	}
	plan := strings.Join(strings.Fields(c.until("Enter: set it up.")), " ")
	for _, want := range []string{"Devices call " + gateAt + ", UDP port 51820", "The pages' name " + gateName, "Devices may ever reach 10.20.0.0/16, TCP 22, 8080"} {
		if !strings.Contains(plan, want) {
			t.Errorf("before the yes, install does not show %q: %s", want, plan)
		}
	}
	if _, err := os.Stat("/etc/borte"); err == nil {
		t.Error("something is set up before root said yes")
	}
	c.answer("")
	c.until("Borte is installed.")
	said := strings.Join(strings.Fields(c.until("Now the first admin, in four steps.")), " ")
	for _, want := range []string{"fine Every part of Borte runs.", "fine WireGuard listens on UDP port 51820. Of Borte, the internet can reach nothing else.",
		"fine The firewall holds devices to 10.20.0.0/16 and opens nothing there yet.", "open UDP port 51820 in your provider's firewall"} {
		if !strings.Contains(said, want) {
			t.Errorf("once installed, Borte does not say %q: %s", want, said)
		}
	}
	c.until("later, with sudo borte admin add ")
	c.answer("")
	c.until("1 of 4. Who is the admin?")
	c.until("The admin's name: ")
	c.answer(adminName)
	c.until("This window has 24 lines, and the code for the WireGuard app needs ")
	c.until("Enter: go on.")
	c.answer("")
	c.until("2 of 4. The authenticator app")
	c.until("Or type this key into it: ")
	app := authenticator{Seed: strings.ReplaceAll(c.until("\n"), " ", "")}
	c.until("The six-digit code the app shows now: ")
	c.answer(app.read(t))
	c.until("3 of 4. The WireGuard app")
	c.until("Enter: it is scanned.")
	c.answer("")
	c.until("4 of 4. The recovery codes: write them down")
	c.until("Enter: they are written down.")
	c.answer("")
	c.until("Waiting for it. Enter: go on without waiting.")
	c.answer("")
	c.until("The pages need a certificate too")
	c.done()
}

// addAdmin adds the first admin, whose laptop made its own key and sent the
// public half: the laptop's configuration, and the app with their code.
func addAdmin(t *testing.T) (conf string, app authenticator) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	c := types(t, "admin", "add", "--name", adminName, "--public-key", key.PublicKey().String())
	c.until("1 of 2. The authenticator app")
	c.until("Or type this key into it: ")
	app.Seed = strings.ReplaceAll(c.until("\n"), " ", "")
	c.until("The six-digit code the app shows now: ")
	c.answer(app.read(t))
	c.until("Enter: they are written down.")
	c.answer("")
	told := c.done()
	set := func(name string) string { return match(t, told, `(?m)^  `+name+` +(\S.*)$`) }
	return "[Interface]\nPrivateKey = " + key.String() + "\nAddress = " + set("Address") + "\nDNS = " + set("DNS servers") +
		"\n\n[Peer]\nPublicKey = " + set("Peer key") + "\nEndpoint = " + set("Endpoint") + "\nAllowedIPs = " + set("Allowed IPs") + "\n", app
}

// scan enrols a new device for a person and gives the configuration its app
// reads from the QR code on the admin's page.
func (p *phone) scan(t *testing.T, person, name string) string {
	t.Helper()
	var got struct {
		QR []string `json:"qr"`
	}
	p.must(t, "/api/devices", map[string]string{"person": person, "name": name, "key": ""}, &got)
	rows := make([][]bool, len(got.QR))
	for y, row := range got.QR {
		for _, m := range row {
			rows[y] = append(rows[y], m == '1')
		}
	}
	conf, err := qrcode.Read(rows)
	if err != nil {
		t.Fatalf("the QR code for the %s: %v", name, err)
	}
	return string(conf)
}

// TestServerIsBackedUpAndLost is the first server.
func TestServerIsBackedUpAndLost(t *testing.T) {
	file := emptyServer(t)
	s := newSite(t, netip.MustParseAddr("198.51.100.1"))

	installs(t)
	checkSays(t, "newly installed", "look The pages have no certificate yet", "look No device has ever reached the gate")
	roots, files := certificates(t, gateName, "*."+gateName)
	borte(t, "certificate", "--chain", files[0][0], "--key", files[0][1])
	borte(t, "certificate", "--places", "--chain", files[1][0], "--key", files[1][1])
	h := handover{Roots: roots}
	// The first admin's device never connected, so root adds them again, as
	// docs/INSTALL.md has it.
	borte(t, "admin", "remove", "--revoke", adminName)
	h.Laptop, h.Admin = addAdmin(t)

	checkSays(t, "before a device came", "fine The pages' certificate is good until", "look No device has ever reached the gate",
		adminName+`'s admin device 10\.77\.\S+ (nothing heard, ever|the gate has only begun to listen)`)
	laptop := rootWatches(t, func() *phone { return s.bring(t, "laptop", h.Laptop, h.Roots) })
	checkSays(t, "with the admin's device on", "fine A device last reached the gate just now")
	s.addsAGuest(t, h.Roots)
	laptop.signIn(t, &h.Admin)
	laptop.must(t, "/api/places", map[string]string{"name": "Wiki", "icon": "i-doc", "how": "web", "label": "wiki", "app": "http://10.20.1.5:8080"}, nil)
	laptop.must(t, "/api/places", map[string]string{"name": "Servers", "icon": "i-doc", "how": "direct", "where": "10.20.1.5:22"}, nil)
	laptop.must(t, "/api/people", map[string]any{"name": personName, "email": "", "until": "", "groups": []string{}}, nil)
	person := laptop.find(t, "/people", `data-person="([^"]+)" data-name="`+regexp.QuoteMeta(personName)+`"`)
	laptop.must(t, "/api/groups", map[string]any{"name": "Ops", "window": "10", "open": []string{}, "people": []string{person}, "places": []string{
		laptop.find(t, "/places", `data-remove="([^"]+)" data-name="Wiki"`), laptop.find(t, "/places", `data-remove="([^"]+)" data-name="Servers"`)}}, nil)
	h.Phone = laptop.scan(t, person, "Phone")
	h.OldPhone = laptop.scan(t, person, oldPhone)
	var setup struct {
		Setup string `json:"setup"`
	}
	laptop.must(t, "/api/people/code/setup", map[string]string{"id": person}, &setup)

	// The person's phone, before anything is lost.
	// The admin's page follows them, from what WireGuard itself counts.
	first := strings.Fields(personName)[0]
	way := laptop.waysOf(t, "Phone")
	laptop.answers(t, way, "The gate has only begun to listen", "Nothing from this phone has reached the gate yet")
	own := s.bring(t, "phone", h.Phone, h.Roots)
	own.reachesNoPlace(t, "before their first code")
	laptop.answers(t, way, "It connects. "+first+"'s setup code waits to be used")
	var shown struct {
		Key string `json:"key"`
	}
	own.must(t, "/api/setup", map[string]string{"setup": setup.Setup}, &shown)
	h.Person.Seed = strings.ReplaceAll(shown.Key, " ", "")
	own.must(t, "/api/setup/finish", map[string]string{"code": h.Person.read(t)}, nil)
	own.reachesPlaces(t, s)
	own.movesLarge(t, s)
	laptop.asksAnApp(t, way)
	own.rulesAreCleared(t, s)
	own.ceilingChanges(t, s, laptop, &h.Admin)

	// Their old phone has another preshared key than the gate at first.
	wrong, right := anotherKey(t, h.OldPhone)
	old := s.bring(t, "old", wrong, h.Roots)
	way = laptop.waysOf(t, oldPhone)
	old.calls()
	laptop.answers(t, way, "It calls the gate, and the gate's answers get nowhere")
	old.startsAnewWith(t, right)
	if status, _ := old.open(t, "https://"+gateName+"/"); status != http.StatusOK {
		t.Fatalf("the old phone got %d from the gate", status)
	}
	laptop.answers(t, way, "It connects. "+first+"'s code is what is missing")

	c := types(t, "backup", "--setup")
	c.until("The recovery code for this gate's backups:")
	h.Code = strings.TrimSpace(c.until("Write it down"))
	c.until("Enter: it is written down.")
	c.answer("")
	c.until("written down right: ")
	c.answer(h.Code)
	c.until("Type no to make them by hand only: ")
	c.answer("")
	c.done()
	backup := filepath.Join(t.TempDir(), "gate.backup")
	borte(t, "backup", backup)
	var err error
	if h.Backup, err = os.ReadFile(backup); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestServerTakesOver is the second server: empty, and at another address.
func TestServerTakesOver(t *testing.T) {
	h := handedOver(t, emptyServer(t))
	backup := filepath.Join(t.TempDir(), "gate.backup")
	if err := os.WriteFile(backup, h.Backup, 0o600); err != nil {
		t.Fatal(err)
	}
	was := whatIsThere(t)
	s := newSite(t, netip.MustParseAddr("203.0.113.1"))

	// Root restores, and says that the old phone was lost since.
	c := types(t, "restore", backup)
	c.until("The backup's recovery code: ")
	c.answer(h.Code)
	listed := c.until("Not to come back: ")
	c.answer(match(t, listed, `(?m)^ +(\d+) +10\.77\.\S+ +`+regexp.QuoteMeta(personName+", "+oldPhone)+` `))
	c.until("Not to come back: ")
	c.answer("")
	c.until("on this host: ")
	c.answer("yes")
	if told := c.done(); !strings.Contains(told, gateName+" is back") || !strings.Contains(told, "A backup is made every day from now on") {
		t.Errorf("the restore ended with: %s", tail(told))
	}

	// The phone, with the configuration it had.
	own := s.bring(t, "phone", h.Phone, h.Roots)
	own.reachesNoPlace(t, "before an unlock")
	own.must(t, "/api/unlock", map[string]string{"code": h.Person.read(t)}, nil)
	own.reachesPlaces(t, s)

	// The one that was lost gets no answer to its handshake.
	lost := s.bring(t, "old", h.OldPhone, h.Roots)
	if err := lost.ns.in(func() error {
		_, err := net.DialTimeout("tcp4", netip.AddrPortFrom(lost.dns, 443).String(), patience)
		return err
	}); err == nil || !lost.handshake(t).IsZero() {
		t.Errorf("the lost phone still reaches the gate: %v, a handshake at %v", err, lost.handshake(t))
	}

	// The admin finds the gate as they left it, and what was done to it.
	laptop := s.bring(t, "laptop", h.Laptop, h.Roots)
	laptop.signIn(t, &h.Admin)
	laptop.find(t, "/people", `(data-person="[^"]+" data-name="`+regexp.QuoteMeta(personName)+`")`)
	for _, said := range []string{"restored this gate from its backup of ", "out of the restored gate: " + personName + ", " + oldPhone + ".", "added " + personName + ", "} {
		laptop.find(t, "/audit", "("+regexp.QuoteMeta(said)+")")
	}

	copyIsWhole(t, laptop)
	s.copyIsSent(t, laptop) // and goes on being sent

	// The code on root's paper opens this gate's own backup.
	made, err := filepath.Glob(backupsDir + "/*")
	if err != nil || len(made) != 1 {
		t.Fatalf("the restored gate's backups: %v, %v", made, err)
	}
	c = types(t, "backup", "--check", made[0])
	c.until("The backup's recovery code: ")
	c.answer(h.Code)
	c.done()

	// Root takes the gate off, presses Ctrl+C too late, and their terminal is
	// gone, as when they came in through this gate. The server is as it was
	// before Borte all the same, but for the backup.
	c = types(t, "remove")
	c.until("Type " + gateName + " to take it off: ")
	c.answer(gateName)
	c.until("Taking Borte off this host…")
	c.answer("\x03")
	c.hangsUp()
	is := whatIsThere(t)
	for _, l := range is {
		if !slices.Contains(was, l) {
			t.Errorf("with Borte taken off there is, as there was not before: %s", l)
		}
	}
	for _, l := range was {
		if !slices.Contains(is, l) && !strings.HasPrefix(l, filepath.Dir(program)+"/") { // its programs were there already
			t.Errorf("with Borte taken off this is gone: %s", l)
		}
	}
	if left, err := filepath.Glob(program + "*"); err != nil || len(left) != 0 {
		t.Errorf("programs stay: %v, %v", left, err)
	}
	if _, err := os.Lstat(made[0]); err != nil {
		t.Errorf("the backup went with the gate: %v", err)
	}
	if err := own.ns.in(func() error {
		_, err := net.DialTimeout("tcp4", netip.AddrPortFrom(own.dns, 443).String(), patience)
		return err
	}); err == nil {
		t.Error("the phone still reaches the gate")
	}
}

// TestServerIsUpgraded is a server whose gate another release set up, with
// people on it. The new release is beside it, in newRelease.
func TestServerIsUpgraded(t *testing.T) {
	h := handedOver(t, throwaway(t))
	s := newSite(t, netip.MustParseAddr("198.51.100.1"))
	release := func(program string) string {
		t.Helper()
		out, err := exec.Command(program, "--version").Output() // #nosec G204 -- one of Borte's, on a server of the test's own.
		if err != nil {
			t.Fatalf("%s: %v", program, err)
		}
		_, version, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
		return version
	}
	backups := func() int {
		t.Helper()
		made, err := filepath.Glob(backupsDir + "/*.backup")
		if err != nil {
			t.Fatal(err)
		}
		return len(made)
	}
	was, is, had := release(program), release(newRelease+"/bin/borte"), backups()
	if was == is || had == 0 {
		t.Fatalf("the gate's release is %s, the new one %s, and there are %d backups", was, is, had)
	}
	settings, err := os.ReadFile("/etc/borte/install.json")
	if err != nil {
		t.Fatal(err)
	}

	hasUser := func(name string) bool { return exec.Command("getent", "passwd", name).Run() == nil } // #nosec G204 -- one of Borte's.
	newUsers := map[string]bool{"borte-notice": hasUser("borte-notice"), "borte-updates": hasUser("borte-updates")}

	own := s.bring(t, "phone", h.Phone, h.Roots)
	own.must(t, "/api/unlock", map[string]string{"code": h.Person.read(t)}, nil)
	own.reachesPlaces(t, s)
	open := talk(t, own.device, s.world.svc["ssh"], netip.AddrPortFrom(host1, 22))
	// Root's file has borte-log send to a log server, and an upgrade keeps it.
	log := s.logServer(t)
	log.leads(t, host1.String())

	// A release whose borted does not start: the old one comes back, and the
	// phone notices nothing.
	broken := "/root/borte-broken"
	if out, err := exec.Command("cp", "-a", newRelease, broken).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.RemoveAll(broken) })
	script := "#!/bin/sh\n[ \"$1\" = --version ] && echo 'borted " + is + "' && exit 0\nexit 1\n"
	if err := errors.Join(os.Remove(broken+"/bin/borted"), os.WriteFile(broken+"/bin/borted", []byte(script), 0o755)); err != nil { // #nosec G306 -- a program.
		t.Fatal(err)
	}
	out, err := exec.Command(broken+"/bin/borte", "upgrade").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "Borte "+was+" is back and runs, as before") {
		t.Fatalf("a release that does not start: %v\n%s", err, tail(string(out)))
	}
	open.say(t, "after an upgrade that was undone")
	own.reachesPlaces(t, s)
	if got := release(program); got != was || backups() != had+1 {
		t.Errorf("the gate runs %s again, not %s, and has %d backups, not %d", got, was, backups(), had+1)
	}
	for name, was := range newUsers {
		if got := hasUser(name); got != was {
			t.Errorf("%s is a user: %t before the upgrade that was undone, %t after", name, was, got)
		}
		if _, err := os.Lstat("/run/" + name); !was && !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the upgrade that was undone left the folder of %s's sockets: %v", name, err)
		}
	}

	// And one that does, begun on a terminal that then goes away.
	c := typesAt(t, newRelease+"/bin/borte", "upgrade")
	c.until("Stopping Borte's services")
	c.hangsUp()
	open.say(t, "after the upgrade")
	own.reachesPlaces(t, s) // still unlocked, with no new code
	own.movesLarge(t, s)    // its app holds the configuration main's gate gave it
	programs, err := filepath.Glob(program + "*")
	if err != nil || len(programs) != 9 {
		t.Fatalf("the gate's programs: %v, %v", programs, err)
	}
	for _, p := range programs {
		if got := release(p); got != is {
			t.Errorf("%s is of release %s, not %s", p, got, is)
		}
	}
	// One unit at a time: for several, systemctl is content with one of them.
	for _, unit := range []string{"borted.service", "borte-netd.service", "borte-proxy.service", "borte-lookup.socket", "borte-updates.socket", "borte-forwarding.service", "borte-backup.timer"} {
		for _, is := range []string{"is-active", "is-enabled"} {
			if said, err := exec.Command("systemctl", is, unit).Output(); err != nil { // #nosec G204 -- one of fourteen.
				t.Errorf("systemctl %s %s: %s, %v", is, unit, bytes.TrimSpace(said), err)
			}
		}
	}

	// Notices stay off until root turns them on, and systemd can start what
	// sends them: as its own user, in its sandbox, with no secret yet.
	off(t, "borte-notice", "borte-notice.socket", "borte-notice-root.socket")
	if said, err := exec.Command("systemctl", "start", "borte-notice.service").CombinedOutput(); err != nil {
		log, _ := exec.Command("journalctl", "-u", "borte-notice", "-n", "20", "--no-pager").Output()
		t.Errorf("borte-notice does not start: %v, %s%s", err, said, log)
	}
	for path, want := range map[string]string{"/run/borte-notice/notice.sock": "root:borted 660", "/run/borte-notice/root.sock": "root:root 600"} {
		if said, err := exec.Command("stat", "-c", "%U:%G %a", path).Output(); err != nil || strings.TrimSpace(string(said)) != want { // #nosec G204 -- one of two.
			t.Errorf("%s is %s (%v), not %s", path, bytes.TrimSpace(said), err, want)
		}
	}
	if said, err := exec.Command("ps", "-o", "user:20=", "-C", "borte-notice").Output(); err != nil || strings.TrimSpace(string(said)) != "borte-notice" {
		t.Errorf("borte-notice runs as %s (%v)", bytes.TrimSpace(said), err)
	}
	if said, err := exec.Command("systemctl", "stop", "borte-notice.socket", "borte-notice-root.socket", "borte-notice.service").CombinedOutput(); err != nil {
		t.Errorf("borte-notice does not stop: %v, %s", err, said)
	}
	if now, err := os.ReadFile("/etc/borte/install.json"); err != nil || !bytes.Equal(now, settings) {
		t.Errorf("the settings changed: %v, %s", err, now)
	}
	if _, err := os.Lstat("/var/lib/borte-upgrade"); !errors.Is(err, fs.ErrNotExist) || backups() != had+2 {
		t.Errorf("the upgrade's copy: %v, and there are %d backups, not %d", err, backups(), had+2)
	}

	// The other phone and the admin find the gate as they left it. The audit
	// log knows of one upgrade: the one undone never was.
	if status, _ := s.bring(t, "old", h.OldPhone, h.Roots).open(t, "https://"+gateName+"/"); status != http.StatusOK {
		t.Errorf("the other phone got %d from the gate", status)
	}
	laptop := s.bring(t, "laptop", h.Laptop, h.Roots)
	laptop.signIn(t, &h.Admin)
	laptop.find(t, "/people", `(data-person="[^"]+" data-name="`+regexp.QuoteMeta(personName)+`")`)
	said := "<strong>Borte</strong> " + is + " runs this gate now. Before it, " + was + " did."
	if _, log := laptop.open(t, "https://"+gateName+"/audit"); strings.Count(log, said) != 1 || strings.Count(log, " runs this gate now.") != 1 {
		t.Errorf("the audit log says %d times: %s", strings.Count(log, said), said)
	}
	log.whole(t, "after the upgrade")
	laptop.copyShows(t, "after the upgrade", "on", `<h2 class="end-name">`+logsName+`</h2>`)
	borte(t, "audit", "--off")
	off(t, "borte-log", "borte-log.socket")
	internet := s.tellers(t)
	internet.hub.isAsked(t, is)
	internet.hub.isAskedFromThePage(t, laptop, is)
	s.noticesOnAndOff(t, laptop, internet)
}

// whatIsThere is all of this server that Borte touches: its own files by their
// names, the system's users, and what the kernel and systemd hold.
func whatIsThere(t *testing.T) (out []string) {
	t.Helper()
	for _, top := range []string{"/etc", "/usr/local", "/var/lib", "/var/log", "/var/cache", "/var/tmp", "/run"} {
		_ = filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
			name := filepath.Base(path)
			if err == nil && strings.Contains(name, "borte") && path != "/run/borte-setup.lock" {
				out = append(out, path)
			}
			return nil // a file that went meanwhile is not Borte's
		})
	}
	for _, path := range []string{"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		text, err := os.ReadFile(path) // #nosec G304 -- one of six.
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %x", path, sha256.Sum256(text)))
	}
	for _, args := range [][]string{
		{"systemctl", "list-units", "--all", "--plain", "--no-legend", "borte*"},
		{"systemctl", "list-unit-files", "--no-legend", "borte*"},
		{"nft", "list", "tables"}, {"ip", "-o", "link", "show", "type", "wireguard"},
	} {
		said, err := exec.Command(args[0], args[1:]...).CombinedOutput() // #nosec G204 -- one of four.
		out = append(out, fmt.Sprintf("%s: %s %v", strings.Join(args, " "), said, err))
	}
	return out
}
