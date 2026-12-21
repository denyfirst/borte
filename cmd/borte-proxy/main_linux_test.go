//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/proxyclient"
	"github.com/denyfirst/borte/internal/proxywire"
)

const (
	childArgs  = "BORTE_PROXY_TEST_ARGS"
	childPorts = "BORTE_PROXY_TEST_PORTS"
	childMaker = "BORTE_PROXY_TEST_MAKER" // who made borte-netd's socket: root, in production
	gate       = "gate.example.org"
	bortedUID  = 64999
	proxyUID   = 64998 // borte-proxy's, when root runs the tests
)

// TestBorteProxyChild is borte-proxy itself, run by the test below as
// systemd would run it: with its sockets from descriptor 3 on. On its own
// it does nothing.
func TestBorteProxyChild(t *testing.T) {
	args := os.Getenv(childArgs)
	if args == "" {
		t.Skip("run only as the child of the test below")
	}
	var https, plain uint16
	if _, err := fmt.Sscan(os.Getenv(childPorts), &https, &plain); err != nil {
		t.Fatal(err)
	}
	httpsPort, httpPort = https, plain
	if _, err := fmt.Sscan(os.Getenv(childMaker), &netdUID); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	cfg, err := parseConfig(strings.Fields(args), os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(cfg, slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))); err != nil {
		fmt.Fprintln(os.Stderr, "RUN STOPPED:", err)
		os.Exit(1)
	}
}

// The web places' address and two devices, in the root-only test's own
// network. borte-netd is asked only about addresses a tunnel can have, so a
// device on 127.0.0.1 gets nothing.
var (
	webPlaces = netip.MustParseAddr("10.77.0.3")
	phone     = netip.MustParseAddr("10.77.0.14")
	laptop    = netip.MustParseAddr("10.77.0.15")
	loop      = netip.MustParseAddr("127.0.0.1")
)

// questionSocket is borte-netd's question socket: it says yes to the phone
// at place 5, and that every device is locked once lock is closed.
func questionSocket(t *testing.T, path string, lock <-chan struct{}) {
	t.Helper()
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- a test socket another user must reach.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, netwire.MaxMessage)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					req, err := netwire.Decode(buf[:n])
					if err != nil {
						return
					}
					r := netwire.Reply{Status: netwire.Refused}
					if req.Place == 5 && req.Addr == phone {
						r.Status = netwire.OK
					}
					select {
					case <-lock:
						r = netwire.Reply{Status: netwire.Locked}
					default:
					}
					out, _ := netwire.EncodeReply(req, r)
					_, _ = c.Write(out)
				}
			}()
		}
	}()
}

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// tcpFile is a listener at at, or on a free port for port 0, as systemd
// passes one.
func tcpFile(t *testing.T, at netip.AddrPort) (*os.File, uint16) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(at))
	if err != nil {
		t.Fatal(err)
	}
	f, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	_ = ln.Close() // the file holds its own duplicate
	t.Cleanup(func() { _ = f.Close() })
	return f, port
}

// place is where one borte-proxy of a test lives: its files, its sockets,
// the user it runs as, and where it serves.
type place struct {
	dir          string
	uid          int
	addr         netip.Addr
	https, plain uint16 // 0 for any free port
}

func (p place) state() string  { return filepath.Join(p.dir, "state") }
func (p place) borted() string { return filepath.Join(p.dir, "borted.sock") }
func (p place) netd() string   { return filepath.Join(p.dir, "question.sock") }

// newPlace makes one. Run by root, borte-proxy is another user on its own
// ports, as it is in production; else it is the test's own, on 127.0.0.1.
func newPlace(t *testing.T) place {
	t.Helper()
	dir, err := os.MkdirTemp("/var/tmp", "borte-proxy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := place{dir: dir, uid: os.Geteuid(), addr: loop}
	if p.uid == 0 {
		p.uid, p.addr, p.https, p.plain = proxyUID, webPlaces, httpsPort, httpPort
	}
	if err := errors.Join(os.Chmod(dir, 0o755), os.Mkdir(p.state(), 0o700), os.Chown(p.state(), p.uid, p.uid)); err != nil { // #nosec G302 -- another user must pass.
		t.Fatal(err)
	}
	return p
}

// wildcard puts a new certificate for the web places where borte-proxy
// keeps it.
func (p place) wildcard(t *testing.T) {
	t.Helper()
	chain, key, _ := pagestest.Issue(t, "*."+gate)
	for name, b := range map[string][]byte{keypair.PlacesFiles.Key: key, keypair.PlacesFiles.Cert: chain} {
		path := filepath.Join(p.state(), name)
		if err := errors.Join(os.WriteFile(path+".new", b, 0o600), os.Chown(path+".new", p.uid, p.uid), os.Rename(path+".new", path)); err != nil {
			t.Fatal(err)
		}
	}
}

// proxied is borte-proxy running as a child of the test.
type proxied struct {
	cmd          *exec.Cmd
	log          *output
	done         chan error
	ready        bool
	https, plain netip.AddrPort
}

// start runs borte-proxy with its sockets named names, and waits until it
// tells systemd it is ready, or stops.
func (p place) start(t *testing.T, names string) *proxied {
	t.Helper()
	notifyPath := filepath.Join(p.dir, "notify")
	_ = os.Remove(notifyPath)
	_ = os.Remove(p.borted())
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notify.Close() })
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: p.borted(), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	ask, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	t.Cleanup(func() { _ = ask.Close() })
	if err := errors.Join(os.Chmod(notifyPath, 0o666), os.Chmod(p.borted(), 0o666)); err != nil { // #nosec G302 -- test sockets another user must reach.
		t.Fatal(err)
	}
	r := &proxied{log: &output{}, done: make(chan error, 1)}
	var https, plain *os.File
	https, p.https = tcpFile(t, netip.AddrPortFrom(p.addr, p.https))
	plain, p.plain = tcpFile(t, netip.AddrPortFrom(p.addr, p.plain))
	r.https, r.plain = netip.AddrPortFrom(p.addr, p.https), netip.AddrPortFrom(p.addr, p.plain)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if p.uid != os.Geteuid() {
		exe = p.program(t, exe)
	}
	r.cmd = exec.Command(exe, "-test.run=^TestBorteProxyChild$", "-test.count=1") // #nosec G204 -- this test binary.
	r.cmd.Dir = p.dir
	r.cmd.ExtraFiles = []*os.File{https, plain, ask}
	r.cmd.Env = append(os.Environ(),
		childArgs+"=-name "+gate+" -places "+p.addr.String()+" -borted-uid "+strconv.Itoa(bortedUID)+" -borted "+p.borted()+" -netd "+p.netd()+
			" -certd "+filepath.Join(p.dir, "certd.sock")+" -state-dir "+p.state(),
		fmt.Sprintf("%s=%d %d", childPorts, p.https, p.plain), fmt.Sprintf("%s=%d", childMaker, os.Geteuid()),
		"LISTEN_FDS=3", "LISTEN_FDNAMES="+names, "NOTIFY_SOCKET="+notifyPath, "SSL_CERT_FILE="+p.authorities(t), "SSL_CERT_DIR="+p.state())
	r.cmd.Stdout, r.cmd.Stderr = r.log, r.log
	if p.uid != os.Geteuid() {
		id := uint32(p.uid) // #nosec G115 -- a small constant.
		r.cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: id, Gid: id}}
	}
	if err := r.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { r.done <- r.cmd.Wait() }()
	t.Cleanup(func() { _ = r.cmd.Process.Kill() })
	told := make(chan bool, 1)
	go func() {
		b := make([]byte, 64)
		n, _ := notify.Read(b)
		told <- string(b[:n]) == "READY=1"
	}()
	select {
	case r.ready = <-told:
	case err := <-r.done:
		r.done <- err
	case <-time.After(15 * time.Second):
		t.Fatalf("not ready:\n%s", r.log)
	}
	return r
}

// authorities is a file with the one public authority borte-proxy knows
// here: the tests' own.
func (p place) authorities(t *testing.T) string {
	t.Helper()
	chain, _, _ := pagestest.Issue(t, "any.lab")
	_, ca := pem.Decode(chain)
	path := filepath.Join(p.dir, "authorities.pem")
	if err := os.WriteFile(path, ca, 0o644); err != nil { // #nosec G306 -- another user must read it.
		t.Fatal(err)
	}
	return path
}

// program is a copy of the test binary that another user may run.
func (p place) program(t *testing.T, self string) string {
	t.Helper()
	data, err := os.ReadFile(self) // #nosec G304 -- the test binary itself.
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(p.dir, "proxy.test")
	if err := os.WriteFile(exe, data, 0o755); err != nil { // #nosec G306 -- a program another user must run.
		t.Fatal(err)
	}
	return exe
}

// stop ends borte-proxy as systemd does.
func (p *proxied) stop(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-p.done:
		if err != nil || !strings.Contains(p.log.String(), "borte-proxy is stopping") {
			t.Errorf("stopped with %v:\n%s", err, p.log)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("it went on after SIGTERM:\n%s", p.log)
	}
}

// browser is one on device, which finds every name at borte-proxy.
func (p *proxied) browser(device netip.Addr) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pagestest.Roots()},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(device, 0))}).DialContext(ctx, "tcp", p.https.String())
		}}}
}

// get opens a web place's name as a browser on device does, on a new
// connection, and returns the status, the page and the leaf's serial number.
func (p *proxied) get(t *testing.T, device netip.Addr, label string) (int, string, string) {
	t.Helper()
	c := p.browser(device)
	defer c.CloseIdleConnections()
	res, err := c.Get("https://" + label + "." + gate + "/")
	if err != nil {
		return 0, err.Error(), ""
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.TLS.PeerCertificates[0].SerialNumber.String()
}

const socketNames = "https:http:borted"

var wiki = []proxywire.Place{{Number: 5, Label: "wiki", Name: "Wiki", Icon: "i-doc", App: netip.MustParseAddrPort("10.20.5.10:8080")}}

// borte-proxy as a process, ready with no certificate and no web places,
// opens nothing. It takes the wildcard when systemd reloads it, and a
// table from no user but borted. No other process of its user can read its
// memory. It ends when systemd stops it.
func TestBorteProxyOpensNothingOnItsOwn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run by root, the test below stands in for it")
	}
	at := newPlace(t)
	p := at.start(t, socketNames)
	if !p.ready {
		t.Fatalf("it did not start:\n%s", p.log)
	}
	if status, why, _ := p.get(t, loop, "wiki"); status != 0 {
		t.Fatalf("without a certificate: %d, %.80q\n%s", status, why, p.log)
	}
	reload := func(old string) string {
		t.Helper()
		at.wildcard(t)
		if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			if status, _, serial := p.get(t, loop, "wiki"); status != 0 && serial != old {
				return serial
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("the certificate was not taken:\n%s", p.log)
		return ""
	}
	reload(reload(""))
	none := func(when string) {
		t.Helper()
		if status, body, _ := p.get(t, loop, "wiki"); status != 404 || !strings.Contains(body, "<h1>No place here</h1>") {
			t.Errorf("%s: %d, %.80q", when, status, body)
		}
	}
	none("without a table")
	if v, err := proxyclient.New(at.borted(), uint32(os.Geteuid()), gate).Table(context.Background(), 1, wiki); err == nil { // #nosec G115 -- a Linux UID fits in uint32.
		t.Errorf("a table from another user than borted was taken: %d", v)
	}
	none("after a refused table")
	req, err := http.NewRequest("GET", "http://"+p.plain.String()+"/page", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "wiki." + gate
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusPermanentRedirect || res.Header.Get("Location") != "https://wiki."+gate+"/page" {
		t.Errorf("port 80: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	p.stop(t)
}

// borte-proxy starts only with the three sockets it is to have, each where
// it is to be, and never says it is ready otherwise.
func TestBorteProxyStartsOnlyWithItsOwnSockets(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run by root, borte-proxy is another user")
	}
	for what, names := range map[string]string{
		"one name twice": "https:https:borted", "a name it does not know": "https:http:root", "HTTPS as borted's": "borted:http:https", "no names": "",
	} {
		p := newPlace(t).start(t, names)
		if p.ready {
			t.Errorf("%s: it said it is ready", what)
			continue
		}
		if err := <-p.done; err == nil || !strings.Contains(p.log.String(), "RUN STOPPED: the sockets:") {
			t.Errorf("%s: stopped with %v:\n%s", what, err, p.log)
		}
	}
}

// borte-proxy never runs as borted's user.
func TestBorteProxyRefusesToBeBorted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is refused before")
	}
	err := run(config{BortedUID: uint32(os.Geteuid()), Name: gate, StateDir: t.TempDir()}, slog.New(slog.DiscardHandler)) // #nosec G115 -- a Linux UID fits in uint32.
	if err == nil || !strings.Contains(err.Error(), "not as borted's") {
		t.Fatalf("as borted: %v", err)
	}
}

func rootOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
}

// borte-proxy never runs as root.
func TestKernelBorteProxyRefusesRoot(t *testing.T) {
	rootOnly(t)
	err := run(config{BortedUID: bortedUID, Name: gate, StateDir: t.TempDir()}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "not as root") {
		t.Fatalf("as root: %v", err)
	}
}

// With root, borted and borte-proxy as the three users they are: the web
// places borted sends are the ones that open, a changed table takes the
// place of the last at once, borte-netd's answer decides each request, and
// no other process of borte-proxy's user can read its memory.
func TestKernelBorteProxyOpensWhatBortedSends(t *testing.T) {
	at, p, lock := threeUsers(t)
	if st, err := os.Stat(fmt.Sprintf("/proc/%d/environ", p.cmd.Process.Pid)); err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Errorf("borte-proxy's memory is its user's to read: %+v, %v", st, err)
	}
	send := func(v uint64, table []proxywire.Place) { at.send(t, p, v, table) }
	want := func(when string, device netip.Addr, label string, status int, says string) {
		t.Helper()
		if got, body, _ := p.get(t, device, label); got != status || !strings.Contains(body, "<h1>"+says+"</h1>") {
			t.Errorf("%s: %d, %.200q\n%s", when, got, body, p.log)
		}
	}
	want("before a table", phone, "wiki", 404, "No place here")
	send(1, wiki)
	want("after it", phone, "wiki", 502, "Wiki is not answering")
	want("a device with no access", laptop, "wiki", 404, "No place here")
	want("a name with no place", phone, "git", 404, "No place here")
	moved := slices.Clone(wiki)
	moved[0].Label = "git"
	send(2, moved)
	want("its old name", phone, "wiki", 404, "No place here")
	want("its new name", phone, "git", 502, "Wiki is not answering")
	close(lock)
	want("a locked device", phone, "git", 403, "Locked")
	p.stop(t)
	if log := p.log.String(); !strings.Contains(log, "port=443 device=10.77.0.14 ") || !strings.Contains(log, " place=wiki") {
		t.Errorf("the journal says nothing of the phone at wiki:\n%s", log)
	}
}

// threeUsers is borte-proxy running as its own user with a wildcard, in a
// network with two devices and an app's address, beside a borte-netd that
// answers as questionSocket says.
func threeUsers(t *testing.T) (at place, p *proxied, lock chan struct{}) {
	t.Helper()
	rootOnly(t)
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("ip: %v: %s", err, out)
	}
	for _, a := range []netip.Addr{webPlaces, phone, laptop, wiki[0].App.Addr()} {
		if out, err := exec.Command("ip", "address", "replace", a.String()+"/32", "dev", "lo").CombinedOutput(); err != nil { // #nosec G204 -- fixed addresses, in the test's own namespace.
			t.Fatalf("ip %s: %v: %s", a, err, out)
		}
	}
	at = newPlace(t)
	at.wildcard(t)
	lock = make(chan struct{})
	questionSocket(t, at.netd(), lock)
	p = at.start(t, socketNames)
	if !p.ready {
		t.Fatalf("it did not start:\n%s", p.log)
	}
	return at, p, lock
}

// asBorted runs f with borted's user: a socket's peer is the user that
// connected.
func (p place) asBorted(t *testing.T, f func(*proxyclient.Client) error) error {
	t.Helper()
	if err := syscall.Setresuid(-1, bortedUID, -1); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := syscall.Setresuid(-1, 0, -1); err != nil {
			t.Fatal(err)
		}
	}()
	return f(proxyclient.New(p.borted(), 0, gate))
}

// send sends version v of the table as borted does.
func (p place) send(t *testing.T, to *proxied, v uint64, table []proxywire.Place) {
	t.Helper()
	if err := p.asBorted(t, func(c *proxyclient.Client) error {
		served, err := c.Table(context.Background(), v, table)
		if err == nil && served != v {
			err = fmt.Errorf("%d served", served)
		}
		return err
	}); err != nil {
		t.Fatalf("table %d: %v\n%s", v, err, to.log)
	}
}

// The app itself opens, held to the public certificate borted's look saw,
// and to its renewal; another certificate stops the place and borted hears
// of it; and a lock ends what runs. What an app says out of turn is in no
// journal.
func TestKernelBorteProxyOpensTheAppItself(t *testing.T) {
	at, p, lock := threeUsers(t)
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/stream":
			for q.Context().Err() == nil {
				_, _ = io.WriteString(w, "data\n")
				_ = http.NewResponseController(w).Flush()
				time.Sleep(20 * time.Millisecond)
			}
		case "/out-of-turn":
			c, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			_ = rw.Flush()
			time.Sleep(100 * time.Millisecond)
			_, _ = rw.WriteString("secret-out-of-turn")
			_ = rw.Flush()
			time.Sleep(100 * time.Millisecond)
		default:
			_, _ = fmt.Fprintf(w, "the app itself, for %s at %s", q.Header.Get("X-Forwarded-For"), q.Host)
		}
	}))
	ln, err := net.Listen("tcp", wiki[0].App.String())
	if err != nil {
		t.Fatal(err)
	}
	_ = app.Listener.Close()
	app.Listener = ln
	var shown atomic.Pointer[tls.Certificate]
	issue := func(name string) {
		chain, key, _ := pagestest.Issue(t, name)
		c, err := tls.X509KeyPair(chain, key)
		if err != nil {
			t.Fatal(err)
		}
		shown.Store(&c)
	}
	issue("appliance.lab")
	app.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return shown.Load(), nil }}
	app.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	app.StartTLS()
	t.Cleanup(func() { app.CloseClientConnections(); app.Close() })

	table := slices.Clone(wiki)
	table[0].TLS = true
	if err := at.asBorted(t, func(c *proxyclient.Client) error {
		table[0].Cert, err = c.Look(context.Background(), table[0].App, "wiki")
		return err
	}); err != nil || table[0].Cert != (appcert.Cert{Name: "appliance.lab"}) {
		t.Fatalf("the look: %+v, %v\n%s", table[0].Cert, err, p.log)
	}
	at.send(t, p, 1, table)
	if status, body, _ := p.get(t, phone, "wiki"); status != 200 || body != "the app itself, for 10.77.0.14 at wiki."+gate {
		t.Fatalf("%d, %.200q\n%s", status, body, p.log)
	}
	if status, body, _ := p.get(t, laptop, "wiki"); status != 404 || !strings.Contains(body, "<h1>No place here</h1>") {
		t.Errorf("a device with no access: %d, %.200q", status, body)
	}
	issue("appliance.lab")
	if status, body, _ := p.get(t, phone, "wiki"); status != 200 {
		t.Errorf("a renewed certificate: %d, %.200q\n%s", status, body, p.log)
	}

	c := p.browser(phone)
	defer c.CloseIdleConnections()
	res, err := c.Get("https://wiki." + gate + "/out-of-turn")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(res.Body); err != nil || string(b) != "ok" {
		t.Errorf("%q, %v", b, err)
	}
	_ = res.Body.Close()
	time.Sleep(300 * time.Millisecond)

	res, err = c.Get("https://wiki." + gate + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if _, err := io.ReadFull(res.Body, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	issue("thief.lab")
	if status, body, _ := p.get(t, phone, "wiki"); status != 503 || !strings.Contains(body, "<h1>Wiki is stopped</h1>") {
		t.Errorf("another certificate: %d, %.200q\n%s", status, body, p.log)
	}
	start := time.Now()
	if _, err := io.Copy(io.Discard, res.Body); err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("the stream of a stopped place ended after %v with %v", time.Since(start), err)
	}
	if err := at.asBorted(t, func(c *proxyclient.Client) error {
		served, stops, err := c.Wait(context.Background(), 1)
		if err == nil && (served != 1 || len(stops) != 1 || stops[0].Number != 5 || stops[0].Shown.Name != "thief.lab") {
			err = fmt.Errorf("table %d, %+v", served, stops)
		}
		return err
	}); err != nil {
		t.Errorf("borted heard: %v", err)
	}

	issue("appliance.lab")
	if err := at.asBorted(t, func(c *proxyclient.Client) error {
		table[0].Cert, err = c.Look(context.Background(), table[0].App, "wiki")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	at.send(t, p, 2, table)
	res, err = c.Get("https://wiki." + gate + "/stream")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("once trusted: %v, %v\n%s", res, err, p.log)
	}
	defer res.Body.Close()
	close(lock)
	start = time.Now()
	if _, err := io.Copy(io.Discard, res.Body); err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("a locked device's stream ended after %v with %v", time.Since(start), err)
	}
	if status, body, _ := p.get(t, phone, "wiki"); status != 403 || !strings.Contains(body, "<h1>Locked</h1>") {
		t.Errorf("a locked device: %d, %.200q", status, body)
	}
	p.stop(t)
	if log := p.log.String(); strings.Contains(log, "secret") || strings.Contains(log, "/stream") || !strings.Contains(log, "showed another certificate") {
		t.Errorf("the journal:\n%s", log)
	}
}
