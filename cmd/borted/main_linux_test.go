//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/seqpacket"
	"github.com/denyfirst/borte/internal/store/storetest"
)

const (
	childArgs    = "BORTED_TEST_ARGS"
	childMore    = "BORTED_TEST_MORE_ARGS" // flags after childArgs's
	childPort    = "BORTED_TEST_PORT"
	childDNSPort = "BORTED_TEST_DNS_PORT"
	childRootUID = "BORTED_TEST_ROOT_UID"
	testName     = "gate.example.org"
)

// TestBortedChild is borted itself, run by the tests below as systemd would
// run it: with its sockets from descriptor 3 on. On its own it does
// nothing.
func TestBortedChild(t *testing.T) {
	args := os.Getenv(childArgs)
	if args == "" {
		t.Skip("run only as the child of the tests below")
	}
	port, _ := strconv.ParseUint(os.Getenv(childPort), 10, 16)
	httpsPort = uint16(port)
	port, _ = strconv.ParseUint(os.Getenv(childDNSPort), 10, 16)
	dnsPort = uint16(port)
	netdUID = uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	lookupUID, proxyUID, updatesUID = netdUID, netdUID, netdUID
	rootUID = netdUID
	if uid, err := strconv.ParseUint(os.Getenv(childRootUID), 10, 32); err == nil {
		rootUID = uint32(uid)
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	cfg, err := parseConfig(strings.Fields(args+" "+os.Getenv(childMore)), os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(cfg, slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))); err != nil {
		fmt.Fprintln(os.Stderr, "RUN STOPPED:", err)
		os.Exit(1)
	}
}

// fakeNetd answers Peers with an empty page.
func fakeNetd(t *testing.T, path string) {
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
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
					out, _ := netwire.EncodeReply(req, netwire.Reply{Status: netwire.OK})
					_, _ = c.Write(out)
				}
			}()
		}
	}()
}

// lookupLog is what the fake borte-lookup was asked: the way, U or T, and
// the name.
type lookupLog struct {
	mu    sync.Mutex
	asked []string
}

func (l *lookupLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.asked)
}

// rebindName is a name the fake resolver leads into the devices' block.
const rebindName = "rebind.example."

// fakeLookup answers as borte-lookup would, for a resolver that leads
// every name to 192.0.2.7, and rebindName into the devices' block.
func fakeLookup(t *testing.T, path string) *lookupLog {
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	l := &lookupLog{}
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				n, err := c.Read(buf)
				var m dnsmessage.Message
				if err != nil || n < 2 || m.Unpack(buf[1:n]) != nil || len(m.Questions) != 1 {
					return
				}
				q := m.Questions[0]
				l.mu.Lock()
				l.asked = append(l.asked, string(buf[0])+" "+q.Name.String())
				l.mu.Unlock()
				to := [4]byte{192, 0, 2, 7}
				if q.Name.String() == rebindName {
					to = [4]byte{127, 0, 0, 9}
				}
				m.Response, m.RecursionAvailable = true, true
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
					Body:   &dnsmessage.AResource{A: to},
				}}
				out, err := m.Pack()
				if err != nil {
					return
				}
				_, _ = c.Write(append([]byte{'A'}, out...))
			}()
		}
	}()
	return l
}

// testSockets are borted's five sockets as systemd passes them.
type testSockets struct {
	admin, pages, dnsUDP, dnsTCP, root *os.File
	port, dnsPort                      int
	rootPath                           string
}

func (s testSockets) files() []*os.File {
	return []*os.File{s.admin, s.pages, s.dnsUDP, s.dnsTCP, s.root}
}

const socketNames = "admin:pages:dns-udp:dns-tcp:root"

func allSockets(t *testing.T) testSockets {
	t.Helper()
	var s testSockets
	s.admin, s.pages, s.port = listeners(t)
	s.dnsUDP, s.dnsTCP, s.dnsPort = dnsSockets(t)
	s.root, s.rootPath = unixSocket(t, "unixpacket")
	return s
}

// dnsSockets returns a UDP socket and a TCP listener on one free port at
// 127.0.0.1, as systemd binds the resolver's on the pages address.
func dnsSockets(t *testing.T) (udp, tcp *os.File, port int) {
	t.Helper()
	for range 50 {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port = l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			_ = l.Close()
			continue
		}
		tf, _ := l.File()
		uf, _ := u.File()
		_, _ = l.Close(), u.Close() // the files hold their own duplicates
		t.Cleanup(func() { _, _ = tf.Close(), uf.Close() })
		return uf, tf, port
	}
	t.Fatal("no free port for both UDP and TCP")
	return nil, nil, 0
}

// unixSocket returns a listening socket of the network's kind at a path
// of its own, as systemd makes root's.
func unixSocket(t *testing.T, network string) (*os.File, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.sock")
	ln, err := net.ListenUnix(network, &net.UnixAddr{Name: path, Net: network})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	f, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close() // the file holds its own duplicate
	t.Cleanup(func() { _ = f.Close() })
	return f, path
}

// testCeiling is the ceiling borted's tests run under.
const testCeiling = "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,443,445\nallow 10.20.0.0/16 udp 53\n"

// testSettings are the installer's settings for the gateway borted's tests
// name in its flags.
const testSettings = `{"endpoint":"gate.example.org","name":"` + testName + `","port":51820,"block":"127.0.0.0/24",` +
	`"pages":"127.0.0.1","admin":"127.0.0.2","places":"127.0.0.3","allowed_ips":["127.0.0.0/24","10.20.0.0/16"],` +
	`"installed":"2026-11-30T09:41:07Z"}`

// sealDir is the directory systemd passes borted's credentials in: the
// sealing key, a copy of the ceiling and the settings, each readable by
// borted alone.
func sealDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, seal.KeySize)
	_, _ = rand.Read(key)
	if err := os.WriteFile(filepath.Join(dir, seal.Credential), key, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ceiling.Credential), []byte(testCeiling), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, install.SettingsCredential), []byte(testSettings), 0o400); err != nil {
		t.Fatal(err)
	}
	return dir
}

// listeners returns two TCP listeners on one free port, at 127.0.0.2 for
// the admin page and 127.0.0.1 for the pages.
func listeners(t *testing.T) (admin, pagesLn *os.File, port int) {
	t.Helper()
	for range 20 {
		p, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = p.Addr().(*net.TCPAddr).Port
		a, err := net.Listen("tcp4", "127.0.0.2:"+strconv.Itoa(port))
		if err != nil {
			_ = p.Close()
			continue
		}
		af, _ := a.(*net.TCPListener).File()
		pf, _ := p.(*net.TCPListener).File()
		_, _ = a.Close(), p.Close() // the files hold their own duplicates
		t.Cleanup(func() { _, _ = af.Close(), pf.Close() })
		return af, pf, port
	}
	t.Fatal("no free port on both loopback addresses")
	return nil, nil, 0
}

type child struct {
	cmd    *exec.Cmd
	mu     sync.Mutex
	logs   bytes.Buffer
	done   chan error
	lookup *lookupLog
}

func (c *child) log() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.logs.String()
}

// startBorted runs borted on the given sockets and waits until it tells
// systemd it is ready, or stops.
// env adds to or overrides the child's environment.
func startBorted(t *testing.T, stateDir string, files []*os.File, names, root string, port, dnsPort int, env ...string) *child {
	t.Helper()
	run := t.TempDir()
	netd, lookupAt := filepath.Join(run, "netd.sock"), filepath.Join(run, "lookup.sock")
	fakeNetd(t, netd)
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(run, "notify"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notify.Close() })
	c := &child{done: make(chan error, 1), lookup: fakeLookup(t, lookupAt)}
	c.cmd = exec.Command(os.Args[0], "-test.run=^TestBortedChild$", "-test.count=1") // #nosec G204 -- this test binary.
	c.cmd.ExtraFiles = files
	c.cmd.Env = append(os.Environ(),
		childArgs+"=-name "+testName+" -admin 127.0.0.2 -pages 127.0.0.1 -places 127.0.0.3 -block 127.0.0.0/24"+
			" -state-dir "+stateDir+" -netd "+netd+" -lookup "+lookupAt+" -root "+root,
		childPort+"="+strconv.Itoa(port), childDNSPort+"="+strconv.Itoa(dnsPort),
		"LISTEN_FDS="+strconv.Itoa(len(files)), "LISTEN_FDNAMES="+names, "NOTIFY_SOCKET="+filepath.Join(run, "notify"),
		"CREDENTIALS_DIRECTORY="+sealDir(t))
	c.cmd.Env = append(c.cmd.Env, env...)
	stderr, err := c.cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		s := bufio.NewScanner(stderr)
		for s.Scan() {
			c.mu.Lock()
			c.logs.WriteString(s.Text() + "\n")
			c.mu.Unlock()
		}
		c.done <- c.cmd.Wait()
	}()
	t.Cleanup(func() {
		if c.cmd.ProcessState == nil {
			_ = c.cmd.Process.Kill()
			<-c.done
		}
	})
	ready := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		_ = notify.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, _ := notify.Read(buf)
		ready <- string(buf[:n])
	}()
	select {
	case msg := <-ready:
		if msg != "READY=1" {
			t.Fatalf("borted told systemd %q:\n%s", msg, c.log())
		}
	case err := <-c.done:
		c.done <- err
	}
	return c
}

func (c *child) stop(t *testing.T) {
	t.Helper()
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-c.done:
		if err != nil {
			t.Fatalf("borted stopped with %v:\n%s", err, c.log())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("borted did not stop on SIGTERM:\n%s", c.log())
	}
}

func dialPages(addr string, roots *x509.CertPool) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
		&tls.Config{RootCAs: roots, ServerName: testName, MinVersion: tls.VersionTLS13})
}

func waitFor(t *testing.T, c *child, what string) {
	t.Helper()
	for range 100 {
		if strings.Contains(c.log(), what) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("borted never said %q:\n%s", what, c.log())
}

// borted takes exactly the sockets systemd passed, serves the pages on both
// with the certificate it is given once it has one, keeps the one in use
// when a new one is refused, and stops cleanly.
func TestBortedServesThePagesFromTheSocketsSystemdPassed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root; TestKernelBortedRefusesRoot covers that")
	}
	dir := storetest.Dir(t)
	s := allSockets(t)
	c := startBorted(t, dir, s.files(), socketNames, s.rootPath, s.port, s.dnsPort)
	adminAt, pagesAt := "127.0.0.2:"+strconv.Itoa(s.port), "127.0.0.1:"+strconv.Itoa(s.port)
	waitFor(t, c, "borte-netd answers")
	for _, said := range []string{"the audit log is whole", "there is no certificate yet"} {
		waitFor(t, c, said)
	}
	// Not even a process of borted's own user, as this test is, can read
	// borted through /proc.
	if _, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", c.cmd.Process.Pid)); err == nil {
		t.Fatal("another process of borted's user read its environment")
	}

	// No certificate yet: every handshake is refused.
	chain, key, roots := pagestest.Issue(t, testName)
	if conn, err := dialPages(adminAt, roots); err == nil {
		_ = conn.Close()
		t.Fatal("a handshake completed without a certificate")
	}

	// Root puts one in place and tells borted.
	me := uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	if err := privfile.Write(dir, keypair.PagesFiles.Cert, me, chain); err != nil {
		t.Fatal(err)
	}
	if err := privfile.Write(dir, keypair.PagesFiles.Key, me, key); err != nil {
		t.Fatal(err)
	}
	_ = c.cmd.Process.Signal(syscall.SIGHUP)
	waitFor(t, c, "serving the certificate")
	client := &http.Client{Timeout: 5 * time.Second}
	for _, at := range []string{adminAt, pagesAt} {
		client.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", at)
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true,
		}
		resp, err := client.Get("https://" + testName + "/assets/borte.css")
		if err != nil {
			t.Fatalf("%s: %v\n%s", at, err, c.log())
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Security-Policy") != pages.CSP || resp.ProtoMajor != 2 {
			t.Fatalf("%s: %s %d", at, resp.Proto, resp.StatusCode)
		}
		req, _ := http.NewRequest(http.MethodGet, "https://"+testName+"/", nil)
		req.Host = "127.0.0.2"
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("%s by address: %d", at, resp.StatusCode)
		}
	}
	// The sign-in page is the admin listener's alone. This test's address
	// is no admin's admin device, so the page turns it away.
	for at, want := range map[string]int{adminAt: http.StatusForbidden, pagesAt: http.StatusNotFound} {
		client.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", at)
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true,
		}
		resp, err := client.Get("https://" + testName + "/sign-in")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want || want == http.StatusForbidden && !strings.Contains(string(body), "This device signs no one in") {
			t.Fatalf("the sign-in page on %s: %d\n%s", at, resp.StatusCode, body)
		}
	}

	// A certificate for another name is refused, and the one in use stays.
	other, otherKey, _ := pagestest.Issue(t, "other.example.org")
	if err := privfile.Write(dir, keypair.PagesFiles.Cert, me, other); err != nil {
		t.Fatal(err)
	}
	if err := privfile.Write(dir, keypair.PagesFiles.Key, me, otherKey); err != nil {
		t.Fatal(err)
	}
	_ = c.cmd.Process.Signal(syscall.SIGHUP)
	waitFor(t, c, "the certificate was not taken")
	conn, err := dialPages(pagesAt, roots)
	if err != nil {
		t.Fatalf("the certificate in use was dropped: %v", err)
	}
	_ = conn.Close()

	c.stop(t)
	logs := c.log()
	for _, secret := range [][]byte{key, otherKey} {
		if strings.Contains(logs, strings.Split(string(secret), "\n")[1]) {
			t.Fatal("a key reached the log")
		}
	}
}

// query is one question as a device's resolver sends it.
func query(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// askOver sends msg from the address from to borted's resolver over udp or
// tcp, and returns the answer, or an error when none came within two
// seconds.
func askOver(network, from string, port int, msg []byte) (dnsmessage.Message, error) {
	var m dnsmessage.Message
	d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.UDPAddr{IP: net.ParseIP(from)}}
	if network == "tcp" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(from)}
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...) // #nosec G115 -- a test query is short.
	}
	c, err := d.Dial(network+"4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return m, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(msg); err != nil {
		return m, err
	}
	buf := make([]byte, 65536)
	n, err := 0, error(nil)
	if network == "tcp" {
		if _, err = io.ReadFull(c, buf[:2]); err == nil {
			n = int(binary.BigEndian.Uint16(buf))
			_, err = io.ReadFull(c, buf[:n])
		}
	} else {
		n, err = c.Read(buf)
	}
	if err != nil {
		return m, err
	}
	return m, m.Unpack(buf[:n])
}

// borted answers devices on the pages address: the gate's own names
// itself, the others through borte-lookup the way the device asked,
// nothing to an address outside the devices' block, and no name reaches
// its log.
func TestBortedAnswersDevicesNames(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root; TestKernelBortedRefusesRoot covers that")
	}
	s := allSockets(t)
	c := startBorted(t, storetest.Dir(t), s.files(), socketNames, s.rootPath, s.port, s.dnsPort)
	waitFor(t, c, "borte-netd answers")
	for i, q := range []struct {
		network, from, name string
		qtype               dnsmessage.Type
		rcode               dnsmessage.RCode
		to                  string // the one address in the answer, or none
	}{
		{"udp", "127.0.0.1", testName + ".", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "127.0.0.1"},
		{"tcp", "127.0.0.7", "Shop." + testName + ".", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "127.0.0.3"},
		{"udp", "127.0.0.7", testName + ".", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, ""},
		{"udp", "127.0.0.7", "example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "192.0.2.7"},
		{"tcp", "127.0.0.7", "example.net.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "192.0.2.7"},
		{"udp", "127.0.0.7", rebindName, dnsmessage.TypeA, dnsmessage.RCodeServerFailure, ""},
		{"udp", "127.0.0.7", "_gateway.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, ""},
	} {
		id := uint16(0x4200 + i) // #nosec G115 -- a handful of cases.
		got, err := askOver(q.network, q.from, s.dnsPort, query(t, id, q.name, q.qtype))
		if err != nil {
			t.Errorf("%s %s: %v\n%s", q.network, q.name, err, c.log())
			continue
		}
		to := ""
		if len(got.Answers) == 1 {
			if a, ok := got.Answers[0].Body.(*dnsmessage.AResource); ok {
				to = netip.AddrFrom4(a.A).String()
			}
		}
		if got.ID != id || !got.Response || got.RCode != q.rcode || to != q.to || len(got.Answers) > 1 {
			t.Errorf("%s %s: ID %#x, %v, %d answers, to %q", q.network, q.name, got.ID, got.RCode, len(got.Answers), to)
		}
	}
	if got, want := c.lookup.all(), []string{"U example.com.", "T example.net.", "U " + rebindName}; !slices.Equal(got, want) {
		t.Errorf("borte-lookup was asked %q; want %q", got, want)
	}
	for _, network := range []string{"udp", "tcp"} {
		if got, err := askOver(network, "127.1.0.1", s.dnsPort, query(t, 7, testName+".", dnsmessage.TypeA)); err == nil {
			t.Errorf("%s from outside the devices' block: answered %v", network, got.RCode)
		}
	}
	c.stop(t)
	logs := strings.ToLower(c.log())
	for _, name := range []string{"example.com", "example.net", "rebind", "shop", "_gateway"} {
		if strings.Contains(logs, name) {
			t.Errorf("%q reached the log:\n%s", name, logs)
		}
	}
}

// askRootAt sends one message on root's socket and returns the reply.
func askRootAt(path string, msg []byte) ([]byte, error) {
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	deadline := time.Now().Add(10 * time.Second)
	if err := seqpacket.Write(c, msg, deadline); err != nil {
		return nil, err
	}
	return seqpacket.Read(c, rootwire.MaxMessage, deadline)
}

// borted answers root on the socket systemd made, and only the UID it
// admits there: a peer of any other UID is refused without a word.
func TestBortedAnswersRootOnItsSocketAlone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root; TestKernelBortedRefusesRoot covers that")
	}
	list := rootwire.Request{Verb: rootwire.AdminList}
	msg, err := rootwire.EncodeRequest(list)
	if err != nil {
		t.Fatal(err)
	}
	s := allSockets(t)
	c := startBorted(t, storetest.Dir(t), s.files(), socketNames, s.rootPath, s.port, s.dnsPort)
	data, err := askRootAt(s.rootPath, msg)
	if err != nil {
		t.Fatalf("root was not answered: %v\n%s", err, c.log())
	}
	if reply, err := rootwire.DecodeReply(list, data); err != nil || !reply.OK || len(reply.Admins) != 0 {
		t.Fatalf("admin-list: %v, %v", reply.OK, err)
	}
	// A request not in its verb's one form is answered with a refusal.
	data, err = askRootAt(s.rootPath, []byte(`{"verb":"admin-list","name":"Aysel"}`))
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := rootwire.DecodeReply(rootwire.Request{}, data); err != nil || reply.OK || !strings.Contains(reply.Why, "did not understand") {
		t.Fatalf("a malformed request: %v, %q, %v", reply.OK, reply.Why, err)
	}
	c.stop(t)

	// A borted that admits another UID gives this one nothing.
	other := allSockets(t)
	o := startBorted(t, storetest.Dir(t), other.files(), socketNames, other.rootPath, other.port, other.dnsPort,
		childRootUID+"="+strconv.Itoa(os.Geteuid()+1))
	if data, err := askRootAt(other.rootPath, msg); err == nil {
		t.Fatalf("another UID was answered: %d bytes", len(data))
	}
	waitFor(t, o, "root's socket refused a peer")
	o.stop(t)
}

// borted does not start without its sealing key, or with one that is not
// borted's alone or not a whole key.
func TestBortedNeedsItsSealingKey(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root first")
	}
	open := t.TempDir()
	if err := os.WriteFile(filepath.Join(open, seal.Credential), make([]byte, seal.KeySize), 0o404); err != nil {
		t.Fatal(err)
	}
	short := t.TempDir()
	if err := os.WriteFile(filepath.Join(short, seal.Credential), make([]byte, seal.KeySize-1), 0o400); err != nil {
		t.Fatal(err)
	}
	for label, dir := range map[string]string{
		"no credentials":          "",
		"no key among them":       t.TempDir(),
		"a key others can read":   open,
		"a key short of 32 bytes": short,
	} {
		s := allSockets(t)
		b := startBorted(t, storetest.Dir(t), s.files(), socketNames, s.rootPath, s.port, s.dnsPort, "CREDENTIALS_DIRECTORY="+dir)
		select {
		case err := <-b.done:
			if err == nil || !strings.Contains(b.log(), "sealing key") {
				t.Errorf("%s: %v\n%s", label, err, b.log())
			}
		case <-time.After(15 * time.Second):
			t.Errorf("%s: borted kept running", label)
			_ = b.cmd.Process.Kill()
		}
	}
}

// borted does not start without systemd's copy of the ceiling, or with one
// another user can read, one that is not a regular file, or one that does
// not parse.
func TestBortedNeedsItsCeiling(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root first")
	}
	creds := func(write func(dir string) error) string {
		dir := sealDir(t)
		if err := os.Remove(filepath.Join(dir, ceiling.Credential)); err != nil {
			t.Fatal(err)
		}
		if err := write(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	at := func(dir string) string { return filepath.Join(dir, ceiling.Credential) }
	for label, dir := range map[string]string{
		"no ceiling": creds(func(string) error { return nil }),
		"a ceiling others can read": creds(func(dir string) error {
			return os.WriteFile(at(dir), []byte(testCeiling), 0o404)
		}),
		"a ceiling that does not parse": creds(func(dir string) error {
			return os.WriteFile(at(dir), []byte("borte-ceiling v1\nallow 127.0.0.0/8 tcp 22\n"), 0o400)
		}),
		"a link to a ceiling beside it": creds(func(dir string) error {
			if err := os.WriteFile(filepath.Join(dir, "other"), []byte(testCeiling), 0o400); err != nil {
				return err
			}
			return os.Symlink("other", at(dir))
		}),
		"a directory named ceiling": creds(func(dir string) error { return os.Mkdir(at(dir), 0o700) }),
	} {
		s := allSockets(t)
		b := startBorted(t, storetest.Dir(t), s.files(), socketNames, s.rootPath, s.port, s.dnsPort, "CREDENTIALS_DIRECTORY="+dir)
		select {
		case err := <-b.done:
			if err == nil || !strings.Contains(b.log(), "the ceiling systemd passed") {
				t.Errorf("%s: %v\n%s", label, err, b.log())
			}
		case <-time.After(15 * time.Second):
			t.Errorf("%s: borted kept running", label)
			_ = b.cmd.Process.Kill()
		}
	}
}

// loadSettings takes only the settings of the gateway borted's flags name.
func TestLoadSettingsTakesOnlyThisGatewaysSettings(t *testing.T) {
	dir := sealDir(t)
	cfg := config{Name: testName, Block: netip.MustParsePrefix("127.0.0.0/24"), Pages: netip.MustParseAddr("127.0.0.1"),
		Admin: netip.MustParseAddr("127.0.0.2"), Places: netip.MustParseAddr("127.0.0.3")}
	s, err := loadSettings(dir, cfg)
	if err != nil || s.Peer() != "gate.example.org:51820" || len(s.AllowedIPs) != 2 || s.Pages != cfg.Pages {
		t.Fatalf("%+v %v", s, err)
	}
	for label, change := range map[string]func(*config){
		"another name":     func(c *config) { c.Name = "other.example.org" },
		"another block":    func(c *config) { c.Block = netip.MustParsePrefix("127.0.0.0/25") },
		"pages elsewhere":  func(c *config) { c.Pages = netip.MustParseAddr("127.0.0.5") },
		"admin elsewhere":  func(c *config) { c.Admin = netip.MustParseAddr("127.0.0.5") },
		"places elsewhere": func(c *config) { c.Places = netip.MustParseAddr("127.0.0.5") },
	} {
		c := cfg
		change(&c)
		if s, err := loadSettings(dir, c); err == nil || s.Name != "" {
			t.Errorf("%s: taken", label)
		}
	}
}

// borted does not start without systemd's copy of the installer's
// settings, or with one another user can read, one that does not decode,
// or one that names another gateway than its flags.
func TestBortedNeedsItsSettings(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root first")
	}
	at := func(dir string) string { return filepath.Join(dir, install.SettingsCredential) }
	creds := func(write func(dir string) error) string {
		dir := sealDir(t)
		if err := os.Remove(at(dir)); err != nil {
			t.Fatal(err)
		}
		if err := write(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	settings := func(from, to string) func(dir string) error {
		return func(dir string) error {
			return os.WriteFile(at(dir), []byte(strings.Replace(testSettings, from, to, 1)), 0o400)
		}
	}
	for label, dir := range map[string]string{
		"no settings": creds(func(string) error { return nil }),
		"settings others can read": creds(func(dir string) error {
			return os.WriteFile(at(dir), []byte(testSettings), 0o404)
		}),
		"settings that do not decode":   creds(settings(`"port":51820`, `"port":"51820"`)),
		"settings with no install time": creds(settings(`,"installed":"2026-11-30T09:41:07Z"`, ``)),
		"another gateway's name":        creds(settings(`"name":"`+testName, `"name":"other.example.org`)),
		"another block": creds(settings(`"block":"127.0.0.0/24","pages":"127.0.0.1","admin":"127.0.0.2","places":"127.0.0.3","allowed_ips":["127.0.0.0/24"`,
			`"block":"127.0.1.0/24","pages":"127.0.1.1","admin":"127.0.1.2","places":"127.0.1.3","allowed_ips":["127.0.1.0/24"`)),
		"a link to settings beside it": creds(func(dir string) error {
			if err := os.WriteFile(filepath.Join(dir, "other"), []byte(testSettings), 0o400); err != nil {
				return err
			}
			return os.Symlink("other", at(dir))
		}),
	} {
		s := allSockets(t)
		b := startBorted(t, storetest.Dir(t), s.files(), socketNames, s.rootPath, s.port, s.dnsPort, "CREDENTIALS_DIRECTORY="+dir)
		select {
		case err := <-b.done:
			if err == nil || !strings.Contains(b.log(), "the settings systemd passed") {
				t.Errorf("%s: %v\n%s", label, err, b.log())
			}
		case <-time.After(15 * time.Second):
			t.Errorf("%s: borted kept running", label)
			_ = b.cmd.Process.Kill()
		}
	}
}

// borted serves nothing from sockets other than the ones it asked for: one
// bound to every address, two swapped, or root's elsewhere or of another
// kind.
func TestBortedRefusesSocketsItDidNotAskFor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root first")
	}
	s := allSockets(t)
	every, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	everyPort := every.Addr().(*net.TCPAddr).Port
	everyFile, _ := every.(*net.TCPListener).File()
	_ = every.Close()
	t.Cleanup(func() { _ = everyFile.Close() })
	// A UDP socket on every address, at a port of its own: borted is told
	// that port, so the address alone is wrong.
	everyUDP, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	everyUDPPort := everyUDP.LocalAddr().(*net.UDPAddr).Port
	everyUDPFile, _ := everyUDP.File()
	_ = everyUDP.Close()
	t.Cleanup(func() { _ = everyUDPFile.Close() })
	// Root's socket elsewhere, or a stream socket where borted asks for a
	// packet one.
	elsewhere, _ := unixSocket(t, "unixpacket")
	stream, streamPath := unixSocket(t, "unix")
	all := s.files()
	for label, c := range map[string]struct {
		files         []*os.File
		names, root   string
		port, dnsPort int
	}{
		"swapped":                             {all, "pages:admin:dns-udp:dns-tcp:root", s.rootPath, s.port, s.dnsPort},
		"bound to every address":              {[]*os.File{everyFile, s.pages, s.dnsUDP, s.dnsTCP, s.root}, socketNames, s.rootPath, everyPort, s.dnsPort},
		"the admin socket absent":             {all[1:], "pages:dns-udp:dns-tcp:root", s.rootPath, s.port, s.dnsPort},
		"the resolver's sockets swapped":      {all, "admin:pages:dns-tcp:dns-udp:root", s.rootPath, s.port, s.dnsPort},
		"the resolver's UDP on every address": {[]*os.File{s.admin, s.pages, everyUDPFile, s.dnsTCP, s.root}, socketNames, s.rootPath, s.port, everyUDPPort},
		"the resolver's TCP socket absent":    {[]*os.File{s.admin, s.pages, s.dnsUDP, s.root}, "admin:pages:dns-udp:root", s.rootPath, s.port, s.dnsPort},
		"the resolver's UDP socket absent":    {[]*os.File{s.admin, s.pages, s.dnsTCP, s.root}, "admin:pages:dns-tcp:root", s.rootPath, s.port, s.dnsPort},
		"root's socket absent":                {all[:4], "admin:pages:dns-udp:dns-tcp", s.rootPath, s.port, s.dnsPort},
		"root's socket at another path":       {[]*os.File{s.admin, s.pages, s.dnsUDP, s.dnsTCP, elsewhere}, socketNames, s.rootPath, s.port, s.dnsPort},
		"root's socket a stream":              {[]*os.File{s.admin, s.pages, s.dnsUDP, s.dnsTCP, stream}, socketNames, streamPath, s.port, s.dnsPort},
		"root's socket swapped with admin's":  {all, "root:pages:dns-udp:dns-tcp:admin", s.rootPath, s.port, s.dnsPort},
	} {
		b := startBorted(t, storetest.Dir(t), c.files, c.names, c.root, c.port, c.dnsPort)
		select {
		case err := <-b.done:
			if err == nil || !strings.Contains(b.log(), "the sockets") {
				t.Errorf("%s: %v\n%s", label, err, b.log())
			}
		case <-time.After(15 * time.Second):
			t.Errorf("%s: borted kept running", label)
			_ = b.cmd.Process.Kill()
		}
	}
}

// borted never runs as root.
func TestKernelBortedRefusesRoot(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
	dir := storetest.Dir(t)
	err := run(config{Name: testName, StateDir: dir}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "not as root") {
		t.Fatalf("as root: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("borted touched its directory as root")
	}
}
