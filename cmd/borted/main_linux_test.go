//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/pages"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/store/storetest"
)

const (
	childArgs = "BORTED_TEST_ARGS"
	childPort = "BORTED_TEST_PORT"
	testName  = "gate.example.org"
)

// TestBortedChild is borted itself, run by the tests below as systemd would
// run it: with its sockets as descriptors 3 and 4. On its own it does
// nothing.
func TestBortedChild(t *testing.T) {
	args := os.Getenv(childArgs)
	if args == "" {
		t.Skip("run only as the child of the tests below")
	}
	port, _ := strconv.ParseUint(os.Getenv(childPort), 10, 16)
	httpsPort = uint16(port)
	netdUID = uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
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
	cmd  *exec.Cmd
	mu   sync.Mutex
	logs bytes.Buffer
	done chan error
}

func (c *child) log() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.logs.String()
}

// startBorted runs borted on the given sockets and waits until it tells
// systemd it is ready, or stops.
func startBorted(t *testing.T, stateDir string, files []*os.File, names string, port int) *child {
	t.Helper()
	run := t.TempDir()
	netd := filepath.Join(run, "netd.sock")
	fakeNetd(t, netd)
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(run, "notify"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notify.Close() })
	c := &child{done: make(chan error, 1)}
	c.cmd = exec.Command(os.Args[0], "-test.run=^TestBortedChild$", "-test.count=1") // #nosec G204 -- this test binary.
	c.cmd.ExtraFiles = files
	c.cmd.Env = append(os.Environ(),
		childArgs+"=-name "+testName+" -admin 127.0.0.2 -pages 127.0.0.1 -state-dir "+stateDir+" -netd "+netd,
		childPort+"="+strconv.Itoa(port), "LISTEN_FDS="+strconv.Itoa(len(files)), "LISTEN_FDNAMES="+names,
		"NOTIFY_SOCKET="+filepath.Join(run, "notify"))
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
	admin, pagesLn, port := listeners(t)
	c := startBorted(t, dir, []*os.File{admin, pagesLn}, "admin:pages", port)
	adminAt, pagesAt := "127.0.0.2:"+strconv.Itoa(port), "127.0.0.1:"+strconv.Itoa(port)
	waitFor(t, c, "borte-netd answers")
	for _, said := range []string{"the audit log is whole", "borted has no certificate yet"} {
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
	if err := privfile.Write(dir, pages.CertFile, me, chain); err != nil {
		t.Fatal(err)
	}
	if err := privfile.Write(dir, pages.KeyFile, me, key); err != nil {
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

	// A certificate for another name is refused, and the one in use stays.
	other, otherKey, _ := pagestest.Issue(t, "other.example.org")
	if err := privfile.Write(dir, pages.CertFile, me, other); err != nil {
		t.Fatal(err)
	}
	if err := privfile.Write(dir, pages.KeyFile, me, otherKey); err != nil {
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

// borted serves nothing from sockets other than the ones it asked for: one
// bound to every address, or two swapped.
func TestBortedRefusesSocketsItDidNotAskFor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("borted refuses root first")
	}
	admin, pagesLn, port := listeners(t)
	every, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	everyPort := every.Addr().(*net.TCPAddr).Port
	everyFile, _ := every.(*net.TCPListener).File()
	_ = every.Close()
	t.Cleanup(func() { _ = everyFile.Close() })
	for label, c := range map[string]struct {
		files []*os.File
		names string
		port  int
	}{
		"swapped":                 {[]*os.File{admin, pagesLn}, "pages:admin", port},
		"bound to every address":  {[]*os.File{everyFile, pagesLn}, "admin:pages", everyPort},
		"the admin socket absent": {[]*os.File{pagesLn}, "pages", port},
	} {
		b := startBorted(t, storetest.Dir(t), c.files, c.names, c.port)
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
