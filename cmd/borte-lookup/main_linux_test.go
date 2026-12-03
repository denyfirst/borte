//go:build linux

package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/borte/internal/dnswire"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logsafe"
	"github.com/denyfirst/borte/internal/lookup"
)

const childArgs = "BORTE_LOOKUP_TEST_ARGS"

// TestLookupChild is borte-lookup itself, run by the tests below as systemd
// would run it: with its socket as descriptor 3. On its own it does
// nothing.
func TestLookupChild(t *testing.T) {
	args := os.Getenv(childArgs)
	if args == "" {
		t.Skip("run only as the child of the tests below")
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	cfg, err := parseConfig(strings.Fields(args), os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(cfg, slog.New(logsafe.NewHandler(slog.NewTextHandler(os.Stderr, nil)))); err != nil {
		os.Stderr.WriteString("RUN STOPPED: " + err.Error() + "\n")
		os.Exit(1)
	}
}

// startLookup runs borte-lookup with args on a fresh socket and returns
// the socket's path, the child, and what it said to systemd.
// logBuffer holds what the child prints; the test reads it while the child
// still writes.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func startLookup(t *testing.T, args string) (string, *exec.Cmd, *logBuffer, <-chan string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("borte-lookup refuses to run as root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "lookup.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false) // the child serves the path from its own descriptor
	_ = ln.Close()
	defer f.Close()
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, "notify"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notify.Close() })
	said := make(chan string, 1)
	go func() {
		buf := make([]byte, 256)
		if n, err := notify.Read(buf); err == nil {
			said <- string(buf[:n])
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLookupChild$") // #nosec G204 -- the test binary itself.
	cmd.Env = append(os.Environ(), childArgs+"="+args, "LISTEN_FDS=1", "LISTEN_FDNAMES="+install.LookupListener,
		"NOTIFY_SOCKET="+filepath.Join(dir, "notify"))
	cmd.ExtraFiles = []*os.File{f}
	logs := &logBuffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	})
	return path, cmd, logs, said
}

func TestLookupRefusesToRunAsBorted(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	_, cmd, logs, _ := startLookup(t, "-borted-uid "+uid+" -upstream 127.0.0.53:53")
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(logs.String(), "a user of its own") {
			t.Errorf("borte-lookup ran as borted's user: %v\n%s", err, logs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("borte-lookup kept running as borted's user")
	}
}

func TestLookupServesItsSocketToBortedOnly(t *testing.T) {
	other := strconv.Itoa(os.Getuid() + 1)
	path, _, logs, said := startLookup(t, "-borted-uid "+other+" -upstream 127.0.0.1:9")
	select {
	case s := <-said:
		if s != "READY=1" {
			t.Fatalf("told systemd %q", s)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("borte-lookup never became ready\n%s", logs)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	msg, _ := b.Finish()
	q, _ := dnswire.Parse(msg)
	msg, _ = q.Pack(1)
	c := lookup.NewClient(path, uint32(os.Getuid())) // #nosec G115 -- a Linux UID fits in uint32.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Look(ctx, false, msg); err == nil {
		t.Error("a user other than borted's was answered")
	}
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), "refused a peer"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the refusal was not logged\n%s", logs)
		}
	}
}
