//go:build linux

package main

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/netwire"
)

// TestMain lets the test binary act as the relay child, pointed at a test
// socket. Only the test binary reads these variables.
func TestMain(m *testing.M) {
	if os.Getenv("BORTE_RELAY_HELPER") == "1" {
		mainSocket = os.Getenv("BORTE_RELAY_SOCKET")
		os.Exit(relay(os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// What a child writes is held to its cap by what runs children, too: os/exec
// copies as io.Copy does, by whatever method is there.
func TestNothingAChildWritesGoesPastItsCap(t *testing.T) {
	for n, fits := range map[int]bool{0: true, 4096: true, 4097: false, 1 << 20: false} {
		out := &capped{max: 4096}
		cmd := exec.Command("/bin/sh", "-c", "head -c "+strconv.Itoa(n)+" /dev/zero") // #nosec G204 -- a number of the test's.
		cmd.Stdout = out
		if err := cmd.Run(); (err == nil) != fits || len(out.Bytes()) > 4096 || fits && len(out.String()) != n {
			t.Errorf("of %d bytes %d are held: %v", n, len(out.Bytes()), err)
		}
	}
}

const nobody = 65534

// relayAsNobody runs the test binary as the relay, as user nobody.
func relayAsNobody(t *testing.T, exe, socket string, input []byte) (stdout []byte, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := exec.Command(exe) // #nosec G204 -- the test binary itself.
	cmd.Env = []string{"BORTE_RELAY_HELPER=1", "BORTE_RELAY_SOCKET=" + socket}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(input), &out, &errOut
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	err = cmd.Run()
	return out.Bytes(), errOut.String(), err
}

// TestKernelRelayConnectsAsItsOwnUserAndCannotBeRead: the child that
// carries root's request reaches the socket with its own UID, not root's,
// has made itself undumpable (so no other process of that UID can trace it
// or read its memory), passes the request unchanged and returns the reply.
// It refuses to run as root, a request for the proxy's socket and an
// oversized one.
func TestKernelRelayConnectsAsItsOwnUserAndCannotBeRead(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("root-only tests run in CI's privileged step (BORTE_KERNEL_TESTS=1)")
	}
	dir, err := os.MkdirTemp("/var/tmp", "borte-relay-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A copy of the test binary that nobody may run.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self) // #nosec G304 -- the test binary itself.
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "relay.test")
	if err := os.WriteFile(exe, data, 0o755); err != nil { // #nosec G306 -- a program nobody must run.
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "main.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(socket, 0o666); err != nil { // #nosec G302 -- a test socket nobody must reach.
		t.Fatal(err)
	}

	var key [32]byte
	key[0] = 7
	req := netwire.Request{Verb: netwire.RemovePeer, Key: key}
	msg, err := netwire.Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := netwire.EncodeReply(req, netwire.Reply{Status: netwire.NotFound})
	if err != nil {
		t.Fatal(err)
	}
	type seen struct {
		uid, procOwner uint32
		msg            []byte
		err            error
	}
	got := make(chan seen, 1)
	go func() {
		var s seen
		defer func() { got <- s }()
		_ = ln.SetDeadline(time.Now().Add(20 * time.Second))
		conn, err := ln.AcceptUnix()
		if err != nil {
			s.err = err
			return
		}
		defer conn.Close()
		raw, err := conn.SyscallConn()
		if err != nil {
			s.err = err
			return
		}
		var cred *unix.Ucred
		if err := raw.Control(func(fd uintptr) {
			cred, s.err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a descriptor number is small.
		}); err != nil || s.err != nil {
			return
		}
		s.uid = cred.Uid
		// The kernel hands a process's /proc files, though not the directory
		// itself, to root when the process is not dumpable.
		if info, err := os.Stat("/proc/" + strconv.Itoa(int(cred.Pid)) + "/environ"); err == nil {
			s.procOwner = info.Sys().(*syscall.Stat_t).Uid
		} else {
			s.err = err
			return
		}
		buf := make([]byte, netwire.MaxMessage)
		n, err := conn.Read(buf)
		if err != nil {
			s.err = err
			return
		}
		s.msg = buf[:n]
		_, s.err = conn.Write(reply)
	}()
	out, why, err := relayAsNobody(t, exe, socket, msg)
	s := <-got
	if err != nil || s.err != nil {
		t.Fatalf("relay: %v (%s), server: %v", err, why, s.err)
	}
	if s.uid != nobody {
		t.Fatalf("the relay connected as UID %d, want its own %d", s.uid, nobody)
	}
	if s.procOwner != 0 {
		t.Fatalf("the relay's /proc files belong to UID %d: it is dumpable, so its own UID could read it", s.procOwner)
	}
	if !bytes.Equal(s.msg, msg) || !bytes.Equal(out, reply) {
		t.Fatalf("the relay changed what it carried: sent %x, returned %x", s.msg, out)
	}

	// Run as root, it refuses before reading anything.
	var errOut bytes.Buffer
	if relay(bytes.NewReader(msg), io.Discard, &errOut) == 0 || !strings.Contains(errOut.String(), "only as borted") {
		t.Fatalf("the relay ran as root: %s", errOut.String())
	}
	// It carries nothing for the proxy's socket, and nothing oversized. The
	// socket here does not exist, so only its own refusal can answer.
	may, err := netwire.Encode(netwire.Request{Verb: netwire.May, Addr: netip.MustParseAddr("10.77.0.4"), Place: 1})
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string][]byte{"a proxy question": may, "an oversized request": make([]byte, netwire.MaxMessage+1)} {
		if _, why, err := relayAsNobody(t, exe, filepath.Join(dir, "none.sock"), input); err == nil || strings.Contains(why, "not answering") {
			t.Errorf("%s: carried (%v, %s)", name, err, why)
		}
	}
}
