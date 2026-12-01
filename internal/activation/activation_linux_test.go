//go:build linux

package activation

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestActivationTakesOnlySeqpacketListeners(t *testing.T) {
	dir := t.TempDir()
	packet, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(dir, "p"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	stream, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	pf, err := packet.File()
	if err != nil {
		t.Fatal(err)
	}
	defer pf.Close()
	sf, err := stream.File()
	if err != nil {
		t.Fatal(err)
	}
	defer sf.Close()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])

	if !isSeqpacketListener(int(pf.Fd())) { // #nosec G115 -- a descriptor fits in int.
		t.Fatal("a listening seqpacket socket was refused")
	}
	if isSeqpacketListener(int(sf.Fd())) { // #nosec G115 -- a descriptor fits in int.
		t.Fatal("a stream socket was taken")
	}
	if isSeqpacketListener(pair[0]) {
		t.Fatal("a connected, not listening, socket was taken")
	}
	if isSeqpacketListener(-1) {
		t.Fatal("a closed descriptor was taken")
	}

	// Without systemd's variables nothing is taken, and the variables are
	// cleared either way.
	t.Setenv("LISTEN_PID", "1")
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", "main")
	if _, err := SeqpacketListeners("main"); !errors.Is(err, ErrActivation) {
		t.Fatalf("another process's sockets were taken: %v", err)
	}
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, set := os.LookupEnv(v); set {
			t.Fatalf("%s was left for children to inherit", v)
		}
	}
}

func TestNotifyTellsSystemdOnceAndClearsTheVariable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notify")
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	if err := Notify("READY=1"); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NOTIFY_SOCKET") != "" {
		t.Fatal("NOTIFY_SOCKET is still set for children")
	}
	buf := make([]byte, 64)
	n, err := ln.Read(buf)
	if err != nil || string(buf[:n]) != "READY=1" {
		t.Fatalf("systemd read %q (%v)", buf[:n], err)
	}
	// Run by hand there is nothing to tell.
	if err := Notify("READY=1"); err != nil {
		t.Fatalf("without NOTIFY_SOCKET: %v", err)
	}
	for _, bad := range []string{"relative/notify", "vsock:2:1234", "/" + strings.Repeat("a", 120)} {
		t.Setenv("NOTIFY_SOCKET", bad)
		if err := Notify("READY=1"); !errors.Is(err, ErrNotify) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
