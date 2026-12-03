//go:build linux

package seqpacket

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pair returns both ends of a seqpacket connection.
func pair(t *testing.T) (server, client *net.UnixConn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err = net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	if server, err = ln.AcceptUnix(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = server.Close(), client.Close() })
	return server, client
}

func soon() time.Time { return time.Now().Add(5 * time.Second) }

func TestReadTakesOnlyWholeMessages(t *testing.T) {
	server, client := pair(t)
	if err := Write(client, []byte("0123456789"), soon()); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(server, 10, soon()); err != nil || string(got) != "0123456789" {
		t.Fatalf("read %q, %v", got, err)
	}
	if err := Write(client, []byte("0123456789x"), soon()); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(server, 10, soon()); !errors.Is(err, ErrRefused) {
		t.Errorf("a message longer than the limit: %v", err)
	}
	_ = client.Close()
	if _, err := Read(server, 10, soon()); !errors.Is(err, io.EOF) {
		t.Errorf("after the other end closed: %v", err)
	}
}

func TestReadRefusesAndClosesPassedDescriptors(t *testing.T) {
	server, client := pair(t)
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := client.WriteMsgUnix([]byte("hi"), unix.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	before := openFiles(t)
	if _, err := Read(server, 10, soon()); !errors.Is(err, ErrRefused) {
		t.Errorf("a message with a descriptor: %v", err)
	}
	if after := openFiles(t); after != before {
		t.Errorf("%d descriptors open before the read, %d after: the passed one was kept", before, after)
	}
}

func openFiles(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestReadStopsAtItsDeadline(t *testing.T) {
	server, _ := pair(t)
	start := time.Now()
	if _, err := Read(server, 10, time.Now().Add(100*time.Millisecond)); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("read %v after %v", err, time.Since(start))
	}
}

func TestPeerUIDIsTheMakersOnBothEnds(t *testing.T) {
	server, client := pair(t)
	for _, c := range []*net.UnixConn{server, client} {
		if uid, ok := PeerUID(c); !ok || uid != uint32(os.Getuid()) { // #nosec G115 -- a Linux UID fits in uint32.
			t.Errorf("peer UID %d, %v", uid, ok)
		}
	}
}
