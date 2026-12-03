//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// borte speaks to borted only on a socket root made: one any other user
// made gets nothing, not even the request, and a socket that is not there
// is said plainly.
func TestRootsCLISpeaksOnlyToASocketRootMade(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, the test's own socket would be root's")
	}
	path := filepath.Join(t.TempDir(), "root.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var heard atomic.Int32
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			if data, err := seqpacket.Read(c, rootwire.MaxMessage, time.Now().Add(2*time.Second)); err == nil && len(data) > 0 {
				heard.Add(1)
				out, _ := rootwire.EncodeReply(rootwire.Request{Verb: rootwire.AdminList}, rootwire.Reply{OK: true})
				_ = seqpacket.Write(c, out, time.Now().Add(2*time.Second))
			}
			_ = c.Close()
		}
	}()
	_, err = askRootAt(path, rootwire.Request{Verb: rootwire.AdminList})
	if err == nil || !strings.Contains(err.Error(), "not made by root") {
		t.Fatalf("a socket another user made: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := heard.Load(); n != 0 {
		t.Fatalf("the socket heard %d requests", n)
	}
	_, err = askRootAt(filepath.Join(t.TempDir(), "none.sock"), rootwire.Request{Verb: rootwire.AdminList})
	if err == nil || !strings.Contains(err.Error(), "borted is not running") {
		t.Fatalf("no socket: %v", err)
	}
	// A request out of its verb's form is never sent.
	if _, err := askRootAt(path, rootwire.Request{Verb: rootwire.AdminList, Name: "Aysel"}); err == nil {
		t.Fatal("a malformed request was sent")
	}
}
