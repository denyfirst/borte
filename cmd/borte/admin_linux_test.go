//go:build linux

package main

import (
	"errors"
	"fmt"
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

func TestNewRecoveryCodesAreShownOnceAndTakenOffTheScreen(t *testing.T) {
	codes := make([]string, 10)
	for i := range codes {
		codes[i] = fmt.Sprintf("7KQ4-M2XD-P9T%c", 'A'+i)
	}
	ask := func(req rootwire.Request) (rootwire.Reply, error) {
		if req.Verb != rootwire.AdminCodes || req.Name != "Aysel Q" {
			t.Errorf("asked %v", req.Verb)
		}
		return rootwire.Reply{OK: true, Recovery: codes}, nil
	}
	in, out := person(t, func(shown string) string {
		for _, c := range codes {
			if strings.Count(shown, c) != 1 {
				t.Errorf("%s is shown %d times", c, strings.Count(shown, c))
			}
		}
		return ""
	})
	if err := newAdminCodes(out, in, "Aysel Q", ask); err != nil {
		t.Fatal(err)
	}
	if left := out.now(); strings.Contains(left, codes[0]) || !strings.Contains(left, "make others: borte admin codes 'Aysel Q'") {
		t.Errorf("the screen ends as:\n%s", left)
	}
	in, out = person(t)
	no := errors.New("no admin has that name")
	if err := newAdminCodes(out, in, "Farid", func(rootwire.Request) (rootwire.Reply, error) { return rootwire.Reply{}, no }); !errors.Is(err, no) || out.Len() != 0 {
		t.Errorf("%v, %q", err, out.String())
	}
	if err := runAdminCodes(command{adminName: "Aysel"}, out); err == nil || !strings.Contains(err.Error(), "shown on a terminal") {
		t.Errorf("with no terminal: %v", err)
	}
}
