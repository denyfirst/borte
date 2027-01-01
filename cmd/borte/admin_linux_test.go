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
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/install"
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

// TestWhatIsTypedAfterAWaitIsForWhoeverAsksNext: borte stops waiting for a
// device once it is connected, and the wait must not take the next answer.
func TestWhatIsTypedAfterAWaitIsForWhoeverAsksNext(t *testing.T) {
	lines, stop := make(chan string), make(chan os.Signal, 1)
	c := &console{lines: lines, stop: stop}
	for range 500 { // a wait that is still there takes it only sometimes
		_, done := c.untilTyped(time.Minute)
		done()
		go func() { lines <- "yes" }()
		if typed, w := c.line(time.Second); typed != "yes" || w != waitScanned {
			t.Fatalf("the next question read %q, %v", typed, w)
		}
		_, done = c.untilTyped(time.Minute)
		done()
		stop <- syscall.SIGINT
		if _, w := c.line(time.Second); w != waitCancelled {
			t.Fatalf("the next question's Ctrl+C: %v", w)
		}
	}
	for name, end := range map[string]func(){"Enter": func() { lines <- "" }, "Ctrl+C": func() { stop <- syscall.SIGINT }, "its time": nil} {
		d := time.Minute
		if end == nil {
			d = 10 * time.Millisecond
		}
		ctx, done := c.untilTyped(d)
		if end != nil {
			end()
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Errorf("%s does not end the wait", name)
		}
		done()
	}
}

// TestTheCertificateCanWait: root leaves the certificate for later, and hears
// how to get it then.
func TestTheCertificateCanWait(t *testing.T) {
	stop := make(chan os.Signal, 1)
	c := &console{lines: make(chan string), stop: stop}
	stop <- syscall.SIGINT
	var out strings.Builder
	if err := thenCertificate(c, &out, install.Settings{Name: "gate.example.org"}, "Leyla Aliyeva"); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "\nWhat is left is the pages' certificate. Without one, browsers refuse the pages.\n"+
		"You need a browser, and an account at deSEC, a DNS host that costs nothing.\nNobody else who uses the gate needs one. It takes about a quarter of an hour,\nand seven minutes of it are waiting.\n"+
		"Enter: get it now.   Ctrl+C: later, with sudo borte certificate --lets-encrypt \n"+
		"No certificate yet. When you are ready:\n\n    sudo borte certificate --lets-encrypt\n"; got != want {
		t.Errorf("said:\n%s", got)
	}
}
