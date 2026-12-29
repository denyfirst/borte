//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/netwire"
)

// relayCommand is how borte runs itself as borted. borte-netd answers only
// borted's UID on its main socket and refuses root, so root's CLI cannot
// connect itself; a child holding borted's UID and nothing else connects
// for it. The child gets the request's bytes and returns the reply's: it
// never sees a device's private key.
const relayCommand = "relay-as-borted"

// askTimeout bounds one request, the child included.
const askTimeout = 30 * time.Second

// mainSocket is borte-netd's main socket. Only this package's tests point
// it elsewhere; nothing at run time can.
var mainSocket = install.MainSocket

// ask sends one request to borte-netd's main socket as borted.
func ask(req netwire.Request) (netwire.Reply, error) {
	exe, err := os.Executable()
	if err != nil {
		return netwire.Reply{}, err
	}
	return askWith(exe, req)
}

// askWith is ask with the borte at exe as the child. During an upgrade that is
// the one on the gate: this one may be where borted cannot go.
func askWith(exe string, req netwire.Request) (netwire.Reply, error) {
	if req.Verb.Socket() != netwire.MainSocket {
		return netwire.Reply{}, errors.New("not a request for the main socket")
	}
	msg, err := netwire.Encode(req)
	if err != nil {
		return netwire.Reply{}, err
	}
	uid, gid, err := lookupUser("borted")
	if err != nil {
		return netwire.Reply{}, err
	}
	// The child runs this file as borted; only root may have written it.
	if err := install.RootOnly(exe); err != nil {
		return netwire.Reply{}, fmt.Errorf("borte must be installed where only root can change it, such as /usr/local/bin: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
	defer cancel()
	out := &capped{max: netwire.MaxMessage}
	errOut := &capped{max: 4096}
	cmd := exec.CommandContext(ctx, exe, relayCommand) // #nosec G204 -- this binary, checked to be root's alone, with a fixed argument.
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(msg)
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid}, // no supplementary groups
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Run(); err != nil {
		if why := strings.TrimSpace(errOut.String()); why != "" {
			return netwire.Reply{}, errors.New(why)
		}
		return netwire.Reply{}, fmt.Errorf("asking borte-netd: %w", err)
	}
	return netwire.DecodeReply(req, out.Bytes())
}

// relay is the child: it holds borted's UID, makes itself impossible to
// trace or read from /proc by another process of that UID, passes one
// request to borte-netd and writes back the reply.
func relay(stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(why string) int {
		fmt.Fprintln(stderr, why)
		return 1
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return fail("borte runs this part only as borted")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fail("could not protect the request")
	}
	msg, err := io.ReadAll(io.LimitReader(stdin, netwire.MaxMessage+1))
	if err != nil || len(msg) > netwire.MaxMessage {
		return fail("the request is too large")
	}
	req, err := netwire.Decode(msg)
	if err != nil || req.Verb.Socket() != netwire.MainSocket {
		return fail("not a request for borte-netd's main socket")
	}
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: mainSocket, Net: "unixpacket"})
	if err != nil {
		return fail("borte-netd is not answering. Check it with: systemctl status borte-netd")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(askTimeout - 5*time.Second))
	if _, err := conn.Write(msg); err != nil {
		return fail("borte-netd closed the connection")
	}
	buf := make([]byte, netwire.MaxMessage)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return fail("borte-netd did not answer")
	}
	if _, err := stdout.Write(buf[:n]); err != nil {
		return 1
	}
	return 0
}

// lookupUser returns a system user's UID and primary GID.
func lookupUser(name string) (uint32, uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("the system user %s is missing: is Borte installed? (%w)", name, err)
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 {
		return 0, 0, fmt.Errorf("the system user %s is not one Borte made", name)
	}
	return uint32(uid), uint32(gid), nil // #nosec G115 -- ParseUint with bit size 32 bounds both.
}

// lookupGroup returns a group's GID.
func lookupGroup(name string) (uint32, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("the group %s is missing: %w", name, err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(gid), nil // #nosec G115 -- ParseUint with bit size 32 bounds it.
}

// capped keeps at most max bytes of what a child writes, and fails past them.
// The buffer is not embedded: io.Copy, which os/exec fills this with, would
// find its ReadFrom and pass Write by.
type capped struct {
	held bytes.Buffer
	max  int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.held.Len()+len(p) > c.max {
		return 0, errors.New("too much output")
	}
	return c.held.Write(p)
}

func (c *capped) Bytes() []byte  { return c.held.Bytes() }
func (c *capped) String() string { return c.held.String() }
