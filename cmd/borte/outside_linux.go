//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/desec"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
)

// outsideCommand is how borte runs itself as borte-certd's user, to ask DNS
// and deSEC. What they answer is read there: a fault in reading it gives
// whoever sent it no more than borte-certd has, which reads the same at every
// order. The token is borte-certd's own secret, and no other user's program can
// look at the process.
const outsideCommand = "ask-as-certd"

// outsideFor bounds one question. deSEC may ask to wait half a minute.
const outsideFor = 75 * time.Second

// outsideReady is what the child writes once nothing can look into its memory.
// Only then is it told the question.
const outsideReady = "ready\n"

// maxOutside bounds an answer. A CAA record is at most half a kilobyte.
const maxOutside = 64 << 10

// errOutside is a child that could not ask at all.
var errOutside = errors.New("borte could not ask DNS and deSEC")

// askOutside puts q to DNS or deSEC, until stop.
func askOutside(q outsideAsked, stop <-chan os.Signal) (outsideAnswer, error) {
	exe, err := os.Executable()
	if err != nil {
		return outsideAnswer{}, err
	}
	return askOutsideWith(exe, install.CertdUser, q, stop)
}

func askOutsideWith(exe, user string, q outsideAsked, stop <-chan os.Signal) (outsideAnswer, error) {
	uid, gid, err := lookupUser(user)
	if err != nil {
		return outsideAnswer{}, err
	}
	// The child runs this file as another user; only root may have written it.
	if err := install.RootOnly(exe); err != nil {
		return outsideAnswer{}, fmt.Errorf("borte must be installed where only root can change it, such as /usr/local/bin: %w", err)
	}
	ask, err := json.Marshal(q)
	if err != nil {
		return outsideAnswer{}, errOutside
	}
	defer clear(ask)
	ctx, cancel := context.WithTimeout(context.Background(), outsideFor)
	defer cancel()
	stopped := make(chan struct{})
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		select {
		case <-stop:
			close(stopped)
			cancel()
		case <-quit:
		}
	}()

	cmd := exec.CommandContext(ctx, exe, outsideCommand) // #nosec G204 -- this binary, checked to be root's alone, with a fixed argument.
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid}, // no supplementary groups
		Setpgid:    true,                                    // Ctrl+C is this process's to hear
		Pdeathsig:  syscall.SIGKILL,
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return outsideAnswer{}, errOutside
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return outsideAnswer{}, errOutside
	}
	if err := cmd.Start(); err != nil {
		return outsideAnswer{}, fmt.Errorf("%w: %w", errOutside, err)
	}
	b, err := converse(in, out, ask)
	if e := cmd.Wait(); err == nil && e != nil {
		err = errOutside
	}
	select {
	case <-stopped:
		return outsideAnswer{}, errCancelled
	default:
	}
	if err != nil {
		return outsideAnswer{}, err
	}
	return readOutside(b, q)
}

// converse tells the child ask once it is ready, and returns its answer.
func converse(in io.WriteCloser, out io.Reader, ask []byte) ([]byte, error) {
	defer in.Close()
	ready := make([]byte, len(outsideReady))
	if _, err := io.ReadFull(out, ready); err != nil || string(ready) != outsideReady {
		return nil, errOutside
	}
	if _, err := in.Write(ask); err != nil {
		return nil, errOutside
	}
	if err := in.Close(); err != nil {
		return nil, errOutside
	}
	b, err := io.ReadAll(io.LimitReader(out, maxOutside)) // an answer that is cut is no JSON
	if err != nil {
		return nil, errOutside
	}
	return b, nil
}

// answerOutside is the child: it holds borte-certd's UID and no privilege, asks
// what it is told to on stdin, and writes the answer.
func answerOutside(stdin io.Reader, stdout, stderr io.Writer) int {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		fmt.Fprintln(stderr, "borte runs this part only as borte-certd's user")
		return 1
	}
	if err := errors.Join(unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0), unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)); err != nil {
		return 1
	}
	if _, err := io.WriteString(stdout, outsideReady); err != nil {
		return 1
	}
	b, err := io.ReadAll(io.LimitReader(stdin, maxOutside))
	if err != nil {
		return 1
	}
	var q outsideAsked
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		return 1
	}
	clear(b)
	ctx, cancel := context.WithTimeout(context.Background(), outsideFor-5*time.Second)
	defer cancel()
	a, err := outside(ctx, q)
	if err != nil {
		fmt.Fprintln(stderr, "borte: "+err.Error())
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(a); err != nil {
		return 1
	}
	return 0
}

// outside asks q.
func outside(ctx context.Context, q outsideAsked) (outsideAnswer, error) {
	if q.Do == askToken {
		roots, err := rootsIn(q.Roots)
		if err != nil {
			return outsideAnswer{}, err
		}
		c, err := desec.NewWithoutID(q.API, q.Token, issuer.HTTPClient(roots))
		if q.ID != "" {
			c, err = desec.NewAt(q.API, q.ID, q.Token, issuer.HTTPClient(roots))
		}
		if err != nil {
			return outsideAnswer{}, err
		}
		return ofToken(ctx, c, q.Name, q.ID != ""), nil
	}
	r, err := issuer.NewResolvers(q.Resolvers)
	if err != nil {
		return outsideAnswer{}, err
	}
	switch q.Do {
	case askDomain:
		has, err := r.HasDeSEC(ctx, q.Name)
		if err != nil {
			return outsideAnswer{Why: whyDNS(err)}, nil
		}
		return outsideAnswer{Has: has}, nil
	case askLook:
		l, err := r.Look(ctx, q.Name)
		if err != nil {
			return outsideAnswer{Why: whyDNS(err)}, nil
		}
		return outsideAnswer{Look: &l, From: seenFrom(ctx, q.API)}, nil
	}
	return outsideAnswer{}, errors.New("this borte does not know the question")
}

// whyDNS names what a look at DNS ended with.
func whyDNS(err error) outsideWhy {
	var f *issuer.Failure
	switch {
	case errors.Is(err, issuer.ErrNoDomain):
		return whyNobodys
	case errors.As(err, &f) && f.Reason == issuer.ReasonCNAME:
		return whyCircle
	}
	return whyNoDNS
}

// rootsIn reads a lab's CA certificates, or returns nil, the system's, when
// there is no file. borte-certd reads the same file.
func rootsIn(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	f, err := os.Open(file) // #nosec G304 -- root's unit names the file, and it is read as borte-certd's user.
	if err != nil {
		return nil, errors.New("the lab's CA certificates cannot be read")
	}
	defer f.Close()
	pem, err := io.ReadAll(io.LimitReader(f, 1<<20))
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the lab's CA certificates cannot be read")
	}
	return pool, nil
}

// seenFrom returns the addresses this server reaches api from, one of each
// kind, those that are on the internet. Connecting a UDP socket sends nothing:
// the kernel only says which address it would use. Behind a router there is
// none, and deSEC sees the router's.
func seenFrom(ctx context.Context, api string) (from []netip.Addr) {
	u, err := url.Parse(api)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	for _, kind := range []string{"udp4", "udp6"} {
		c, err := (&net.Dialer{Resolver: &net.Resolver{PreferGo: true}, Timeout: 5 * time.Second}).DialContext(ctx, kind, net.JoinHostPort(strings.TrimSuffix(u.Hostname(), ".")+rooted(u.Hostname()), "443"))
		if err != nil {
			continue
		}
		if at, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if a := at.AddrPort().Addr().Unmap(); issuer.OnInternet(a) && a.Zone() == "" {
				from = append(from, a)
			}
		}
		_ = c.Close()
	}
	return from
}

// rooted is the final dot of a name, so that no search domain is tried, and
// nothing after an address.
func rooted(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return "."
}
