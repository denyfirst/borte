//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

const leTerms = "https://letsencrypt.org/documents/LE-SA-v1.6-August-18-2025.pdf"

var orderReq = rootwire.Request{Verb: rootwire.CertOrder, Terms: leTerms, Directory: install.LetsEncrypt}

// fakeBorted answers one connection on a socket of the test's own with
// the replies given, then waits for the other end to leave and says so.
func fakeBorted(t *testing.T, replies ...rootwire.Reply) (path string, left <-chan struct{}) {
	t.Helper()
	was := rootSocketUID
	rootSocketUID = uint32(os.Geteuid()) // #nosec G115 -- a Linux UID fits in uint32.
	t.Cleanup(func() { rootSocketUID = was })
	path = filepath.Join(t.TempDir(), "root.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		c, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer c.Close()
		data, err := seqpacket.Read(c, rootwire.MaxMessage, time.Now().Add(5*time.Second))
		if err != nil {
			return
		}
		req, err := rootwire.DecodeRequest(data)
		if err != nil {
			t.Errorf("borte sent %q", data)
			return
		}
		for _, r := range replies {
			out, err := rootwire.EncodeReply(req, r)
			if err != nil {
				out, _ = rootwire.EncodeReply(orderReq, r) // a reply out of place, on purpose
			}
			if err := seqpacket.Write(c, out, time.Now().Add(5*time.Second)); err != nil {
				return
			}
		}
		_, _ = seqpacket.Read(c, 1, time.Now().Add(10*time.Second))
	}()
	return path, gone
}

func stagesTo(got *[]issuer.Stage) func(issuer.Stage) {
	return func(s issuer.Stage) { *got = append(*got, s) }
}

// TestRootFollowsTheOrderStageByStage: root's terminal tells each stage as
// borted sends it, in order, and ends with borted's final reply.
func TestRootFollowsTheOrderStageByStage(t *testing.T) {
	sum := bytes.Repeat([]byte{7}, 32)
	path, _ := fakeBorted(t, rootwire.Reply{Stage: issuer.StageRequest}, rootwire.Reply{Stage: issuer.StageToken},
		rootwire.Reply{Stage: issuer.StageFinish}, rootwire.Reply{OK: true, Until: 1_800_000_000, SHA256: sum})
	var told []issuer.Stage
	r, err := askRootFor(path, orderReq, 5*time.Second, nil, stagesTo(&told))
	if err != nil || r.Until != 1_800_000_000 || !bytes.Equal(r.SHA256, sum) {
		t.Fatalf("ordered: until %d, %v", r.Until, err)
	}
	if !slices.Equal(told, []issuer.Stage{issuer.StageRequest, issuer.StageToken, issuer.StageFinish}) {
		t.Errorf("told %v", told)
	}
}

// TestRootHearsWhyAnOrderFailed: a refusal reaches root in borted's words.
func TestRootHearsWhyAnOrderFailed(t *testing.T) {
	why := `at the step "Checking the DNS token": no deSEC token was given yet. Borte tries again on its own in 1 hour.`
	path, _ := fakeBorted(t, rootwire.Reply{Stage: issuer.StageRequest}, rootwire.Reply{Why: why})
	var told []issuer.Stage
	if _, err := askRootFor(path, orderReq, 5*time.Second, nil, stagesTo(&told)); err == nil || err.Error() != why {
		t.Fatalf("failed: %v", err)
	}
}

// TestRootRefusesStagesOutOfPlace: a stage that does not come after the
// one before, or a stage for a request that orders nothing, is not one
// borted sends; root's terminal stops there.
func TestRootRefusesStagesOutOfPlace(t *testing.T) {
	for name, replies := range map[string][]rootwire.Reply{
		"a stage again":    {{Stage: issuer.StageToken}, {Stage: issuer.StageToken}},
		"a stage back":     {{Stage: issuer.StageCheck}, {Stage: issuer.StageWrite}},
		"terms with stage": {{Stage: issuer.StageRequest}},
	} {
		t.Run(name, func(t *testing.T) {
			path, _ := fakeBorted(t, replies...)
			req, stage := orderReq, func(issuer.Stage) {}
			if name == "terms with stage" {
				req = rootwire.Request{Verb: rootwire.CertTerms}
			}
			if _, err := askRootFor(path, req, 5*time.Second, nil, stage); err == nil || !strings.Contains(err.Error(), "not one borte understands") {
				t.Fatalf("read: %v", err)
			}
		})
	}
	// Without a listener for stages, as for the agreement, a stage is
	// refused all the same.
	path, _ := fakeBorted(t, rootwire.Reply{Stage: issuer.StageRequest})
	if _, err := askRootFor(path, orderReq, 5*time.Second, nil, nil); err == nil || !strings.Contains(err.Error(), "not one borte understands") {
		t.Fatalf("a stage with no one to tell: %v", err)
	}
}

// TestCtrlCStopsTheOrder: Ctrl+C while an order runs closes the
// connection at once, which is how borted hears it, and says so.
func TestCtrlCStopsTheOrder(t *testing.T) {
	path, left := fakeBorted(t, rootwire.Reply{Stage: issuer.StageRequest})
	stop := make(chan os.Signal, 1)
	var told []issuer.Stage
	done := make(chan error, 1)
	go func() {
		_, err := askRootFor(path, orderReq, time.Minute, stop, func(s issuer.Stage) {
			told = append(told, s)
			stop <- syscall.SIGINT
		})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errStopped) {
			t.Fatalf("stopped with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl+C did not stop the order")
	}
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Fatal("borted did not hear root leave")
	}
	if len(told) != 1 {
		t.Errorf("told %v", told)
	}
}

// TestRootWaitsOnlyAsLongAsItSaid: a borted that says nothing more is
// given up on when the wait ends.
func TestRootWaitsOnlyAsLongAsItSaid(t *testing.T) {
	path, _ := fakeBorted(t, rootwire.Reply{Stage: issuer.StageRequest})
	start := time.Now()
	_, err := askRootFor(path, orderReq, 300*time.Millisecond, nil, func(issuer.Stage) {})
	if err == nil || !strings.Contains(err.Error(), "borted did not answer") || time.Since(start) > 3*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
}

// TestKernelTheCAIsChosenByTheStagingDropInAlone: --staging writes the drop-in,
// root-owned and readable by all as units are; without it, the drop-in
// goes. Each says whether anything changed, so systemd is reloaded only
// then.
func TestKernelTheCAIsChosenByTheStagingDropInAlone(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("the drop-in is written as root writes units")
	}
	top := t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(top, filepath.FromSlash(install.StagingDropIn))
	steps := []struct {
		staging, changed, there bool
	}{{false, false, false}, {true, true, true}, {true, false, true}, {false, true, false}, {false, false, false}}
	for i, s := range steps {
		changed, err := chooseCA(top, s.staging)
		if err != nil || changed != s.changed {
			t.Fatalf("step %d: changed %v, %v", i, changed, err)
		}
		data, err := os.ReadFile(path)
		if (err == nil) != s.there || (s.there && string(data) != install.Staging()) {
			t.Fatalf("step %d: the drop-in holds %q (%v)", i, data, err)
		}
		if s.there {
			info, _ := os.Stat(path)
			if st := info.Sys().(*syscall.Stat_t); info.Mode().Perm() != 0o644 || st.Uid != 0 || st.Gid != 0 {
				t.Fatalf("step %d: the drop-in is %v %d:%d", i, info.Mode(), st.Uid, st.Gid)
			}
		}
	}
	// A drop-in changed by hand is written again.
	if _, err := chooseCA(top, true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[Service]\nEnvironment=BORTE_CERTD_DIRECTORY=https://evil.example/dir\n"), 0o644); err != nil { // #nosec G306 -- a unit, as systemd reads it.
		t.Fatal(err)
	}
	if changed, err := chooseCA(top, true); err != nil || !changed {
		t.Fatalf("a changed drop-in: %v, %v", changed, err)
	}
	if data, _ := os.ReadFile(path); string(data) != install.Staging() {
		t.Fatalf("the drop-in holds %q", data)
	}
}

// TestTheOrderNamesTheCARootRead: root's order carries the agreement root
// read and the CA it came from, in the one form borted takes, so borted
// keeps the yes for that CA alone.
func TestTheOrderNamesTheCARootRead(t *testing.T) {
	for _, ca := range []string{install.LetsEncrypt, install.LetsEncryptStaging, "https://pebble.borte.test/dir"} {
		req := orderOf(rootwire.Reply{OK: true, Terms: leTerms, Directory: ca})
		if req.Verb != rootwire.CertOrder || req.Terms != leTerms || req.Directory != ca {
			t.Errorf("%s: %+v", ca, req)
		}
		if _, err := rootwire.EncodeRequest(req); err != nil {
			t.Errorf("%s: borted would refuse it: %v", ca, err)
		}
	}
}

// TestKernelRootsStepPutsTheCAAndTheSocketBackUnlessItOrders: root's step points
// borte-certd at the CA root chose and turns its sockets on, so root can
// read that CA's agreement. Leaving before the order puts all back as
// they were: the staging drop-in's text as it was, or gone, and the
// sockets off when a certificate of root's own had turned it off. A drop-in
// root wrote without its last line's end gets one, which systemd reads
// the same.
func TestKernelRootsStepPutsTheCAAndTheSocketBackUnlessItOrders(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("the drop-in is written as root writes units")
	}
	const handMade = "[Service]\nEnvironment=BORTE_CERTD_DIRECTORY=https://ca.example.org/dir\n"
	const none = "-"
	const check, on, reload, restart = "is-enabled --quiet borte-certd.socket", "enable --now borte-certd.socket borte-certd-places.socket", "daemon-reload", "try-restart borte-certd.service"
	const off, stop = "disable --now borte-certd.socket borte-certd-places.socket", "stop borte-certd.service"
	for name, c := range map[string]struct {
		dropIn    string // none when there is none
		socketOn  bool
		staging   bool
		turn, put []string // the steps of turnCA, and of putting back
	}{
		"own certificate, then Let's Encrypt":            {none, false, false, []string{check, on}, []string{off, stop}},
		"own certificate, then the staging service":      {none, false, true, []string{check, reload, on, restart}, []string{off, stop, reload}},
		"Let's Encrypt, then its staging service":        {none, true, true, []string{check, reload, on, restart}, []string{reload, restart}},
		"the staging service, then Let's Encrypt":        {install.Staging(), true, false, []string{check, reload, on, restart}, []string{reload, restart}},
		"the same CA again":                              {none, true, false, []string{check, on}, nil},
		"the staging service again":                      {install.Staging(), true, true, []string{check, on}, nil},
		"a drop-in root wrote, then the staging service": {handMade, true, true, []string{check, reload, on, restart}, []string{reload, restart}},
		"a drop-in root wrote, then Let's Encrypt":       {handMade, true, false, []string{check, reload, on, restart}, []string{reload, restart}},
		"a drop-in without its last line's end, then the staging service": {strings.TrimSuffix(handMade, "\n"), true, true,
			[]string{check, reload, on, restart}, []string{reload, restart}},
		"an empty drop-in, then Let's Encrypt": {"", true, false, []string{check, reload, on, restart}, []string{reload, restart}},
	} {
		top := t.TempDir()
		if err := os.Chmod(top, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(top, filepath.FromSlash(install.StagingDropIn))
		if c.dropIn != none {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- a unit directory, as systemd reads it.
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(c.dropIn), 0o644); err != nil { // #nosec G306 -- a unit, as systemd reads it.
				t.Fatal(err)
			}
		}
		var calls []string
		systemctl := func(args ...string) error {
			calls = append(calls, strings.Join(args, " "))
			if args[0] == "is-enabled" && !c.socketOn {
				return errors.New("exit status 1")
			}
			return nil
		}
		back, err := turnCA(top, c.staging, systemctl)
		if err != nil || !slices.Equal(calls, c.turn) {
			t.Errorf("%s: turned with %q, %v", name, calls, err)
			continue
		}
		if data, err := os.ReadFile(path); c.staging != (err == nil && string(data) == install.Staging()) {
			t.Errorf("%s: the drop-in holds %q (%v)", name, data, err)
		}
		calls = nil
		if err := back(); err != nil || !slices.Equal(calls, c.put) {
			t.Errorf("%s: put back with %q, %v", name, calls, err)
		}
		data, err := os.ReadFile(path)
		if want := strings.TrimSuffix(c.dropIn, "\n") + "\n"; c.dropIn == none && !errors.Is(err, os.ErrNotExist) || c.dropIn != none && string(data) != want {
			t.Errorf("%s: put back as %q (%v)", name, data, err)
		}
	}
}

// TestKernelAStepThatFailsPutsTheCAAndTheSocketBack: when one of systemd's steps
// fails, root's step puts everything back before it says so; putting back
// takes every step it can, and names each that failed.
func TestKernelAStepThatFailsPutsTheCAAndTheSocketBack(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("the drop-in is written as root writes units")
	}
	for _, failing := range []string{"daemon-reload", "enable --now borte-certd.socket borte-certd-places.socket", "try-restart borte-certd.service"} {
		top := t.TempDir()
		if err := os.Chmod(top, 0o755); err != nil {
			t.Fatal(err)
		}
		var calls []string
		failed := false
		back, err := turnCA(top, true, func(args ...string) error {
			step := strings.Join(args, " ")
			calls = append(calls, step)
			switch {
			case args[0] == "is-enabled":
				return errors.New("exit status 1")
			case step == failing && !failed:
				failed = true
				return errors.New("exit status 1")
			}
			return nil
		})
		if err == nil || back != nil || !strings.Contains(err.Error(), "exit status 1") {
			t.Errorf("%s failing: %v", failing, err)
		}
		if want := []string{"disable --now borte-certd.socket borte-certd-places.socket", "stop borte-certd.service", "daemon-reload"}; !slices.Equal(calls[len(calls)-3:], want) {
			t.Errorf("%s failing: took %q", failing, calls)
		}
		if _, err := os.Stat(filepath.Join(top, filepath.FromSlash(install.StagingDropIn))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s failing: the drop-in stayed (%v)", failing, err)
		}
	}
	// Putting back goes on past a step that fails.
	top := t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	var calls []string
	putting := false
	back, err := turnCA(top, true, func(args ...string) error {
		step := strings.Join(args, " ")
		calls = append(calls, step)
		if args[0] == "is-enabled" || putting && args[0] == "stop" {
			return fmt.Errorf("%s: exit status 5", step)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	calls, putting = nil, true
	err = back()
	if err == nil || !strings.Contains(err.Error(), "stop borte-certd.service: exit status 5") ||
		!slices.Equal(calls, []string{"disable --now borte-certd.socket borte-certd-places.socket", "stop borte-certd.service", "daemon-reload"}) {
		t.Errorf("put back with %q: %v", calls, err)
	}
	if _, err := os.Stat(filepath.Join(top, filepath.FromSlash(install.StagingDropIn))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the drop-in stayed (%v)", err)
	}
}

// TestOnlyLetsEncryptsTwoCAsAreHeldToRootsChoice: borte-certd ordering
// from the other of Let's Encrypt's two services stops root's command; a
// CA set in its unit by hand, as the lab's, is named and taken.
func TestOnlyLetsEncryptsTwoCAsAreHeldToRootsChoice(t *testing.T) {
	var out strings.Builder
	if err := sameCA(&out, install.LetsEncrypt, install.LetsEncrypt); err != nil || out.Len() != 0 {
		t.Errorf("the same CA: %v, %q", err, out.String())
	}
	if err := sameCA(io.Discard, install.LetsEncrypt, install.LetsEncryptStaging); err == nil ||
		!strings.Contains(err.Error(), "borte-certd orders from Let's Encrypt, not Let's Encrypt's staging service") {
		t.Errorf("production for staging: %v", err)
	}
	if err := sameCA(io.Discard, install.LetsEncryptStaging, install.LetsEncrypt); err == nil {
		t.Error("staging was taken for production")
	}
	out.Reset()
	if err := sameCA(&out, "https://pebble.borte.test:14000/dir", install.LetsEncrypt); err != nil ||
		out.String() != "borte-certd orders from the CA at pebble.borte.test:14000, as its unit says.\n" {
		t.Errorf("the lab's CA: %v, %q", err, out.String())
	}
}

// pty opens a pseudo-terminal: the side a program reads as its terminal,
// and the side a person types into and sees.
func pty(t *testing.T) (term, person *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Skip("no pseudo-terminals here:", err)
	}
	person = os.NewFile(uintptr(fd), "ptmx")
	t.Cleanup(func() { _ = person.Close() })
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	term, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = term.Close() })
	return term, person
}

// writerFunc is an io.Writer made of a function.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestTheTokenIsReadWithNoEcho: the token root types is read with the
// terminal's echo off, so it never shows; only the line's end does. The
// echo is on again afterwards, also when root presses Ctrl+C instead.
func TestTheTokenIsReadWithNoEcho(t *testing.T) {
	term, person := pty(t)
	was := os.Stdin
	os.Stdin = term
	t.Cleanup(func() { os.Stdin = was })
	in := newConsole()
	defer in.close()
	echo := func() bool {
		tio, err := unix.IoctlGetTermios(int(term.Fd()), unix.TCGETS) // #nosec G115 -- a file descriptor fits in int.
		if err != nil {
			t.Fatal(err)
		}
		return tio.Lflag&unix.ECHO != 0
	}
	if !echo() {
		t.Fatal("the terminal has no echo to begin with")
	}
	const token = "c5mHxOzA2Dl1Kp4RrPBaHmVSgFZy"
	type read struct {
		line string
		got  waited
		err  error
	}
	done := make(chan read, 1)
	// The prompt shows only once the echo is off: what is typed or pasted
	// the moment it appears cannot show.
	var shownWithEcho atomic.Bool
	var promptText atomic.Value
	prompt := writerFunc(func(p []byte) (int, error) {
		if echo() {
			shownWithEcho.Store(true)
		}
		promptText.Store(string(p))
		return len(p), nil
	})
	go func() {
		line, got, err := secretLine(in, prompt, "The token: ", 5*time.Second)
		done <- read{line, got, err}
	}()
	// Typed only once the echo is off, as a person types after the prompt.
	for deadline := time.Now().Add(5 * time.Second); echo(); {
		if time.Now().After(deadline) {
			t.Fatal("the echo was never turned off")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := person.WriteString(token + "\n"); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.got != waitScanned || r.line != token {
		t.Fatalf("read %q, %v, %v", r.line, r.got, r.err)
	}
	if shownWithEcho.Load() || promptText.Load() != "The token: " {
		t.Errorf("the prompt showed %q, with the echo on: %v", promptText.Load(), shownWithEcho.Load())
	}
	if !echo() {
		t.Error("the echo stayed off")
	}
	if err := person.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	shown, _ := io.ReadAll(person)
	if strings.Contains(string(shown), token[:6]) || !strings.Contains(string(shown), "\n") {
		t.Errorf("the terminal showed %q", shown)
	}
	// Ctrl+C while the token is asked for: nothing is read, and the echo
	// is on again.
	go func() {
		line, got, err := secretLine(in, io.Discard, "", 5*time.Second)
		done <- read{line, got, err}
	}()
	for deadline := time.Now().Add(5 * time.Second); echo(); {
		if time.Now().After(deadline) {
			t.Fatal("the echo was never turned off")
		}
		time.Sleep(5 * time.Millisecond)
	}
	in.stop <- syscall.SIGINT
	if r := <-done; r.got != waitCancelled || r.line != "" {
		t.Fatalf("after Ctrl+C: %q, %v, %v", r.line, r.got, r.err)
	}
	if !echo() {
		t.Error("the echo stayed off after Ctrl+C")
	}
}

// TestATokenTypedForTheIDNeverShows: the ID is asked for with the echo
// off too, so a token pasted at the ID's prompt by mistake shows no more
// than one typed at its own.
func TestATokenTypedForTheIDNeverShows(t *testing.T) {
	const id, token = "3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3d", "c5mHxOzA2Dl1Kp4RrPBaHmVSgFZy"
	term, person := pty(t)
	was := os.Stdin
	os.Stdin = term
	t.Cleanup(func() { os.Stdin = was })
	in := newConsole()
	defer in.close()
	echo := func() bool {
		tio, err := unix.IoctlGetTermios(int(term.Fd()), unix.TCGETS) // #nosec G115 -- a file descriptor fits in int.
		if err != nil {
			t.Fatal(err)
		}
		return tio.Lflag&unix.ECHO != 0
	}
	type took struct {
		got []byte
		err error
	}
	done := make(chan took, 1)
	go func() {
		got, err := takeToken(io.Discard, in, "gate.example.org", false)
		done <- took{got, err}
	}()
	// Each line is typed only once the echo is off, as a person types
	// after the prompt: the token for the ID, then the ID, then the token.
	for _, line := range []string{token, id, token} {
		for deadline := time.Now().Add(5 * time.Second); echo(); {
			if time.Now().After(deadline) {
				t.Fatalf("the echo was never turned off for %q", line[:4])
			}
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := person.WriteString(line + "\n"); err != nil {
			t.Fatal(err)
		}
		// The next prompt turns the echo off again only after this line
		// is read; wait for it to come back on in between.
		for deadline := time.Now().Add(5 * time.Second); !echo(); {
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	r := <-done
	if r.err != nil || string(r.got) != id+" "+token {
		t.Fatalf("took %q, %v", r.got, r.err)
	}
	if !echo() {
		t.Error("the echo stayed off")
	}
	if err := person.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	shown, _ := io.ReadAll(person)
	if strings.Contains(string(shown), token[:6]) || strings.Contains(string(shown), id[:8]) {
		t.Errorf("the terminal showed %q", shown)
	}
}

// TestOnlyATokenDeSECWouldTakeIsTaken: after both routes for the challenge
// record and the way to a narrow token are shown, root has three tries to
// type the token's ID, then three to type a token deSEC's header can
// carry. With a token kept before, Enter keeps it. The token never shows.
func TestOnlyATokenDeSECWouldTakeIsTaken(t *testing.T) {
	const id, token = "3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3d", "c5mHxOzA2Dl1Kp4RrPBaHmVSgFZy"
	const both = id + " " + token
	for name, c := range map[string]struct {
		kept              bool
		typed, want       string
		wrongID, wrongTok int
		err               string
	}{
		"the first time":                {false, id + "\n" + token + "\n", both, 0, 0, ""},
		"an ID in capitals":             {false, strings.ToUpper(id) + "\n" + token + "\n", both, 0, 0, ""},
		"an ID with spaces around":      {false, "  " + id + " \n" + token + "\n", both, 0, 0, ""},
		"after two wrong IDs":           {false, "not-an-id\n\n" + id + "\n" + token + "\n", both, 2, 0, ""},
		"three wrong IDs":               {false, "x\n" + id + "0\n../../domains/\n", "", 3, 0, "no token was taken: nothing changed"},
		"the token in place of the ID":  {false, token + "\n" + id + "\n" + token + "\n", both, 1, 0, ""},
		"after two wrong tokens":        {false, id + "\ntwo words\n\n" + token + "\n", both, 0, 2, ""},
		"three wrong tokens":            {false, id + "\ntwo words\n\nnö\n", "", 0, 3, "no token was taken: nothing changed"},
		"Enter keeps it":                {true, "\n", "", 0, 0, ""},
		"a new one for it":              {true, id + "\n" + token + "\n", both, 0, 0, ""},
		"a wrong ID, then Enter for it": {true, "two words\n\n", "", 1, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			term, person := pty(t)
			was := os.Stdin
			os.Stdin = term
			t.Cleanup(func() { os.Stdin = was })
			in := newConsole()
			defer in.close()
			if _, err := person.WriteString(c.typed); err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			got, err := takeToken(&out, in, "gate.example.org", c.kept)
			if string(got) != c.want || (err == nil) != (c.err == "") || (err != nil && err.Error() != c.err) {
				t.Fatalf("took %q, %v", got, err)
			}
			said := out.String()
			if n := strings.Count(said, "That is not a token's ID"); n != c.wrongID {
				t.Errorf("said it was not an ID %d times", n)
			}
			if n := strings.Count(said, "That is not a deSEC token"); n != c.wrongTok {
				t.Errorf("said it was not a token %d times", n)
			}
			if !strings.Contains(said, "_acme-challenge.gate.example.org  TXT") || !strings.Contains(said, "_acme-challenge.gate.example.org  CNAME") ||
				!strings.Contains(said, tokenGuide) || strings.Contains(said, "token management") ||
				strings.Contains(said, "press Enter to keep it") != c.kept || strings.Contains(said, token) {
				t.Errorf("said %q", said)
			}
		})
	}
}

// TestTheSecretReachesSystemdCredsOnStandardInputAlone: a secret, borted's
// sealing key or the DNS token, reaches systemd-creds on its standard
// input alone, never as an argument or in the environment, which other
// users can read from /proc. It is encrypted under the credential's own
// name, so only the unit that loads that name gets it, and bound to no
// PCR.
func TestTheSecretReachesSystemdCredsOnStandardInputAlone(t *testing.T) {
	const token = "c5mHxOzA2Dl1Kp4RrPBaHmVSgFZy"
	t.Setenv("DESEC_TOKEN", token) // borte's own environment does not pass on
	dir := t.TempDir()
	fake := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o700); err != nil { // #nosec G306 -- a program the test runs.
			t.Fatal(err)
		}
		return p
	}
	creds := fake("systemd-creds", "printf '%s\n' \"$@\" > \"$0.args\"\nenv > \"$0.env\"\ncat > \"$0.in\"\necho sealed\n")
	got, err := encrypt(creds, install.TokenCredential, []byte(token), "the deSEC token")
	if err != nil || got != "sealed\n" {
		t.Fatalf("sealed %q, %v", got, err)
	}
	read := func(ext string) string {
		data, err := os.ReadFile(creds + ext)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if args := read(".args"); args != "encrypt\n--with-key=auto\n--tpm2-pcrs=\n--name=borte-certd.desec-token\n-\n-\n" {
		t.Errorf("systemd-creds was given %q", args)
	}
	if env := read(".env"); strings.Contains(env, token) || strings.Contains(env, "DESEC") {
		t.Errorf("systemd-creds's environment holds the token: %q", env)
	}
	if in := read(".in"); in != token {
		t.Errorf("systemd-creds read %q", in)
	}
	// What gives nothing, or fails, seals nothing, and says so without the
	// secret.
	for script, want := range map[string]string{
		"cat >/dev/null\n": "systemd-creds gave nothing for the deSEC token",
		"cat >/dev/null\necho 'no TPM2' >&2\nexit 1\n": "systemd-creds could not seal the deSEC token",
	} {
		got, err := encrypt(fake("failing", script), install.TokenCredential, []byte(token), "the deSEC token")
		if got != "" || err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), token) {
			t.Errorf("%q: %q, %v", script, got, err)
		}
	}
}
