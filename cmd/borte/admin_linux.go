//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/devices"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/qrcode"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

// How long root's terminal waits.
const (
	askRootWait = 30 * time.Second // for borted, which waits 20 seconds for borte-netd
	typeFor     = 2 * time.Minute  // for a name or a code
	writeFor    = 10 * time.Minute // for the recovery codes to be written down
	codeTries   = 3
)

// askRoot asks borted on root's socket.
func askRoot(req rootwire.Request) (rootwire.Reply, error) { return askRootAt(install.RootSocket, req) }

// rootSocketUID is the user that must have made the sockets root's commands
// ask on: root, as systemd makes them. Only this package's tests change it.
var rootSocketUID uint32

// askRootAt asks on the socket at path, and waits for borted's one reply.
func askRootAt(path string, req rootwire.Request) (rootwire.Reply, error) {
	return askRootFor(path, req, askRootWait, nil, nil)
}

// dialRoot connects to who's root socket at path: borted's, or borte-notice's.
// The socket's maker must be root: systemd made it, so no other user's program
// stands in for them.
func dialRoot(who, path string) (*net.UnixConn, error) {
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, fmt.Errorf("%s is not running. See: systemctl status %[1]s", who)
	}
	if err != nil {
		return nil, fmt.Errorf("reaching %s: %w", who, err)
	}
	if uid, ok := seqpacket.PeerUID(c); !ok || uid != rootSocketUID {
		_ = c.Close()
		return nil, fmt.Errorf("%s was not made by root, so it is not %s's socket", path, who)
	}
	return c, nil
}

// askRootFor asks on the socket at path and waits up to wait for the
// final reply. An order's stages come before it, each told to stage as it
// begins, in order. A signal on stop closes the connection, which stops
// borted's work, and returns errStopped.
func askRootFor(path string, req rootwire.Request, wait time.Duration, stop <-chan os.Signal, stage func(issuer.Stage)) (rootwire.Reply, error) {
	msg, err := rootwire.EncodeRequest(req)
	if err != nil {
		return rootwire.Reply{}, err
	}
	defer clear(msg)
	c, err := dialRoot("borted", path)
	if err != nil {
		return rootwire.Reply{}, err
	}
	defer c.Close()
	deadline := time.Now().Add(wait)
	if err := seqpacket.Write(c, msg, deadline); err != nil {
		return rootwire.Reply{}, fmt.Errorf("asking borted: %w", err)
	}
	notUnderstood := errors.New("borted's answer is not one borte understands: are borte and borted the same version?")
	readOne := func() (rootwire.Reply, error) {
		data, err := seqpacket.Read(c, rootwire.MaxMessage, deadline)
		if err != nil {
			return rootwire.Reply{}, errors.New("borted did not answer. See: journalctl -u borted")
		}
		defer clear(data)
		r, err := rootwire.DecodeReply(req, data)
		if err != nil {
			return rootwire.Reply{}, notUnderstood
		}
		return r, nil
	}
	type read struct {
		reply rootwire.Reply
		err   error
	}
	replies := make(chan read)
	quit := make(chan struct{})
	defer close(quit)
	// The replies are read here, so a stop is heard while borted works.
	// Stages come only for an order, and each after the one before.
	go func() {
		var last issuer.Stage
		for {
			r, err := readOne()
			if err == nil && r.Staged() {
				if stage == nil || r.Stage <= last {
					err = notUnderstood
				}
				last = r.Stage
			}
			select {
			case replies <- read{r, err}:
			case <-quit:
				return
			}
			if err != nil || !r.Staged() {
				return
			}
		}
	}()
	for {
		select {
		case <-stop:
			_ = c.Close()
			return rootwire.Reply{}, errStopped
		case got := <-replies:
			switch {
			case got.err != nil:
				return rootwire.Reply{}, got.err
			case got.reply.Staged():
				stage(got.reply.Stage)
			case !got.reply.OK:
				return rootwire.Reply{}, errors.New(got.reply.Why)
			default:
				return got.reply, nil
			}
		}
	}
}

// console reads root's typed lines on one reader for the whole command,
// and takes Ctrl+C, a hang-up or a stop as "cancel".
type console struct {
	lines <-chan string
	stop  chan os.Signal
}

func newConsole() *console {
	lines := make(chan string)
	go func() {
		defer close(lines)
		s := bufio.NewScanner(os.Stdin)
		s.Buffer(make([]byte, 0, 256), 4<<10) // a terminal's own limit for a line; a longer one ends the reading
		for s.Scan() {
			lines <- s.Text()
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	return &console{lines: lines, stop: stop}
}

func (c *console) close() { signal.Stop(c.stop) }

// line waits up to d for one typed line.
func (c *console) line(d time.Duration) (string, waited) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case l, ok := <-c.lines:
		if !ok {
			return "", waitCancelled
		}
		return l, waitScanned
	case <-timer.C:
		return "", waitTimedOut
	case <-c.stop:
		return "", waitCancelled
	}
}

// forget drops what was typed before now, so the next line answers what the
// screen shows from here on. A line that was just read is given a moment to
// come here.
func (c *console) forget() {
	_ = unix.IoctlSetInt(int(os.Stdin.Fd()), unix.TCFLSH, unix.TCIFLUSH) // #nosec G115 -- a file descriptor fits in int.
	for settled := time.After(50 * time.Millisecond); ; {
		select {
		case _, ok := <-c.lines:
			if !ok {
				return
			}
		case <-settled:
			return
		}
	}
}

// Why root's terminal stopped waiting; nothing changed yet.
var (
	errTooLong   = errors.New("nothing was typed in time: nothing changed")
	errCancelled = errors.New("cancelled: nothing changed")
)

func stopped(w waited) error {
	if w == waitTimedOut {
		return errTooLong
	}
	return errCancelled
}

func runAdminAdd(c command, stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	// The sign-in key, the device's QR code and the recovery codes are
	// drawn on a terminal, never into a file or a pipe; the code proving
	// the key is typed on it.
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errors.New("an admin is added on a terminal: their sign-in key and recovery codes are shown there, never into a file or a pipe")
	}
	in := newConsole()
	defer in.close()
	if got, err := addAdmin(&c, stdout, in, s); err != nil || got != adminWithoutPages {
		return err
	}
	return thenCertificate(in, stdout, s, c.adminName)
}

// added is how far a new admin got.
type added int

const (
	notAdded added = iota
	adminAdded
	adminConnected    // and the gate heard their device
	adminWithoutPages // the same, and the pages have no certificate yet
)

// addAdmin adds the admin c names, or the one root names now, whom c names then.
func addAdmin(c *command, stdout io.Writer, in *console, s install.Settings) (added, error) {
	// borted answers before anything is shown, and the name is not taken.
	known, err := askRoot(rootwire.Request{Verb: rootwire.AdminList})
	if err != nil {
		return notAdded, err
	}

	// The name when no flag gave it, the authenticator app, the WireGuard app
	// when the device's key is made here, and the recovery codes.
	name, step := c.adminName, steps{of: 2}
	if !c.remote {
		step.of++
	}
	if name == "" {
		step.of++
		fmt.Fprint(stdout, painted(stdout, strong, step.next()+"Who is the admin?")+"\n"+
			wrapped(indented, "The person's own name, such as Leyla Aliyeva. The pages and the audit log show it. It is only a name: nobody signs in with it."))
	}
	for tries := 0; name == ""; tries++ {
		if tries == codeTries {
			return notAdded, errors.New("no name was given: nothing changed")
		}
		fmt.Fprint(stdout, indented+question(stdout, "The admin's name:")+" ")
		typed, w := in.line(typeFor)
		if w != waitScanned {
			fmt.Fprintln(stdout)
			return notAdded, stopped(w)
		}
		typed = strings.TrimSpace(typed)
		if !admins.ValidName(typed) {
			fmt.Fprint(stdout, wrapped(indented, admins.ErrName.Error()+"."))
			continue
		}
		name, c.adminName = typed, typed
	}
	for _, a := range known.Admins {
		if strings.EqualFold(a.Name, name) {
			return notAdded, fmt.Errorf("%v: %s. See them: borte admin list", admins.ErrTaken, a.Name)
		}
	}
	if len(known.Admins) >= admins.MaxAdmins {
		return notAdded, admins.ErrFull
	}

	state, err := loadState()
	if err != nil {
		return notAdded, err
	}
	addr, err := devices.Free(s.Block, state, time.Now().Unix())
	if err != nil {
		return notAdded, err
	}
	seed, err := factor.NewSeed()
	if err != nil {
		return notAdded, err
	}
	defer clear(seed[:])
	signIn, err := qrcode.Encode([]byte(factor.URI(seed, name+"@"+s.Name)), qrcode.L)
	if err != nil {
		return notAdded, errors.New("the sign-in key does not fit in a QR code: choose a shorter name")
	}
	// Both codes are drawn before either is shown: one too large to draw is
	// refused, and root makes room for a window's height of code, while nothing
	// is made yet.
	largest, app := signInScreen(stdout, "", signIn, groups(seed.Text(), 4)), "authenticator"
	if !c.remote {
		rows, err := standIn(s, addr)
		if err != nil {
			return notAdded, err
		}
		largest, app = adminDeviceScreen(stdout, "", rows), "WireGuard"
	}
	if err := in.room(stdout, windowSize, largest, app); err != nil {
		return notAdded, err
	}
	code, err := prove(stdout, in, step.next()+"The authenticator app", signIn, seed)
	if err != nil {
		return notAdded, err
	}

	var private wgtypes.Key
	defer clear(private[:])
	public := c.publicKey
	if !c.remote {
		if private, err = wgtypes.GeneratePrivateKey(); err != nil {
			return notAdded, err
		}
		public = [32]byte(private.PublicKey())
	}
	fmt.Fprintf(stdout, "Adding %s…\n", name)
	reply, err := askRoot(rootwire.Request{Verb: rootwire.AdminAdd, Name: name, Device: addr, Key: public[:], PSK: !c.remote, Seed: seed.Text(), Code: code})
	if err != nil {
		return notAdded, err
	}
	defer clear(reply.PSK)

	scanned := waitCancelled
	if !c.remote {
		scanned = showDevice(stdout, in, step.next()+"The WireGuard app", s, name, addr, private, reply)
	}
	if !c.remote && scanned == waitCancelled {
		// Cancelled while the device's code was on the screen: the admin
		// goes, and their device with them.
		if _, err := askRoot(rootwire.Request{Verb: rootwire.AdminRemove, Name: name, Revoke: true}); err != nil {
			return notAdded, fmt.Errorf("cancelled, but removing %s failed: %w. Remove them: borte admin remove --revoke %s", name, err, quoteName(name))
		}
		fmt.Fprintf(stdout, "Cancelled: %s is not an admin, and the device was removed again.\n", name)
		return notAdded, nil
	}

	showRecovery(stdout, in, step.next()+"The recovery codes: write them down", name, reply.Recovery)
	fmt.Fprint(stdout, painted(stdout, strong, name+" is an admin.")+"\n"+wrapped(indented, "They sign in from the device "+addr.String()+", with a code from their app."))
	if c.remote {
		// Last, and left on the screen: it holds no secret, and their
		// owner types it in.
		text, err := devices.Remote(s, addr, [32]byte(reply.ServerKey))
		if err != nil {
			return adminAdded, fmt.Errorf("%s is an admin, but what their device needs could not be written: %w", name, err)
		}
		fmt.Fprintf(stdout, "On that device, in the WireGuard app, edit the tunnel whose public key they sent and set:\n\n%s\n", text)
	}
	fmt.Fprint(stdout, wrapped(indented, "To remove them: "+uncut("sudo borte admin remove "+quoteName(name))))
	if scanned == waitScanned {
		clear(private[:]) // before the wait, not after it
		clear(reply.PSK)
		clear(seed[:])
		switch connected, bare := in.waitFor(stdout, s, addr, name+"'s admin device", true); {
		case bare:
			return adminWithoutPages, nil
		case connected:
			return adminConnected, nil
		}
	}
	return adminAdded, nil
}

// prove shows the sign-in key, drawn as rows, for the admin's app to scan and
// takes the code the app then shows: the key is kept only once a code proves
// the app has it. borted checks the code again.
func prove(stdout io.Writer, in *console, title string, rows [][]bool, seed factor.Seed) (string, error) {
	defer fmt.Fprint(stdout, clearScreen)
	fmt.Fprint(stdout, clearScreen+signInScreen(stdout, title, rows, groups(seed.Text(), 4)))
	deadline := time.Now().Add(typeFor)
	for range codeTries {
		fmt.Fprint(stdout, indented+question(stdout, "The six-digit code the app shows now:")+" ")
		typed, w := in.line(time.Until(deadline))
		if w != waitScanned {
			fmt.Fprintln(stdout)
			return "", stopped(w)
		}
		typed = strings.ReplaceAll(strings.TrimSpace(typed), " ", "")
		if _, ok := factor.Check(seed, typed, time.Now(), -1); ok {
			return typed, nil
		}
		fmt.Fprint(stdout, wrapped(indented, admins.ErrCode.Error()+"."))
	}
	return "", errors.New("no code from the app matched the sign-in key: nothing changed. Check the app's clock, then run borte admin add again")
}

// adminDeviceScreen is the screen with the code of a new admin's device.
func adminDeviceScreen(w io.Writer, title string, rows [][]bool) string {
	return deviceScreen(w, title, rows, ", not with the authenticator", "cancel; the admin and the device are removed.")
}

// showDevice shows the admin device's QR code until root says it is scanned,
// and returns how that ended: cancelled too when it cannot be shown.
func showDevice(stdout io.Writer, in *console, title string, s install.Settings, name string, addr netip.Addr, private wgtypes.Key, reply rootwire.Reply) waited {
	text, err := devices.Config(s, addr, private, [32]byte(reply.ServerKey), [32]byte(reply.PSK))
	if err != nil {
		fmt.Fprintln(stdout, "The device's configuration could not be written.")
		return waitCancelled
	}
	rows, err := draw(text)
	if err != nil {
		fmt.Fprintln(stdout, "The device's QR code could not be drawn.")
		return waitCancelled
	}
	defer fmt.Fprint(stdout, clearScreen)
	fmt.Fprint(stdout, clearScreen+adminDeviceScreen(stdout, title, rows))
	_, w := in.line(showFor)
	if w == waitTimedOut {
		fmt.Fprint(stdout, clearScreen)
		fmt.Fprintf(stdout, "The device's code was taken off the screen after %d minutes; %s stays an admin.\n"+
			"If the device did not scan it, remove them and add them again: borte admin remove --revoke %s\n\n", int(showFor/time.Minute), name, quoteName(name))
		fmt.Fprint(stdout, question(stdout, "Enter: go on to the recovery codes. "))
		_, _ = in.line(typeFor)
	}
	return w
}

// showRecovery shows the recovery codes once, until root says they are
// written down.
func showRecovery(stdout io.Writer, in *console, title, name string, codes []string) {
	fmt.Fprint(stdout, clearScreen+painted(stdout, strong, title)+"\n"+wrapped(indented, "On paper, or in a password manager. Each signs "+name+
		" in once, in place of a code from the app, if the app is lost. They are shown only this once: Borte keeps no copy it can show.")+"\n")
	for i, code := range codes {
		fmt.Fprintf(stdout, "    %2d.  %s\n", i+1, painted(stdout, strong, code))
	}
	fmt.Fprintf(stdout, "\n%s\n", indented+question(stdout, fmt.Sprintf("Enter: they are written down.   They disappear in %d minutes.", int(writeFor/time.Minute))))
	_, w := in.line(writeFor)
	fmt.Fprint(stdout, clearScreen)
	if w == waitTimedOut {
		fmt.Fprintf(stdout, "The recovery codes were taken off the screen after %d minutes.\n", int(writeFor/time.Minute))
	}
}

func runAdminList(stdout io.Writer) error {
	if _, err := loadSettings(); err != nil {
		return err
	}
	reply, err := askRoot(rootwire.Request{Verb: rootwire.AdminList})
	if err != nil {
		return err
	}
	if len(reply.Admins) == 0 {
		fmt.Fprintln(stdout, "There are no admins yet. Add the first one: borte admin add")
		return nil
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "NAME\tADMIN DEVICE\tADDED\tRECOVERY CODES LEFT")
	outside := false
	for _, a := range reply.Admins {
		device := a.Device.String()
		if !a.InSet {
			device += " (not in the admin-device set)"
			outside = true
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\n", a.Name, device, time.Unix(a.Added, 0).UTC().Format("2006-01-02 15:04 UTC"), a.RecoveryLeft)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if outside {
		fmt.Fprintln(stdout, "\nA device outside the admin-device set cannot reach the admin page: it was revoked, or another device took its address.\n"+
			"Remove that admin and add them again: borte admin remove NAME, then borte admin add")
	}
	return nil
}

func runAdminRemove(c command, stdout io.Writer) error {
	if _, err := loadSettings(); err != nil {
		return err
	}
	reply, err := askRoot(rootwire.Request{Verb: rootwire.AdminRemove, Name: c.adminName, Revoke: c.revoke})
	if err != nil {
		return err
	}
	return sayRemoved(stdout, c.adminName, reply)
}

// runAdminCodes gives an admin ten new recovery codes and shows them once.
func runAdminCodes(c command, stdout io.Writer) error {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errors.New("recovery codes are shown on a terminal, never into a file or a pipe")
	}
	if _, err := loadSettings(); err != nil {
		return err
	}
	in := newConsole()
	defer in.close()
	return newAdminCodes(stdout, in, c.adminName, askRoot)
}

func newAdminCodes(stdout io.Writer, in *console, name string, ask func(rootwire.Request) (rootwire.Reply, error)) error {
	reply, err := ask(rootwire.Request{Verb: rootwire.AdminCodes, Name: name})
	if err != nil {
		return err
	}
	showRecovery(stdout, in, "New recovery codes for "+name+": write them down", name, reply.Recovery)
	fmt.Fprintf(stdout, "%s has these ten recovery codes now, and none of the earlier ones works.\n"+
		"If they were not written down, make others: borte admin codes %s\n", name, quoteName(name))
	return nil
}
