//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/devices"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/qrcode"
)

// showFor is how long a device's QR code stays on the screen at most.
const showFor = 2 * time.Minute

// clearScreen clears the screen and, where the terminal keeps one, its
// scrollback, so the code is not left above the prompt.
const clearScreen = "\x1b[H\x1b[2J\x1b[3J"

// loadSettings reads what the installer kept.
func loadSettings() (install.Settings, error) {
	if _, err := os.Lstat(install.UpgradeDir); err == nil {
		return install.Settings{}, errors.New("an upgrade of this gate did not come to its end. If none runs now, run: borte upgrade")
	}
	f, err := os.OpenFile(install.SettingsPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return install.Settings{}, errors.New("not installed here yet. Run: borte install")
	}
	if err != nil {
		return install.Settings{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, install.MaxSettings+1))
	if err != nil {
		return install.Settings{}, err
	}
	return install.DecodeSettings(data)
}

// loadState reads borte-netd's saved state, which root can read: the
// devices the kernel holds and the addresses still in quarantine.
func loadState() (netd.Snapshot, error) {
	uid, _, err := lookupUser("borte-netd")
	if err != nil {
		return netd.Snapshot{}, err
	}
	data, err := privfile.Read(install.NetdStateDir, netd.StateFile, uid, netd.MaxSnapshot)
	if errors.Is(err, fs.ErrNotExist) {
		return netd.Snapshot{}, nil
	}
	if err != nil {
		return netd.Snapshot{}, fmt.Errorf("reading borte-netd's state: %w", err)
	}
	return netd.DecodeSnapshot(data)
}

// refused says in plain words why borte-netd did not do what was asked.
func refused(s netwire.Status) error {
	switch s {
	case netwire.Refused:
		return errors.New("borte-netd refused it: it is outside the ceiling")
	case netwire.NotFound:
		return errors.New("borte-netd has no such device")
	case netwire.Invalid:
		return errors.New("borte-netd did not take it: the address or key is already in use")
	}
	return errors.New("the kernel refused the change. See: journalctl -u borte-netd")
}

func runAdd(c command, stdout io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	// The code holds the device's private key: it is drawn on a terminal
	// and never written into a file or a pipe. Checked before enrolling.
	if !c.remote && !isTerminal(os.Stdout) {
		return errors.New("the QR code holds the device's private key, so borte shows it only on a terminal, never into a file or a pipe")
	}
	state, err := loadState()
	if err != nil {
		return err
	}
	addr, err := devices.Free(s.Block, state, time.Now().Unix())
	if err != nil {
		return err
	}
	if c.remote {
		reply, err := ask(netwire.Request{Verb: netwire.AddPeer, Key: c.publicKey, Addr: addr})
		if err != nil {
			return err
		}
		if reply.Status != netwire.OK {
			return refused(reply.Status)
		}
		text, err := devices.Remote(s, addr, reply.ServerKey)
		if err != nil {
			return fmt.Errorf("device %s is enrolled, but what its owner types could not be written: %w. Remove it: borte device revoke %s", addr, err, addr)
		}
		fmt.Fprintf(stdout, "Device %s is enrolled. On that device, in the WireGuard app, edit the tunnel whose public key you sent and set:\n\n%s\n", addr, text)
		fmt.Fprintf(stdout, "It reaches nothing behind the gate until it is given access.\nTo remove it: borte device revoke %s\n", addr)
		return nil
	}

	// A code too large to draw is refused before a device exists: key
	// values do not change the configuration's length.
	var stand [32]byte
	stand[0] = 1
	if text, err := devices.Config(s, addr, stand, stand, stand); err != nil {
		return err
	} else if _, err := draw(text); err != nil {
		return err
	}

	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	defer clear(private[:])
	public := private.PublicKey()
	reply, err := ask(netwire.Request{Verb: netwire.AddPeer, Key: public, Addr: addr, WithPSK: true})
	if err != nil {
		return err
	}
	if reply.Status != netwire.OK {
		return refused(reply.Status)
	}
	defer clear(reply.PSK[:])
	undo := func(why string) error {
		if r, err := ask(netwire.Request{Verb: netwire.RemovePeer, Key: public}); err != nil || r.Status != netwire.OK {
			return fmt.Errorf("%s, and removing the device failed: run borte device revoke %s", why, addr)
		}
		return fmt.Errorf("%s; the device was removed again", why)
	}
	text, err := devices.Config(s, addr, private, reply.ServerKey, reply.PSK)
	if err != nil {
		return undo("the configuration could not be written")
	}
	rows, err := draw(text)
	if err != nil {
		return undo("the QR code could not be drawn")
	}

	fmt.Fprint(stdout, clearScreen)
	fmt.Fprintf(stdout, "New device %s. On it, open the WireGuard app, tap +, then \"Scan from QR code\".\n\n", addr)
	fmt.Fprint(stdout, qrcode.Terminal(rows))
	fmt.Fprintf(stdout, "\nShown once: it holds the device's key, which is not kept anywhere. It disappears in %d minutes.\n", int(showFor/time.Minute))
	fmt.Fprint(stdout, "Enter: done, it is scanned.   Ctrl+C: cancel and remove the device.\n")
	scanned := wait()
	fmt.Fprint(stdout, clearScreen)
	switch scanned {
	case waitCancelled:
		if err := undo("Cancelled"); err != nil {
			fmt.Fprintln(stdout, err)
		}
		return nil
	case waitTimedOut:
		fmt.Fprintf(stdout, "The code was taken off the screen after %d minutes. Device %s stays enrolled; "+
			"it reaches nothing behind the gate until it is given access.\nIf the device did not scan the code, remove it: borte device revoke %s\n",
			int(showFor/time.Minute), addr, addr)
		return nil
	default:
		fmt.Fprintf(stdout, "Device %s is enrolled.\n", addr)
	}
	fmt.Fprintf(stdout, "It reaches nothing behind the gate until it is given access.\nTo remove it: borte device revoke %s\n", addr)
	return nil
}

// draw makes the QR code at level M, or L for a long configuration.
func draw(text string) ([][]bool, error) {
	rows, err := qrcode.Encode([]byte(text), qrcode.M)
	if err != nil {
		rows, err = qrcode.Encode([]byte(text), qrcode.L)
	}
	if err != nil {
		return nil, errors.New("the configuration is too long for one QR code: the ceiling routes too many networks")
	}
	return rows, nil
}

type waited int

const (
	waitScanned waited = iota
	waitTimedOut
	waitCancelled
)

// wait returns on Enter, after showFor, or on Ctrl+C, a hang-up or a stop.
func wait() waited {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(stop)
	enter := make(chan struct{}, 1)
	go func() {
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err == nil {
			enter <- struct{}{}
		}
	}()
	timer := time.NewTimer(showFor)
	defer timer.Stop()
	select {
	case <-enter:
		return waitScanned
	case <-timer.C:
		return waitTimedOut
	case <-stop:
		return waitCancelled
	}
}

// isTerminal reports whether f is a terminal.
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS) // #nosec G115 -- a descriptor number is small.
	return err == nil
}

func runList(stdout io.Writer) error {
	if _, err := loadSettings(); err != nil {
		return err
	}
	state, err := loadState()
	if err != nil {
		return err
	}
	rows := devices.List(state)
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "No devices are enrolled. Add one: borte device add")
		return nil
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "ADDRESS\tPUBLIC KEY\tENDS")
	for _, r := range rows {
		ends := "never"
		if r.Until != 0 {
			ends = time.Unix(r.Until, 0).UTC().Format("2006-01-02 15:04 UTC")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Addr, r.Key, ends)
	}
	return w.Flush()
}

func runRevoke(c command, stdout io.Writer) error {
	if _, err := loadSettings(); err != nil {
		return err
	}
	state, err := loadState()
	if err != nil {
		return err
	}
	key, ok := devices.Find(state, c.addr)
	if !ok {
		return fmt.Errorf("no device has the address %s. See them: borte device list", c.addr)
	}
	reply, err := ask(netwire.Request{Verb: netwire.RemovePeer, Key: key})
	if err != nil {
		return err
	}
	if reply.Status != netwire.OK {
		return refused(reply.Status)
	}
	fmt.Fprintf(stdout, "Device %s is revoked: its tunnel, its access and its open connections are gone.\nIts address stays unused for a day.\n", c.addr)
	return nil
}
