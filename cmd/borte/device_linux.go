//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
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
	if !c.remote && (!isTerminal(os.Stdin) || !isTerminal(os.Stdout)) {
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

	// A code too large to draw is refused before a device exists, and root
	// makes room for one the window is too small for.
	rows, err := standIn(s, addr)
	if err != nil {
		return err
	}
	show := func(rows [][]bool) string {
		return deviceScreen(stdout, "The WireGuard app of the new device, "+addr.String(), rows, "", "cancel and remove the device.")
	}
	in := newConsole()
	defer in.close()
	if err := in.room(stdout, windowSize, show(rows), "WireGuard"); err != nil {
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
	if rows, err = draw(text); err != nil {
		return undo("the QR code could not be drawn")
	}

	fmt.Fprint(stdout, clearScreen+show(rows))
	_, scanned := in.line(showFor)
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
	}
	fmt.Fprintf(stdout, "Device %s is enrolled.\nIt reaches nothing behind the gate until it is given access.\nTo remove it: borte device revoke %s\n", addr, addr)
	clear(private[:]) // before the wait, not after it
	clear(reply.PSK[:])
	in.waitFor(stdout, s, addr, "Device "+addr.String(), false)
	return nil
}

// standIn draws the code of a device at addr with stand-ins for its keys, to
// know its size before the device is made: a key's value does not change the
// configuration's length.
func standIn(s install.Settings, addr netip.Addr) ([][]bool, error) {
	key := [32]byte{1}
	text, err := devices.Config(s, addr, key, key, key)
	if err != nil {
		return nil, err
	}
	return draw(text)
}

// draw makes a device's QR code at level L: nothing smudges a code on a
// screen, and every other level makes it too high for more windows.
func draw(text string) ([][]bool, error) {
	rows, err := qrcode.Encode([]byte(text), qrcode.L)
	if err != nil {
		return nil, errors.New("the configuration is too long for one QR code: the ceiling routes too many networks")
	}
	return rows, nil
}

// waited is how a wait for root ended.
type waited int

const (
	waitScanned waited = iota
	waitTimedOut
	waitCancelled
)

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
