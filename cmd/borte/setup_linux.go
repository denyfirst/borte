//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/firewall"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/wireguard"
)

// host is the server Borte goes on: the system's programs that set it up, and
// what Borte has to keep clear of there.
type host struct {
	top       string            // "/", but in tests
	borte     string            // where this program is, for the daily backup's unit
	tools     map[string]string // each program's path, by its name
	upstreams []netip.AddrPort  // the resolvers borte-lookup passes devices' queries to
	networks  []netip.Prefix
	tpm       bool // whether systemd binds what it encrypts to a TPM2
	lock      *os.File

	// The tests stand in for these.
	run    func(name string, args ...string) error
	seal   func(secret []byte) (string, error)
	kernel func() error // takes Borte's firewall and tunnel out of the kernel
	ids    func(users []string) (install.IDs, error)
	has    func(name string) (isUser, isGroup bool)
}

// setupLock is held while a command sets Borte up. The kernel lets go of it
// however the command ends.
const setupLock = "/run/borte-setup.lock"

// lookAtHost checks that this server can take Borte, and has none. What a
// setup left here that was cut off in the middle it takes away first; apart
// from that it changes nothing.
func lookAtHost(c command, stdout io.Writer) (*host, error) {
	if err := alreadyHere("/"); err != nil {
		return nil, err
	}
	if info, err := os.Stat("/run/systemd/system"); err != nil || !info.IsDir() {
		return nil, errors.New("systemd must be the init system: Borte needs it")
	}
	for _, p := range []struct{ name, path string }{
		{"borte-netd", c.netd}, {"borted", c.borted}, {"borte-lookup", c.lookup}, {"borte-certd", c.certd}, {"borte-notice", c.notice},
		{"borte-log", c.log}, {"borte-updates", c.updates}, {"borte-proxy", c.proxy},
	} {
		if err := install.RootOnly(p.path); err != nil {
			return nil, fmt.Errorf("%s at %s: %w. Install it with: install -m 0755 -o root -g root %s /usr/local/bin/", p.name, p.path, err, p.name)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := errors.Join(install.RootOnly(exe), staysPut(exe)); err != nil {
		return nil, fmt.Errorf("borte itself: %w. Install it with: install -m 0755 -o root -g root borte /usr/local/bin/, and run it from there", err)
	}
	h, err := thisHost()
	if err != nil {
		return nil, err
	}
	h.borte = exe
	h.tpm = h.run("systemd-creds", "has-tpm2", "--quiet") == nil

	// A restore that was killed left the gate's records there.
	if err := os.RemoveAll(restoreDir); err != nil {
		return nil, err
	}
	if err := h.clearCutOff(stdout); err != nil {
		return nil, err
	}
	if left := h.leftovers(); len(left) != 0 {
		return nil, fmt.Errorf("this host has something of an earlier Borte: %s. Move it away first: Borte does not write over it", strings.Join(left, ", "))
	}
	if h.run("systemctl", slices.Concat([]string{"is-active", "--quiet"}, install.Units, install.Optional)...) == nil { // one is enough
		return nil, errors.New("something of an earlier Borte still runs on this host: see systemctl list-units 'borte*' 'borted*'. Restart the host first")
	}
	if _, err := net.InterfaceByName(wireguard.Interface); err == nil {
		return nil, fmt.Errorf("this host has a network interface %s already, the name Borte gives its tunnel. Remove or rename it first", wireguard.Interface)
	}

	// The host's own resolvers. With systemd-resolved, its stub, which
	// follows the host's network changes.
	if h.upstreams, err = hostResolvers(); err != nil {
		return nil, err
	}
	h.networks, err = hostNetworks()
	return h, err
}

// thisHost is the server borte runs on, with the system programs that set it
// up. No other command that sets one up runs until this one ends.
func thisHost() (*host, error) {
	h := &host{top: "/", tools: map[string]string{}, ids: idsOf, has: hasUser}
	for _, name := range []string{"systemd-sysusers", "systemctl", "sysctl", "kill", "systemd-creds", "userdel", "groupdel"} {
		path, err := program(name)
		if err != nil {
			return nil, err
		}
		h.tools[name] = path
	}
	h.run = func(name string, args ...string) error { return run(h.tools[name], args...) }
	h.seal = func(secret []byte) (string, error) {
		return encrypt(h.tools["systemd-creds"], seal.Credential, secret, "borted's key")
	}
	h.kernel = func() error { return errors.Join(firewall.Remove(), wireguard.Remove(wireguard.Interface)) }
	var err error
	h.lock, err = takeLock(setupLock)
	return h, err
}

// staysPut refuses borte at a path only root's terminal can rely on: the
// daily backup's unit runs it too, and sees no home and no temporary folder.
func staysPut(exe string) error {
	for _, dir := range []string{"/root/", "/home/", "/run/", "/tmp/", "/var/tmp/", "/dev/"} {
		if strings.HasPrefix(exe, dir) {
			return fmt.Errorf("%s is not where a program stays", exe)
		}
	}
	if !install.PlainPath(exe) {
		return fmt.Errorf("%q is not an absolute path of letters, digits and -._/", exe)
	}
	return nil
}

// alreadyHere says that a gate is below top already, or nil. One whose setup was
// cut off at its very end may run and be in use: only root can say to drop it.
func alreadyHere(top string) error {
	settings := filepath.Join(top, install.SettingsPath)
	if _, err := os.Lstat(settings); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	err := fmt.Errorf("this host already has Borte installed (%s)", settings)
	if _, cut := os.Lstat(filepath.Join(top, install.UnfinishedPath)); cut == nil {
		return fmt.Errorf("%w, but its setup or removal was cut off. To take it off, run: borte remove", err)
	}
	return fmt.Errorf("%w. To take it off, run: borte remove", err)
}

func hasUser(name string) (isUser, isGroup bool) {
	_, noUser := user.Lookup(name)
	_, noGroup := user.LookupGroup(name)
	return noUser == nil, noGroup == nil
}

// takeLock takes the lock at path, and refuses when another command holds it.
func takeLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) // #nosec G304 -- one fixed path, in root's /run.
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // #nosec G115 -- a descriptor number is small.
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			err = errors.New("another borte is changing this host now")
		}
		return nil, err
	}
	return f, nil
}

// clashes says why devices cannot have their addresses in block here, or
// reach the gate at port, or nil.
func (h *host) clashes(block netip.Prefix, port int) error {
	if i := slices.IndexFunc(h.networks, block.Overlaps); i >= 0 {
		return fmt.Errorf("the devices' addresses %s overlap a network this host is on, %s", block, h.networks[i])
	}
	if i := slices.IndexFunc(h.upstreams, func(u netip.AddrPort) bool { return block.Contains(u.Addr()) }); i >= 0 {
		return fmt.Errorf("the devices' addresses %s hold this host's resolver %s", block, h.upstreams[i].Addr())
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
	if err != nil {
		return fmt.Errorf("UDP port %d, where devices reach the gate, is in use on this host: see ss -lunp", port)
	}
	return c.Close()
}

// before is what a host was like before Borte, as far as taking Borte away
// again needs it.
type before struct {
	Forwarding string   `json:"forwarding"` // the kernel's setting to turn off again; "" when it was on
	Users      []string `json:"users"`      // those of Borte's system users it had
	// Programs are Borte's own, by their paths, when they go too: borte last.
	Programs []string `json:"programs,omitempty"`
}

func (h *host) path(p string) string { return filepath.Join(h.top, p) }

// leftovers are the paths of Borte's that are here.
func (h *host) leftovers() (left []string) {
	files, dirs := install.Brought()
	for _, p := range append(files, dirs...) {
		if _, err := os.Lstat(h.path(p)); !errors.Is(err, fs.ErrNotExist) {
			left = append(left, p)
		}
	}
	return left
}

// clearCutOff takes away what an earlier setup or removal left that was cut
// off in the middle, as by a power cut. The programs stay: they are the ones
// this command is about to put to work.
func (h *host) clearCutOff(stdout io.Writer) error {
	was, cut, err := h.cutOff()
	if err != nil || !cut {
		return err
	}
	fmt.Fprintln(stdout, "An earlier setup or removal of Borte here was cut off. Taking away what it left…")
	was.Programs = nil
	return h.takeAway(was)
}

// cutOff reads the note of a setup or a removal that did not come to its end:
// what the host was like before Borte.
func (h *host) cutOff() (was before, cut bool, err error) {
	text, err := rootFile(h.path(install.UnfinishedPath), 0, 4<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return before{}, false, nil
	}
	if err == nil {
		err = json.Unmarshal(text, &was)
	}
	if err != nil {
		return before{}, false, fmt.Errorf("%s: %w", install.UnfinishedPath, err)
	}
	return was, true, nil
}

// noteCutOff writes the note.
func noteCutOff(was before) install.File {
	text, _ := json.Marshal(was) // of strings alone, it cannot fail
	return install.File{Path: install.UnfinishedPath, Owner: "root", Group: "root", Mode: 0o600, Content: string(text) + "\n"}
}

// plan is what a setup puts on a host.
type plan struct {
	answers install.Answers // but for the users, the resolvers and forwarding, which the host says
	sealing []byte          // the key borted seals sign-in keys with
	// change may change the files before they are written, fill puts more
	// beside them before anything starts, and look tries the gate once it
	// runs. Each may be nil.
	change func([]install.File) error
	fill   func(install.IDs) error
	look   func() error
}

// setUp puts Borte on the host and starts it. It says what it does on stdout,
// and returns what the kernel forwarded before: nothing, when Borte forwards
// for the tunnel alone. When a step fails, or ctx ends, it takes away again
// all it brought.
func (h *host) setUp(ctx context.Context, stdout io.Writer, p plan) (onlyTunnel bool, err error) {
	was, err := h.now(p.answers.Block)
	if err != nil {
		return false, err
	}
	// Output into a pipe that closes must not end borte half way, nor while
	// it takes away again what it brought.
	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)
	defer signal.Stop(pipe)
	defer func() {
		if err == nil {
			return
		}
		fmt.Fprintln(stdout, "That did not work. Taking away again what was set up…")
		if gone := h.takeAway(was); gone != nil {
			err = fmt.Errorf("%w\n\nNot everything could be taken away again: %w\nRun the command once more: it goes on with that first", err, gone)
		} else {
			err = fmt.Errorf("%w\n\nNothing of Borte is left on this host, so the command can be run again", err)
		}
	}()
	ids := rootIDs()
	step := oneByOne(ctx, stdout, &err)
	var files []install.File
	step("Creating Borte's system users…", func() error {
		if err := install.Write(h.top, []install.File{noteCutOff(was), install.SysusersFile()}, ids); err != nil {
			return err
		}
		if err := h.run("systemd-sysusers", install.SysusersPath); err != nil {
			return err
		}
		ids, err = h.ids(install.Users)
		return err
	})
	step("Writing the ceiling and the services' units…", func() error {
		a := p.answers
		a.BortedUID, a.ProxyUID, a.CertdUID = ids.Users["borted"], ids.Users["borte-proxy"], ids.Users["borte-certd"]
		a.NoticeUID, a.UpdatesUID = ids.Users["borte-notice"], ids.Users["borte-updates"]
		a.Kill, a.Sysctl, a.Upstreams, a.ForwardOnlyTunnel, a.Directory = h.tools["kill"], h.tools["sysctl"], h.upstreams, was.Forwarding != "", install.LetsEncrypt
		a.Borte = h.borte
		if files, err = install.Plan(a); err != nil {
			return err
		}
		if p.change != nil {
			if err := p.change(files); err != nil {
				return err
			}
		}
		// Everything but the settings, which mark a finished installation:
		// they go in just before the services start.
		if files[len(files)-1].Path != install.SettingsPath {
			return errors.New("the plan does not end with its settings")
		}
		return install.Write(h.top, files[:len(files)-1], ids)
	})
	step("Sealing the key that keeps admins' sign-in keys…", func() error {
		sealed, err := h.seal(p.sealing)
		if err != nil {
			return err
		}
		if err := credentialDir(h.path(filepath.Dir(install.SealCredential))); err != nil {
			return err
		}
		return install.Write(h.top, []install.File{{Path: install.SealCredential, Owner: "root", Group: "root", Mode: 0o600, Content: sealed}}, ids)
	})
	if p.fill != nil {
		step("Putting back what the gate held…", func() error { return p.fill(ids) })
	}
	step("Starting Borte's services…", func() error {
		if err := h.readUnits(); err != nil {
			return err
		}
		// Enabled, then started apart: systemd 255's "enable --now" reports
		// success even when a unit fails to start. borte-netd is ready only
		// once its firewall is in the kernel, and the forwarding unit is
		// ordered after it.
		if err := h.run("systemctl", append([]string{"enable"}, install.Units...)...); err != nil {
			return err
		}
		// borted takes its copy of the settings at each start.
		return install.Write(h.top, files[len(files)-1:], ids)
	})
	step("", func() error { return h.start(install.Units) })
	if p.look != nil {
		step("", p.look)
	}
	step("", func() error { return os.Remove(h.path(install.UnfinishedPath)) })
	return was.Forwarding != "", err
}

// oneByOne returns what does one step after another, and says each, until one
// fails or ctx ends: err holds why.
func oneByOne(ctx context.Context, stdout io.Writer, err *error) func(say string, do func() error) {
	return func(say string, do func() error) {
		if *err == nil && ctx.Err() != nil {
			*err = errStopped
		}
		if *err != nil {
			return
		}
		if say != "" {
			fmt.Fprintln(stdout, say)
		}
		*err = do()
	}
}

// readUnits has systemd read the units just written, and load the kernel's
// modules from the file just written, WireGuard's, as at every boot.
func (h *host) readUnits() error {
	if err := h.run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := h.run("systemctl", "restart", "systemd-modules-load.service"); err != nil {
		return fmt.Errorf("loading the kernel's WireGuard module: %w", err)
	}
	return nil
}

// start starts units, and says which of them does not run then.
func (h *host) start(units []string) error { return h.begin("start", units) }

// begin is start, or with "restart" for units that may run already.
func (h *host) begin(how string, units []string) error {
	startErr := h.run("systemctl", append([]string{how}, units...)...)
	for _, unit := range units {
		if h.run("systemctl", "is-active", "--quiet", unit) != nil {
			return fmt.Errorf("%s did not start. See why: journalctl -u %s -b", unit, strings.TrimSuffix(unit, ".service"))
		}
	}
	return startErr
}

// now is what the host is like. Whether it forwarded packets decides whether
// borte-netd keeps forwarding to the tunnel's own traffic.
func (h *host) now(block netip.Prefix) (before, error) {
	setting := "net.ipv4.ip_forward"
	if block.Addr().Is6() {
		setting = "net.ipv6.conf.all.forwarding"
	}
	on, err := os.ReadFile(h.path("/proc/sys/" + strings.ReplaceAll(setting, ".", "/"))) // #nosec G304 -- one of two fixed kernel paths.
	if err != nil {
		return before{}, err
	}
	was := before{Users: []string{}}
	if strings.TrimSpace(string(on)) == "0" {
		was.Forwarding = setting
	}
	for _, name := range install.Users {
		if isUser, _ := h.has(name); isUser {
			was.Users = append(was.Users, name)
		}
	}
	return was, nil
}

// socketDirs are the folders systemd makes for Borte's sockets, and leaves
// when they are gone.
func socketDirs() (out []string) {
	for _, s := range []string{install.MainSocket, install.RootSocket, install.LookupSocket, install.CertdSocket, install.NoticeSocket,
		install.LogSocket, install.UpdatesSocket, install.ProxySocket} {
		out = append(out, filepath.Dir(s))
	}
	return out
}

// takeAway takes Borte off the host again, so it is as was says. It goes on
// past a step that fails, and says all that did. The note of an unfinished
// setup goes last, and only when everything else is gone.
func (h *host) takeAway(was before) error {
	var errs []error
	do := func(err error) { errs = append(errs, err) }
	files, dirs := install.Brought()
	// The settings go first: they mark a finished installation, and with the
	// note of an unfinished one still there, the next command goes on here.
	if err := os.Remove(h.path(install.SettingsPath)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := h.stopUnits(); err != nil {
		return err // while one runs, nothing of its may go
	}
	// Forwarding goes off before the firewall, which kept it to the tunnel.
	if was.Forwarding != "" {
		do(h.run("sysctl", "-q", "-w", was.Forwarding+"=0"))
	}
	do(h.kernel())
	for _, f := range files {
		do(h.gone(f))
	}
	for _, p := range []string{install.StagingDropIn, install.LogDropIn} {
		_ = os.Remove(h.path(filepath.Dir(p))) // stays if root keeps a drop-in of their own there
	}
	for _, d := range append(dirs, socketDirs()...) {
		do(os.RemoveAll(h.path(d)))
	}
	do(h.run("systemctl", "daemon-reload"))
	_ = h.run("systemctl", "reset-failed", "borte*", "borted*") // none may have failed
	do(h.dropUsers(slices.DeleteFunc(slices.Clone(install.Users), func(u string) bool { return slices.Contains(was.Users, u) })))
	do(h.gone(dailyStamp))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// The programs only now: with something left, borte is what takes it away.
	var last string
	for _, p := range was.Programs {
		if filepath.Base(p) == "borte" {
			last = p
			continue
		}
		do(h.gone(p))
	}
	if last != "" {
		do(os.RemoveAll(h.path(install.DocDir)))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := h.gone(install.UnfinishedPath); err != nil {
		return err
	}
	_ = os.Remove(h.path(filepath.Dir(install.UnfinishedPath))) // stays if root keeps something of its own there
	if last != "" {
		return h.gone(last)
	}
	return nil
}

// dropUsers takes these system users of Borte's away again, those that are
// there.
func (h *host) dropUsers(names []string) error {
	var errs []error
	for _, name := range names {
		if isUser, _ := h.has(name); isUser {
			errs = append(errs, h.run("userdel", name))
		}
		if _, isGroup := h.has(name); isGroup { // userdel takes it too on most systems
			errs = append(errs, h.run("groupdel", name))
		}
	}
	return errors.Join(errs...)
}

// dailyStamp is where systemd keeps when the daily backup's timer last ran.
const dailyStamp = "/var/lib/systemd/timers/stamp-" + install.BackupTimer

// gone takes one file away, if it is there.
func (h *host) gone(path string) error {
	if err := os.Remove(h.path(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// stopTries bounds how often stopUnits stops the units.
const stopTries = 5

// stopUnits stops Borte's units, and keeps them from starting at boot. While
// they go, a connection to a socket, or a service that failed and tries again,
// starts one anew, and systemd then drops the stop: they are stopped until a
// stop goes through whole and none runs. Each time there is less to start one.
func (h *host) stopUnits() error {
	var enabled, here []string
	for _, u := range slices.Concat(install.Units, install.Optional, install.Started) {
		_, err := os.Lstat(h.path(install.UnitDir + "/" + u))
		if err == nil && !slices.Contains(install.Started, u) {
			enabled = append(enabled, u)
		}
		if err != nil && h.run("systemctl", "is-active", "--quiet", u) != nil {
			continue // neither here nor running
		}
		here = append(here, u)
	}
	if len(enabled) != 0 {
		if err := h.run("systemctl", append([]string{"disable"}, enabled...)...); err != nil {
			return err
		}
	}
	if len(here) == 0 {
		return nil
	}
	var err error
	for range stopTries {
		if err = h.run("systemctl", append([]string{"stop"}, here...)...); err != nil {
			continue
		}
		if h.run("systemctl", append([]string{"is-active", "--quiet"}, here...)...) != nil {
			return nil
		}
		err = errors.New("one of Borte's units runs again after each stop")
	}
	return err
}

// rootIDs are root's alone.
func rootIDs() install.IDs {
	return install.IDs{Users: map[string]uint32{"root": 0}, Groups: map[string]uint32{"root": 0}}
}

// idsOf reads the IDs of these of Borte's system users, and root's.
func idsOf(users []string) (install.IDs, error) {
	ids := rootIDs()
	for _, name := range users {
		uid, _, err := lookupUser(name)
		if err != nil {
			return ids, err
		}
		gid, err := lookupGroup(name)
		if err != nil {
			return ids, err
		}
		ids.Users[name], ids.Groups[name] = uid, gid
	}
	return ids, nil
}

// credentialDir makes systemd's directory of encrypted credentials if the
// host has none yet: root's alone, as systemd makes it.
func credentialDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}
