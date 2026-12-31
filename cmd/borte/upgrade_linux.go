//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/version"
)

// newer is a release that is to run in place of the one on the host.
type newer struct {
	dir     string // where its programs are, beside the ones that run
	release string

	// The tests stand in for these.
	says   func(program string) (string, error) // what a program answers to --version
	backup func(borte string) error             // has the borte on the gate make a backup; nil for none
	look   func(borte string) error             // tries the gate, with the borte on it
}

// underway is the note of an upgrade that has not come to its end. The next
// borte upgrade, of whatever release, makes the gate whole again from it.
type underway struct {
	From string `json:"from"` // the release the gate ran
	To   string `json:"to"`   // the release it was to run
	// Units are those that start at every boot once the gate is whole. Until
	// then none does.
	Units []string `json:"units"`
	// Paths are all the upgrade changes. The copy holds those that were there.
	Paths []string `json:"paths"`
	// Users are the system users the upgrade makes, for the old release had
	// none of that name. An older borte reads a note without them.
	Users []string `json:"users,omitempty"`
	// Changed says that what is at Paths may be a part of each release. The
	// copy is whole then.
	Changed bool `json:"changed"`
}

// upgradeNote is the note's name in install.UpgradeDir.
const upgradeNote = "note.json"

// errNotNewer is a borte upgrade of the release on the gate itself.
var errNotNewer = errors.New("this borte is the one on the gate. Unpack the new release beside it, and run its own borte upgrade:\n    " + upgradeGuide)

// runUpgrade puts the release this borte is from in place of the one on the
// gate ([ADR 0015]).
//
// [ADR 0015]: https://github.com/denyfirst/borte/blob/main/docs/adr/0015-upgrade-and-remove.md
func runUpgrade(c command, stdout io.Writer) error {
	h, err := thisHost()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// Ctrl+C has the old release put back. A lost terminal does not: root may
	// have come in through this very gate, which goes on without them.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	lost := make(chan os.Signal, 1)
	signal.Notify(lost, syscall.SIGHUP, syscall.SIGPIPE)
	defer signal.Stop(lost)

	cut, err := h.finishUpgrade(stdout)
	if err != nil {
		return err
	}
	if h.upstreams, err = hostResolvers(); err != nil {
		return err
	}
	next := newer{dir: filepath.Dir(exe), release: version.Release(), says: says, look: tryGate}
	if !c.noBackup {
		next.backup = func(borte string) error { return backupFirst(stdout, borte) }
	}
	if err := h.upgrade(ctx, stdout, next); !cut || !errors.Is(err, errNotNewer) {
		return err
	}
	return nil // the gate's own borte was run to go on with the one cut off
}

// upgrade puts next on the host. When a step fails, or ctx ends, it puts all
// back as it was.
func (h *host) upgrade(ctx context.Context, stdout io.Writer, next newer) error {
	g, err := h.present()
	if err != nil {
		return err
	}
	files, err := h.files(g, g.lacks)
	if err != nil {
		return err
	}
	at, gate := g.at, g.answers.Name
	old, err := next.fits(h, at)
	if err != nil {
		return err
	}
	if old == next.release && old != version.Development {
		fmt.Fprintf(stdout, "%s runs Borte %s already: nothing changed.\n", gate, old)
		return nil
	}
	n := underway{From: old, To: next.release, Units: h.enabled(), Paths: slices.Collect(maps.Values(at)), Users: g.lacks}
	n.Paths = append(n.Paths, install.DocDir, install.NetdStateDir, install.BortedDir, install.ProxyDir, install.CertdDir)
	units := slices.Clone(n.Units)
	for _, f := range files {
		n.Paths = append(n.Paths, f.Path)
		if _, err := os.Lstat(h.path(f.Path)); errors.Is(err, fs.ErrNotExist) && slices.Contains(install.Units, filepath.Base(f.Path)) {
			units = append(units, filepath.Base(f.Path)) // the old release had no such unit
		}
	}
	for _, d := range socketDirs() {
		if _, err := os.Lstat(h.path(d)); errors.Is(err, fs.ErrNotExist) {
			n.Paths = append(n.Paths, d) // for a socket the old release had none of
		}
	}
	if err := h.canKeep(n.Paths, at, next.dir); err != nil {
		return fmt.Errorf("nothing changed: %w", err)
	}
	fmt.Fprintf(stdout, "Upgrading %s from Borte %s to %s.\n\n", gate, old, next.release)
	if next.backup != nil {
		if err := next.backup(h.path(at["borte"])); err != nil {
			return err
		}
	}

	begun, tried := false, false
	step := oneByOne(ctx, stdout, &err)
	step("Stopping Borte's services, and keeping a copy of all that changes…", func() error {
		if err := os.Mkdir(h.path(install.UpgradeDir), 0o700); err != nil {
			return err
		}
		if err := h.note(n); err != nil {
			return err
		}
		begun = true
		if err := h.stopUnits(); err != nil {
			return err
		}
		if err := h.keep(n.Paths); err != nil {
			return err
		}
		whole := n
		whole.Changed = true
		if err := h.note(whole); err != nil {
			return err
		}
		n = whole
		return nil
	})
	step("Putting Borte "+next.release+" in its place…", func() error {
		if len(g.lacks) != 0 {
			if err := install.Write(h.top, []install.File{install.SysusersFile()}, rootIDs()); err != nil {
				return err
			}
			if err := h.run("systemd-sysusers", install.SysusersPath); err != nil {
				return err
			}
			// The units name each user's number, known only now.
			if files, err = h.files(g, nil); err != nil {
				return err
			}
		}
		return h.place(next.dir, at, files)
	})
	step("Starting it, to see whether it works…", func() error {
		tried = true
		if err := h.readUnits(); err != nil {
			return err
		}
		// What borted writes in the audit log now goes with it if the old
		// release comes back, and must not stand in the log's copy then. So
		// borte-log shows that it starts before borted does, and then waits.
		if slices.Contains(units, install.LogSocketUnit) {
			if err := h.start([]string{install.LogUnit}); err != nil {
				return err
			}
			if err := h.run("systemctl", "stop", install.LogSocketUnit, install.LogUnit); err != nil {
				return err
			}
		}
		if err := h.start(slices.DeleteFunc(slices.Clone(units), func(u string) bool { return u == install.BackupTimer || u == install.LogSocketUnit })); err != nil {
			return err
		}
		// Their sockets would start these when a certificate is due, something
		// is to be told or somebody looks for a newer release, weeks from now.
		for socket, service := range map[string]string{install.CertdSocketUnit: install.CertdUnit, install.NoticeSocketUnit: install.NoticeUnit, install.UpdatesSocketUnit: install.UpdatesUnit} {
			if slices.Contains(units, socket) {
				if err := h.start([]string{service}); err != nil {
					return err
				}
			}
		}
		return next.look(h.path(at["borte"]))
	})
	step("", func() error { return nil }) // the last word on Ctrl+C
	if err != nil && !begun {
		return errors.Join(err, os.RemoveAll(h.path(install.UpgradeDir)))
	}
	if err != nil {
		return h.undo(stdout, n, tried, err)
	}
	// It holds. From here on there is no way back, and none is taken.
	n.Units = units
	if err := h.settle(n); err != nil {
		return fmt.Errorf("%s runs Borte %s now, but it does not start at a boot yet: %w\nRun this command once more: it goes on with that", gate, next.release, err)
	}
	if err := h.start(units); err != nil { // the daily backup's timer too, and the audit log's copy
		return fmt.Errorf("%s runs Borte %s now, but not all of it runs: %w", gate, next.release, err)
	}
	fmt.Fprintf(stdout, "\n%s runs Borte %s now.\n", gate, next.release)
	return nil
}

// present is the gate on the host, as an upgrade finds it.
type present struct {
	at      map[string]string // where its programs are, by name
	answers install.Answers   // but for its users
	lacks   []string          // the system users its release had none of
}

// present reads the gate on the host.
func (h *host) present() (present, error) {
	if _, cut, err := h.cutOff(); err != nil {
		return present{}, err
	} else if cut {
		return present{}, errors.New("a setup or removal of Borte here was cut off. To take off what it left, run: borte remove")
	}
	text, err := rootFile(h.path(install.SettingsPath), 0, install.MaxSettings)
	if errors.Is(err, fs.ErrNotExist) {
		return present{}, errors.New("there is no gate on this host. Set one up: borte install")
	}
	if err != nil {
		return present{}, err
	}
	s, err := install.DecodeSettings(text)
	if err != nil {
		return present{}, fmt.Errorf("%s: %w", install.SettingsPath, err)
	}
	if text, err = rootFile(h.path(install.CeilingPath), 0, ceiling.MaxSize); err != nil {
		return present{}, err
	}
	limit, err := ceiling.Parse(text)
	if err != nil {
		return present{}, fmt.Errorf("%s: %w", install.CeilingPath, err)
	}
	at := map[string]string{}
	for _, p := range h.programs() {
		at[filepath.Base(p)] = p
	}
	if at["borted"] == "" {
		return present{}, fmt.Errorf("%s names no borted, so where Borte's programs are is not known", install.UnitDir+"/"+install.BortedUnit)
	}
	for _, name := range install.Programs {
		if at[name] == "" { // the old release had no such program
			at[name] = filepath.Join(filepath.Dir(at["borted"]), name)
		}
	}
	if text, err = rootFile(h.path(install.SysusersPath), 0, 4<<10); err != nil {
		return present{}, err
	}
	g := present{at: at, answers: install.Answers{Endpoint: s.Endpoint, Name: s.Name, Port: s.Port, Block: s.Block, Installed: s.Installed,
		Ceiling: limit.Rules(), Directory: install.LetsEncrypt, Upstreams: h.upstreams, ForwardOnlyTunnel: h.forwarded() != "",
		Kill: h.tools["kill"], Sysctl: h.tools["sysctl"], Borte: at["borte"], Binary: at["borte-netd"], Borted: at["borted"],
		Lookup: at["borte-lookup"], Certd: at["borte-certd"], Notice: at["borte-notice"], Log: at["borte-log"], Updates: at["borte-updates"], Proxy: at["borte-proxy"]}}
	for _, name := range install.Users {
		// One the gate had and lost is no new one: what it owns names a user
		// nobody has, and the upgrade stops at that.
		if isUser, _ := h.has(name); !isUser && !strings.Contains(string(text), "\nu "+name+" ") {
			g.lacks = append(g.lacks, name)
		}
	}
	return g, nil
}

// files are what an installation of this release writes for the gate g, but
// for its settings and its ceiling, which stay as they are.
func (h *host) files(g present, lacks []string) ([]install.File, error) {
	files, err := h.whole(g, lacks)
	return slices.DeleteFunc(files, func(f install.File) bool {
		return f.Path == install.SettingsPath || f.Path == install.CeilingPath
	}), err
}

// whole are files with those two. The users the gate still lacks have a number
// nobody has.
func (h *host) whole(g present, lacks []string) ([]install.File, error) {
	ids, err := h.ids(slices.DeleteFunc(slices.Clone(install.Users), func(u string) bool { return slices.Contains(lacks, u) }))
	if err != nil {
		return nil, err
	}
	for i, name := range lacks {
		ids.Users[name] = math.MaxUint32 - 1 - uint32(i) // #nosec G115 -- a few users.
	}
	a := g.answers
	a.BortedUID, a.ProxyUID, a.CertdUID = ids.Users["borted"], ids.Users["borte-proxy"], ids.Users["borte-certd"]
	a.NoticeUID, a.UpdatesUID = ids.Users["borte-notice"], ids.Users["borte-updates"]
	return install.Plan(a)
}

// fits says whether next can take the place of the programs at at, and
// returns the release those are.
func (next newer) fits(h *host, at map[string]string) (old string, err error) {
	have, err := os.Stat(h.path(at["borte"]))
	if err != nil {
		return "", err
	}
	mine, err := os.Stat(filepath.Join(next.dir, "borte"))
	if err != nil {
		return "", err
	}
	if os.SameFile(have, mine) {
		return "", errNotNewer
	}
	if old, err = next.says(h.path(at["borte"])); err != nil {
		return "", err
	}
	for _, name := range install.Programs {
		got, err := next.says(filepath.Join(next.dir, name))
		if err != nil {
			return "", err
		}
		if got != next.release {
			return "", fmt.Errorf("%s is of release %s, and borte beside it of %s: unpack the release again, in a folder of its own", filepath.Join(next.dir, name), got, next.release)
		}
	}
	if version.Older(next.release, old) {
		return "", fmt.Errorf("the gate runs Borte %s, and this is %s: an older release would bring back what the newer one closed, and cannot read what it wrote", old, next.release)
	}
	return old, nil
}

// says asks one of Borte's programs which release it is of. Only root may
// have written it: it is about to run as root, or in the gate.
func says(program string) (string, error) {
	if err := install.RootOnly(program); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "--version") // #nosec G204 -- one of Borte's programs, checked to be root's alone.
	cmd.Env, cmd.Dir = []string{}, "/"
	out := &capped{max: 200}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s does not say its release: %w", program, err)
	}
	release, ok := strings.CutPrefix(strings.TrimSuffix(out.String(), "\n"), filepath.Base(program)+" ")
	if !ok || release == "" || strings.ContainsAny(release, " \n") {
		return "", fmt.Errorf("%s does not say its release", program)
	}
	return release, nil
}

// canKeep says before anything stops why there can be no copy of what is at
// paths, or no room for it and for the new programs in dir.
func (h *host) canKeep(paths []string, at map[string]string, dir string) error {
	var need int64
	look := func(top string) error {
		return filepath.WalkDir(top, func(path string, e fs.DirEntry, err error) error {
			var info fs.FileInfo
			if err == nil {
				info, err = e.Info()
			}
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return nil // not there yet, or a service took it away just now
			case err != nil:
				return err
			case info.Mode().IsRegular():
				need += info.Size()
			case !info.IsDir():
				return fmt.Errorf("%s: %w", path, errNoFile)
			}
			return nil
		})
	}
	for _, p := range paths {
		if err := look(h.path(p)); err != nil {
			return err
		}
	}
	for name := range at {
		if err := look(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	store := h.path(filepath.Dir(install.UpgradeDir))
	if err := checkRoom(store, store, need); err != nil {
		return err
	}
	return checkRoom(h.path(filepath.Dir(at["borted"])), store, need)
}

// enabled are Borte's units that start at every boot. Root's commands turn
// borte-certd's sockets off for a certificate of root's own, and the daily
// backup's timer and the sockets of borte-notice and borte-log on.
func (h *host) enabled() (out []string) {
	for _, u := range slices.Concat(install.Units, install.Optional) {
		if h.run("systemctl", "is-enabled", "--quiet", u) == nil {
			out = append(out, u)
		}
	}
	return out
}

// kept is where the copy has what is at path.
func (h *host) kept(path string) string { return h.path(install.UpgradeDir + "/copy" + path) }

// keep copies what is at each of paths into the upgrade's folder. The services
// are stopped, so nothing of it moves.
func (h *host) keep(paths []string) error {
	for _, p := range paths {
		if _, err := os.Lstat(h.path(p)); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		to := h.kept(p)
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		if err := copyTree(h.path(p), to); err != nil {
			return err
		}
	}
	unix.Sync() // a power cut from here on finds the copy whole
	return nil
}

// errNoFile refuses what Borte never puts in its folders, such as a link one
// of its services made: root must not follow it.
var errNoFile = errors.New("this is neither a file nor a folder, and Borte did not make it")

// copyTree copies the file or the folder at from to to, where there is
// nothing yet, with each one's owner and mode. It follows no link.
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		under, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			return err
		}
		dst := filepath.Join(to, under)
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			err = os.Mkdir(dst, 0o700)
		case unix.S_IFREG:
			err = copyFile(path, dst)
		default:
			err = fmt.Errorf("%s: %w", path, errNoFile)
		}
		if err != nil {
			return err
		}
		if err := os.Lchown(dst, int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
		return os.Chmod(dst, fs.FileMode(st.Mode&0o777))
	})
}

func copyFile(from, to string) error {
	in, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- one of Borte's own, below root's folders.
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- as above.
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	return errors.Join(err, out.Close())
}

// place puts the new release's programs, licences and files where the old
// one's are.
func (h *host) place(dir string, at map[string]string, files []install.File) error {
	for _, name := range install.Programs {
		to := h.path(at[name])
		if err := os.RemoveAll(to); err != nil { // one that runs goes on, and is not written into
			return err
		}
		if err := copyTree(filepath.Join(dir, name), to); err != nil {
			return err
		}
		if err := errors.Join(os.Chown(to, 0, 0), os.Chmod(to, 0o755)); err != nil { // #nosec G302 -- a program every service runs.
			return err
		}
	}
	docs := filepath.Join(filepath.Dir(dir), "share/doc/borte")
	if _, err := os.Stat(docs); err == nil { // one built by hand has none
		if err := os.RemoveAll(h.path(install.DocDir)); err != nil {
			return err
		}
		if err := os.MkdirAll(h.path(filepath.Dir(install.DocDir)), 0o755); err != nil { // #nosec G301 -- a folder of documents everybody reads.
			return err
		}
		if err := copyTree(docs, h.path(install.DocDir)); err != nil {
			return err
		}
	}
	return install.Write(h.top, files, rootIDs())
}

// tryGate asks both of the gate's daemons, as root's commands do.
func tryGate(borte string) error {
	if _, err := askRoot(rootwire.Request{Verb: rootwire.AdminList}); err != nil {
		return fmt.Errorf("the pages' borted does not answer: %w", err)
	}
	reply, err := askWith(borte, netwire.Request{Verb: netwire.Peers})
	if err == nil && reply.Status != netwire.OK {
		err = refused(reply.Status)
	}
	if err != nil {
		return fmt.Errorf("borte-netd does not answer: %w", err)
	}
	return nil
}

// undo puts the release the gate ran before back, and returns why with what
// became of the gate.
func (h *host) undo(stdout io.Writer, n underway, tried bool, why error) error {
	fmt.Fprintf(stdout, "That did not work. Putting Borte %s back…\n", n.From)
	if err := h.putBack(n); err != nil {
		return fmt.Errorf("%w\n\nBorte %s could not be put back: %w\nThe gate is closed. Run this command once more: it goes on with that first", why, n.From, err)
	}
	if err := h.start(n.Units); err != nil {
		return fmt.Errorf("%w\n\nBorte %s is back as it was, but not all of it runs: %w", why, n.From, err)
	}
	more := ""
	if tried {
		more = ". If somebody changed anything on the pages in the last minute, that is undone too: look at what they did"
	}
	return fmt.Errorf("%w\n\nBorte %s is back and runs, as before%s", why, n.From, more)
}

// putBack makes what is on the disk whole again: as it was before the upgrade
// n is the note of.
func (h *host) putBack(n underway) error {
	if err := h.stopUnits(); err != nil {
		return err
	}
	if n.Changed {
		for _, p := range n.Paths {
			if err := os.RemoveAll(h.path(p)); err != nil {
				return err
			}
			if _, err := os.Lstat(h.kept(p)); errors.Is(err, fs.ErrNotExist) {
				continue // it was not there
			}
			if err := copyTree(h.kept(p), h.path(p)); err != nil {
				return err
			}
		}
		if err := h.dropUsers(n.Users); err != nil {
			return err
		}
		if err := h.run("systemctl", "daemon-reload"); err != nil {
			return err
		}
		// Else systemd may refuse to start a unit that failed too often.
		_ = h.run("systemctl", "reset-failed", "borte*", "borted*")
	}
	return h.settle(n)
}

// settle ends an upgrade, or its undo, whose release is whole on the disk:
// its units start at every boot again, and the copy goes. From its first step
// on nothing is put back any more, for the gate may run and be changed.
func (h *host) settle(n underway) error {
	unix.Sync()
	n.Changed = false
	if err := h.note(n); err != nil {
		return err
	}
	if len(n.Units) != 0 {
		if err := h.run("systemctl", append([]string{"enable"}, n.Units...)...); err != nil {
			return err
		}
	}
	return os.RemoveAll(h.path(install.UpgradeDir))
}

// note writes the upgrade's note.
func (h *host) note(n underway) error {
	text, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return install.Write(h.top, []install.File{{Path: install.UpgradeDir + "/" + upgradeNote, Owner: "root", Group: "root", Mode: 0o600, Content: string(text) + "\n"}}, rootIDs())
}

// finishUpgrade makes the gate whole again after an upgrade that was cut off,
// as by a power cut, and says whether there was one.
func (h *host) finishUpgrade(stdout io.Writer) (cut bool, err error) {
	text, err := rootFile(h.path(install.UpgradeDir+"/"+upgradeNote), 0, 64<<10)
	if errors.Is(err, fs.ErrNotExist) {
		// Without a note nothing was changed yet, or all is done.
		return false, os.RemoveAll(h.path(install.UpgradeDir))
	}
	if err != nil {
		return false, err
	}
	var n underway
	d := json.NewDecoder(bytes.NewReader(text))
	d.DisallowUnknownFields()
	if err := d.Decode(&n); err != nil {
		return false, fmt.Errorf("%s is not a note this borte wrote: run the borte upgrade that was cut off, from its own release: %w", install.UpgradeDir+"/"+upgradeNote, err)
	}
	if n.Changed {
		fmt.Fprintf(stdout, "An earlier upgrade was cut off, and the gate is closed since. Putting Borte %s back…\n", n.From)
		err = h.putBack(n)
	} else {
		fmt.Fprintln(stdout, "An earlier upgrade was cut off, and the gate may be closed since. Opening it again…")
		err = h.settle(n)
	}
	if err != nil {
		return true, fmt.Errorf("%w\nRun this command once more: it goes on with that", err)
	}
	if err := h.start(n.Units); err != nil {
		return true, err
	}
	fmt.Fprint(stdout, "The gate is open again.\n\n")
	return true, nil
}

// backupFirst has the borte on the gate make a backup, which the release it is
// of can read. A gate without a recovery code makes none.
func backupFirst(stdout io.Writer, borte string) error {
	if _, err := os.Lstat(filepath.Join(install.BackupDir, backupKeys)); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprint(stdout, "This gate has no recovery code, so no backup is made first. Make one afterwards: borte backup --setup\n\n")
		return nil
	}
	d, err := theDaily()
	if err != nil {
		return err
	}
	if err := d.folder(); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Making a backup first…")
	if err := runWithin(startFor, borte, "backup", d.dir); err != nil {
		return fmt.Errorf("nothing was upgraded, for want of a backup: %w\nTo upgrade without one: borte upgrade --no-backup", err)
	}
	all, err := d.made()
	if err != nil {
		return err
	}
	if len(all) != 0 {
		fmt.Fprintf(stdout, "    %s\n\n", filepath.Join(d.dir, all[len(all)-1]))
	}
	return nil
}
