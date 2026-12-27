//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/rootwire"
)

// dayBackup is the backup Borte makes every day ([ADR 0014]): its timer
// starts a unit that runs `borte backup --daily run`.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
type dayBackup struct {
	dir   string // where the backups go, a folder of owner's alone
	keys  string // where what they are made with is
	owner uint32
	// The tests stand in for these.
	systemctl func(args ...string) error
	ask       asker
}

// startFor bounds the making of a backup in its unit, which ends itself
// after an hour.
const startFor = time.Hour + time.Minute

func theDaily() (*dayBackup, error) {
	systemctl, err := program("systemctl")
	if err != nil {
		return nil, err
	}
	return &dayBackup{dir: daily.Dir, keys: install.BackupDir, ask: askRoot,
		systemctl: func(args ...string) error { return runWithin(startFor, systemctl, args...) }}, nil
}

// runBackupDaily turns the daily backup on or off, or makes the day's.
func runBackupDaily(c command, stdout io.Writer) error {
	if _, err := loadSettings(); err != nil {
		return err
	}
	d, err := theDaily()
	if err != nil {
		return err
	}
	switch c.daily {
	case dailyOn:
		return d.turnOn(stdout)
	case dailyOff:
		return d.turnOff(stdout)
	}
	return d.make(stdout, func() (*readied, error) { return getReady(d.keys, d.owner, d.dir) })
}

// isOn says whether the timer runs at each boot.
func (d *dayBackup) isOn() bool {
	return d.systemctl("is-enabled", "--quiet", install.BackupTimer) == nil
}

// offer asks root, who has just made a recovery code, whether to make a
// backup every day. Where one is made already, it makes one the new code
// opens.
func (d *dayBackup) offer(stdout io.Writer, in *console) error {
	if d.isOn() {
		fmt.Fprintf(stdout, "Borte makes a backup every day already, into %s. The next ones open with this code.\n\n", d.dir)
		in.close() // nothing more is asked: Ctrl+C ends borte, and the unit goes on
		return d.first(stdout)
	}
	const byHand = "None is made on its own. Make one now, in a file of your choice:\n    borte backup FILE\n" +
		"To have one made every day later:\n    borte backup --daily on\n"
	fmt.Fprintf(stdout, "From now on Borte makes a backup every day, into %s, and keeps the newest %d.\n", d.dir, daily.Keep)
	for range codeTries {
		fmt.Fprint(stdout, "Enter: yes.   Type no to make them by hand only: ")
		typed, w := in.line(typeFor)
		if w != waitScanned {
			fmt.Fprintf(stdout, "\n\n%s", byHand)
			return nil // the code is made and in use, whatever root says here
		}
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "", "yes":
			fmt.Fprintln(stdout)
			in.close()
			return d.turnOn(stdout)
		case "no":
			fmt.Fprintf(stdout, "\n%s", byHand)
			return nil
		}
	}
	fmt.Fprintf(stdout, "\n%s", byHand)
	return nil
}

// turnOn has Borte make a backup every day. It makes the first one first, in
// the unit that makes the others, so root learns now what stops them.
func (d *dayBackup) turnOn(stdout io.Writer) error {
	if _, err := readKeys(d.keys, d.owner); err != nil {
		return err
	}
	if err := d.first(stdout); err != nil {
		return fmt.Errorf("%w\nNone is made every day until one could be made. Then run: borte backup --daily on", err)
	}
	if err := d.systemctl("enable", "--now", install.BackupTimer); err != nil {
		return err
	}
	if _, err := d.ask(rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteDailyOn}); err != nil {
		return fmt.Errorf("a backup is made every day from now on, but the gate's page does not say so. Run this again: %w", err)
	}
	fmt.Fprintf(stdout, "\nA backup is made every day from now on, and the newest %d stay. To stop:\n    borte backup --daily off\n", daily.Keep)
	return nil
}

// first makes a backup now in the daily backup's own unit, and tells root
// where it is.
func (d *dayBackup) first(stdout io.Writer) error {
	if err := d.folder(); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Making one now…")
	was, err := d.made()
	if err != nil {
		return err
	}
	if err := d.systemctl("start", install.BackupUnit); err != nil {
		return errors.New("the backup was not made. See why: journalctl -u borte-backup")
	}
	all, err := d.made()
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(name string) bool { return slices.Contains(was, name) })
	if len(all) == 0 {
		return fmt.Errorf("%s says it made a backup, and there is no new one in %s", install.BackupUnit, d.dir)
	}
	path := filepath.Join(d.dir, all[len(all)-1])
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "It is made, and whole:\n    %s (%s)\n\n", path, bytesText(info.Size()))
	fmt.Fprint(stdout, "Copy them to another machine: on this one they are lost with it. Try one there, with the recovery code:\n"+
		"    borte backup --check FILE\n")
	return nil
}

// turnOff ends the daily backup. Those made stay.
func (d *dayBackup) turnOff(stdout io.Writer) error {
	if err := d.systemctl("disable", "--now", install.BackupTimer); err != nil {
		return err
	}
	// Else the timer, turned on again, would make one at once for the days
	// it was off. Without its state there is nothing to forget.
	_ = d.systemctl("clean", "--what=state", install.BackupTimer)
	if _, err := d.ask(rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteDailyOff}); err != nil {
		return fmt.Errorf("no backup is made every day any more, but the gate's page does not say so. Run this again: %w", err)
	}
	fmt.Fprintf(stdout, "Borte makes no backup on its own any more. Those in %s stay.\n", d.dir)
	return nil
}

// folder makes the folder of the daily backups when it is not there.
func (d *dayBackup) folder() error {
	// Debian and Ubuntu have /var/backups; others may not.
	if err := os.Mkdir(filepath.Dir(d.dir), 0o755); err != nil && !errors.Is(err, fs.ErrExist) { // #nosec G301 -- as the system makes it; the folder in it is owner's alone.
		return err
	}
	if err := os.Mkdir(d.dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return d.private()
}

// private refuses a folder that is not there, or not owner's alone to write.
func (d *dayBackup) private() error {
	var st unix.Stat_t
	if err := unix.Lstat(d.dir, &st); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("there is no folder %s; borte backup --daily on makes it again", d.dir)
	} else if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != d.owner || st.Mode&0o022 != 0 {
		return fmt.Errorf("%s must be a folder only root can write to", d.dir)
	}
	return nil
}

// make makes the day's backup, and takes away the oldest ones past the
// newest daily.Keep. Whatever stops it, borted notes it for the gate's page.
func (d *dayBackup) make(stdout io.Writer, ready func() (*readied, error)) error {
	ctx, cancel := stopContext()
	defer cancel()
	err := d.private()
	var r *readied
	if err == nil {
		r, err = ready()
	}
	if err != nil {
		return notMade(ctx, d.ask, true, err)
	}
	d.sweep(r.about.Made)
	size, err := r.make(ctx, d.ask, true)
	if size == 0 {
		return err
	}
	fmt.Fprintf(stdout, "%s is made, and whole (%s)\n", r.path, bytesText(size))
	return errors.Join(err, d.thin(stdout, filepath.Base(r.path)))
}

// made are the names of the backups in the folder, oldest first: those
// Borte names itself, so a file root put there under another name is none.
func (d *dayBackup) made() ([]string, error) {
	in, err := os.ReadDir(d.dir) // by name, and a name begins with its moment
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range in {
		if _, ok := madeAt(e.Name()); ok && e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// thin takes away the oldest backups, so that the newest daily.Keep stay,
// just among them. Only those made before it can go: one dated after it is a
// clock's that was wrong, now or then, and is left for root to look at.
func (d *dayBackup) thin(stdout io.Writer, just string) error {
	all, err := d.made()
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(name string) bool { return name >= just })
	var errs []error
	for _, name := range all[:max(0, len(all)-(daily.Keep-1))] {
		if err := os.Remove(filepath.Join(d.dir, name)); err != nil {
			errs = append(errs, err)
			continue
		}
		fmt.Fprintf(stdout, "%s is taken away: the newest %d stay\n", name, daily.Keep)
	}
	return errors.Join(errs...)
}

// sweep takes away what a backup left that was cut off before now, as by a
// power cut. One of the last day may still be being made.
func (d *dayBackup) sweep(now time.Time) {
	in, _ := os.ReadDir(d.dir)
	for _, e := range in {
		if info, err := e.Info(); err == nil && partial(e.Name()) && info.Mode().IsRegular() && now.Sub(info.ModTime()) > 24*time.Hour {
			_ = os.Remove(filepath.Join(d.dir, e.Name()))
		}
	}
}

// madeAt reads the moment from a name Borte gave a backup.
func madeAt(name string) (time.Time, bool) {
	made, err := time.Parse(nameForm, name)
	return made, err == nil && backupName(made) == name
}

// A backup has a name of its own while it is written, until it is whole.
const partialHead, partialTail = ".borte-", ".partial"

func partial(name string) bool {
	return strings.HasPrefix(name, partialHead) && strings.HasSuffix(name, partialTail)
}
