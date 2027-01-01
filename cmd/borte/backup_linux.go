//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/credential"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/seqpacket"
	"github.com/denyfirst/borte/internal/version"
)

const (
	// backupKeys is where root keeps what backups are made with: the public
	// half and the mark's key, never the code.
	backupKeys = "keys"
	// backupRoom is what a backup leaves free on the disk borted's store is
	// on: a full one would take no change and no sign-in.
	backupRoom = 256 << 20
	copyWait   = 30 * time.Second // for each packet of the store's copy
)

// runBackupCode makes the recovery code that opens the backups made from
// now on, and keeps what the server makes them with.
func runBackupCode(stdout io.Writer) error {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errors.New("the recovery code is shown on a terminal and typed there once, never into a file or a pipe")
	}
	if _, err := loadSettings(); err != nil {
		return err
	}
	d, err := theDaily()
	if err != nil {
		return err
	}
	in := newConsole()
	defer in.close()
	if err := newBackupCode(stdout, in, install.BackupDir, 0, func() error {
		_, err := askRoot(rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteCode})
		return err
	}); err != nil {
		return err
	}
	return d.offer(stdout, in)
}

// newBackupCode shows a new code once, has it typed back, and only then
// keeps its keys in dir. note has the audit log say so.
func newBackupCode(stdout io.Writer, in *console, dir string, owner uint32, note func() error) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	switch _, err := privfile.Read(dir, backupKeys, owner, 4<<10); {
	case err == nil:
		fmt.Fprint(stdout, "This gate has a recovery code for backups already. A new one opens only the backups made from now on:\n"+
			"keep the old one for as long as you keep the old backups.\n\nType yes to make a new one: ")
		typed, w := in.line(typeFor)
		if w != waitScanned {
			fmt.Fprintln(stdout)
			return stopped(w)
		}
		if strings.TrimSpace(typed) != "yes" {
			return errors.New("nothing changed")
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s: %w", filepath.Join(dir, backupKeys), err)
	}
	code, err := backup.NewCode()
	if err != nil {
		return err
	}
	if err := typedBack(stdout, in, code); err != nil {
		return err
	}
	keys, err := code.Keys()
	if err != nil {
		return err
	}
	text := keys.Encode()
	defer clear(text)
	if err := privfile.Write(dir, backupKeys, owner, text); err != nil {
		return err
	}
	fmt.Fprint(stdout, "The recovery code is right, and Borte did not keep it: it opens the backups made from now on.\n\n")
	if err := note(); err != nil {
		return fmt.Errorf("the code is in use, but the audit log does not say so: %w", err)
	}
	return nil
}

// typedBack shows the code until root has it, takes it off the screen, and
// has root type it from what they wrote down. After a slip it is shown once
// more.
func typedBack(stdout io.Writer, in *console, code backup.Code) error {
	defer fmt.Fprint(stdout, clearScreen)
	for range codeTries {
		fmt.Fprint(stdout, clearScreen)
		fmt.Fprintf(stdout, "The recovery code for this gate's backups:\n\n    %s\n\n", code.Text())
		fmt.Fprint(stdout, "Write it down, or keep it in a password manager, and never beside a backup: the two together are the whole gate.\n"+
			"Borte keeps no copy. Without the code nobody can open a backup, and nobody can bring the code back.\n\n")
		fmt.Fprintf(stdout, "Enter: it is written down. It disappears in %d minutes.   Ctrl+C: cancel; nothing changes.\n", int(writeFor/time.Minute))
		if _, w := in.line(writeFor); w != waitScanned {
			return stopped(w)
		}
		fmt.Fprint(stdout, clearScreen)
		fmt.Fprint(stdout, "Now type it from there, to be sure it was written down right: ")
		typed, w := in.line(writeFor)
		if w != waitScanned {
			return stopped(w)
		}
		got, err := backup.ParseCode(typed)
		if err == nil && got == code {
			return nil
		}
		if err == nil {
			err = errors.New("that is another recovery code")
		}
		fmt.Fprintf(stdout, "%s\nEnter: see it once more. ", sentence(err))
		if _, w := in.line(typeFor); w != waitScanned {
			return stopped(w)
		}
	}
	return errors.New("the code was not typed back right: nothing changed. Run borte backup --setup again")
}

// runBackup makes a backup now.
func runBackup(c command, stdout io.Writer) error {
	ctx, cancel := stopContext()
	defer cancel()
	ready, err := getReady(install.BackupDir, 0, c.file)
	if err != nil {
		return err
	}
	size, err := ready.make(ctx, askRoot, false)
	if size != 0 {
		fmt.Fprintf(stdout, "The backup is made, and whole:\n    %s (%s)\n\n", ready.path, bytesText(size))
		fmt.Fprint(stdout, "Copy it to another machine: here it does not help when this server is lost. Try it there, with the recovery code:\n"+
			"    borte backup --check FILE\n")
	}
	return err
}

// readied is a backup about to be made: where it goes, what closes it, and
// what it says of itself.
type readied struct {
	path  string
	keys  *backup.Keys
	about backup.About
	write func(ctx context.Context, path string, keys *backup.Keys, about backup.About) (int64, error)
}

// getReady looks at everything a backup in file needs before one is begun.
// dir holds what the gate's backups are made with, and is owner's.
func getReady(dir string, owner uint32, file string) (*readied, error) {
	settings, err := loadSettings()
	if err != nil {
		return nil, err
	}
	keys, err := readKeys(dir, owner)
	if err != nil {
		return nil, err
	}
	path, made, err := named(file)
	if err != nil {
		return nil, err
	}
	return &readied{path, keys, backup.About{Made: made, Release: version.Release(), Gate: settings.Name}, makeBackup}, nil
}

// readKeys reads what this gate's backups are made with.
func readKeys(dir string, owner uint32) (*backup.Keys, error) {
	text, err := privfile.Read(dir, backupKeys, owner, 4<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("this gate has no recovery code for backups yet. Make one first: borte backup --setup")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, backupKeys), err)
	}
	defer clear(text)
	keys, err := backup.ParseKeys(text)
	if err != nil {
		return nil, fmt.Errorf("%s is damaged. Make a new recovery code: borte backup --setup", filepath.Join(dir, backupKeys))
	}
	return keys, nil
}

// make makes the backup, and has borted note what became of it; day says it
// is the day's own. It returns the size of a backup that was made, also when
// borted did not take the note.
func (r *readied) make(ctx context.Context, ask asker, day bool) (int64, error) {
	size, err := r.write(ctx, r.path, r.keys, r.about)
	if err != nil {
		return 0, notMade(ctx, ask, day, err)
	}
	if _, err := ask(rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteMade, Bytes: size, Daily: day}); err != nil {
		return size, fmt.Errorf("the backup is good, but the gate did not note that it was made: %w", err)
	}
	return size, nil
}

// asker asks borted on root's socket.
type asker func(rootwire.Request) (rootwire.Reply, error)

// notMade has borted note that a backup was not made, for the reason err, and
// returns what root reads of it.
func notMade(ctx context.Context, ask asker, day bool, err error) error {
	note := rootwire.Request{Verb: rootwire.BackupNote, Note: rootwire.NoteFailed, Daily: day, Why: oneLine(err.Error(), rootwire.MaxNoteWhy)}
	if ctx.Err() != nil {
		err, note.Why = errStopped, "root stopped it"
		if day {
			note.Why = "it was stopped before its end" // by root, or as the server went off
		}
	}
	_, _ = ask(note) // borted may be why it failed
	return fmt.Errorf("no backup was made: %w", err)
}

// stopContext ends when root presses Ctrl+C, hangs up or stops the command.
func stopContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
}

// backupPath is the file a backup goes to: a new one, in a directory that is
// there. For a directory, the file is named for the moment.
func backupPath(file string, made time.Time) (string, error) {
	path, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	switch {
	case err == nil && info.IsDir():
		path = filepath.Join(path, backupName(made))
	case err == nil:
		return "", fmt.Errorf("%s is there already: a backup never replaces a file", path)
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}
	if dir, err := os.Stat(filepath.Dir(path)); err != nil || !dir.IsDir() {
		return "", fmt.Errorf("there is no folder %s", filepath.Dir(path))
	}
	return path, nil
}

// named is where a backup in file goes, and the moment it is dated. Two made
// in one second would have one name in a folder: the later one waits for the
// next second.
func named(file string) (string, time.Time, error) {
	for {
		made := time.Now().UTC().Truncate(time.Second)
		path, err := backupPath(file, made)
		if err != nil {
			return "", made, err
		}
		if _, err := os.Lstat(path); err != nil {
			return path, made, nil // free, or for the writing to refuse
		}
		time.Sleep(time.Until(made.Add(time.Second)))
	}
}

// makeBackup writes this gate's backup to path. The store is copied first and
// borte-netd's state read after: a device revoked in between is then in the
// store alone, and gets no tunnel from a restore.
func makeBackup(ctx context.Context, path string, keys *backup.Keys, about backup.About) (int64, error) {
	storeSize, copied, err := askStoreCopy(ctx, install.RootSocket)
	if err != nil {
		return 0, err
	}
	defer copied.Close()
	from, err := installed()
	if err != nil {
		return 0, err
	}
	g, err := from.read()
	if err != nil {
		return 0, err
	}
	defer g.clear()
	return writeBackup(path, keys, about, append(g.parts(), backup.Part{Name: partStore, Size: storeSize, Data: copied}), install.BortedDir)
}

// writeBackup writes parts to a new file beside path, reads it back, and only
// then gives it its name. Whatever fails leaves no file. store is where
// borted's store is, whose disk may not fill.
func writeBackup(path string, keys *backup.Keys, about backup.About, parts []backup.Part, store string) (size int64, err error) {
	dir := filepath.Dir(path)
	need := int64(1 << 20) // the file's own frame, and room to spare
	for _, p := range parts {
		need += p.Size
	}
	if err := checkRoom(dir, store, need); err != nil {
		return 0, err
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return 0, err
	}
	tmp := filepath.Join(dir, partialHead+hex.EncodeToString(random[:])+partialTail)
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) // #nosec G304 -- a new file where root said.
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = f.Close()
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err := backup.Write(f, keys, about, parts); err != nil {
		return 0, err
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if err := backup.Whole(f, info.Size(), keys); err != nil {
		return 0, fmt.Errorf("read back from the disk: %w", err)
	}
	if err := takeName(tmp, path); err != nil {
		return 0, err
	}
	d, err := os.Open(dir) // #nosec G304 -- the folder root named.
	if err != nil {
		return info.Size(), nil // the backup has its name; only its folder was not synced
	}
	defer d.Close()
	_ = d.Sync() // not every file system syncs a folder
	return info.Size(), nil
}

// takeName renames tmp to path, and never over another file.
func takeName(tmp, path string) error {
	err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		err = renameLooking(tmp, path)
	}
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("%s is there already: a backup never replaces a file", path)
	}
	return err
}

// renameLooking is for a file system that cannot rename without replacing,
// as some network ones: it looks first.
func renameLooking(tmp, path string) error {
	if _, err := os.Lstat(path); err == nil {
		return unix.EEXIST
	}
	return os.Rename(tmp, path)
}

// checkRoom refuses a backup that would leave too little room on the disk
// borted's store is on. Another disk may fill: the backup then fails, and
// nothing else.
func checkRoom(dir, store string, need int64) error {
	var here, there unix.Stat_t
	if err := unix.Stat(dir, &here); err != nil {
		return err
	}
	if err := unix.Stat(store, &there); err != nil {
		return err
	}
	if here.Dev == there.Dev {
		need += backupRoom
	}
	left, err := diskFree(dir)
	if err != nil {
		return err
	}
	if left < need {
		return fmt.Errorf("too little room in %s: %s are free and %s are needed", dir, bytesText(left), bytesText(need))
	}
	return nil
}

// diskFree is how many bytes dir's file system has left; a test stands in
// for it.
var diskFree = func(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	free := st.Bavail * uint64(st.Bsize)        // #nosec G115 -- a block's size is positive.
	return int64(min(free, math.MaxInt64)), nil // #nosec G115 -- bounded above.
}

// owned is a directory and the one user it and its files belong to.
type owned struct {
	dir      string
	uid, gid uint32
}

// gateFiles is where a gate keeps what a backup holds besides the store.
type gateFiles struct {
	netd, borted, proxy, certd owned
	settings, ceiling          string
	root                       uint32
	sealingKey                 func() ([]byte, error)
}

// installed is where `borte install` puts them.
func installed() (gateFiles, error) {
	f := gateFiles{settings: install.SettingsPath, ceiling: install.CeilingPath, sealingKey: unsealKey}
	for _, p := range []struct {
		to        *owned
		dir, name string
	}{
		{&f.netd, install.NetdStateDir, "borte-netd"},
		{&f.borted, install.BortedDir, "borted"},
		{&f.proxy, install.ProxyDir, "borte-proxy"},
		{&f.certd, install.CertdDir, install.CertdUser},
	} {
		uid, gid, err := lookupUser(p.name)
		if err != nil {
			return gateFiles{}, err
		}
		*p.to = owned{p.dir, uid, gid}
	}
	return f, nil
}

// read reads the files, closes every open window in what it read, and
// checks it.
func (f gateFiles) read() (*gate, error) {
	g := &gate{small: map[string][]byte{}}
	add := func(part string, in owned, file string) error {
		b, err := privfile.Read(in.dir, file, in.uid, maxOf(part))
		if errors.Is(err, fs.ErrNotExist) {
			return nil // check says when it must be there
		}
		if err != nil {
			return fmt.Errorf("the gate's %s: %w", said(part), err)
		}
		g.small[part] = b
		return nil
	}
	if err := errors.Join(
		add(partServerKey, f.netd, serverKeyFile),
		add(partNetwork, f.netd, netd.StateFile),
		add(partAccount, f.certd, accountFile),
		add(partBook, f.certd, bookFile),
	); err != nil {
		return nil, err
	}
	// A certificate and its key are replaced one after the other, so a pair
	// read between the two is read again.
	for _, p := range []struct {
		cert, key string
		in        owned
		files     keypair.Files
	}{
		{partPagesCert, partPagesKey, f.borted, keypair.PagesFiles},
		{partPlacesCert, partPlacesKey, f.proxy, keypair.PlacesFiles},
	} {
		for try := 0; ; try++ {
			delete(g.small, p.cert)
			delete(g.small, p.key)
			if err := errors.Join(add(p.cert, p.in, p.files.Cert), add(p.key, p.in, p.files.Key)); err != nil {
				return nil, err
			}
			if err := g.pair(p.cert, p.key); err == nil {
				break
			} else if try == codeTries {
				return nil, err
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	for part, path := range map[string]string{partSettings: f.settings, partCeiling: f.ceiling} {
		b, err := rootFile(path, f.root, maxOf(part))
		if err != nil {
			return nil, err
		}
		g.small[part] = b
	}
	key, err := f.sealingKey()
	if err != nil {
		return nil, err
	}
	g.small[partSealing] = key
	if err := g.lockAll(); err != nil {
		return nil, err
	}
	return g, g.check()
}

// maxOf is the most bytes a part may have.
func maxOf(part string) int64 {
	for _, p := range small {
		if p.name == part {
			return p.max
		}
	}
	return 0
}

// rootFile reads a file only root, whose UID is given, can have written.
func rootFile(path string, root uint32, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // #nosec G304 -- one of two fixed paths.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil { // #nosec G115 -- a descriptor number is small.
		return nil, err
	}
	if st.Uid != root || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o022 != 0 {
		return nil, fmt.Errorf("%s is not root's alone to write", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

// unsealKey has systemd open the key that seals admins' sign-in keys. It
// opens on this host alone, so a backup holds the key itself. For the daily
// backup's unit systemd has opened it already.
func unsealKey() ([]byte, error) {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		b, err := credential.Read(dir, seal.Credential, seal.KeySize)
		if err == nil || !errors.Is(err, fs.ErrNotExist) {
			return b, err
		}
	}
	creds, err := program("systemd-creds")
	if err != nil {
		return nil, err
	}
	return decrypt(creds, seal.Credential, install.SealCredential, "the key that seals sign-in keys")
}

// decrypt has systemd-creds open the credential called name in file. what it
// is goes into the error, and nothing of what it holds.
func decrypt(creds, name, file, what string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, errOut := &capped{max: 4096}, &capped{max: 4096}
	cmd := exec.CommandContext(ctx, creds, "decrypt", "--name="+name, file, "-") // #nosec G204 -- a root-owned system program found in fixed directories, with borte's own names and paths.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("systemd-creds could not open %s: %w\n%s", what, err, strings.TrimSpace(errOut.String()))
	}
	return out.Bytes(), nil
}

// askStoreCopy asks borted for its store's copy on the socket at path. The
// copy's bytes follow as they are read; ctx ending ends them.
func askStoreCopy(ctx context.Context, path string) (int64, *storeCopy, error) {
	req := rootwire.Request{Verb: rootwire.StoreCopy}
	msg, err := rootwire.EncodeRequest(req)
	if err != nil {
		return 0, nil, err
	}
	c, err := dialRoot("borted", path)
	if err != nil {
		return 0, nil, err
	}
	s := &storeCopy{c: c}
	s.stop = context.AfterFunc(ctx, func() { _ = c.Close() })
	fail := func(err error) (int64, *storeCopy, error) {
		s.Close()
		return 0, nil, err
	}
	if err := seqpacket.Write(c, msg, time.Now().Add(askRootWait)); err != nil {
		return fail(fmt.Errorf("asking borted: %w", err))
	}
	data, err := seqpacket.Read(c, rootwire.MaxMessage, time.Now().Add(copyFor))
	if err != nil {
		return fail(errors.New("borted did not answer. See: journalctl -u borted"))
	}
	reply, err := rootwire.DecodeReply(req, data)
	if err != nil {
		return fail(errors.New("borted's answer is not one borte understands: are borte and borted the same version?"))
	}
	if !reply.OK {
		return fail(errors.New(reply.Why))
	}
	s.left = reply.Size
	return reply.Size, s, nil
}

// copyFor bounds borted's copying of its store, before the first byte.
const copyFor = 10 * time.Minute

// storeCopy reads the store's copy from borted's packets.
type storeCopy struct {
	c    *net.UnixConn
	stop func() bool
	left int64
	held []byte
}

func (s *storeCopy) Close() {
	s.stop()
	_ = s.c.Close()
}

func (s *storeCopy) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(s.held) == 0 {
		if s.left == 0 {
			return 0, io.EOF
		}
		data, err := seqpacket.Read(s.c, rootwire.MaxPacket, time.Now().Add(copyWait))
		if err != nil || int64(len(data)) > s.left {
			return 0, errors.New("borted stopped before it gave its whole database. See: journalctl -u borted")
		}
		s.held = data
		s.left -= int64(len(data))
	}
	n := copy(p, s.held)
	clear(s.held[:n])
	s.held = s.held[n:]
	return n, nil
}

// runBackupCheck opens a backup with its recovery code and says what it
// holds. It works on any machine and changes nothing.
func runBackupCheck(c command, stdout io.Writer) error {
	f, size, err := openFile(c.file)
	if err != nil {
		return err
	}
	defer f.Close()
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errors.New("the recovery code is typed on a terminal")
	}
	in := newConsole()
	defer in.close()
	return checkBackup(stdout, in, f, size)
}

func checkBackup(stdout io.Writer, in *console, f io.ReaderAt, size int64) error {
	b, g, _, err := openBackup(stdout, in, f, size)
	if err != nil {
		return err
	}
	defer g.clear()
	g.describe(stdout, b.About)
	return nil
}

// askCode takes the recovery code from root's terminal, and takes it off the
// screen again.
func askCode(stdout io.Writer, in *console) (backup.Code, error) {
	for range codeTries {
		fmt.Fprint(stdout, "The backup's recovery code: ")
		typed, w := in.line(writeFor)
		if w != waitScanned {
			fmt.Fprintln(stdout)
			return backup.Code{}, stopped(w)
		}
		code, err := backup.ParseCode(typed)
		fmt.Fprint(stdout, clearScreen)
		if err == nil {
			return code, nil
		}
		fmt.Fprintln(stdout, sentence(err))
	}
	return backup.Code{}, errors.New("no recovery code was typed right")
}
