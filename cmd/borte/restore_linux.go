//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/keypair"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/privfile"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/store"
)

// restoreDir is where the gate's database is made again: a folder of root's
// alone, on the disk borted's own directory will be on. It is there only
// while borte restore runs.
const restoreDir = "/var/lib/borte-restore"

// runRestore brings a gate back from its backup, on a host without Borte
// ([ADR 0014]). Until root says yes to the last question, nothing on the host
// is changed.
//
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
func runRestore(c command, stdout io.Writer) error {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errors.New("a gate is restored on a terminal: you type the recovery code there, and say what was lost since")
	}
	file, size, err := openFile(c.file)
	if err != nil {
		return err
	}
	defer file.Close()
	h, err := lookAtHost(c, stdout)
	if err != nil {
		return err
	}
	in := newConsole()
	defer in.close()
	b, g, code, err := openBackup(stdout, in, file, size)
	if err != nil {
		return err
	}
	defer g.clear()
	g.describe(stdout, b.About)
	now := time.Now()
	if now.Before(b.About.Made) {
		return fmt.Errorf("this host's clock says %s, which is before the backup was made. Set the clock right first", now.UTC().Format("2 January 2006, 15:04 UTC"))
	}
	moved := c.endpoint != "" && c.endpoint != g.settings.Endpoint
	if moved {
		g.settings.Endpoint = c.endpoint
	}
	if err := h.clashes(g.settings.Block, g.settings.Port); err != nil {
		return fmt.Errorf("the gate cannot come back on this host: %w", err)
	}

	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(restoreDir) }()
	if err := checkRoom(filepath.Dir(restoreDir), filepath.Dir(restoreDir), 2*size); err != nil {
		return err
	}
	r, err := openStore(b, g, restoreDir)
	if err != nil {
		return err
	}
	defer r.db.Close()
	all, err := r.comers(now)
	if err != nil {
		return err
	}
	back, err := r.ask(stdout, in, all)
	if err != nil {
		return err
	}

	ctx, cancel := stopContext()
	defer cancel()
	names, err := r.setUp(ctx, stdout, h, c, code)
	if err != nil {
		return err
	}
	r.next(stdout, back, moved, names)
	if !r.daily {
		return nil
	}
	d, err := theDaily()
	if err != nil {
		return err
	}
	if err := d.turnOn(stdout); err != nil {
		return fmt.Errorf("the gate is back, and all of the above holds. Only its daily backup is off: %w", err)
	}
	return nil
}

// openFile opens a backup's file for reading, and says how large it is.
func openFile(path string) (*os.File, int64, error) {
	f, err := os.Open(path) // #nosec G304 -- the file the person named.
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a file", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

// openBackup asks for the recovery code, opens the backup with it and reads
// all of it.
func openBackup(stdout io.Writer, in *console, f io.ReaderAt, size int64) (*backup.File, *gate, backup.Code, error) {
	code, err := askCode(stdout, in)
	if err != nil {
		return nil, nil, code, err
	}
	fmt.Fprintln(stdout, "Reading the whole backup…")
	b, err := backup.Open(f, size, code)
	if err != nil {
		return nil, nil, code, err
	}
	g, err := readGate(b)
	if err != nil {
		return nil, nil, code, err
	}
	fmt.Fprint(stdout, "The backup is whole, and this code opens it.\n\n")
	return b, g, code, nil
}

// clear wipes the gate's secrets from memory.
func (g *gate) clear() {
	for _, b := range g.small {
		clear(b)
	}
}

// ask shows root what comes back, takes the numbers of what must not, and
// root's last yes. It leaves out what root named and returns the rest.
func (r *restored) ask(stdout io.Writer, in *console, all []comer) ([]comer, error) {
	out := make([]bool, len(all))
	if len(all) != 0 {
		fmt.Fprintf(stdout, "\nThese come back:\n\n")
		list(stdout, all)
		fmt.Fprintf(stdout, "\nThe backup knows nothing of what was lost, stolen or revoked after %s.\n"+
			"Type the numbers of those that must not come back, such as 2 5. Enter alone: go on.\n", r.about.Made.UTC().Format("2 January 2006"))
	}
	for wrong := 0; len(all) != 0; {
		fmt.Fprint(stdout, "Not to come back: ")
		typed, w := in.line(writeFor)
		if w != waitScanned {
			fmt.Fprintln(stdout)
			return nil, stopped(w)
		}
		if strings.TrimSpace(typed) == "" {
			break
		}
		named, err := numbers(typed, len(all))
		if err != nil {
			if wrong++; wrong == codeTries {
				return nil, fmt.Errorf("%w: nothing changed", err)
			}
			fmt.Fprintln(stdout, sentence(err))
			continue
		}
		for _, i := range named {
			if !out[i] {
				out[i] = true
				fmt.Fprintf(stdout, "  stays out: %s\n", all[i].who)
			}
		}
	}
	var back, left []comer
	for i, c := range all {
		if out[i] {
			left = append(left, c)
		} else {
			back = append(back, c)
		}
	}
	s := r.settings
	fmt.Fprintf(stdout, "\nComing back: %d. Staying out: %d. Everyone begins locked.\n\n", len(back), len(left))
	fmt.Fprintf(stdout, "Devices look for the gate at %s, so that must lead to this server.\n", s.Peer())
	fmt.Fprint(stdout, "If it cannot, press Ctrl+C and run this again with --endpoint and the new name or address.\n")
	fmt.Fprint(stdout, "The old server must be off, and stay off: two gates with one key must never both run.\n\n")
	fmt.Fprintf(stdout, "Type yes to restore %s on this host: ", s.Name)
	typed, w := in.line(writeFor)
	if w != waitScanned {
		fmt.Fprintln(stdout)
		return nil, stopped(w)
	}
	if strings.TrimSpace(typed) != "yes" {
		return nil, errors.New("you did not type yes: nothing changed")
	}
	return back, r.leaveOut(left, time.Now())
}

// setUp puts the gate on the host and starts it. It returns the admins'
// names, as the gate itself lists them once it runs.
func (r *restored) setUp(ctx context.Context, stdout io.Writer, h *host, c command, code backup.Code) (names []string, err error) {
	coming := 0
	if err := r.db.View(func(tx *bolt.Tx) error {
		all, err := admins.List(tx)
		coming = len(all)
		return err
	}); err != nil {
		return nil, err
	}
	if err := r.db.Close(); err != nil {
		return nil, err
	}
	keys, err := code.Keys()
	if err != nil {
		return nil, err
	}
	s := r.settings
	_, err = h.setUp(ctx, stdout, plan{
		sealing: r.small[partSealing],
		answers: install.Answers{Endpoint: s.Endpoint, Name: s.Name, Port: s.Port, Ceiling: r.limit.Rules(), Block: s.Block,
			Binary: c.netd, Borted: c.borted, Lookup: c.lookup, Certd: c.certd, Notice: c.notice, Log: c.log, Updates: c.updates, Proxy: c.proxy, Installed: s.Installed},
		change: r.keep,
		fill: func(ids install.IDs) error {
			return r.fill(filled{
				netd: ownedBy(install.NetdStateDir, "borte-netd", ids), borted: ownedBy(install.BortedDir, "borted", ids),
				proxy: ownedBy(install.ProxyDir, "borte-proxy", ids), certd: ownedBy(install.CertdDir, "borte-certd", ids),
				backup: owned{dir: install.BackupDir},
			}, filepath.Join(restoreDir, store.File), keys)
		},
		look: func() (err error) {
			names, err = r.look(h.run, askRoot, coming)
			return err
		},
	})
	return names, err
}

// look asks the gate that now runs for its admins, of whom so many were to
// come back, and returns their names.
func (r *restored) look(run func(name string, args ...string) error, ask func(rootwire.Request) (rootwire.Reply, error), coming int) (names []string, err error) {
	// A certificate of root's own: borte-certd is off, as root's command left
	// it on the old server.
	if _, there := r.small[partPagesCert]; there && r.yes == (issuer.Yes{}) {
		if err := run("systemctl", append([]string{"disable", "--now"}, install.CertdSockets...)...); err != nil {
			return nil, err
		}
	}
	reply, err := ask(rootwire.Request{Verb: rootwire.AdminList})
	if err != nil {
		return nil, fmt.Errorf("the restored gate does not answer: %w", err)
	}
	if len(reply.Admins) != coming {
		return nil, fmt.Errorf("the restored gate has %d admins, and %d were to come back", len(reply.Admins), coming)
	}
	for _, a := range reply.Admins {
		names = append(names, a.Name)
	}
	return names, nil
}

// filled is where a restore puts what the programs keep.
type filled struct{ netd, borted, proxy, certd, backup owned }

func ownedBy(dir, user string, ids install.IDs) owned {
	return owned{dir: dir, uid: ids.Users[user], gid: ids.Groups[user]}
}

// fill makes each program's own directory, as systemd would, and puts in it
// what the backup holds of it: the database at db among it, and the keys that
// make this gate's next backups.
func (r *restored) fill(to filled, db string, keys *backup.Keys) error {
	for _, d := range []owned{to.netd, to.borted, to.proxy, to.certd, to.backup} {
		if err := os.Mkdir(d.dir, 0o700); err != nil {
			return err
		}
		if err := os.Chown(d.dir, int(d.uid), int(d.gid)); err != nil {
			return err
		}
	}
	for _, f := range []struct {
		part string
		in   owned
		name string
	}{
		{partServerKey, to.netd, serverKeyFile}, {partNetwork, to.netd, netd.StateFile},
		{partPagesCert, to.borted, keypair.PagesFiles.Cert}, {partPagesKey, to.borted, keypair.PagesFiles.Key},
		{partPlacesCert, to.proxy, keypair.PlacesFiles.Cert}, {partPlacesKey, to.proxy, keypair.PlacesFiles.Key},
		{partAccount, to.certd, accountFile}, {partBook, to.certd, bookFile},
	} {
		if b, there := r.small[f.part]; there {
			if err := privfile.Give(f.in.dir, f.name, f.in.uid, f.in.gid, b); err != nil {
				return fmt.Errorf("the gate's %s: %w", said(f.part), err)
			}
		}
	}
	text := keys.Encode()
	defer clear(text)
	if err := privfile.Write(to.backup.dir, backupKeys, to.backup.uid, text); err != nil {
		return err
	}
	if err := os.Chown(db, int(to.borted.uid), int(to.borted.gid)); err != nil {
		return err
	}
	return os.Rename(db, filepath.Join(to.borted.dir, store.File))
}
