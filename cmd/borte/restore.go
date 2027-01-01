package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/backup"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/telling"
)

// restored is a gate being brought back: what its backup holds, with its
// store as a database again.
type restored struct {
	*gate
	about backup.About
	db    *store.Store
	yes   issuer.Yes        // what root had said yes to: the zero Yes for no CA
	daily bool              // the old gate made a backup every day
	told  []notice.Channel  // the ways the old gate's notices went
	copy  *logserver.Server // where its audit log's copy went, or nil
}

// moveTo gives the gate the new address devices find it at, or leaves the one
// it had when there is none. It refuses one that devices would lose (ADR 0020).
func (g *gate) moveTo(endpoint string) (moved bool, err error) {
	if endpoint == "" || endpoint == g.settings.Endpoint {
		return false, nil // a gate that always had such a name is not refused its way back
	}
	if why := underPages(endpoint, g.settings.Name); why != "" {
		return false, errors.New("the gate cannot be found at " + endpoint + ": with the tunnel on, Borte answers for every name under the pages' name, " + g.settings.Name + ", and devices would lose it. Give another with --endpoint")
	}
	g.settings.Endpoint = endpoint
	return true, nil
}

// openStore makes the backup's store a database in dir, and reads all of it
// that a restore needs, so a record this release cannot read is found while
// nothing has changed yet.
func openStore(f *backup.File, g *gate, dir string) (*restored, error) {
	r := &restored{gate: g, about: f.About}
	if err := f.Each(func(name string, _ int64, in io.Reader) (err error) {
		if name == partStore {
			r.db, err = store.FromCopy(dir, in)
		}
		return err
	}); err != nil {
		if r.db != nil {
			_ = r.db.Close()
		}
		return nil, err
	}
	err := r.db.View(func(tx *bolt.Tx) (err error) {
		_, scopes := people.Scopes(tx, f.About.Made) // reads every person, group, place and device
		_, sent := people.Sent(tx)
		_, apps := places.Backends(tx)
		_, signIn := admins.List(tx)
		r.yes, err = renew.Agreed(tx)
		return errors.Join(scopes, sent, apps, signIn, err)
	})
	if err != nil {
		_ = r.db.Close()
		return nil, fmt.Errorf("the gate's store: %w", err)
	}
	return r, nil
}

// comer is a device or an admin a backup brings back.
type comer struct {
	key    [32]byte
	addr   netip.Addr // zero for an admin whose device is no longer enrolled
	device string     // its ID in the store; "" when borted had not seen it yet
	admin  string     // the ID of the admin who signs in from it; "" for none
	who    string     // whose it is, as root reads it
	seen   int64      // its last contact Borte kept; 0 for none
}

// comers lists what comes back, by address, the admins without a device
// last. A device whose own end has passed is not among them: borte-netd
// leaves it out.
func (r *restored) comers(now time.Time) (out []comer, err error) {
	err = r.db.View(func(tx *bolt.Tx) error {
		out = nil
		kept, err := people.Devices(tx)
		if err != nil {
			return err
		}
		all, err := people.List(tx)
		if err != nil {
			return err
		}
		signIn, err := admins.List(tx)
		if err != nil {
			return err
		}
		for _, p := range r.network.Peers {
			if p.Until != 0 && p.Until <= now.Unix() {
				continue
			}
			c := comer{key: p.Key, addr: p.Addr, who: "not given to anyone"}
			if i := slices.IndexFunc(kept, func(d people.Device) bool { return d.Key == c.key && d.Addr == c.addr }); i >= 0 {
				d := kept[i]
				c.device, c.seen = d.ID, d.Seen
				if j := slices.IndexFunc(all, func(p people.Person) bool { return p.ID == d.Person }); j >= 0 {
					c.who = all[j].Name + ", " + d.Name
				}
			}
			if i := slices.IndexFunc(signIn, func(a admins.Admin) bool { return a.DeviceKey == c.key && a.Device == c.addr }); i >= 0 {
				a := signIn[i]
				signIn = slices.Delete(signIn, i, i+1)
				if c.admin = a.ID; c.who == "not given to anyone" {
					c.who = a.Name + ", admin device"
				} else {
					c.who += "; admin device of " + a.Name
				}
			}
			out = append(out, c)
		}
		slices.SortFunc(out, func(a, b comer) int { return a.addr.Compare(b.addr) })
		for _, a := range signIn {
			out = append(out, comer{admin: a.ID, who: a.Name + ", an admin with no device"})
		}
		return nil
	})
	return out, err
}

// list writes what comes back, each with a number to name it by.
func list(w io.Writer, all []comer) {
	t := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	fmt.Fprintln(t, "  NUMBER\tADDRESS\tWHOSE\tLAST SEEN")
	for i, c := range all {
		addr, seen := "none", "never"
		if c.addr.IsValid() {
			addr = c.addr.String()
		}
		if c.seen != 0 {
			seen = time.Unix(c.seen, 0).UTC().Format("2 January 2006")
		}
		fmt.Fprintf(t, "  %d\t%s\t%s\t%s\n", i+1, addr, c.who, seen)
	}
	_ = t.Flush()
}

// numbers reads the numbers of rows, of n, with spaces or commas between.
func numbers(text string, n int) ([]int, error) {
	var out []int
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
		i, err := strconv.Atoi(f)
		if err != nil || i < 1 || i > n || strconv.Itoa(i) != f {
			return nil, fmt.Errorf("%s is not a number in the list", oneLine(f, 20))
		}
		out = append(out, i-1)
	}
	return out, nil
}

// leaveOut takes devices and admins out of the gate before it starts, and
// writes in the audit log that the gate was restored, and without whom. A
// device's address stays unused for a day, as a revoked one's does. An admin
// goes with the device they sign in from.
func (r *restored) leaveOut(out []comer, now time.Time) error {
	if err := r.db.Update(func(tx *bolt.Tx) error {
		say := func(text string) error {
			_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: audit.Restore, Outcome: audit.Done, Say: text})
			return err
		}
		if err := say("Root restored this gate from its backup of " + r.about.Made.UTC().Format("2 January 2006, 15:04 UTC") + ". Everyone begins locked."); err != nil {
			return err
		}
		var err error
		if r.daily, err = daily.Restored(tx); err != nil {
			return err
		}
		if r.told, err = telling.Restored(tx); err != nil {
			return err
		}
		if r.copy, err = auditcopy.Restored(tx); err != nil {
			return err
		}
		for _, c := range out {
			if c.device != "" {
				if _, err := people.Forget(tx, c.device); err != nil {
					return err
				}
			}
			if c.admin != "" {
				if err := admins.Remove(tx, c.admin); err != nil {
					return err
				}
			}
			at := ""
			if c.addr.IsValid() {
				at = " " + c.addr.String()
			}
			if err := say("Root left" + at + " out of the restored gate: " + c.who + "."); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	gone := func(a netip.Addr) bool {
		return slices.ContainsFunc(out, func(c comer) bool { return c.addr.IsValid() && c.addr == a })
	}
	n := &r.network
	n.Peers = slices.DeleteFunc(n.Peers, func(p netd.SnapshotPeer) bool { return gone(p.Addr) })
	n.Grants = slices.DeleteFunc(n.Grants, func(g netd.SnapshotGrant) bool { return gone(g.Addr) })
	n.Web = slices.DeleteFunc(n.Web, func(g netd.SnapshotWeb) bool { return gone(g.Addr) })
	for _, c := range out {
		if c.addr.IsValid() {
			n.Quarantine = append(n.Quarantine, netd.SnapshotUntil{Addr: c.addr, Until: now.Add(netd.QuarantineFor).Unix()})
		}
	}
	b, err := netd.EncodeSnapshot(*n)
	r.small[partNetwork] = b
	return err
}

// keep puts the old gate's own ceiling and settings among a setup's files,
// in place of those made from the same answers: root may have written in the
// ceiling since.
func (r *restored) keep(files []install.File) error {
	settings, err := install.SettingsFile(r.settings)
	if err != nil {
		return err
	}
	kept := 0
	for i := range files {
		switch files[i].Path {
		case install.CeilingPath:
			files[i].Content = string(bytes.TrimRight(r.small[partCeiling], "\n")) + "\n"
			kept++
		case install.SettingsPath:
			files[i] = settings
			kept++
		}
	}
	if kept != 2 {
		return errors.New("the setup has no place for the gate's ceiling and settings")
	}
	return nil
}

// next tells root what is left to do.
func (r *restored) next(w io.Writer, all []comer, moved bool, names []string) {
	s := r.settings
	fmt.Fprintf(w, "\n%s is back, as it was on %s. Everyone begins locked.\n\n", s.Name, r.about.Made.UTC().Format("2 January 2006, 15:04 UTC"))
	fmt.Fprint(w, "Keep the old server off from now on: two gates with one key must never both run.\n\nNext:\n")
	fmt.Fprintf(w, "  %s must lead to this server, and UDP port %d must be open to the internet. No other port.\n", s.Endpoint, s.Port)
	fmt.Fprint(w, "  See whether anything on this server, such as its own firewall, keeps devices out:\n      borte check\n")
	if _, err := netip.ParseAddr(s.Endpoint); err != nil && !moved {
		fmt.Fprint(w, "  A device looks that name up only when its tunnel goes on. Where the tunnel stayed on, turn it off and on once.\n")
	}
	if moved && slices.ContainsFunc(all, func(c comer) bool { return c.addr.IsValid() }) {
		fmt.Fprintf(w, "  The gate has a new address, so every device needs it. In its WireGuard app, set the peer's endpoint to\n      %s\n", s.Peer())
		for _, c := range all {
			if c.addr.IsValid() {
				fmt.Fprintf(w, "    %s  %s\n", c.addr, c.who)
			}
		}
	}
	if len(names) == 0 {
		fmt.Fprint(w, "  No admin came back. Add one:\n      borte admin add\n")
	} else {
		fmt.Fprint(w, "  A backup holds no admin's recovery codes. Make new ones:\n")
		for _, n := range names {
			fmt.Fprintf(w, "      borte admin codes %s\n", quoteName(n))
		}
	}
	switch {
	case r.yes.Hand:
		fmt.Fprint(w, "  You write the DNS record for the next certificate by hand, as before. The gate's\n  page says when.\n")
	case r.yes != (issuer.Yes{}):
		staging := ""
		if r.yes.Directory == install.LetsEncryptStaging {
			staging = " --staging"
		}
		fmt.Fprintf(w, "  A backup holds no DNS token, so Borte cannot renew the certificate. Give it one:\n      borte certificate --lets-encrypt%s\n", staging)
	}
	if len(r.told) > 0 {
		fmt.Fprint(w, "  A backup holds no bot's token and no mail password, so notices are off here. Turn them on again:\n")
		for _, c := range r.told {
			fmt.Fprintf(w, "      borte notices --%s\n", strings.ToLower(c.String()))
		}
	}
	if r.copy != nil {
		fmt.Fprintf(w, "  The audit log's copy is off here. Turn it on again, once the log server has begun a new file for this gate:\n      borte audit --to %s\n", r.copy.Host())
	}
	fmt.Fprint(w, "  Passkeys are not in a backup either: people and admins add theirs again.\n")
	fmt.Fprint(w, "  Look over People and Places: what was changed after the backup is as it was before.\n")
	if r.daily {
		fmt.Fprint(w, "  The old server made a backup every day, and the same recovery code opens this one's.\n\n")
		return // runRestore turns that on here, and says how it went
	}
	fmt.Fprint(w, "  The same recovery code opens this gate's next backups. Make one now:\n      borte backup FILE\n"+
		"    or have one made every day:\n      borte backup --daily on\n")
}
