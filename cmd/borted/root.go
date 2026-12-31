package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
)

// root answers root's requests on its socket ([ADR 0007]): adding, listing
// and removing admins, the pages' certificate from Let's Encrypt
// ([ADR 0009]), the store's copy for a backup ([ADR 0014]), how far each device
// gets ([ADR 0017]), the audit log's copy on another machine ([ADR 0018],
// see auditCopy), and what another ceiling would leave outside ([ADR 0020]).
// Root's terminal is the only way to add the first
// admin, and the way back in when every admin is lost. It is also the only
// place root says yes to the CA's subscriber agreement, or takes the yes back.
//
// An admin is added only with a code from their app that proves it scanned
// the sign-in key. Everything that can be checked is checked before
// borte-netd changes anything; a step that fails after borte-netd enrolled
// the device removes it again. Each change is written with its audit
// record in one transaction.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
// [ADR 0014]: https://github.com/denyfirst/borte/blob/main/docs/adr/0014-backup-and-restore.md
// [ADR 0017]: https://github.com/denyfirst/borte/blob/main/docs/adr/0017-why-it-does-not-connect.md
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
// [ADR 0020]: https://github.com/denyfirst/borte/blob/main/docs/adr/0020-the-first-ten-minutes.md
type root struct {
	cfg  config
	db   *store.Store
	keys *seal.Keys
	netd asker
	set  *adminDevices
	// grants adopts borte-netd's devices; adding an admin enrols their device
	// as one change of its own, so no read adopts the device half-way.
	grants *grants.Syncer
	// sessions are the admin pages' sessions; removing an admin ends theirs.
	sessions *session.Store
	// certd and renewer get the pages' certificate; both are nil when
	// borted runs without borte-certd.
	certd   certAsker
	renewer *renew.Renewer
	// placesRenewer gets the web places' wildcard through borte-proxy; nil
	// when borted runs without it.
	placesRenewer *renew.Renewer
	// devices says how far each device gets, and leaf is the pages'
	// certificate in use, nil while there is none.
	devices checker
	leaf    func() *x509.Certificate
	// limit is the ceiling, as systemd passed it.
	limit *ceiling.Ceiling
	// copier sends the audit log's copy while root has it on.
	copier *auditcopy.Copier
	log    *slog.Logger
	now    func() time.Time

	// certBusy is held while root's terms or order runs beside root's
	// other requests, and copyBusy while a copy of the store does; long
	// holds those requests, so serve ends after them.
	certBusy, copyBusy atomic.Bool
	long               sync.WaitGroup
}

func refuse(why string) rootwire.Reply { return rootwire.Reply{Why: why} }

// beside starts f, and tell after it, beside root's other requests, when
// no other of its kind runs, which busy says. It reports whether f was
// started. f's turn is over before tell gives root the answer, so what
// root asks next, as soon as it has it, is not refused for f.
func (r *root) beside(busy *atomic.Bool, f, tell func()) bool {
	if !busy.CompareAndSwap(false, true) {
		return false
	}
	r.long.Go(func() {
		f()
		busy.Store(false)
		tell()
	})
	return true
}

// waitBeside waits until what beside started has ended.
func (r *root) waitBeside() { r.long.Wait() }

// handle answers one request.
func (r *root) handle(ctx context.Context, req rootwire.Request) rootwire.Reply {
	switch req.Verb {
	case rootwire.AdminAdd:
		return r.add(ctx, req)
	case rootwire.AdminList:
		return r.list(ctx)
	case rootwire.AdminRemove:
		return r.remove(ctx, req)
	case rootwire.AdminCodes:
		return r.renewCodes(req)
	case rootwire.CertForget:
		return r.forget(ctx)
	case rootwire.CertPlacesOwn:
		return r.placesOwn(ctx)
	case rootwire.BackupNote:
		return r.backupNote(req)
	case rootwire.NoticeNote:
		return r.noticeNote(req)
	case rootwire.AuditCopy:
		return r.auditCopy(ctx, req)
	case rootwire.DeviceCheck:
		return r.check(ctx, req)
	case rootwire.CeilingTry:
		return r.ceilingTry(req)
	}
	return refuse("borted does not know that request")
}

// deviceAddr reports whether a is a device's address: inside the devices'
// block and none of the gateway's own.
func (r *root) deviceAddr(a netip.Addr) bool {
	return r.cfg.Block.Contains(a) && a != r.cfg.Block.Addr() && a != r.cfg.Pages && a != r.cfg.Admin && a != r.cfg.Places
}

// netdRefused says in plain words why borte-netd did not do it.
func netdRefused(s netwire.Status) string {
	switch s {
	case netwire.Refused:
		return "borte-netd refused it"
	case netwire.NotFound:
		return "borte-netd has no such device"
	case netwire.Invalid:
		return "borte-netd did not take it: the address or the device's key is in use"
	}
	return "the kernel refused the change; see: journalctl -u borte-netd"
}

// record writes one audit record on its own, for a request refused before
// anything changed.
func (r *root) record(now time.Time, action string, outcome audit.Outcome, say string) {
	if err := r.db.Update(func(tx *bolt.Tx) error {
		_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: action, Outcome: outcome, Say: say})
		return err
	}); err != nil {
		r.log.Error("an audit record was not written", "action", action, "why", err.Error())
	}
}

func (r *root) add(ctx context.Context, req rootwire.Request) rootwire.Reply {
	now := r.now()
	refused := func(why string) rootwire.Reply {
		say := "Root's request to add an admin was refused: " + why + "."
		if admins.ValidName(req.Name) {
			say = "Root's request to add " + req.Name + " as an admin was refused: " + why + "."
		}
		r.record(now, "admin-add", audit.Refused, say)
		return refuse(why)
	}
	if !admins.ValidName(req.Name) {
		return refused(admins.ErrName.Error())
	}
	if !r.deviceAddr(req.Device) {
		return refused("the device's address is not one of the devices' block, " + r.cfg.Block.String())
	}
	seed, err := factor.ParseSeed(req.Seed)
	if err != nil {
		return refused("the sign-in key is not one borte made")
	}
	defer clear(seed[:])
	if _, ok := factor.Check(seed, req.Code, now, -1); !ok {
		return refused(admins.ErrCode.Error())
	}
	if len(req.Key) != len(netwire.Request{}.Key) {
		return refused("the device's key is not a WireGuard public key")
	}
	key := [32]byte(req.Key)
	if err := r.db.View(func(tx *bolt.Tx) error { return admins.Vacant(tx, req.Name, req.Device, key) }); err != nil {
		return refused(err.Error())
	}
	// Enrolling the device, the admin-device set and the admin's record are
	// one change of borte-netd's devices: a read begun before it ends is not
	// adopted, so Borte never finds the device without its admin.
	var out rootwire.Reply
	_ = r.grants.Devices(func() error {
		out = r.enrol(ctx, req, key, &seed, now, refused)
		return nil
	})
	if out.OK {
		// A fresh read, after the change, finds the device with its admin.
		_, _, _ = r.set.read(ctx, r.netd)
	}
	return out
}

// enrol enrols the new admin's device, puts it in the admin-device set and
// keeps the admin with their audit record. A step that fails after
// borte-netd enrolled the device removes it again.
func (r *root) enrol(ctx context.Context, req rootwire.Request, key [32]byte, seed *factor.Seed, now time.Time, refused func(string) rootwire.Reply) rootwire.Reply {
	enrolled, err := r.netd.Ask(ctx, netwire.Request{Verb: netwire.AddPeer, Key: key, Addr: req.Device, WithPSK: req.PSK})
	if err != nil {
		return refused("borte-netd did not answer")
	}
	defer clear(enrolled.PSK[:])
	if enrolled.Status != netwire.OK {
		return refused(netdRefused(enrolled.Status))
	}
	// From here on the device is enrolled: a failure removes it again.
	undo := func(why string) rootwire.Reply {
		if u, err := r.netd.Ask(ctx, netwire.Request{Verb: netwire.RemovePeer, Key: key}); err != nil || u.Status != netwire.OK {
			r.log.Error("a device enrolled for an admin who was not added stays enrolled", "device", req.Device.String())
			return refused(why + "; removing the device failed too, so remove it: borte device revoke " + req.Device.String())
		}
		return refused(why + "; the device was removed again")
	}
	if a, err := r.netd.Ask(ctx, netwire.Request{Verb: netwire.AddAdmin, Addr: req.Device}); err != nil || a.Status != netwire.OK {
		return undo("borte-netd did not put the device in the admin-device set")
	}
	var codes factor.Codes
	err = r.db.Update(func(tx *bolt.Tx) error {
		a, c, err := admins.Add(tx, r.keys, admins.New{Name: req.Name, Device: req.Device, DeviceKey: key, Seed: *seed, Code: req.Code}, now)
		if err != nil {
			return err
		}
		codes = c
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "admin-add", Outcome: audit.Done,
			Say: "Root added " + a.Name + " as an admin, signing in from the admin device " + a.Device.String() + "."})
		return err
	})
	if err != nil {
		why := "the admin could not be kept"
		if errors.Is(err, admins.ErrTaken) || errors.Is(err, admins.ErrDevice) || errors.Is(err, admins.ErrFull) {
			why = err.Error()
		}
		return undo(why)
	}
	out := rootwire.Reply{OK: true, ServerKey: bytes.Clone(enrolled.ServerKey[:]), Recovery: codes}
	if req.PSK {
		out.PSK = bytes.Clone(enrolled.PSK[:])
	}
	return out
}

// renewCodes gives an admin ten new recovery codes: theirs are used up, or
// lost, or were left out of the backup this gate was restored from.
func (r *root) renewCodes(req rootwire.Request) rootwire.Reply {
	now := r.now()
	var codes factor.Codes
	err := r.db.Update(func(tx *bolt.Tx) error {
		a, err := admins.ByName(tx, req.Name)
		if err != nil {
			return err
		}
		if codes, err = admins.RenewRecovery(tx, r.keys, a.ID); err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "admin-codes", Outcome: audit.Done,
			Say: "Root made ten new recovery codes for the admin " + a.Name + ". None of the earlier ones works any more."})
		return err
	})
	if err == nil {
		return rootwire.Reply{OK: true, Recovery: codes}
	}
	why := "the new recovery codes could not be kept; nothing changed"
	if errors.Is(err, admins.ErrNotFound) {
		why = err.Error()
	} else {
		r.log.Error("an admin's new recovery codes were not kept", "why", err.Error())
	}
	say := "Root's request for new recovery codes was refused: " + why + "."
	if admins.ValidName(req.Name) {
		say = "Root's request for new recovery codes for the admin " + req.Name + " was refused: " + why + "."
	}
	r.record(now, "admin-codes", audit.Refused, say)
	return refuse(why)
}

func (r *root) list(ctx context.Context) rootwire.Reply {
	// A fresh read, so a device just added or removed shows as it is.
	_, _, _ = r.set.read(ctx, r.netd)
	var all []admins.Admin
	if err := r.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = admins.List(tx)
		return err
	}); err != nil {
		return refuse("the admins could not be read: " + err.Error())
	}
	out := rootwire.Reply{OK: true}
	for _, a := range all {
		out.Admins = append(out.Admins, rootwire.Admin{
			Name: a.Name, Device: a.Device, Added: a.Added, RecoveryLeft: a.RecoveryLeft, InSet: r.set.holds(a.Device, a.DeviceKey),
		})
	}
	return out
}

func (r *root) remove(ctx context.Context, req rootwire.Request) rootwire.Reply {
	now := r.now()
	refused := func(why string) rootwire.Reply {
		say := "Root's request to remove an admin was refused: " + why + "."
		if admins.ValidName(req.Name) {
			say = "Root's request to remove the admin " + req.Name + " was refused: " + why + "."
		}
		r.record(now, "admin-remove", audit.Refused, say)
		return refuse(why)
	}
	var a admins.Admin
	if err := r.db.View(func(tx *bolt.Tx) error {
		var err error
		a, err = admins.ByName(tx, req.Name)
		return err
	}); err != nil {
		return refused(err.Error())
	}
	var fate rootwire.Fate
	if req.Revoke {
		// By the device's key: whatever address it holds, no other device
		// is touched.
		reply, err := r.netd.Ask(ctx, netwire.Request{Verb: netwire.RemovePeer, Key: a.DeviceKey})
		if err != nil {
			return refused("borte-netd did not answer; nothing changed")
		}
		if reply.Status != netwire.OK && reply.Status != netwire.NotFound {
			return refused(netdRefused(reply.Status) + "; nothing changed")
		}
		fate = rootwire.Revoked
		if reply.Status == netwire.NotFound {
			fate = rootwire.WasGone
		}
	} else {
		// Out of the set only if the device at that address is still the
		// admin's: an address another device took over is left alone.
		if _, _, err := r.set.read(ctx, r.netd); err != nil {
			return refused("borte-netd did not answer; nothing changed")
		}
		switch {
		case r.set.holds(a.Device, a.DeviceKey):
			reply, err := r.netd.Ask(ctx, netwire.Request{Verb: netwire.RemoveAdmin, Addr: a.Device})
			if err != nil {
				return refused("borte-netd did not answer; nothing changed")
			}
			if reply.Status != netwire.OK && reply.Status != netwire.NotFound {
				return refused(netdRefused(reply.Status) + "; nothing changed")
			}
			fate = rootwire.LeftSet
			if reply.Status == netwire.NotFound {
				fate = rootwire.WasGone
			}
		case r.set.enrolled(a.Device, a.DeviceKey):
			fate = rootwire.WasOut
		default:
			fate = rootwire.WasGone
		}
	}
	if err := r.db.Update(func(tx *bolt.Tx) error {
		if err := admins.Remove(tx, a.ID); err != nil {
			return err
		}
		_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "root", Action: "admin-remove", Outcome: audit.Done, Say: removedSay(a, fate)})
		return err
	}); err != nil {
		r.log.Error("an admin's device left the set but the admin was not removed", "why", err.Error())
		return refuse(fmt.Sprintf("the admin's device is out of the admin-device set, but the admin could not be removed: %v", err))
	}
	r.sessions.EndAdmin(a.ID)
	_, _, _ = r.set.read(ctx, r.netd)
	return rootwire.Reply{OK: true, Device: a.Device, Fate: fate}
}

// removedSay is the audit log's sentence for root's removal of the admin a,
// by what became of their device.
func removedSay(a admins.Admin, fate rootwire.Fate) string {
	removed, device := "Root removed the admin "+a.Name, a.Device.String()
	switch fate {
	case rootwire.Revoked:
		return removed + " and revoked their device " + device + "."
	case rootwire.WasOut:
		return removed + "; their device " + device + " was already out of the admin-device set and stays enrolled."
	case rootwire.WasGone:
		return removed + "; their device " + device + " was no longer enrolled."
	}
	return removed + "; their device " + device + " left the admin-device set and stays enrolled."
}
