// Package window opens and ends a device's unlock window through
// borte-netd ([ADR 0010]). A window lasts the shortest window among the
// groups that give the device's person a place needing a code, from the
// moment of the unlock, and never past the person's or the device's own end.
// borte-netd takes each change in the same store transaction as its audit
// record, and names the device it unlocks by its key as well as its address.
//
// [ADR 0010]: https://github.com/denyfirst/borte/blob/main/docs/adr/0010-unlocking.md
package window

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/store"
)

// Asker is borte-netd's client.
type Asker interface {
	Ask(ctx context.Context, req netwire.Request) (netwire.Reply, error)
}

// Windows opens and ends devices' windows.
type Windows struct {
	Store   *store.Store
	Ceiling *ceiling.Ceiling // systemd's copy, as the grants' syncer reads it
	Netd    Asker
	Now     func() time.Time
	Log     *slog.Logger
	// Taken, if set, hears of each window borte-netd took once the store
	// kept its record: until when the device at addr with that key is
	// unlocked, or 0 when it was locked. What reads borte-netd's devices
	// then says so at once, not at the next read.
	Taken func(addr netip.Addr, key [32]byte, until int64)
}

// Who is who asks, as the audit log names them: their name, and the tunnel
// address they asked from.
type Who struct {
	Name string
	From netip.Addr
}

var (
	// ErrNoDevice is a device Borte does not keep, or one borte-netd no
	// longer holds at that address with that key.
	ErrNoDevice = errors.New("no such device")
	// ErrNothing is a device that reaches no place needing a code: one with
	// no person, or whose places are all always open.
	ErrNothing = errors.New("the device reaches no place that needs a code")
	// ErrNetd is a change borte-netd refused.
	ErrNetd = errors.New("borte-netd did not take the change")
	// ErrRefused is an unlock whose proof did not hold.
	ErrRefused = errors.New("what was to unlock the device did not hold")
	// ErrUnreached is borte-netd not answering at all.
	ErrUnreached = errors.New("borte-netd could not be asked")
)

// Proof checks what unlocks a device, such as its person's code, in the
// transaction that unlocks it, once the device is known to reach a place
// that needs a code. False is a proof that did not hold: nothing is
// unlocked, and the transaction keeps what the proof wrote, such as a wrong
// code's count and its record. An error keeps nothing.
type Proof func(tx *bolt.Tx, d people.Device) (bool, error)

// Open unlocks a device for its window from now, because who did so by how
// ("signing in", "typing their code"), and returns when the window ends.
// proof, when not nil, must hold first; nil is an unlock proved already. A
// window already open is replaced by the new one. If the store cannot keep
// the record, the device is locked again: an unlock is never left
// unrecorded.
func (w *Windows) Open(ctx context.Context, device string, who Who, how string, proof Proof) (time.Time, error) {
	now := w.Now()
	var until int64
	var d people.Device
	opened, refused := false, false
	err := w.Store.Update(func(tx *bolt.Tx) error {
		var err error
		if d, err = people.DeviceByID(tx, device); errors.Is(err, people.ErrNoDevice) {
			return ErrNoDevice
		} else if err != nil {
			return err
		}
		scopes, err := people.Reached(tx, w.Ceiling, now)
		if err != nil {
			return err
		}
		s, ok := scopes[d.ID]
		if !ok || s.Window == 0 {
			return ErrNothing
		}
		if proof != nil {
			held, err := proof(tx, d)
			if err != nil {
				return err
			}
			if !held {
				refused = true
				return nil
			}
		}
		until = now.Add(s.Window).Unix()
		if s.Until != 0 && s.Until < until {
			until = s.Until
		}
		if err := w.ask(ctx, netwire.Request{Verb: netwire.Unlock, Key: d.Key, Addr: d.Addr, Until: until}); err != nil {
			return err
		}
		opened = true
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: who.Name, Device: who.From, Action: "unlock", Outcome: audit.Done,
			Say: fmt.Sprintf("%s unlocked %s by %s, until %s.", who.Name, Named(tx, d), how, clock(until))})
		return err
	})
	if err != nil {
		if opened {
			w.relock(d, err)
		}
		return time.Time{}, err
	}
	if refused {
		return time.Time{}, ErrRefused
	}
	w.taken(d, until)
	return time.Unix(until, 0), nil
}

// taken tells Taken of a window borte-netd took.
func (w *Windows) taken(d people.Device, until int64) {
	if w.Taken != nil {
		w.Taken(d.Addr, d.Key, until)
	}
}

// relock locks a device whose unlock the store could not keep.
func (w *Windows) relock(d people.Device, why error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := w.ask(ctx, netwire.Request{Verb: netwire.Lock, Addr: d.Addr})
	w.Log.Error("an unlock could not be recorded, so the device is locked again", "device", d.Addr.String(),
		"why", why.Error(), "locked", err == nil)
}

// Lock ends a device's window now, because who asked, whether or not one
// was open.
func (w *Windows) Lock(ctx context.Context, device string, who Who) error {
	now := w.Now()
	var d people.Device
	err := w.Store.Update(func(tx *bolt.Tx) error {
		var err error
		d, err = people.DeviceByID(tx, device)
		if errors.Is(err, people.ErrNoDevice) {
			return ErrNoDevice
		} else if err != nil {
			return err
		}
		if err := w.ask(ctx, netwire.Request{Verb: netwire.Lock, Addr: d.Addr}); err != nil {
			return err
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: who.Name, Device: who.From, Action: "lock", Outcome: audit.Done,
			Say: fmt.Sprintf("%s locked %s.", who.Name, Named(tx, d))})
		return err
	})
	if err == nil {
		w.taken(d, 0)
	}
	return err
}

// LockPerson ends the window of every device a person holds, because who
// asked. A device borte-netd or the store no longer holds has no window to
// end, so it is passed over; any other failure stops it there.
func (w *Windows) LockPerson(ctx context.Context, person string, who Who) error {
	var held []people.Device
	if err := w.Store.View(func(tx *bolt.Tx) error {
		var err error
		held, err = people.Held(tx, person)
		return err
	}); err != nil {
		return err
	}
	for _, d := range held {
		if err := w.Lock(ctx, d.ID, who); err != nil && !errors.Is(err, ErrNoDevice) {
			return err
		}
	}
	return nil
}

// ask sends one change and says how borte-netd took it.
func (w *Windows) ask(ctx context.Context, req netwire.Request) error {
	reply, err := w.Netd.Ask(ctx, req)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrUnreached, err)
	case reply.Status == netwire.OK:
		return nil
	case reply.Status == netwire.NotFound:
		return ErrNoDevice
	}
	return ErrNetd
}

// Named names a device for a sentence, as the audit log does: its name
// and whose it is, with its address, or its address alone while no one
// holds it.
func Named(tx *bolt.Tx, d people.Device) string {
	if p, err := people.ByID(tx, d.Person); err == nil && d.Assigned() {
		return fmt.Sprintf("%s (%s, %s's)", d.Name, d.Addr, p.Name)
	}
	return d.Addr.String()
}

// clock says a time as the audit log does.
func clock(unix int64) string { return time.Unix(unix, 0).UTC().Format("2 Jan 2006 15:04 UTC") }
