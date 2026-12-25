package pages

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/netip"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/qrcode"
	"github.com/denyfirst/borte/internal/unlock"
	"github.com/denyfirst/borte/internal/wgconf"
)

// Enrolment is what a new device's configuration needs besides its own
// keys and address, from the settings the installer wrote.
type Enrolment struct {
	Endpoint   string         // the gateway's public name or address and its UDP port
	DNS        netip.Addr     // borted's resolver, on the pages address
	AllowedIPs []netip.Prefix // what a device routes into the tunnel
	// Addrs yields every address a device may take in the tunnel block,
	// lowest first.
	Addrs iter.Seq[netip.Addr]
}

// newKey makes a device's key pair in memory. Tests hold it still, to read
// the code back.
var newKey = wgtypes.GeneratePrivateKey

// ShownFor is how long the page shows a new device's QR code at most. The
// page takes it away then; Borte never had it to keep.
const ShownFor = 2 * time.Minute

// maxTries bounds the free addresses one enrolment offers borte-netd: an
// address revoked within the last day waits in quarantine, and borted does
// not know which.
const maxTries = 64

// Sentences of the devices' API.
const (
	sayDeviceKey   = "That is not a WireGuard public key. It is 44 characters from the app, ending in =."
	sayKeyKnown    = "A device with that public key is enrolled already."
	sayNoAddress   = "Every address in the tunnel block is taken, or waits a day after a revocation. Remove a device first."
	sayDevicesFull = "Borte keeps at most 4,096 devices. Remove one first."
	sayNetd        = "borte-netd did not answer, so nothing changed. Try again in a moment."
	sayNetdRefused = "borte-netd refused the change, so nothing changed. Root can see why: journalctl -u borte-netd"
	sayTooLong     = "The device's configuration is too long for one QR code: the ceiling routes too many networks. Add it by its public key instead."
)

var (
	errNetd        = errors.New("borte-netd did not answer")
	errNetdRefused = errors.New("borte-netd refused the change")
	errNoAddress   = errors.New("no address in the tunnel block is free")
	errKeyKnown    = errors.New("a device with that public key is enrolled already")
	errTooLong     = errors.New("the configuration is too long for one QR code")
)

// enrolled is the one answer that carries a secret: a new device's QR code,
// which holds its private key and preshared key. It is sent once, never
// stored, and the page drops it after ShownFor. A device added by its
// public key gets what its owner types instead, which holds no secret.
type enrolled struct {
	ID     string   `json:"id"`
	Addr   string   `json:"addr"`
	Name   string   `json:"name"`
	Whose  string   `json:"whose"`
	QR     []string `json:"qr,omitempty"`     // the code's rows, dark modules as 1
	Remote string   `json:"remote,omitempty"` // by public key: what its owner types
	Left   int      `json:"left,omitempty"`   // seconds the page shows the code
	// SetUp says the person was there to scan the code, and their places
	// need a code they have not set up: the dialog offers it next.
	SetUp bool `json:"set_up,omitempty"`
}

// publicKey reads a WireGuard public key as the app shows it: canonical
// base64 of 32 bytes, not zero.
func publicKey(text string) ([32]byte, bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) || base64.StdEncoding.EncodeToString(raw) != text {
		return [32]byte{}, false
	}
	return [32]byte(raw), true
}

// draw makes a configuration's QR code at level M, or L when it is long.
func draw(text string) ([][]bool, error) {
	rows, err := qrcode.Encode([]byte(text), qrcode.M)
	if err != nil {
		rows, err = qrcode.Encode([]byte(text), qrcode.L)
	}
	if err != nil {
		return nil, errTooLong
	}
	return rows, nil
}

// addDevice enrols a new device for a person. In person, borted makes the
// device's key pair in its memory, borte-netd makes its preshared key, and
// both reach the page once, inside the QR code, and nowhere else. By public
// key, the device made its own pair and only the public half came here.
// A device for a person who reaches places widens what they reach, so keep
// asks for a fresh code first; nothing is enrolled before that.
func (a *adminPages) addDevice(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "person", "name", "key")
	if !ok || !validTyped(body["name"]) || len(body["key"]) > 64 {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	name := strings.TrimSpace(body["name"])
	remote := body["key"] != ""
	var private wgtypes.Key
	var public [32]byte
	if remote {
		if public, ok = publicKey(strings.TrimSpace(body["key"])); !ok {
			answer(w, http.StatusBadRequest, reply{Say: sayDeviceKey, Field: "key"})
			return
		}
	} else {
		var err error
		if private, err = newKey(); err != nil {
			a.Log.Error("making a device's key", "why", err.Error())
			answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
			return
		}
		public = private.PublicKey()
	}
	defer clear(private[:])

	var d people.Device
	var whose string
	var setUp bool
	var tries []netip.Addr
	var rows [][]bool
	var text string
	change := func(tx *bolt.Tx, now time.Time) (string, error) {
		kept, err := people.Devices(tx)
		if err != nil {
			return "", err
		}
		taken := make(map[netip.Addr]bool, len(kept))
		for _, k := range kept {
			taken[k.Addr] = true
			if k.Key == public {
				return "", errKeyKnown
			}
		}
		for _, p := range a.Peers() {
			taken[p.Addr] = true
			if p.Key == public {
				return "", errKeyKnown
			}
		}
		for addr := range a.Enrol.Addrs {
			if !taken[addr] {
				tries = append(tries, addr)
			}
			if len(tries) == maxTries {
				break
			}
		}
		if len(tries) == 0 {
			return "", errNoAddress
		}
		p, err := people.ByID(tx, body["person"])
		if errors.Is(err, people.ErrNotFound) {
			err = people.ErrNoPerson
		}
		if err == nil {
			whose = p.Name
			d, err = people.Enrol(tx, people.Device{Key: public, Addr: tries[0], Person: p.ID, Name: name}, now)
		}
		if err == nil {
			setUp, err = needsSetUp(tx, p)
		}
		if err != nil {
			return in.admin.Name + " could not add a device for someone: " + because(err), err
		}
		return "", nil
	}
	tell := func(ctx context.Context, tx *bolt.Tx) (string, func(), error) {
		for i, addr := range tries {
			if i > 0 {
				var err error
				if d, err = people.Readdress(tx, d.ID, addr); err != nil {
					return "", nil, err
				}
			}
			conf := wgconf.Device{Address: addr, DNS: a.Enrol.DNS, Endpoint: a.Enrol.Endpoint, AllowedIPs: a.Enrol.AllowedIPs}
			// A code too long to draw is refused before borte-netd enrols
			// anything: key values do not change the configuration's length.
			if !remote {
				stand := conf
				stand.PrivateKey[0], stand.ServerKey[0], stand.PSK[0], stand.HasPSK = 1, 1, 1, true
				t, err := stand.Text()
				if err != nil {
					return "", nil, err
				}
				if _, err := draw(t); err != nil {
					return "", nil, err
				}
			}
			reply, err := a.Grants.Netd.Ask(ctx, netwire.Request{Verb: netwire.AddPeer, Key: public, Addr: addr, WithPSK: !remote})
			if err != nil {
				return "", nil, errNetd
			}
			switch reply.Status {
			case netwire.OK:
			case netwire.Invalid:
				// Held in quarantine, or taken by root's terminal meanwhile.
				continue
			default:
				return "", nil, errNetdRefused
			}
			undo := func() {
				ctx, cancel := context.WithTimeout(context.Background(), netdWithin)
				defer cancel()
				if r, err := a.Grants.Netd.Ask(ctx, netwire.Request{Verb: netwire.RemovePeer, Key: public}); err != nil || r.Status != netwire.OK {
					a.Log.Error("a device borte-netd enrolled could not be kept, nor removed again", "device", addr.String())
				}
			}
			conf.ServerKey = reply.ServerKey
			if remote {
				text, err = conf.Remote()
			} else {
				conf.PrivateKey, conf.PSK, conf.HasPSK = private, reply.PSK, true
				var t string
				if t, err = conf.Text(); err == nil {
					rows, err = draw(t)
				}
				clear(conf.PrivateKey[:])
				clear(conf.PSK[:])
				clear(reply.PSK[:])
			}
			if err != nil {
				return "", undo, err
			}
			how := ", shown once as a QR code"
			if remote {
				how = ", by its public key"
			}
			return stop(in.admin.Name + " added the device " + d.Name + " (" + addr.String() + ") for " + whose + how), undo, nil
		}
		return "", nil, errNoAddress
	}
	if err := a.keepDevice(in, "device-add", change, tell); err != nil {
		a.refusedEnrol(w, err)
		return
	}
	a.Added(d.Addr, d.Key)
	out := enrolled{ID: d.ID, Addr: d.Addr.String(), Name: d.Name, Whose: whose}
	if remote {
		out.Remote = text
	} else {
		out.Left = int(ShownFor / time.Second)
		out.QR = rowsText(rows)
		out.SetUp = setUp
	}
	secretAnswer(w, out)
}

// rowsText writes a QR code's rows as the page draws them, dark modules as
// 1, and clears the rows.
func rowsText(rows [][]bool) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		b := make([]byte, len(row))
		for i, dark := range row {
			b[i] = '0'
			if dark {
				b[i] = '1'
			}
		}
		out = append(out, string(b))
		clear(row)
	}
	return out
}

// secretAnswer sends one of the answers that carry a secret, and clears
// what it wrote. Guard marks every answer no-store, these with the rest.
func secretAnswer(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(b, '\n'))
	clear(b)
}

// refusedEnrol answers a device that was not enrolled.
func (a *adminPages) refusedEnrol(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errKeyKnown):
		answer(w, http.StatusConflict, reply{Say: sayKeyKnown, Field: "key"})
	case errors.Is(err, errNoAddress):
		answer(w, http.StatusConflict, reply{Say: sayNoAddress})
	case errors.Is(err, people.ErrDevicesFull):
		answer(w, http.StatusConflict, reply{Say: sayDevicesFull})
	case errors.Is(err, errTooLong):
		answer(w, http.StatusConflict, reply{Say: sayTooLong})
	default:
		a.refusedChange(w, err, "adding a device")
	}
}

// refusedChange answers a change to a device that was not made: a refusal
// keep or borte-netd made, or a failure.
func (a *adminPages) refusedChange(w http.ResponseWriter, err error, doing string) {
	switch {
	case errors.Is(err, errNetd):
		answer(w, http.StatusServiceUnavailable, reply{Say: sayNetd})
	case errors.Is(err, errNetdRefused):
		answer(w, http.StatusBadGateway, reply{Say: sayNetdRefused})
	case errors.Is(err, errOwnDevice):
		answer(w, http.StatusConflict, reply{Say: sayOwnDevice})
	case errors.Is(err, people.ErrUntil):
		answer(w, http.StatusBadRequest, reply{Say: sayDeviceUntil, Field: "until"})
	case refusedReach(w, err):
	case errors.Is(err, people.ErrName):
		answer(w, http.StatusBadRequest, reply{Say: sayDeviceName, Field: "name"})
	case errors.Is(err, people.ErrDeviceTaken):
		answer(w, http.StatusConflict, reply{Say: sayDeviceTaken, Field: "name"})
	case errors.Is(err, people.ErrNoPerson):
		answer(w, http.StatusConflict, reply{Say: sayWhoseGone, Field: "person"})
	case errors.Is(err, people.ErrNoDevice):
		answer(w, http.StatusNotFound, reply{Say: sayDeviceGone})
	default:
		a.Log.Error(doing, "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// needsSetUp says whether a person has no code set up while some place of
// theirs is behind one: a device added for them then reaches nothing that
// needs a code until they have one.
func needsSetUp(tx *bolt.Tx, p people.Person) (bool, error) {
	groups, err := people.ListGroups(tx)
	if err != nil {
		return false, err
	}
	var mine []people.Group
	for _, g := range groups {
		if p.In(g.ID) {
			mine = append(mine, g)
		}
	}
	if len(people.Behind(p, mine)) == 0 {
		return false, nil
	}
	c, err := unlock.Of(tx, p.ID)
	if err != nil {
		return false, err
	}
	return c.Set == 0, nil
}
