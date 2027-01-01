package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcopy"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/netd"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/renew"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
	"github.com/denyfirst/borte/internal/telling"
)

func at(last string) netip.Addr { return netip.MustParseAddr("10.77.0." + last) }

// comingBack is a whole gate's backup: Leyla and Nigar with a device each,
// Nigar an admin from hers, Farid an admin whose device is gone, a device
// nobody was given, one borted never saw, and one whose end has passed.
func comingBack(t *testing.T) (*gate, []byte) {
	t.Helper()
	s := must[*store.Store](t)(store.Open(storetest.Dir(t)))
	defer s.Close()
	keys := must[*seal.Keys](t)(seal.New(bytes.Repeat([]byte{7}, seal.KeySize)))
	early := backupMade.Add(-48 * time.Hour)
	if err := s.Update(func(tx *bolt.Tx) error {
		do := must[people.Person](t)
		leyla := do(people.Add(tx, people.Details{Name: "Leyla"}, early))
		nigar := do(people.Add(tx, people.Details{Name: "Nigar"}, early))
		if _, _, _, err := people.Adopt(tx, []people.Seen{{Key: [32]byte{1}, Addr: at("10")}, {Key: [32]byte{2}, Addr: at("11")}, {Key: [32]byte{3}, Addr: at("12")}, {Key: [32]byte{5}, Addr: at("9")}}, early); err != nil {
			return err
		}
		for _, d := range must[[]people.Device](t)(people.Devices(tx)) {
			switch d.Addr {
			case at("10"):
				must2(t)(people.Assign(tx, d.ID, leyla.ID, "phone"))
			case at("11"):
				must2(t)(people.Assign(tx, d.ID, nigar.ID, "laptop"))
			}
		}
		if _, err := people.Saw(tx, []people.Shook{{Key: [32]byte{1}, Addr: at("10"), Handshake: early.Unix()}}, backupMade); err != nil {
			return err
		}
		for _, a := range []admins.New{{Name: "Nigar", Device: at("11"), DeviceKey: [32]byte{2}}, {Name: "Farid", Device: at("30"), DeviceKey: [32]byte{30}}} {
			a.Seed = must[factor.Seed](t)(factor.NewSeed())
			a.Code = factor.Code(a.Seed, early)
			if _, _, err := admins.Add(tx, keys, a, early); err != nil {
				return err
			}
		}
		_, err := audit.Append(tx, audit.Record{Time: early.Unix(), Actor: "root", Action: "backup", Outcome: audit.Done, Say: "Root made a backup."})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	g := fixture(t)
	reach := []ceiling.PortRange{{First: 22, Last: 22}}
	place := netip.MustParsePrefix("10.20.0.5/32")
	g.small[partNetwork] = must[[]byte](t)(netd.EncodeSnapshot(netd.Snapshot{Version: netd.SnapshotVersion,
		Peers: []netd.SnapshotPeer{{Key: netd.Key32{1}, Addr: at("10")}, {Key: netd.Key32{2}, Addr: at("11"), Admin: true}, {Key: netd.Key32{3}, Addr: at("12")},
			{Key: netd.Key32{4}, Addr: at("13")}, {Key: netd.Key32{5}, Addr: at("9"), Until: backupMade.Unix() - 1}},
		Quarantine: []netd.SnapshotUntil{{Addr: at("40"), Until: backupMade.Unix() + 60}},
		Grants:     []netd.SnapshotGrant{{Addr: at("10"), Proto: ceiling.TCP, Network: place, Ports: reach}, {Addr: at("11"), Proto: ceiling.TCP, Network: place, Ports: reach}},
		Unlocked:   []netd.SnapshotUntil{},
		Places:     []netd.SnapshotPlace{{Place: 7, Backend: netip.MustParseAddrPort("10.20.0.5:22")}},
		Web:        []netd.SnapshotWeb{{Addr: at("10"), Place: 7}, {Addr: at("12"), Place: 7}}}))
	var b bytes.Buffer
	if err := s.View(func(tx *bolt.Tx) error {
		return store.WriteCopy(tx, &b, func(_, _, v []byte) ([]byte, error) { return v, nil })
	}); err != nil {
		t.Fatal(err)
	}
	return g, b.Bytes()
}

func must2(t *testing.T) func(_, _ people.Device, err error) {
	return func(_, _ people.Device, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
}

// opened reads that backup back as a restore does.
func opened(t *testing.T) *restored {
	t.Helper()
	g, db := comingBack(t)
	f := g.file(t, db)
	back := must[*gate](t)(readGate(f))
	r := must[*restored](t)(openStore(f, back, storetest.Dir(t)))
	t.Cleanup(func() { _ = r.db.Close() })
	return r
}

// TestARestoredGateNeverMovesUnderThePagesName: devices with the tunnel on
// would ask the gate itself where it is, and lose it.
func TestARestoredGateNeverMovesUnderThePagesName(t *testing.T) {
	for name, tc := range map[string]struct {
		had, to string
		moved   bool
		refused bool
		has     string
	}{
		"none is given":              {"vpn.example.org", "", false, false, "vpn.example.org"},
		"the same":                   {"vpn.example.org", "vpn.example.org", false, false, "vpn.example.org"},
		"another name":               {"vpn.example.org", "new.example.org", true, false, "new.example.org"},
		"an address":                 {"vpn.example.org", "203.0.113.9", true, false, "203.0.113.9"},
		"the pages' name":            {"vpn.example.org", "gate.example.org", false, true, "vpn.example.org"},
		"one under it":               {"vpn.example.org", "VPN.Gate.example.org", false, true, "vpn.example.org"},
		"one that only ends like it": {"vpn.example.org", "mygate.example.org", true, false, "mygate.example.org"},
		"it always had such a name":  {"vpn.gate.example.org", "vpn.gate.example.org", false, false, "vpn.gate.example.org"},
	} {
		g := &gate{settings: install.Settings{Endpoint: tc.had, Name: "gate.example.org"}}
		moved, err := g.moveTo(tc.to)
		if moved != tc.moved || (err != nil) != tc.refused || g.settings.Endpoint != tc.has {
			t.Errorf("%s: moved %v, %v, and devices look at %s", name, moved, err, g.settings.Endpoint)
		}
	}
}

func TestARestoreListsEveryDeviceAndAdminThatComesBack(t *testing.T) {
	r := opened(t)
	all := must[[]comer](t)(r.comers(backupMade))
	var b strings.Builder
	list(&b, all)
	if want := `  NUMBER   ADDRESS      WHOSE                                  LAST SEEN
  1        10.77.0.10   Leyla, phone                           25 December 2026
  2        10.77.0.11   Nigar, laptop; admin device of Nigar   never
  3        10.77.0.12   not given to anyone                    never
  4        10.77.0.13   not given to anyone                    never
  5        none         Farid, an admin with no device         never
`; b.String() != want {
		t.Errorf("the list is:\n%s", b.String())
	}
	// Before its end, the last one is there too, and first by its address.
	if all = must[[]comer](t)(r.comers(backupMade.Add(-time.Minute))); len(all) != 6 || all[0].addr != at("9") {
		t.Errorf("%d come back a minute earlier", len(all))
	}
}

func TestOnlyNumbersInTheListAreTaken(t *testing.T) {
	for typed, want := range map[string][]int{"2": {1}, "2 5": {1, 4}, " 5,1 ,, 2\t": {4, 0, 1}, "": nil, "3 3": {2, 2}} {
		if got, err := numbers(typed, 5); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %v, %v", typed, got, err)
		}
	}
	for _, typed := range []string{"0", "6", "-1", "+1", "01", "1.", "1-3", "all", "2 6", "99999999999999999999", "٢", "1\x1b[2J"} {
		if got, err := numbers(typed, 5); err == nil || got != nil || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%q: %v, %v", typed, got, err)
		}
	}
}

func TestWhatRootNamesStaysOutOfTheRestoredGate(t *testing.T) {
	r := opened(t)
	now := backupMade.Add(time.Hour)
	all := must[[]comer](t)(r.comers(now))
	// Leyla's phone, Nigar's laptop with Nigar the admin, one borted never
	// saw, and Farid, who has no device.
	if err := r.leaveOut([]comer{all[0], all[1], all[3], all[4]}, now); err != nil {
		t.Fatal(err)
	}
	if left := must[[]comer](t)(r.comers(now)); len(left) != 1 || left[0].addr != at("12") {
		t.Errorf("%d come back", len(left))
	}
	// borte-netd reads its state from these bytes.
	n := must[netd.Snapshot](t)(netd.DecodeSnapshot(r.small[partNetwork]))
	if len(n.Peers) != 2 || n.Peers[0].Addr != at("12") || n.Peers[1].Addr != at("9") || len(n.Grants) != 0 || len(n.Web) != 1 || n.Web[0].Addr != at("12") || len(n.Places) != 1 {
		t.Errorf("borte-netd gets %+v", n)
	}
	day := now.Add(24 * time.Hour).Unix()
	for _, a := range []string{"10", "11", "13"} {
		if !slices.Contains(n.Quarantine, netd.SnapshotUntil{Addr: at(a), Until: day}) {
			t.Errorf("%s can be given to another device at once", at(a))
		}
	}
	if len(n.Quarantine) != 4 {
		t.Errorf("%d addresses wait", len(n.Quarantine))
	}
	if err := r.db.View(func(tx *bolt.Tx) error {
		if got := must[[]people.Device](t)(people.Devices(tx)); len(got) != 2 {
			t.Errorf("the store keeps %d devices", len(got))
		}
		if got := must[[]admins.Admin](t)(admins.List(tx)); len(got) != 0 {
			t.Errorf("the store keeps %d admins", len(got))
		}
		if got := must[[]people.Person](t)(people.List(tx)); len(got) != 2 {
			t.Errorf("the store keeps %d people, who are not what was lost", len(got))
		}
		var say []string
		for _, rec := range must[[]audit.Record](t)(audit.From(tx, 2, 10)) {
			if rec.Actor != "root" || rec.Action != "restore" || rec.Outcome != audit.Done || rec.Time != now.Unix() {
				t.Errorf("%+v", rec)
			}
			say = append(say, rec.Say)
		}
		if want := []string{"Root restored this gate from its backup of 27 December 2026, 03:15 UTC. Everyone begins locked.",
			"Root left 10.77.0.10 out of the restored gate: Leyla, phone.", "Root left 10.77.0.11 out of the restored gate: Nigar, laptop; admin device of Nigar.",
			"Root left 10.77.0.13 out of the restored gate: not given to anyone.", "Root left out of the restored gate: Farid, an admin with no device."}; !slices.Equal(say, want) {
			t.Errorf("the audit log says %q", say)
		}
		if c := audit.Verify(tx); !c.Whole || c.Records != 6 {
			t.Errorf("the chain: %+v", c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// With nobody left out, the log still says the gate was restored.
	r = opened(t)
	if err := r.leaveOut(nil, now); err != nil {
		t.Fatal(err)
	}
	if n := must[netd.Snapshot](t)(netd.DecodeSnapshot(r.small[partNetwork])); len(n.Peers) != 5 || len(n.Grants) != 2 || len(n.Web) != 2 || len(n.Quarantine) != 1 {
		t.Errorf("borte-netd gets %+v", n)
	}
	if err := r.db.View(func(tx *bolt.Tx) error {
		if got := must[[]audit.Record](t)(audit.From(tx, 2, 10)); len(got) != 1 {
			t.Errorf("%d records", len(got))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAStoreThisReleaseCannotReadIsRefusedBeforeAnythingChanges(t *testing.T) {
	g, db := comingBack(t)
	for name, tt := range map[string]struct {
		db  []byte
		why string
	}{
		"a person's name no one can have": {bytes.Replace(db, []byte(`"Leyla"`), []byte(`" eyla"`), 1), "the gate's store: "},
		"a half of the copy":              {db[:len(db)/2], ""},
	} {
		if bytes.Equal(tt.db, db) {
			t.Fatalf("%s: the store does not have it", name)
		}
		f := g.file(t, tt.db)
		if r, err := openStore(f, g, storetest.Dir(t)); err == nil || r != nil || !strings.Contains(err.Error(), tt.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A folder that holds a database already is not written over.
	f := g.file(t, db)
	dir := storetest.Dir(t)
	if err := os.WriteFile(filepath.Join(dir, store.File), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openStore(f, g, dir); !errors.Is(err, os.ErrExist) {
		t.Errorf("over another database: %v", err)
	}
}

func TestTheOldGatesCeilingAndSettingsAreKept(t *testing.T) {
	g := fixture(t)
	g.small[partCeiling] = []byte("borte-ceiling v1\n# the office\nallow 10.20.0.0/16 tcp 22")
	if err := json.Unmarshal(g.small[partSettings], &g.settings); err != nil {
		t.Fatal(err)
	}
	r := &restored{gate: g}
	files := []install.File{{Path: "/etc/other", Content: "x\n"}, {Path: install.CeilingPath, Owner: "root", Group: "borte-netd", Mode: 0o640, Content: "new\n"}, {Path: install.SettingsPath, Content: "new\n"}}
	if err := r.keep(files); err != nil {
		t.Fatal(err)
	}
	if c := files[1]; c.Content != "borte-ceiling v1\n# the office\nallow 10.20.0.0/16 tcp 22\n" || c.Group != "borte-netd" || c.Mode != 0o640 {
		t.Errorf("the ceiling: %+v", c)
	}
	var s install.Settings
	if err := json.Unmarshal([]byte(files[2].Content), &s); err != nil || s.Endpoint != "vpn.example.org" || !s.Installed.Equal(backupMade) || files[0].Content != "x\n" {
		t.Errorf("the settings: %v, %+v", err, s)
	}
	for _, less := range [][]install.File{files[:2], files[2:], nil} {
		if err := r.keep(less); err == nil {
			t.Errorf("a plan of %d files was taken", len(less))
		}
	}
}

func TestRootIsToldWhatIsLeftToDo(t *testing.T) {
	r := opened(t)
	all := must[[]comer](t)(r.comers(backupMade))
	say := func(moved bool, names ...string) string {
		var b strings.Builder
		r.next(&b, all, moved, names)
		return b.String()
	}
	got := say(false, "Nigar", "Aysel Q")
	for _, want := range []string{"gate.example.org is back, as it was on 27 December 2026, 03:15 UTC. Everyone begins locked.", "Keep the old server off",
		"vpn.example.org must lead to this server, and UDP port 51820", "      borte check\n", "Where the tunnel stayed on, turn it off and on once.\n", "borte admin codes Nigar\n", "borte admin codes 'Aysel Q'\n", "Passkeys are not in a backup", "borte backup FILE"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in:\n%s", want, got)
		}
	}
	for _, not := range []string{"new address", "DNS token", "No admin came back"} {
		if strings.Contains(got, not) {
			t.Errorf("%q is in:\n%s", not, got)
		}
	}
	// At an address there is no name to look up, and after a move the app
	// takes the new one by itself.
	r.settings.Endpoint = "203.0.113.7"
	if got = say(false, "Nigar"); strings.Contains(got, "tunnel stayed on") || !strings.Contains(got, "203.0.113.7 must lead to this server") {
		t.Errorf("at an address:\n%s", got)
	}
	r.settings.Endpoint = "new.example.org"
	if got = say(true); strings.Contains(got, "tunnel stayed on") || !strings.Contains(got, "new.example.org:51820\n    10.77.0.10  Leyla, phone\n") || strings.Contains(got, "    invalid") || !strings.Contains(got, "No admin came back. Add one:\n      borte admin add\n") {
		t.Errorf("after a move:\n%s", got)
	}
	for dir, want := range map[string]string{install.LetsEncrypt: "--lets-encrypt\n", install.LetsEncryptStaging: "--lets-encrypt --staging\n"} {
		r.yes = issuer.Yes{Directory: dir, Terms: "https://ca.example.org/terms.pdf"}
		if got = say(false); !strings.Contains(got, "borte certificate "+want) {
			t.Errorf("%s:\n%s", dir, got)
		}
	}
	r.yes.Hand = true
	if got = say(false); strings.Contains(got, "token") || !strings.Contains(got, "You write the DNS record for the next certificate by hand, as before.") {
		t.Errorf("by hand:\n%s", got)
	}
}

// The old server's daily backup is told of, and is none of this one's yet.
func TestARestoredGateKnowsTheOldOneMadeBackupsEveryDay(t *testing.T) {
	for _, on := range []bool{true, false} {
		s := must[*store.Store](t)(store.Open(storetest.Dir(t)))
		defer s.Close()
		var b bytes.Buffer
		if err := s.Update(func(tx *bolt.Tx) error {
			return errors.Join(daily.NewCode(tx, backupMade), daily.Made(tx, 5, backupMade), daily.Turn(tx, on, backupMade),
				store.WriteCopy(tx, &b, func(_, _, v []byte) ([]byte, error) { return v, nil }))
		}); err != nil {
			t.Fatal(err)
		}
		g := fixture(t)
		r := must[*restored](t)(openStore(g.file(t, b.Bytes()), g, storetest.Dir(t)))
		defer r.db.Close()
		if err := r.leaveOut(nil, backupMade.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		var st daily.State
		if err := r.db.View(func(tx *bolt.Tx) (err error) { st, err = daily.Read(tx); return err }); err != nil {
			t.Fatal(err)
		}
		if r.daily != on || st.On || st.Made != 0 || st.Code != backupMade.Unix() {
			t.Errorf("on %v: %v, %+v", on, r.daily, st)
		}
		var say strings.Builder
		r.next(&say, nil, false, nil)
		if got := say.String(); strings.Contains(got, "The old server made a backup every day") != on || strings.Contains(got, "borte backup --daily on\n") == on || strings.Contains(got, "borte backup FILE\n") == on {
			t.Errorf("on %v:\n%s", on, got)
		}
	}
}

// What root had said yes to comes back with the store.
func TestRootsYesToTheCAComesBack(t *testing.T) {
	if r := opened(t); r.yes != (issuer.Yes{}) {
		t.Errorf("a yes nobody gave: %+v", r.yes)
	}
	s := must[*store.Store](t)(store.Open(storetest.Dir(t)))
	defer s.Close()
	yes := issuer.Yes{Directory: install.LetsEncrypt, Terms: "https://ca.example.org/terms.pdf"}
	var b bytes.Buffer
	if err := s.Update(func(tx *bolt.Tx) error {
		return errors.Join(renew.Agree(tx, yes), store.WriteCopy(tx, &b, func(_, _, v []byte) ([]byte, error) { return v, nil }))
	}); err != nil {
		t.Fatal(err)
	}
	g := fixture(t)
	r := must[*restored](t)(openStore(g.file(t, b.Bytes()), g, storetest.Dir(t)))
	defer r.db.Close()
	if r.yes != yes {
		t.Errorf("%+v", r.yes)
	}
}

// Root's file that lets borte-log send is in no backup, so the restored gate
// sends nothing, and root is told how to turn the copy on again.
func TestARestoredGateSaysThatItsAuditCopyIsOff(t *testing.T) {
	for host, port := range map[string]string{"": "", "logs.example.org": "6514", "logs.example.org:1514": "1514"} {
		s := must[*store.Store](t)(store.Open(storetest.Dir(t)))
		defer s.Close()
		to := logserver.Server{Name: "logs.example.org", Cert: appcert.Cert{Name: "logs.example.org"}}
		c := auditcopy.Copier{Store: s, Now: func() time.Time { return backupMade }, Log: slog.New(slog.DiscardHandler)}
		if host != "" {
			to.At = netip.MustParseAddrPort("10.20.1.50:" + port)
			ctx, cancel := context.WithCancel(t.Context())
			c.Sender = takes{to, cancel}
			if err := errors.Join(s.Update(func(tx *bolt.Tx) error {
				_, err := audit.Append(tx, audit.Record{Time: 1, Actor: "root", Action: "lock", Outcome: audit.Done, Say: "Root did something."})
				return err
			}), c.Begin(ctx)); err != nil {
				t.Fatal(err)
			}
			c.Run(ctx)
		}
		var b bytes.Buffer
		if err := s.Update(func(tx *bolt.Tx) error {
			if st, err := auditcopy.Read(tx); err != nil || (st.On != nil) != (host != "") {
				t.Fatalf("%q: %+v, %v", host, st, err)
			}
			return store.WriteCopy(tx, &b, func(_, _, v []byte) ([]byte, error) { return v, nil })
		}); err != nil {
			t.Fatal(err)
		}
		g := fixture(t)
		r := must[*restored](t)(openStore(g.file(t, b.Bytes()), g, storetest.Dir(t)))
		defer r.db.Close()
		if err := r.leaveOut(nil, backupMade.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := r.db.View(func(tx *bolt.Tx) error {
			st, err := auditcopy.Read(tx)
			if st != (auditcopy.State{}) {
				t.Errorf("%q: the copy is on: %+v", host, st)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var say strings.Builder
		r.next(&say, nil, false, nil)
		if got := say.String(); strings.Contains(got, "audit log") != (host != "") || host != "" && !strings.Contains(got, "new file for this gate:\n      borte audit --to "+host+"\n") {
			t.Errorf("%q:\n%s", host, got)
		}
	}
}

// takes is a borte-log whose log server takes everything. The second call,
// which has the record that the copy is on, is the last.
type takes struct {
	to   logserver.Server
	last func()
}

func (l takes) Where(context.Context) (logserver.Server, error) { return l.to, nil }

func (l takes) Send(_ context.Context, rs []audit.Record) (logserver.Result, error) {
	if rs[0].Seq > 1 {
		l.last()
	}
	return logserver.Arrived, nil
}

func (l takes) SendLast(context.Context, uint64, [32]byte) (logserver.Result, error) {
	return logserver.Arrived, nil
}

// What notices went with is in no backup, so the restored gate has none on,
// and root is told how to turn them on again.
func TestARestoredGateSaysThatItsNoticesAreOff(t *testing.T) {
	for _, on := range [][]notice.Channel{nil, {notice.Mail}, {notice.Telegram, notice.Mail}} {
		s := must[*store.Store](t)(store.Open(storetest.Dir(t)))
		defer s.Close()
		var b bytes.Buffer
		if err := s.Update(func(tx *bolt.Tx) error {
			for _, c := range on {
				if err := telling.TurnOn(tx, c, "IT on call", backupMade); err != nil {
					return err
				}
			}
			return store.WriteCopy(tx, &b, func(_, _, v []byte) ([]byte, error) { return v, nil })
		}); err != nil {
			t.Fatal(err)
		}
		g := fixture(t)
		r := must[*restored](t)(openStore(g.file(t, b.Bytes()), g, storetest.Dir(t)))
		defer r.db.Close()
		if err := r.leaveOut(nil, backupMade.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := r.db.View(func(tx *bolt.Tx) error {
			st, err := telling.Read(tx)
			if len(st.On) != 0 {
				t.Errorf("%v: %+v is on", on, st.On)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var say strings.Builder
		r.next(&say, nil, false, nil)
		want := ""
		if len(on) > 0 {
			want = "  A backup holds no bot's token and no mail password, so notices are off here. Turn them on again:\n"
		}
		for _, c := range on {
			want += "      borte notices --" + map[notice.Channel]string{notice.Telegram: "telegram", notice.Mail: "mail"}[c] + "\n"
		}
		if got := say.String(); !strings.Contains(got, want) || strings.Contains(got, "notices") != (len(on) > 0) {
			t.Errorf("%v:\n%s", on, got)
		}
	}
}
