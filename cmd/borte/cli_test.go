package main

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/rootwire"
)

func TestInstallTakesOnlyCheckedAnswers(t *testing.T) {
	good := []string{"install", "--endpoint", "gate.example.com", "--name", "borte.example.org", "--allow", "10.20.0.0/16 tcp 22,443", "--allow", "10.20.0.0/16 udp 53"}
	c, err := parse(good)
	if err != nil {
		t.Fatal(err)
	}
	if c.name != cmdInstall || c.endpoint != "gate.example.com" || c.port != 51820 || len(c.allow) != 2 ||
		c.block.IsValid() || c.netd != "/usr/local/bin/borte-netd" || c.pagesName != "borte.example.org" || c.borted != "/usr/local/bin/borted" ||
		c.lookup != "/usr/local/bin/borte-lookup" || c.certd != "/usr/local/bin/borte-certd" ||
		c.notice != "/usr/local/bin/borte-notice" || c.log != "/usr/local/bin/borte-log" || c.updates != "/usr/local/bin/borte-updates" || c.proxy != "/usr/local/bin/borte-proxy" {
		t.Fatalf("parsed %+v", c)
	}
	with := func(extra ...string) []string { return append(append([]string(nil), good...), extra...) }
	if c, err := parse(with("--block", "10.99.0.0/24", "--port", "443")); err != nil ||
		c.block != netip.MustParsePrefix("10.99.0.0/24") || c.port != 443 {
		t.Fatalf("--block and --port: %+v, %v", c, err)
	}
	for name, args := range map[string][]string{
		"an endpoint with a port":      {"install", "--endpoint", "gate.example.com:51820", "--name", "borte.example.org", "--allow", "10.20.0.0/16 tcp 22"},
		"an endpoint with a line":      {"install", "--endpoint", "gate.example.com\nPostUp = id", "--name", "borte.example.org", "--allow", "10.20.0.0/16 tcp 22"},
		"a rule with a second line":    {"install", "--endpoint", "gate.example.com", "--name", "borte.example.org", "--allow", "10.20.0.0/16 tcp 22\nallow 0.0.0.0/0 tcp 1-65535"},
		"a rule on a metadata address": {"install", "--endpoint", "gate.example.com", "--name", "borte.example.org", "--allow", "169.254.169.254/32 tcp 80"},
		"a pages' name in capitals":    with("--name", "Borte.example.org"),
		"a pages' name of one label":   with("--name", "borte"),
		"an address for a name":        with("--name", "10.77.0.1"),
		"a wildcard pages' name":       with("--name", "*.example.org"),
		"a relative borted":            with("--borted", "borted"),
		"a borted with an argument":    with("--borted", "/usr/local/bin/borted -state-dir /tmp"),
		"borted as borte-netd":         with("--borted", "/usr/local/bin/borte-netd"),
		"a relative borte-lookup":      with("--lookup", "borte-lookup"),
		"a borte-lookup with a flag":   with("--lookup", "/usr/local/bin/borte-lookup -upstream 10.20.0.1:53"),
		"borte-lookup as borted":       with("--lookup", "/usr/local/bin/borted"),
		"borte-lookup as borte-netd":   with("--lookup", "/usr/local/bin/borte-netd"),
		"a relative borte-certd":       with("--certd", "borte-certd"),
		"a borte-certd with a flag":    with("--certd", "/usr/local/bin/borte-certd -lab-roots /tmp/r.pem"),
		"borte-certd as borted":        with("--certd", "/usr/local/bin/borted"),
		"borte-certd as borte-netd":    with("--certd", "/usr/local/bin/borte-netd"),
		"borte-certd as borte-lookup":  with("--certd", "/usr/local/bin/borte-lookup"),
		"a relative borte-notice":      with("--notice", "borte-notice"),
		"a borte-notice with a flag":   with("--notice", "/usr/local/bin/borte-notice -borted-uid 0"),
		"a relative borte-log":         with("--log", "borte-log"),
		"a borte-log with a flag":      with("--log", "/usr/local/bin/borte-log -borted-uid 0"),
		"borte-log as borte-lookup":    with("--log", "/usr/local/bin/borte-lookup"),
		"a relative borte-updates":     with("--updates", "borte-updates"),
		"a borte-updates with a flag":  with("--updates", "/usr/local/bin/borte-updates -borted-uid 0"),
		"borte-updates as borted":      with("--updates", "/usr/local/bin/borted"),
		"a relative borte-proxy":       with("--proxy", "borte-proxy"),
		"a borte-proxy with a flag":    with("--proxy", "/usr/local/bin/borte-proxy -borted /tmp/s"),
		"a block inside the ceiling":   with("--block", "10.20.5.0/24"),
		"a block on link-local":        with("--block", "169.254.1.0/24"),
		"a block with host bits":       with("--block", "10.99.0.1/24"),
		"a block too small":            with("--block", "10.99.0.0/30"),
		"port zero":                    with("--port", "0"),
		"a relative netd":              with("--netd", "borte-netd"),
		"a netd with a space":          with("--netd", "/usr/local/bin/borte-netd -forward-only-tunnel"),
		"a stray argument":             with("now"),
		"an unknown flag":              with("--ceiling", "/tmp/c"),
	} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDeviceCommandsTakeOnlyAnAddressOrAKey(t *testing.T) {
	if c, err := parse([]string{"device", "add"}); err != nil || c.name != cmdAdd || c.remote {
		t.Fatalf("device add: %+v, %v", c, err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	if c, err := parse([]string{"device", "add", "--public-key", key}); err != nil || !c.remote || c.publicKey[0] != 'k' {
		t.Fatalf("device add --public-key: %+v, %v", c, err)
	}
	if c, err := parse([]string{"device", "revoke", "10.77.0.4"}); err != nil || c.name != cmdRevoke || c.addr != netip.MustParseAddr("10.77.0.4") {
		t.Fatalf("device revoke: %+v, %v", c, err)
	}
	if c, err := parse([]string{"device", "list"}); err != nil || c.name != cmdList {
		t.Fatalf("device list: %+v, %v", c, err)
	}
	for name, args := range map[string][]string{
		"nothing":                    {},
		"an unknown command":         {"uninstall"},
		"device alone":               {"device"},
		"a key that is not base64":   {"device", "add", "--public-key", "not-a-key"},
		"a zero key":                 {"device", "add", "--public-key", base64.StdEncoding.EncodeToString(make([]byte, 32))},
		"a short key":                {"device", "add", "--public-key", key[:40]},
		"an address with a zone":     {"device", "revoke", "fe80::4%eth0"},
		"a network, not an address":  {"device", "revoke", "10.77.0.4/32"},
		"two addresses":              {"device", "revoke", "10.77.0.4", "10.77.0.5"},
		"no address":                 {"device", "revoke"},
		"a mapped address":           {"device", "revoke", "::ffff:10.77.0.4"},
		"list with an argument":      {"device", "list", "all"},
		"add with a stray argument":  {"device", "add", "phone"},
		"the relay as a user's word": {"device", "relay-as-borted"},
	} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A refused key is not repeated: it could be a private key pasted by mistake.
	_, err := parse([]string{"device", "add", "--public-key", key[:43] + "!"})
	if err == nil || strings.Contains(err.Error(), key[:43]) {
		t.Fatalf("the refusal repeats the key: %v", err)
	}
}

// TestInstallSaysWhichAnswerIsWrong: a refusal names the flag to fix, not
// an inner layer's wording.
func TestInstallSaysWhichAnswerIsWrong(t *testing.T) {
	base := []string{"install", "--endpoint", "gate.example.com", "--name", "borte.example.org", "--allow", "10.20.0.0/16 tcp 22"}
	with := func(extra ...string) []string { return append(append([]string(nil), base...), extra...) }
	for flag, args := range map[string][]string{
		"--endpoint": {"install", "--endpoint", "gate.example.com:51820", "--name", "borte.example.org", "--allow", "10.20.0.0/16 tcp 22"},
		"--port":     with("--port", "0"),
		"--netd":     with("--netd", "borte-netd"),
		"--block":    with("--block", "10.99.0.1/24"),
		"-allow":     {"install", "--endpoint", "gate.example.com", "--name", "borte.example.org", "--allow", "169.254.169.254/32 tcp 80"},
		"--name":     with("--name", "Borte.example.org"),
		"--borted":   with("--borted", "borted"),
		"--lookup":   with("--lookup", "borte-lookup"),
		"--certd":    with("--certd", "borte-certd"),
		"--notice":   with("--notice", "borte-notice"),
		"--log":      with("--log", "borte-log"),
		"--updates":  with("--updates", "borte-updates"),
		"--proxy":    with("--proxy", "borte-proxy"),
	} {
		_, err := parse(args)
		if err == nil || !strings.Contains(err.Error(), flag) || strings.Contains(err.Error(), "line 2") ||
			strings.Contains(err.Error(), "an answer cannot be used") {
			t.Errorf("%s: %v", flag, err)
		}
	}
	// One file for two programs is said as such, whichever two they are.
	programs := []string{"netd", "borted", "lookup", "certd", "notice", "log", "updates", "proxy"}
	for i, p := range programs {
		for _, other := range programs[:i] {
			_, err := parse(with("--"+p, "/opt/one", "--"+other, "/opt/one"))
			if err == nil || !strings.Contains(err.Error(), "--"+p+" and --"+other+" are two programs") {
				t.Errorf("one file for %s and %s: %v", p, other, err)
			}
		}
	}
}

func TestCertificateTakesTwoFiles(t *testing.T) {
	c, err := parse([]string{"certificate", "--chain", "/root/gate.pem", "--key", "/root/gate.key"})
	if err != nil || c.name != cmdCertificate || c.chain != "/root/gate.pem" || c.key != "/root/gate.key" {
		t.Fatalf("parsed %+v, %v", c, err)
	}
	if c, err := parse([]string{"certificate", "--key", "gate.key", "--chain", "gate.pem"}); err != nil || c.chain != "gate.pem" || c.places {
		t.Fatalf("relative paths in another order: %+v, %v", c, err)
	}
	if c, err := parse([]string{"certificate", "--places", "--chain", "wild.pem", "--key", "wild.key"}); err != nil || !c.places || c.chain != "wild.pem" || c.key != "wild.key" {
		t.Fatalf("the web places' own: %+v, %v", c, err)
	}
	for name, args := range map[string][]string{
		"nothing":          {"certificate"},
		"no key":           {"certificate", "--chain", "gate.pem"},
		"no chain":         {"certificate", "--key", "gate.key"},
		"an empty key":     {"certificate", "--chain", "gate.pem", "--key", ""},
		"one file for two": {"certificate", "--chain", "gate.pem", "--key", "gate.pem"},
		"a stray argument": {"certificate", "--chain", "gate.pem", "--key", "gate.key", "now"},
		"an unknown flag":  {"certificate", "--chain", "gate.pem", "--key", "gate.key", "--name", "other.example.org"},
		"places, no key":   {"certificate", "--places", "--chain", "wild.pem"},
		"places, no chain": {"certificate", "--places", "--key", "wild.key"},
		"places, one file": {"certificate", "--places", "--chain", "wild.pem", "--key", "wild.pem"},
	} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestLetsEncryptTakesNoTokenOnTheCommandLine: --lets-encrypt, with or
// without --staging, takes nothing else: the token is typed with no echo,
// since others can read a command line from /proc. Mixed with a
// certificate of root's own, or --staging alone, it is refused, and says
// why.
func TestLetsEncryptTakesNoTokenOnTheCommandLine(t *testing.T) {
	for _, staging := range []bool{false, true} {
		args := []string{"certificate", "--lets-encrypt"}
		if staging {
			args = append(args, "--staging")
		}
		c, err := parse(args)
		if err != nil || c.name != cmdCertificate || !c.letsEncrypt || c.staging != staging || c.chain != "" || c.key != "" {
			t.Fatalf("%v: parsed %+v, %v", args, c, err)
		}
	}
	for name, want := range map[string]struct {
		args []string
		says string
	}{
		"a token as a flag":     {[]string{"certificate", "--lets-encrypt", "--token", "abc"}, "flag provided but not defined: -token"},
		"a token as an arg":     {[]string{"certificate", "--lets-encrypt", "c5mHxOzA2Dl1Kp4RrPBaHmVSgFZy"}, "unexpected argument"},
		"with a chain":          {[]string{"certificate", "--lets-encrypt", "--chain", "gate.pem"}, "choose one"},
		"with a key":            {[]string{"certificate", "--lets-encrypt", "--key", "gate.key"}, "choose one"},
		"with both files":       {[]string{"certificate", "--chain", "gate.pem", "--key", "gate.key", "--lets-encrypt"}, "choose one"},
		"staging alone":         {[]string{"certificate", "--staging"}, "--staging goes with --lets-encrypt"},
		"staging with files":    {[]string{"certificate", "--staging", "--chain", "gate.pem", "--key", "gate.key"}, "--staging goes with --lets-encrypt"},
		"lets-encrypt as false": {[]string{"certificate", "--lets-encrypt=false", "--staging"}, "--staging goes with --lets-encrypt"},
		"nothing":               {[]string{"certificate"}, "give --lets-encrypt, or --chain and --key"},
		"places alone":          {[]string{"certificate", "--places"}, "--places gives the web places a wildcard of your own: give --chain and --key"},
		"places, lets-encrypt":  {[]string{"certificate", "--places", "--lets-encrypt"}, "--lets-encrypt alone has Borte get both"},
		"places, staging":       {[]string{"certificate", "--places", "--staging", "--chain", "w.pem", "--key", "w.key"}, "--staging goes with --lets-encrypt"},
	} {
		if _, err := parse(want.args); !errors.Is(err, errUsage) || !strings.Contains(err.Error(), want.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAdminCommandsTakeOneCheckedName(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	for name, want := range map[string]struct {
		args   []string
		cmd    string
		admin  string
		remote bool
		revoke bool
	}{
		"add, the name asked for":       {[]string{"admin", "add"}, cmdAdminAdd, "", false, false},
		"add with a name":               {[]string{"admin", "add", "--name", "Aysel Q"}, cmdAdminAdd, "Aysel Q", false, false},
		"add by a sent key":             {[]string{"admin", "add", "--public-key", key, "--name", "Aysel"}, cmdAdminAdd, "Aysel", true, false},
		"list":                          {[]string{"admin", "list"}, cmdAdminList, "", false, false},
		"remove":                        {[]string{"admin", "remove", "Aysel"}, cmdAdminRemove, "Aysel", false, false},
		"remove and revoke":             {[]string{"admin", "remove", "--revoke", "Aysel"}, cmdAdminRemove, "Aysel", false, true},
		"remove and revoke, flag after": {[]string{"admin", "remove", "Aysel", "--revoke"}, cmdAdminRemove, "Aysel", false, true},
		"codes":                         {[]string{"admin", "codes", "Aysel Q"}, cmdAdminCodes, "Aysel Q", false, false},
		"codes, a name with a dash":     {[]string{"admin", "codes", "--", "-ops"}, cmdAdminCodes, "-ops", false, false},
		"remove a name with a dash":     {[]string{"admin", "remove", "--revoke", "--", "-ops"}, cmdAdminRemove, "-ops", false, true},
	} {
		c, err := parse(want.args)
		if err != nil || c.name != want.cmd || c.adminName != want.admin || c.remote != want.remote || c.revoke != want.revoke {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
	}
	for name, args := range map[string][]string{
		"admin alone":                 {"admin"},
		"an unknown admin command":    {"admin", "rename", "Aysel"},
		"add with a stray argument":   {"admin", "add", "Aysel"},
		"an empty name":               {"admin", "add", "--name", ""},
		"a name with a space before":  {"admin", "add", "--name", " Aysel"},
		"a name on two lines":         {"admin", "add", "--name", "Aysel\nroot"},
		"a name with an escape":       {"admin", "add", "--name", "Aysel\x1b[2J"},
		"a name of 65 bytes":          {"admin", "add", "--name", strings.Repeat("a", 65)},
		"a name that is a key":        {"admin", "add", "--name", key},
		"a bad sent key":              {"admin", "add", "--public-key", "not-a-key"},
		"list with an argument":       {"admin", "list", "all"},
		"codes with no name":          {"admin", "codes"},
		"codes for two":               {"admin", "codes", "Aysel", "Kamal"},
		"codes and revoke":            {"admin", "codes", "Aysel", "--revoke"},
		"codes of a name not one's":   {"admin", "codes", "Aysel\nroot"},
		"remove with no name":         {"admin", "remove"},
		"remove with only --revoke":   {"admin", "remove", "--revoke"},
		"remove two admins":           {"admin", "remove", "Aysel", "Kamal"},
		"remove with an unknown flag": {"admin", "remove", "--force", "Aysel"},
		"remove a flag alone":         {"admin", "remove", "--force"},
		"remove a name not one's":     {"admin", "remove", "Aysel\troot"},
		"remove after -- twice":       {"admin", "remove", "--", "Aysel", "--revoke"},
	} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A refused name is not repeated: it could be a key pasted by mistake.
	if _, err := parse([]string{"admin", "add", "--name", key}); err == nil || strings.Contains(err.Error(), key[:20]) {
		t.Fatalf("the refusal repeats the name: %v", err)
	}
	if _, err := parse([]string{"admin", "remove", key}); err == nil || strings.Contains(err.Error(), key[:20]) {
		t.Fatalf("the refusal repeats the name: %v", err)
	}
}

func TestQuoteNameGivesTheShellOneArgument(t *testing.T) {
	for name, want := range map[string]string{
		"Aysel":     "Aysel",
		"ops@north": "ops@north",
		"Aysel Q":   "'Aysel Q'",
		"O'Neill":   `'O'\''Neill'`,
		"$(reboot)": "'$(reboot)'",
		"-ops":      "-- '-ops'",
		"Ayşə":      "'Ayşə'",
	} {
		if got := quoteName(name); got != want {
			t.Errorf("%q: %s, want %s", name, got, want)
		}
	}
	if got := groups("ABCDEFGHIJ", 4); got != "ABCD EFGH IJ" {
		t.Errorf("groups: %q", got)
	}
}

// Root is told what became of a removed admin's device, and offered
// borte device revoke only for a device that stays enrolled.
func TestAdminRemoveSaysWhatBecameOfTheDevice(t *testing.T) {
	dev := netip.MustParseAddr("10.77.0.10")
	for fate, want := range map[rootwire.Fate]string{
		rootwire.LeftSet: "Aysel is no longer an admin. Their device 10.77.0.10 left the admin-device set and stays enrolled.\n" +
			"To remove it too: borte device revoke 10.77.0.10\n",
		rootwire.WasOut: "Aysel is no longer an admin. Their device 10.77.0.10 was already out of the admin-device set and stays enrolled.\n" +
			"To remove it too: borte device revoke 10.77.0.10\n",
		rootwire.Revoked: "Aysel is no longer an admin, and their device 10.77.0.10 is revoked: its tunnel, its access and its open connections are gone.\n",
		rootwire.WasGone: "Aysel is no longer an admin. Their device 10.77.0.10 was already gone: it was revoked, or its enrolment ended.\n",
	} {
		var b strings.Builder
		if err := sayRemoved(&b, "Aysel", rootwire.Reply{OK: true, Device: dev, Fate: fate}); err != nil || b.String() != want {
			t.Errorf("%s: %q, %v", fate, b.String(), err)
		}
	}
	// A fate this borte does not know is not taken for any of them.
	var b strings.Builder
	if err := sayRemoved(&b, "Aysel", rootwire.Reply{OK: true, Device: dev, Fate: "lost"}); err == nil || b.Len() != 0 {
		t.Errorf("an unknown fate: %q, %v", b.String(), err)
	}
}

func TestBackupTakesOneFileOrSetupAlone(t *testing.T) {
	for name, tt := range map[string]struct {
		args []string
		want command
	}{
		"setup":              {[]string{"--setup"}, command{name: cmdBackupCode}},
		"a file":             {[]string{"/root/gate.backup"}, command{name: cmdBackup, file: "/root/gate.backup"}},
		"a file with a dash": {[]string{"--", "-x"}, command{name: cmdBackup, file: "-x"}},
		"check":              {[]string{"--check", "x"}, command{name: cmdBackupCheck, file: "x"}},
		"daily on":           {[]string{"--daily", "on"}, command{name: cmdBackupDaily, daily: dailyOn}},
		"daily off":          {[]string{"--daily=off"}, command{name: cmdBackupDaily, daily: dailyOff}},
		"the day's own":      {[]string{"--daily", "run"}, command{name: cmdBackupDaily, daily: dailyRun}},
	} {
		got, err := parse(append([]string{"backup"}, tt.args...))
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, args := range map[string][]string{
		"nothing":               {},
		"an empty file":         {""},
		"two files":             {"a", "b"},
		"check of nothing":      {"--check"},
		"check of two":          {"--check", "a", "b"},
		"setup with a file":     {"--setup", "a"},
		"setup and check":       {"--setup", "--check"},
		"a flag after a file":   {"a", "--check"},
		"the code as an answer": {"--code", "x", "a"},
		"daily alone":           {"--daily"},
		"daily of nothing":      {"--daily", ""},
		"daily of its own":      {"--daily", "weekly"},
		"daily with a file":     {"--daily", "on", "a"},
		"daily and setup":       {"--daily", "on", "--setup"},
		"daily and check":       {"--check", "--daily", "off", "a"},
	} {
		if _, err := parse(append([]string{"backup"}, args...)); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// There is no flag that takes a gate off unasked.
func TestRemoveTakesNothingElse(t *testing.T) {
	if got, err := parse([]string{"remove"}); err != nil || !reflect.DeepEqual(got, command{name: cmdRemove}) {
		t.Errorf("%+v, %v", got, err)
	}
	for _, args := range [][]string{{"remove", "gate.example.org"}, {"remove", "--yes"}, {"remove", ""}, {"Remove"}} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func TestCheckTakesNothingElse(t *testing.T) {
	if got, err := parse([]string{"check"}); err != nil || !reflect.DeepEqual(got, command{name: cmdCheck}) {
		t.Errorf("%+v, %v", got, err)
	}
	for _, args := range [][]string{{"check", "10.77.0.10"}, {"check", "--watch"}, {"check", ""}, {"Check"}} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// It has no switch: the gate looks every day once an admin says so on the
// gate's page.
func TestUpdatesTakesNothingElse(t *testing.T) {
	if got, err := parse([]string{"updates"}); err != nil || !reflect.DeepEqual(got, command{name: cmdUpdates}) {
		t.Errorf("%+v, %v", got, err)
	}
	for _, args := range [][]string{{"updates", "--daily"}, {"updates", "v0.2.0"}, {"updates", ""}, {"update"}, {"Updates"}} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func TestUpgradeTakesOneFlag(t *testing.T) {
	for args, want := range map[string]command{"upgrade": {name: cmdUpgrade}, "upgrade --no-backup": {name: cmdUpgrade, noBackup: true}} {
		if got, err := parse(strings.Fields(args)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v", args, got, err)
		}
	}
	for _, args := range [][]string{{"upgrade", "v0.2.0"}, {"upgrade", "--no-backup", "--no-backup"}, {"upgrade", "--yes"}, {"upgrade", ""}, {"Upgrade"}} {
		if _, err := parse(args); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func TestRestoreTakesOneFileAndPerhapsANewAddress(t *testing.T) {
	plain := command{name: cmdRestore, file: "/root/gate.backup", netd: "/usr/local/bin/borte-netd", borted: "/usr/local/bin/borted",
		lookup: "/usr/local/bin/borte-lookup", certd: "/usr/local/bin/borte-certd", notice: "/usr/local/bin/borte-notice", log: "/usr/local/bin/borte-log",
		updates: "/usr/local/bin/borte-updates", proxy: "/usr/local/bin/borte-proxy"}
	moved, other := plain, plain
	moved.endpoint, other.netd = "new.example.org", "/opt/borte-netd"
	for name, tt := range map[string]struct {
		args []string
		want command
	}{
		"a file":              {[]string{plain.file}, plain},
		"a new address":       {[]string{"--endpoint", "new.example.org", plain.file}, moved},
		"a new address after": {[]string{plain.file, "--endpoint", "new.example.org"}, moved},
		"another program":     {[]string{"--netd", "/opt/borte-netd", plain.file}, other},
	} {
		if got, err := parse(append([]string{"restore"}, tt.args...)); err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, args := range map[string][]string{
		"nothing":               {},
		"an empty file":         {""},
		"two files":             {"a", "b"},
		"an address alone":      {"--endpoint", "new.example.org"},
		"an address and a port": {"a", "--endpoint", "new.example.org:51820"},
		"an address of lines":   {"a", "--endpoint", "new.example.org\nPostUp = id"},
		"the code as an answer": {"a", "--code", "x"},
		"another name":          {"a", "--name", "other.example.org"},
		"one program twice":     {"a", "--netd", "/usr/local/bin/borted"},
		"a program by its name": {"a", "--proxy", "borte-proxy"},
	} {
		if _, err := parse(append([]string{"restore"}, args...)); !errors.Is(err, errUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNoticesTakeOneWayAtATimeAndNoSecret(t *testing.T) {
	for args, want := range map[string]command{
		"notices":                  {name: cmdNotices},
		"notices --telegram":       {name: cmdNotices, channel: notice.Telegram},
		"notices --mail":           {name: cmdNotices, channel: notice.Mail},
		"notices --test":           {name: cmdNotices, try: true},
		"notices --off":            {name: cmdNotices, off: true},
		"notices --telegram --off": {name: cmdNotices, channel: notice.Telegram, off: true},
		"notices --off --mail":     {name: cmdNotices, channel: notice.Mail, off: true},
	} {
		if got, err := parse(strings.Fields(args)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v", args, got, err)
		}
	}
	const token = "12345:AAexample-token-of-the-tests-0123456"
	for _, args := range []string{"notices on", "notices --telegram --mail", "notices --telegram --mail --off", "notices --test --off", "notices --test --mail",
		"notices --telegram " + token, "notices --telegram=" + token, "notices --token " + token, "notices --" + token, "notices --help", "notice", "Notices"} {
		if _, err := parse(strings.Fields(args)); !errors.Is(err, errUsage) || strings.Contains(err.Error(), "example-token") {
			t.Errorf("%s: %v", args, err)
		}
	}
}

// TestThePartsOfTheGuideBorteNamesAreThere: a link root follows from the
// terminal leads to its section, whatever the guide's order became.
func TestThePartsOfTheGuideBorteNamesAreThere(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "INSTALL.md"))
	if err != nil {
		t.Fatal(err)
	}
	there := map[string]bool{}
	for line := range strings.Lines(string(guide)) {
		if text, ok := strings.CutPrefix(strings.TrimLeft(line, "#"), " "); ok && strings.HasPrefix(line, "#") {
			there[strings.Map(func(r rune) rune {
				switch {
				case r == ' ':
					return '-'
				case r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z':
					return r
				}
				return -1 // GitHub leaves it out
			}, strings.ToLower(strings.TrimSpace(text)))] = true
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	named := 0
	for _, file := range files {
		code, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`/docs/INSTALL\.md#([a-z0-9-]+)`).FindAllStringSubmatch(string(code), -1) {
			if named++; !there[m[1]] {
				t.Errorf("%s names %q, which the guide does not have", file, m[1])
			}
		}
	}
	if named < 2 {
		t.Errorf("only %d links were looked at", named)
	}
}

// A mistyped command says why, and how that one is typed: with every command's
// lines under it, the reason would be off the screen.
func TestAMistypedCommandSaysWhyAndHowItIsTyped(t *testing.T) {
	const every = "\nEvery command: borte --help\n"
	for line, want := range map[string]string{
		`ceiling|--add|10.30.0.7/24 tcp 80`: `borte: --add "10.30.0.7/24 tcp 80": that network is written 10.30.0.0/24. Type it so if you mean all of it` + "\n\n  borte ceiling\n",
		`ceiling|--ad|10.30.0.0/24`:         "borte: flag provided but not defined: -ad\n\n  borte ceiling\n",
		`ceiling|--help`:                    "  borte ceiling\n",
		`install|--port|0`:                  "borte: --port must be 1 to 65535\n\n  borte install\n",
		`device|ad`:                         "  borte device add\n",
		`backup|--daily`:                    "borte: ",
	} {
		args := strings.Split(line, "|")
		_, err := parse(args)
		if !errors.Is(err, errUsage) {
			t.Fatalf("%q: %v", args, err)
		}
		said := mistyped(err, args)
		if !strings.HasPrefix(said, want) || !strings.HasSuffix(said, every) || strings.Count(said, "\n") > 28 {
			t.Errorf("%q: root reads\n%s", args, said)
		}
		for l := range strings.Lines(usage) {
			if typed, is := strings.CutPrefix(l, "  borte "); is && strings.Contains(said, l) != (strings.Fields(typed)[0] == args[0]) {
				t.Errorf("%q: what root reads holds or lacks %q", args, l)
			}
		}
	}
	for _, args := range [][]string{nil, {"--help"}, {"cieling"}, {""}} {
		if _, err := parse(args); mistyped(err, args) != usage {
			t.Errorf("%q: root does not read every command", args)
		}
	}
}
